//! cgroup2 mount discovery and container enumeration.
//!
//! Discovery (`resolve_root`/`discover`) and the one-shot `--list` info
//! (`load_container_info`) still go through plain path lookups: they run
//! once per container at startup or on a human-paced CLI tick, not the
//! steady-state event path. The steady-state `memory.*` readers
//! (`ContainerDir`) instead `openat` relative to a cached
//! per-container directory fd and read into a fixed-size stack buffer, so
//! `evaluate_gates`/`check_oom_kill_delta` (`daemon::pressure`/`daemon::respond`, called on every
//! sustained-pressure episode and every 1 Hz housekeeping tick
//! respectively) do a single-component lookup and no heap allocation per
//! read, keeping the event path allocation-free.

#![deny(unsafe_code)]

use crate::config::{GlobalConfig, LimitBasis, VmId};
use rustix::fs::{self as rfs, Mode, OFlags};
use rustix::io as rio;
use std::fmt;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

#[derive(Debug)]
pub enum CgError {
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    /// No `cgroup2` filesystem is mounted anywhere per `/proc/self/mountinfo`.
    NoCgroup2Mount,
    /// A cgroup v1 hierarchy with the `memory` controller is mounted
    /// alongside cgroup2 (PVE's older hybrid layout). We refuse to start:
    /// `memory.max`/`memory.pressure` semantics differ on v1.
    HybridCgroup { v1_memory_mount: String },
    /// A `memory.max`/`memory.high` file held something other than `max`
    /// or a plain integer.
    InvalidMemoryValue { path: PathBuf, raw: String },
    /// A `ContainerDir` read filled its whole fixed-size buffer, so the
    /// file may hold more data than was read (fixed stack buffers
    /// replace the old unbounded `read_to_string`, so this case, which
    /// could not previously arise, now needs an explicit outcome rather
    /// than silently parsing a truncated prefix).
    Truncated { path: PathBuf },
}

impl fmt::Display for CgError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CgError::Io { path, source } => write!(f, "{}: {source}", path.display()),
            CgError::NoCgroup2Mount => write!(
                f,
                "no cgroup2 (unified) mount found in /proc/self/mountinfo; \
                 oommaster requires cgroup v2"
            ),
            CgError::HybridCgroup { v1_memory_mount } => write!(
                f,
                "cgroup v1/hybrid layout detected (memory controller mounted \
                 as v1 at '{v1_memory_mount}'); oommaster requires a pure \
                 cgroup v2 (unified) hierarchy and refuses to start"
            ),
            CgError::InvalidMemoryValue { path, raw } => write!(
                f,
                "{}: unexpected content '{raw}' (expected 'max' or an integer)",
                path.display()
            ),
            CgError::Truncated { path } => write!(
                f,
                "{}: content did not fit the fixed read buffer",
                path.display()
            ),
        }
    }
}

/// One line of `/proc/self/mountinfo`, the fields we need.
///
/// Format (see `Documentation/filesystems/proc.rst`):
/// `<id> <parent> <maj:min> <root> <mountpoint> <options> <opt-fields...> - <fstype> <source> <super-options>`
/// The `-` separator is a literal field, not part of either half.
fn parse_mountinfo_line(line: &str) -> Option<(&str, &str, &str)> {
    let (pre, post) = line.split_once(" - ")?;
    let mountpoint = pre.split_whitespace().nth(4)?;
    let mut post_fields = post.split_whitespace();
    let fstype = post_fields.next()?;
    let super_options = post_fields.nth(1)?; // source is post_fields[1], super-options is [2]
    Some((mountpoint, fstype, super_options))
}

/// Finds the cgroup2 mount point and verifies no v1 `memory` controller is
/// mounted alongside it (hybrid layout). Pure function over the file's
/// text so it can be unit-tested without touching `/proc`.
fn detect_unified_root(mountinfo_text: &str) -> Result<PathBuf, CgError> {
    let mut cgroup2_mount: Option<PathBuf> = None;
    let mut v1_memory_mount: Option<String> = None;

    for line in mountinfo_text.lines() {
        let Some((mountpoint, fstype, super_options)) = parse_mountinfo_line(line) else {
            continue;
        };
        if fstype == "cgroup2" {
            if cgroup2_mount.is_none() {
                cgroup2_mount = Some(PathBuf::from(mountpoint));
            }
        } else if fstype == "cgroup" && super_options.split(',').any(|o| o == "memory") {
            v1_memory_mount = Some(mountpoint.to_string());
        }
    }

    match (cgroup2_mount, v1_memory_mount) {
        (Some(_), Some(v1_memory_mount)) => Err(CgError::HybridCgroup { v1_memory_mount }),
        (Some(root), None) => Ok(root),
        (None, _) => Err(CgError::NoCgroup2Mount),
    }
}

/// Resolves `global.cgroup_root`: `"auto"` discovers the cgroup2 mount via
/// `/proc/self/mountinfo` (refusing a v1/hybrid layout); anything else is
/// used as a literal path (also used by tests to point at a fixture tree).
pub fn resolve_root(global: &GlobalConfig) -> Result<PathBuf, CgError> {
    if global.cgroup_root == "auto" {
        let mountinfo_path = Path::new("/proc/self/mountinfo");
        let text = std::fs::read_to_string(mountinfo_path).map_err(|e| CgError::Io {
            path: mountinfo_path.to_path_buf(),
            source: e,
        })?;
        detect_unified_root(&text)
    } else {
        Ok(PathBuf::from(&global.cgroup_root))
    }
}

/// `<cgroup root>/<ct_dir>`: the directory whose `<vmid>` subdirectories
/// are the containers (`global.ct_dir`).
pub fn resolve_ct_root(global: &GlobalConfig) -> Result<PathBuf, CgError> {
    Ok(resolve_root(global)?.join(&global.ct_dir))
}

/// Lists the vmids found as numeric subdirectories of `ct_root`
/// (`<cgroup_root>/<ct_dir>`), sorted ascending.
pub fn discover(ct_root: &Path) -> Result<Vec<VmId>, CgError> {
    let entries = std::fs::read_dir(ct_root).map_err(|e| CgError::Io {
        path: ct_root.to_path_buf(),
        source: e,
    })?;
    let mut vmids = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| CgError::Io {
            path: ct_root.to_path_buf(),
            source: e,
        })?;
        let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);
        if !is_dir {
            continue;
        }
        if let Some(vmid) = entry.file_name().to_str().and_then(|s| s.parse().ok()) {
            vmids.push(vmid);
        }
    }
    vmids.sort_unstable();
    Ok(vmids)
}

/// Parses a `memory.max`/`memory.high`-style value: `Ok(None)` for the
/// literal `max` (unlimited), `Ok(Some(bytes))` for a plain integer. Pure
/// (no I/O) so it's unit-testable without a real or fixture cgroup tree;
/// `Err` carries the raw offending text, which the caller (which knows the
/// file's path) turns into a `CgError::InvalidMemoryValue`.
fn parse_memory_value(text: &str) -> Result<Option<u64>, String> {
    let trimmed = text.trim();
    if trimmed == "max" {
        return Ok(None);
    }
    trimmed.parse().map(Some).map_err(|_| trimmed.to_string())
}

/// Parses a `memory.current`/`memory.swap.current`-style value: always a
/// plain non-negative integer (unlike `memory.max`, these never read
/// `max`). Pure, see `parse_memory_value`.
fn parse_u64_value(text: &str) -> Result<u64, String> {
    let trimmed = text.trim();
    trimmed.parse().map_err(|_| trimmed.to_string())
}

/// A cached, open directory fd for one container's cgroup. Every `read_*`
/// method below does a single `openat`+`read`+`close` relative to this
/// fd, into a fixed-size stack buffer: a single-component kernel lookup
/// and no heap allocation on the success path, instead of the old
/// per-call `ct_path.join(...)` (a fresh
/// `PathBuf`) plus `std::fs::read_to_string` (a fresh `String`). The
/// directory fd itself is opened once, at container registration, and
/// lives for the container's tracked lifetime (`daemon::registry`'s
/// `ContainerState`); callers that only need one or two one-shot reads
/// (`--list`, `--check-config`) go through `load_container_info` instead,
/// which opens and drops a `ContainerDir` internally.
#[derive(Debug)]
pub struct ContainerDir {
    fd: OwnedFd,
    /// Kept only to build informative error paths on the (rare) error
    /// branch below; never touched on a successful read.
    path: PathBuf,
}

/// Large enough for the longest plausible `memory.current`/`memory.max`/
/// `memory.high`/`memory.swap.*` content: `u64::MAX` is 20 digits, plus a
/// trailing newline, or the literal `max`.
const VALUE_BUF_LEN: usize = 32;
/// Generous margin over real-world `memory.stat` content: current kernels
/// produce well under 1 KiB for the keys parsed here; names vary by
/// kernel version, so this leaves headroom for keys this binary doesn't
/// otherwise know about.
const STAT_BUF_LEN: usize = 4096;
/// `memory.events` is a handful of short `key value` lines.
const EVENTS_BUF_LEN: usize = 512;

impl ContainerDir {
    /// Opens the container's cgroup directory. Fails the same way a
    /// missing/inaccessible cgroup always has (`CgError::Io`, `ENOENT` if
    /// the container is gone).
    pub fn open(path: &Path) -> Result<Self, CgError> {
        let fd = rfs::open(
            path,
            OFlags::DIRECTORY | OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| CgError::Io {
            path: path.to_path_buf(),
            source: e.into(),
        })?;
        Ok(Self {
            fd,
            path: path.to_path_buf(),
        })
    }

    /// `st_ino` of the directory, used by `daemon::registry` to detect a container
    /// restart: `fstat` on the already-open fd, one fewer
    /// syscall and no path-lookup race versus a separate `stat`-by-path.
    pub fn ino(&self) -> Result<u64, CgError> {
        rfs::fstat(&self.fd)
            .map(|st| st.st_ino)
            .map_err(|e| CgError::Io {
                path: self.path.clone(),
                source: e.into(),
            })
    }

    /// `openat` + `read` of one file relative to `self.fd`, into `buf`.
    /// Returns the trimmed, UTF-8-validated text read. `name` is a
    /// `&'static str` (a literal at every call site below), so building
    /// the full path for an error is the only allocation this ever does,
    /// and only on the error branch.
    fn read_raw<'a>(&self, name: &'static str, buf: &'a mut [u8]) -> Result<&'a str, CgError> {
        let file = rfs::openat(
            &self.fd,
            name,
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| CgError::Io {
            path: self.path.join(name),
            source: e.into(),
        })?;
        let n = rio::read(&file, &mut *buf).map_err(|e| CgError::Io {
            path: self.path.join(name),
            source: e.into(),
        })?;
        if n == buf.len() {
            return Err(CgError::Truncated {
                path: self.path.join(name),
            });
        }
        std::str::from_utf8(&buf[..n])
            .map(str::trim)
            .map_err(|_| CgError::InvalidMemoryValue {
                path: self.path.join(name),
                raw: String::from_utf8_lossy(&buf[..n]).into_owned(),
            })
    }

    /// Current memory usage (bytes) of the container's cgroup.
    pub fn read_memory_current(&self) -> Result<u64, CgError> {
        let mut buf = [0u8; VALUE_BUF_LEN];
        let text = self.read_raw("memory.current", &mut buf)?;
        parse_u64_value(text).map_err(|raw| CgError::InvalidMemoryValue {
            path: self.path.join("memory.current"),
            raw,
        })
    }

    /// `memory.max` (`None` means unlimited).
    pub fn read_memory_max(&self) -> Result<Option<u64>, CgError> {
        let mut buf = [0u8; VALUE_BUF_LEN];
        let text = self.read_raw("memory.max", &mut buf)?;
        parse_memory_value(text).map_err(|raw| CgError::InvalidMemoryValue {
            path: self.path.join("memory.max"),
            raw,
        })
    }

    /// `memory.high` (`None` means unlimited).
    pub fn read_memory_high(&self) -> Result<Option<u64>, CgError> {
        let mut buf = [0u8; VALUE_BUF_LEN];
        let text = self.read_raw("memory.high", &mut buf)?;
        parse_memory_value(text).map_err(|raw| CgError::InvalidMemoryValue {
            path: self.path.join("memory.high"),
            raw,
        })
    }

    /// `memory.swap.current`/`memory.swap.max`.
    pub fn read_swap_info(&self) -> Result<SwapInfo, CgError> {
        let current = {
            let mut buf = [0u8; VALUE_BUF_LEN];
            let text = self.read_raw("memory.swap.current", &mut buf)?;
            parse_u64_value(text).map_err(|raw| CgError::InvalidMemoryValue {
                path: self.path.join("memory.swap.current"),
                raw,
            })?
        };
        let max = {
            let mut buf = [0u8; VALUE_BUF_LEN];
            let text = self.read_raw("memory.swap.max", &mut buf)?;
            parse_memory_value(text).map_err(|raw| CgError::InvalidMemoryValue {
                path: self.path.join("memory.swap.max"),
                raw,
            })?
        };
        Ok(SwapInfo { current, max })
    }

    /// Reads and parses the container's `memory.stat`.
    pub fn read_memory_stat(&self) -> Result<MemoryStat, CgError> {
        let mut buf = [0u8; STAT_BUF_LEN];
        let text = self.read_raw("memory.stat", &mut buf)?;
        Ok(parse_memory_stat(text))
    }

    /// Reads and parses the container's `memory.events`.
    pub fn read_memory_events(&self) -> Result<MemoryEvents, CgError> {
        let mut buf = [0u8; EVENTS_BUF_LEN];
        let text = self.read_raw("memory.events", &mut buf)?;
        Ok(parse_memory_events(text))
    }
}

/// Static per-container facts read at discovery/`--list` time.
/// `--list` is its only user, so it goes with the `config-dump` feature.
#[cfg(feature = "config-dump")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerInfo {
    pub vmid: VmId,
    pub path: PathBuf,
    pub memory_max: Option<u64>,
    pub memory_high: Option<u64>,
}

/// Reads `memory.max`/`memory.high` for `vmid` under `ct_root`. A one-shot
/// CLI call (`--list`/`--check-config`-adjacent code), so a `ContainerDir`
/// opened and dropped on the spot is simpler than threading a cached one
/// through; the daemon's steady-state paths use a `ContainerDir` of their
/// own instead (cached in `ContainerState` across calls).
#[cfg(feature = "config-dump")]
pub fn load_container_info(ct_root: &Path, vmid: VmId) -> Result<ContainerInfo, CgError> {
    let path = ct_root.join(vmid.to_string());
    let dir = ContainerDir::open(&path)?;
    let memory_max = dir.read_memory_max()?;
    let memory_high = dir.read_memory_high()?;
    Ok(ContainerInfo {
        vmid,
        path,
        memory_max,
        memory_high,
    })
}

/// `memory.swap.current` (always a plain integer) and `memory.swap.max`
/// (`None` if unlimited, like `memory.max`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwapInfo {
    pub current: u64,
    pub max: Option<u64>,
}

/// Parsed `memory.stat` fields needed by `--observe` and the
/// `unreclaimable_pct`/`refault_rate` gates. Key names vary across kernel
/// versions, so unknown lines are ignored and any
/// field absent from the file reads as `0`, except `kernel`, which is
/// `None` when absent so a caller can fall back to
/// `slab_unreclaimable + kernel_stack + pagetables` as the `kernel*` term
/// of the `unreclaimable_pct` gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MemoryStat {
    pub anon: u64,
    pub file: u64,
    pub shmem: u64,
    pub kernel: Option<u64>,
    pub kernel_stack: u64,
    pub pagetables: u64,
    pub slab_unreclaimable: u64,
    pub workingset_refault_anon: u64,
    pub workingset_refault_file: u64,
}

impl MemoryStat {
    /// Sum of `workingset_refault_{anon,file}`, the counter the
    /// `refault_rate` gate differentiates between samples.
    pub fn refault_total(&self) -> u64 {
        self.workingset_refault_anon + self.workingset_refault_file
    }

    /// Memory the kernel can't free without swapping or killing: `anon +
    /// shmem + kernel*`, the numerator of the `unreclaimable_pct` gate.
    /// `kernel*` is `kernel` if the kernel reports it, else the sum of its
    /// main unreclaimable components.
    pub fn unreclaimable(&self) -> u64 {
        let kernel_star = self
            .kernel
            .unwrap_or(self.slab_unreclaimable + self.kernel_stack + self.pagetables);
        self.anon + self.shmem + kernel_star
    }
}

fn parse_memory_stat(text: &str) -> MemoryStat {
    let mut stat = MemoryStat::default();
    for line in text.lines() {
        let Some((key, value)) = line.split_once(' ') else {
            continue;
        };
        let Ok(n) = value.trim().parse::<u64>() else {
            continue;
        };
        match key {
            "anon" => stat.anon = n,
            "file" => stat.file = n,
            "shmem" => stat.shmem = n,
            "kernel" => stat.kernel = Some(n),
            "kernel_stack" => stat.kernel_stack = n,
            "pagetables" => stat.pagetables = n,
            "slab_unreclaimable" => stat.slab_unreclaimable = n,
            "workingset_refault_anon" => stat.workingset_refault_anon = n,
            "workingset_refault_file" => stat.workingset_refault_file = n,
            _ => {}
        }
    }
    stat
}

/// `memory.events`' `oom_kill` counter: a kernel-initiated OOM kill the
/// daemon did not itself cause (kernel OOM kills are only logged, never
/// acted on). Other `memory.events` keys (`low`/`high`/`max`/
/// `oom`/`oom_group_kill`) aren't needed yet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MemoryEvents {
    pub oom_kill: u64,
}

fn parse_memory_events(text: &str) -> MemoryEvents {
    let mut events = MemoryEvents::default();
    for line in text.lines() {
        if let Some((key, value)) = line.split_once(' ')
            && key == "oom_kill"
            && let Ok(n) = value.trim().parse()
        {
            events.oom_kill = n;
        }
    }
    events
}

/// The limit gates are evaluated against, per `limit_basis`:
/// `min`/`max`/`high` of `memory.max`/`memory.high`. `None` means
/// unlimited (`unlimited_policy` governs what happens next).
pub fn effective_limit(max: Option<u64>, high: Option<u64>, basis: LimitBasis) -> Option<u64> {
    match basis {
        LimitBasis::Max => max,
        LimitBasis::High => high,
        LimitBasis::Min => match (max, high) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PURE_V2: &str = "\
25 30 0:22 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime shared:4 - cgroup2 cgroup2 rw,nsdelegate,memory_recursiveprot
26 30 0:23 / /sys/kernel/debug rw,nosuid,nodev,noexec,relatime shared:5 - debugfs debugfs rw
";

    const HYBRID_V1_V2: &str = "\
25 30 0:22 / /sys/fs/cgroup/unified rw,nosuid,nodev,noexec,relatime shared:4 - cgroup2 cgroup2 rw,nsdelegate
26 30 0:24 / /sys/fs/cgroup/memory rw,nosuid,nodev,noexec,relatime shared:5 - cgroup cgroup rw,memory
27 30 0:25 / /sys/fs/cgroup/cpu rw,nosuid,nodev,noexec,relatime shared:6 - cgroup cgroup rw,cpu
";

    const NO_CGROUP2: &str = "\
25 30 0:22 / /sys/fs/cgroup/memory rw,nosuid,nodev,noexec,relatime shared:4 - cgroup cgroup rw,memory
";

    // These three fixtures are hand-written, not captured from a real
    // host; they pin down mountinfo-format variance that's plausible
    // across kernel/systemd versions and isn't exercised by the fixtures
    // above, which all happen to have exactly one optional field and
    // "memory" as the sole v1 super-option.

    /// A mount line with zero `tag:value` optional fields before the ` - `
    /// separator (e.g. a private, non-shared mount): `parse_mountinfo_line`
    /// locates `mountpoint` by a fixed index from the *start* of the line,
    /// so the optional-fields count (which only affects how many tokens
    /// come after it) must not matter.
    const PURE_V2_NO_OPTIONAL_FIELDS: &str = "\
25 30 0:22 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime - cgroup2 cgroup2 rw,nsdelegate
";

    /// A mount line with two optional fields (`shared:4 master:7`), the
    /// other direction from the above.
    const PURE_V2_TWO_OPTIONAL_FIELDS: &str = "\
25 30 0:22 / /sys/fs/cgroup rw,nosuid,nodev,noexec,relatime shared:4 master:7 - cgroup2 cgroup2 rw,nsdelegate
";

    /// A v1 `memory` controller mount where `memory` isn't the first
    /// super-option (e.g. combined with other controllers, or simply
    /// listed after the generic `rw,...` flags); the hybrid check must
    /// match on the *option*, not its position.
    const HYBRID_MEMORY_OPTION_NOT_FIRST: &str = "\
25 30 0:22 / /sys/fs/cgroup/unified rw,nosuid,nodev,noexec,relatime shared:4 - cgroup2 cgroup2 rw,nsdelegate
26 30 0:24 / /sys/fs/cgroup/memory rw,nosuid,nodev,noexec,relatime shared:5 - cgroup cgroup rw,noprefix,memory
";

    #[test]
    fn detects_pure_unified_mount() {
        let root = detect_unified_root(PURE_V2).unwrap();
        assert_eq!(root, PathBuf::from("/sys/fs/cgroup"));
    }

    #[test]
    fn detects_unified_mount_with_no_optional_fields() {
        let root = detect_unified_root(PURE_V2_NO_OPTIONAL_FIELDS).unwrap();
        assert_eq!(root, PathBuf::from("/sys/fs/cgroup"));
    }

    #[test]
    fn detects_unified_mount_with_multiple_optional_fields() {
        let root = detect_unified_root(PURE_V2_TWO_OPTIONAL_FIELDS).unwrap();
        assert_eq!(root, PathBuf::from("/sys/fs/cgroup"));
    }

    #[test]
    fn rejects_hybrid_layout_when_memory_option_is_not_first() {
        let err = detect_unified_root(HYBRID_MEMORY_OPTION_NOT_FIRST).unwrap_err();
        assert!(matches!(err, CgError::HybridCgroup { .. }));
    }

    #[test]
    fn rejects_hybrid_layout() {
        let err = detect_unified_root(HYBRID_V1_V2).unwrap_err();
        match err {
            CgError::HybridCgroup { v1_memory_mount } => {
                assert_eq!(v1_memory_mount, "/sys/fs/cgroup/memory");
            }
            other => panic!("expected HybridCgroup, got {other:?}"),
        }
    }

    #[test]
    fn rejects_missing_cgroup2() {
        let err = detect_unified_root(NO_CGROUP2).unwrap_err();
        assert!(matches!(err, CgError::NoCgroup2Mount));
    }

    #[test]
    fn rejects_empty_mountinfo() {
        let err = detect_unified_root("").unwrap_err();
        assert!(matches!(err, CgError::NoCgroup2Mount));
    }

    fn make_tempdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "oommaster-cg-test-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn discover_lists_numeric_dirs_sorted_and_skips_others() {
        let dir = make_tempdir("discover");
        for name in ["101", "9", "102", "notavmid", "103.bak"] {
            std::fs::create_dir_all(dir.join(name)).unwrap();
        }
        std::fs::write(dir.join("stray-file"), b"x").unwrap();

        let vmids = discover(&dir).unwrap();
        assert_eq!(vmids, vec![9, 101, 102]);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn discover_errors_on_missing_root() {
        let dir = make_tempdir("missing").join("does-not-exist");
        let err = discover(&dir).unwrap_err();
        assert!(matches!(err, CgError::Io { .. }));
    }

    #[test]
    fn parses_unlimited_and_numeric_memory_values() {
        assert_eq!(parse_memory_value("max\n"), Ok(None));
        assert_eq!(parse_memory_value("4294967296\n"), Ok(Some(4294967296)));
    }

    #[test]
    fn rejects_garbage_memory_value() {
        assert_eq!(
            parse_memory_value("not-a-number\n"),
            Err("not-a-number".to_string())
        );
    }

    #[test]
    fn rejects_garbage_u64_value() {
        // Negative test for the other parser: `memory.current`-style
        // fields never read `max` (unlike `memory.max`/`memory.high`), so
        // it must be rejected here rather than silently accepted.
        assert_eq!(parse_u64_value("max\n"), Err("max".to_string()));
    }

    #[test]
    #[cfg(feature = "config-dump")]
    fn load_container_info_reads_both_files() {
        let dir = make_tempdir("ctinfo");
        let ct_dir = dir.join("101");
        std::fs::create_dir_all(&ct_dir).unwrap();
        std::fs::write(ct_dir.join("memory.max"), "1073741824\n").unwrap();
        std::fs::write(ct_dir.join("memory.high"), "max\n").unwrap();

        let info = load_container_info(&dir, 101).unwrap();
        assert_eq!(info.vmid, 101);
        assert_eq!(info.memory_max, Some(1073741824));
        assert_eq!(info.memory_high, None);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn effective_limit_min_basis() {
        assert_eq!(
            effective_limit(Some(100), Some(50), LimitBasis::Min),
            Some(50)
        );
        assert_eq!(effective_limit(Some(100), None, LimitBasis::Min), Some(100));
        assert_eq!(effective_limit(None, Some(50), LimitBasis::Min), Some(50));
        assert_eq!(effective_limit(None, None, LimitBasis::Min), None);
    }

    #[test]
    fn container_dir_open_errors_on_missing_directory() {
        let dir = make_tempdir("missing-dir").join("does-not-exist");
        let err = ContainerDir::open(&dir).unwrap_err();
        assert!(matches!(err, CgError::Io { .. }));
    }

    #[test]
    fn container_dir_ino_matches_stat_by_path() {
        use std::os::unix::fs::MetadataExt;
        let dir = make_tempdir("ino");
        let via_path = std::fs::metadata(&dir).unwrap().ino();
        let via_fd = ContainerDir::open(&dir).unwrap().ino().unwrap();
        assert_eq!(via_path, via_fd);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn container_dir_reads_memory_current() {
        let dir = make_tempdir("memcurrent");
        std::fs::write(dir.join("memory.current"), "123456\n").unwrap();
        let cd = ContainerDir::open(&dir).unwrap();
        assert_eq!(cd.read_memory_current().unwrap(), 123456);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn container_dir_rejects_garbage_memory_current() {
        let dir = make_tempdir("badmemcurrent");
        std::fs::write(dir.join("memory.current"), "max\n").unwrap();
        let cd = ContainerDir::open(&dir).unwrap();
        let err = cd.read_memory_current().unwrap_err();
        assert!(matches!(err, CgError::InvalidMemoryValue { .. }));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn container_dir_reads_memory_max_and_high() {
        let dir = make_tempdir("memmaxhigh");
        std::fs::write(dir.join("memory.max"), "1073741824\n").unwrap();
        std::fs::write(dir.join("memory.high"), "max\n").unwrap();
        let cd = ContainerDir::open(&dir).unwrap();
        assert_eq!(cd.read_memory_max().unwrap(), Some(1073741824));
        assert_eq!(cd.read_memory_high().unwrap(), None);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn container_dir_errors_on_missing_memory_max_file() {
        // The directory exists but the file doesn't: a different failure
        // point than `container_dir_open_errors_on_missing_directory`.
        let dir = make_tempdir("missing-file");
        let cd = ContainerDir::open(&dir).unwrap();
        let err = cd.read_memory_max().unwrap_err();
        assert!(matches!(err, CgError::Io { .. }));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn container_dir_reads_swap_info_limited_and_unlimited() {
        let dir = make_tempdir("swapinfo");
        std::fs::write(dir.join("memory.swap.current"), "1024\n").unwrap();
        std::fs::write(dir.join("memory.swap.max"), "max\n").unwrap();
        let cd = ContainerDir::open(&dir).unwrap();
        assert_eq!(
            cd.read_swap_info().unwrap(),
            SwapInfo {
                current: 1024,
                max: None
            }
        );

        std::fs::write(dir.join("memory.swap.max"), "2048\n").unwrap();
        assert_eq!(
            cd.read_swap_info().unwrap(),
            SwapInfo {
                current: 1024,
                max: Some(2048)
            }
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn container_dir_read_raw_reports_truncated_when_content_fills_buffer() {
        // Fixed stack buffers replace the old unbounded
        // `read_to_string`, so a file whose content doesn't fit the
        // buffer is a new failure mode that didn't exist before: it must
        // surface as `Truncated`, not silently parse a truncated prefix.
        let dir = make_tempdir("truncated");
        std::fs::write(dir.join("some.file"), "123456789").unwrap(); // 9 bytes
        let cd = ContainerDir::open(&dir).unwrap();
        let mut buf = [0u8; 4]; // smaller than the file's content
        let err = cd.read_raw("some.file", &mut buf).unwrap_err();
        assert!(matches!(err, CgError::Truncated { .. }));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn parses_memory_stat_known_keys_and_ignores_unknown() {
        let text = "\
anon 100
file 200
shmem 10
kernel_stack 5
pagetables 6
slab_unreclaimable 7
workingset_refault_anon 3
workingset_refault_file 4
some_future_key 999
";
        let stat = parse_memory_stat(text);
        assert_eq!(stat.anon, 100);
        assert_eq!(stat.file, 200);
        assert_eq!(stat.shmem, 10);
        assert_eq!(stat.kernel, None);
        assert_eq!(stat.kernel_stack, 5);
        assert_eq!(stat.pagetables, 6);
        assert_eq!(stat.slab_unreclaimable, 7);
        assert_eq!(stat.refault_total(), 7);
    }

    #[test]
    fn memory_stat_kernel_key_is_some_when_present() {
        let stat = parse_memory_stat("kernel 42\n");
        assert_eq!(stat.kernel, Some(42));
    }

    #[test]
    fn memory_stat_missing_keys_default_to_zero() {
        let stat = parse_memory_stat("");
        assert_eq!(stat, MemoryStat::default());
        assert_eq!(stat.refault_total(), 0);
    }

    #[test]
    fn memory_stat_tolerates_malformed_value() {
        // A non-numeric value for a known key must not panic or error the
        // whole file; lenient parsing just skips that line.
        let stat = parse_memory_stat("anon notanumber\nfile 50\n");
        assert_eq!(stat.anon, 0);
        assert_eq!(stat.file, 50);
    }

    #[test]
    fn container_dir_read_memory_stat_errors_on_missing_file() {
        let dir = make_tempdir("missing-stat");
        let cd = ContainerDir::open(&dir).unwrap();
        let err = cd.read_memory_stat().unwrap_err();
        assert!(matches!(err, CgError::Io { .. }));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn parses_memory_events_oom_kill() {
        let text = "low 0\nhigh 1\nmax 2\noom 3\noom_kill 4\noom_group_kill 0\n";
        assert_eq!(parse_memory_events(text).oom_kill, 4);
    }

    #[test]
    fn memory_events_missing_oom_kill_defaults_to_zero() {
        assert_eq!(parse_memory_events("low 0\n").oom_kill, 0);
        assert_eq!(parse_memory_events(""), MemoryEvents::default());
    }

    #[test]
    fn memory_events_tolerates_malformed_value() {
        assert_eq!(parse_memory_events("oom_kill notanumber\n").oom_kill, 0);
    }

    #[test]
    fn container_dir_read_memory_events_errors_on_missing_file() {
        let dir = make_tempdir("missing-events");
        let cd = ContainerDir::open(&dir).unwrap();
        let err = cd.read_memory_events().unwrap_err();
        assert!(matches!(err, CgError::Io { .. }));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn container_dir_reads_real_memory_events_file() {
        let dir = make_tempdir("events");
        std::fs::write(dir.join("memory.events"), "oom_kill 7\n").unwrap();
        let cd = ContainerDir::open(&dir).unwrap();
        assert_eq!(cd.read_memory_events().unwrap().oom_kill, 7);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn container_dir_reads_real_memory_stat_file() {
        let dir = make_tempdir("stat-via-dirfd");
        std::fs::write(dir.join("memory.stat"), "anon 100\nfile 200\n").unwrap();
        let cd = ContainerDir::open(&dir).unwrap();
        let stat = cd.read_memory_stat().unwrap();
        assert_eq!(stat.anon, 100);
        assert_eq!(stat.file, 200);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn effective_limit_max_and_high_basis() {
        assert_eq!(
            effective_limit(Some(100), Some(50), LimitBasis::Max),
            Some(100)
        );
        assert_eq!(
            effective_limit(Some(100), Some(50), LimitBasis::High),
            Some(50)
        );
        assert_eq!(effective_limit(Some(100), None, LimitBasis::High), None);
    }
}
