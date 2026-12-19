//! Victim selection: recursive PID enumeration inside a
//! container's cgroup subtree, `/proc` reads, `uid_map`-based
//! privileged/unprivileged detection, glob-matched
//! protect/avoid/prefer/adjust rules, exclusions, and scoring. Pure
//! decision logic (`classify`, `score`, `apply_rules`, `glob_match`,
//! `parse_uid_map`) is separated from the I/O that feeds it so the
//! decision logic can be unit-tested without a real `/proc` or cgroup
//! tree; the I/O functions (`enumerate_pids`, `read_process_facts`,
//! `read_uid_map`) take the root path (`/proc`, a container's cgroup
//! directory) as a parameter precisely so tests can point them at a
//! fixture tree instead.

#![deny(unsafe_code)]

use crate::config::{
    ContainerConfig, CtMatch, Effect, Rule, RuleAction, UidSpace, VictimMetric, VmId,
};
use rustix::process::{Pid as RPid, PidfdFlags, pidfd_open};
use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};

pub type Pid = u32;

#[derive(Debug)]
pub enum VictimError {
    Io { path: PathBuf, source: io::Error },
}

impl fmt::Display for VictimError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VictimError::Io { path, source } => write!(f, "{}: {source}", path.display()),
        }
    }
}

/// Reads at most `cap` bytes of `path`. Everything read from
/// `/proc`/cgroupfs is size-bounded: a handful of these files
/// (`cmdline` in particular) have no fixed size, so an unbounded read is
/// one hostile or confused process away from unbounded memory use.
fn read_capped(path: &Path, cap: u64) -> Result<Vec<u8>, VictimError> {
    let mut f = fs::File::open(path).map_err(|e| VictimError::Io {
        path: path.to_path_buf(),
        source: e,
    })?;
    let mut buf = Vec::new();
    f.by_ref()
        .take(cap)
        .read_to_end(&mut buf)
        .map_err(|e| VictimError::Io {
            path: path.to_path_buf(),
            source: e,
        })?;
    Ok(buf)
}

fn read_capped_string(path: &Path, cap: u64) -> Result<String, VictimError> {
    Ok(String::from_utf8_lossy(&read_capped(path, cap)?).into_owned())
}

// ---------------------------------------------------------------------
// Glob matching (implemented in-tree, no regex dependency)
// ---------------------------------------------------------------------

/// Shell-style glob match restricted to `*` (any run of characters,
/// including none) and `?` (exactly one character); no character
/// classes, no escaping. Patterns come from the config file (admin-
/// authored, short), so the simple recursive formulation is fine; it is
/// not fed untrusted/unbounded input.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    glob_match_at(&p, &t)
}

fn glob_match_at(p: &[char], t: &[char]) -> bool {
    match p.first() {
        None => t.is_empty(),
        Some('*') => glob_match_at(&p[1..], t) || (!t.is_empty() && glob_match_at(p, &t[1..])),
        Some('?') => !t.is_empty() && glob_match_at(&p[1..], &t[1..]),
        Some(c) => t.first() == Some(c) && glob_match_at(&p[1..], &t[1..]),
    }
}

// ---------------------------------------------------------------------
// uid_map / privileged detection
// ---------------------------------------------------------------------

/// The container's privileged/unprivileged id mapping,
/// auto-detected from a live process's `/proc/<pid>/uid_map`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdMap {
    pub privileged: bool,
    /// Host-side start of the uid_map line that maps inner uid 0. `0` for
    /// a privileged container, where the host and container uid spaces
    /// coincide.
    pub idmap_base: u32,
}

/// Parses `/proc/<pid>/uid_map` text: up to 5 lines of
/// `inside-id outside-id length`. A single `0 0 4294967295` line (the
/// kernel's literal full-range identity map for a privileged container)
/// means `privileged`. Otherwise `idmap_base` is the host-side
/// (`outside-id`) start of whichever line maps inner uid 0; uids outside
/// that line's range cannot occur in this container, so no
/// other line is relevant here. `None` if the text has no parseable line
/// at all (shouldn't happen for a live process's own `uid_map`).
pub fn parse_uid_map(text: &str) -> Option<IdMap> {
    let lines: Vec<(u64, u64, u64)> = text
        .lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let inside: u64 = it.next()?.parse().ok()?;
            let outside: u64 = it.next()?.parse().ok()?;
            let length: u64 = it.next()?.parse().ok()?;
            Some((inside, outside, length))
        })
        .collect();
    if lines.is_empty() {
        return None;
    }
    if lines.len() == 1 && lines[0] == (0, 0, 4_294_967_295) {
        return Some(IdMap {
            privileged: true,
            idmap_base: 0,
        });
    }
    let zero_line = lines.iter().find(|&&(inside, _, _)| inside == 0)?;
    Some(IdMap {
        privileged: false,
        idmap_base: zero_line.1 as u32,
    })
}

/// Reads and parses `<proc_root>/<pid>/uid_map`. Call this with any live
/// pid from the container; the caller is expected to cache the result per
/// container instance (once per container, cached until the container's
/// cgroup is replaced).
pub fn read_uid_map(proc_root: &Path, pid: Pid) -> Result<IdMap, VictimError> {
    let path = proc_root.join(pid.to_string()).join("uid_map");
    let text = read_capped_string(&path, 4096)?;
    parse_uid_map(&text).ok_or_else(|| VictimError::Io {
        path,
        source: io::Error::new(io::ErrorKind::InvalidData, "unparseable uid_map"),
    })
}

/// Translates a host uid (as seen in `/proc/<pid>/status` from the host's
/// own, initial user namespace) to the container-internal uid.
pub fn container_uid(host_uid: u32, map: &IdMap) -> u32 {
    if map.privileged {
        host_uid
    } else {
        host_uid.saturating_sub(map.idmap_base)
    }
}

/// The uid to compare against a rule's `uid =` match key, in whichever
/// space `rules.uid_space` says that key is written in.
pub fn uid_for_rule_match(host_uid: u32, map: &IdMap, space: UidSpace) -> u32 {
    match space {
        UidSpace::Host => host_uid,
        UidSpace::Container => container_uid(host_uid, map),
    }
}

// ---------------------------------------------------------------------
// Rule matching
// ---------------------------------------------------------------------

fn ct_matches(m: &Option<CtMatch>, vmid: VmId) -> bool {
    match m {
        None => true,
        Some(CtMatch::All) => true,
        Some(CtMatch::List(list)) => list.contains(&vmid),
    }
}

fn opt_glob_matches(pattern: &Option<String>, text: &str) -> bool {
    match pattern {
        None => true,
        Some(p) => glob_match(p, text),
    }
}

fn rule_matches(
    rule: &Rule,
    vmid: VmId,
    uid_for_match: u32,
    comm: &str,
    cmdline: &str,
    cgroup_rel: &str,
) -> bool {
    ct_matches(&rule.ct, vmid)
        && opt_glob_matches(&rule.comm, comm)
        && opt_glob_matches(&rule.cmdline, cmdline)
        && rule
            .uid
            .map(|r| uid_for_match >= r.min && uid_for_match <= r.max)
            .unwrap_or(true)
        && opt_glob_matches(&rule.cgroup, cgroup_rel)
}

/// Net effect of every matching rule on one candidate: `protected` short-
/// circuits the candidate out entirely (an exclusion); `adjust` is
/// the sum of every matching avoid/prefer/adjust rule's score delta,
/// applied when scoring regardless of `protected` (harmless, since a
/// protected candidate is excluded before its score is ever used).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RuleEffect {
    pub protected: bool,
    pub adjust: i32,
}

pub fn apply_rules(
    rules: &[Rule],
    vmid: VmId,
    uid_for_match: u32,
    comm: &str,
    cmdline: &str,
    cgroup_rel: &str,
    cfg: &ContainerConfig,
) -> RuleEffect {
    let mut protected = false;
    let mut adjust: i64 = 0;
    for rule in rules {
        if !rule_matches(rule, vmid, uid_for_match, comm, cmdline, cgroup_rel) {
            continue;
        }
        adjust = match rule.action {
            RuleAction::Effect(Effect::Protect) => {
                protected = true;
                adjust
            }
            RuleAction::Effect(Effect::Avoid) => {
                adjust.saturating_add(cfg.victim_avoid_adjust as i64)
            }
            RuleAction::Effect(Effect::Prefer) => {
                adjust.saturating_add(cfg.victim_prefer_adjust as i64)
            }
            RuleAction::Adjust(n) => adjust.saturating_add(n as i64),
        };
    }
    RuleEffect {
        protected,
        adjust: adjust.clamp(i32::MIN as i64, i32::MAX as i64) as i32,
    }
}

// ---------------------------------------------------------------------
// PID enumeration (recursive `cgroup.procs` walk)
// ---------------------------------------------------------------------

const MAX_WALK_DEPTH: u32 = 64;
const MAX_PIDS: usize = 65536;

/// One pid found in some `cgroup.procs` file under a container's cgroup,
/// together with that file's directory relative to the container's own
/// cgroup root (e.g. `ns/systemd`, or empty if listed at the top level).
/// The relative path is the `cgroup` rule match key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcLocation {
    pub pid: Pid,
    pub cgroup_rel: String,
}

/// Recursively walks `ct_path`'s cgroup subtree collecting every pid
/// listed in any `cgroup.procs` file (PVE nests container
/// processes several levels down, so the top `cgroup.procs` is often
/// empty: the whole subtree must be walked). Bounded in depth and total
/// pid count; a container that somehow exceeds either
/// bound just has its enumeration silently truncated rather than the
/// daemon spending unbounded time/memory on it.
pub fn enumerate_pids(ct_path: &Path) -> Result<Vec<ProcLocation>, VictimError> {
    fs::read_dir(ct_path).map_err(|e| VictimError::Io {
        path: ct_path.to_path_buf(),
        source: e,
    })?;
    let mut out = Vec::new();
    walk(ct_path, ct_path, 0, &mut out);
    out.sort_unstable_by_key(|l| l.pid);
    out.dedup_by_key(|l| l.pid);
    Ok(out)
}

fn walk(ct_root: &Path, dir: &Path, depth: u32, out: &mut Vec<ProcLocation>) {
    if depth > MAX_WALK_DEPTH || out.len() >= MAX_PIDS {
        return;
    }
    if let Ok(text) = fs::read_to_string(dir.join("cgroup.procs")) {
        let rel = dir
            .strip_prefix(ct_root)
            .unwrap_or(Path::new(""))
            .to_string_lossy()
            .into_owned();
        for line in text.lines() {
            if out.len() >= MAX_PIDS {
                return;
            }
            if let Ok(pid) = line.trim().parse() {
                out.push(ProcLocation {
                    pid,
                    cgroup_rel: rel.clone(),
                });
            }
        }
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let Ok(entry) = entry else { continue };
        if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            walk(ct_root, &entry.path(), depth + 1, out);
            if out.len() >= MAX_PIDS {
                return;
            }
        }
    }
}

// ---------------------------------------------------------------------
// /proc readers
// ---------------------------------------------------------------------

/// Facts about one process, read from `/proc`, needed to decide whether
/// it is a candidate and how it scores. Excludes the pidfd
/// (kept by the caller, see [`Candidate`]) so this type stays plain data,
/// easy to construct directly in unit tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessFacts {
    pub pid: Pid,
    pub comm: String,
    pub cmdline: String,
    pub cgroup_rel: String,
    pub host_uid: u32,
    pub rss_bytes: u64,
    pub swap_bytes: u64,
    pub oom_score_adj: i32,
    /// Last value of the `NSpid:` line: the pid in the innermost (i.e.
    /// the container's own) pid namespace. `1` means "namespace init"
    /// (protected by `victim.protect_init`). `0` if the line was missing
    /// (shouldn't happen on kernels >= 4.1), treated as "unknown", never
    /// `1`, so `protect_init` never misfires on it.
    pub ns_innermost_pid: u32,
    /// First character of `/proc/<pid>/status`'s `State:` line (`'Z'` =
    /// zombie). `'?'` if the line was missing.
    pub state: char,
    /// Whether `status` had a `VmRSS:` line at all: absent for kernel
    /// threads (no mm), present for every real process.
    pub has_mm: bool,
}

#[derive(Debug, Default, Clone, Copy)]
struct StatusFields {
    uid: Option<u32>,
    swap_kb: u64,
    ns_innermost_pid: Option<u32>,
    state: Option<char>,
    has_vmrss: bool,
}

fn parse_status(text: &str) -> StatusFields {
    let mut f = StatusFields::default();
    for line in text.lines() {
        let mut tok = line.split_whitespace();
        let Some(key) = tok.next() else { continue };
        match key {
            "Uid:" => f.uid = tok.next().and_then(|s| s.parse().ok()),
            "VmSwap:" => f.swap_kb = tok.next().and_then(|s| s.parse().ok()).unwrap_or(0),
            "VmRSS:" => f.has_vmrss = true,
            "State:" => f.state = tok.next().and_then(|s| s.chars().next()),
            "NSpid:" => f.ns_innermost_pid = tok.last().and_then(|s| s.parse().ok()),
            _ => {}
        }
    }
    f
}

/// `statm`'s second field (`resident`, in pages).
fn parse_statm_resident_pages(text: &str) -> Option<u64> {
    text.split_whitespace().nth(1).and_then(|s| s.parse().ok())
}

fn parse_cmdline(raw: &[u8]) -> String {
    raw.split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect::<Vec<_>>()
        .join(" ")
}

const MAX_CMDLINE_BYTES: u64 = 1 << 20; // 1 MiB; /proc/pid/cmdline is bounded by the kernel's ARG_MAX anyway
const MAX_SMALL_FILE_BYTES: u64 = 16 * 1024;

/// Reads `status`, `statm`, `comm`, `cmdline` and `oom_score_adj` for
/// `loc.pid`, in that order. Call this only *after*
/// opening a pidfd for the same pid (open a pidfd first, then read
/// `/proc`) so a pid that gets reused mid-read is still pinned
/// to the process the pidfd was opened for; a read failure here (process
/// exited between the pidfd open and this call) is the ordinary "victim
/// exits during scoring" race, not a bug; the caller
/// just skips this candidate.
pub fn read_process_facts(
    proc_root: &Path,
    loc: &ProcLocation,
) -> Result<ProcessFacts, VictimError> {
    let pid_dir = proc_root.join(loc.pid.to_string());
    let status = parse_status(&read_capped_string(
        &pid_dir.join("status"),
        MAX_SMALL_FILE_BYTES,
    )?);
    let statm = read_capped_string(&pid_dir.join("statm"), MAX_SMALL_FILE_BYTES)?;
    let resident_pages = parse_statm_resident_pages(&statm).unwrap_or(0);
    let page_size = rustix::param::page_size() as u64;
    let comm = read_capped_string(&pid_dir.join("comm"), MAX_SMALL_FILE_BYTES)?
        .trim_end_matches('\n')
        .to_string();
    let cmdline_raw = read_capped(&pid_dir.join("cmdline"), MAX_CMDLINE_BYTES)?;
    let oom_score_adj: i32 =
        read_capped_string(&pid_dir.join("oom_score_adj"), MAX_SMALL_FILE_BYTES)?
            .trim()
            .parse()
            .unwrap_or(0);

    Ok(ProcessFacts {
        pid: loc.pid,
        comm,
        cmdline: parse_cmdline(&cmdline_raw),
        cgroup_rel: loc.cgroup_rel.clone(),
        host_uid: status.uid.unwrap_or(0),
        rss_bytes: resident_pages * page_size,
        swap_bytes: status.swap_kb * 1024,
        oom_score_adj,
        ns_innermost_pid: status.ns_innermost_pid.unwrap_or(0),
        state: status.state.unwrap_or('?'),
        has_mm: status.has_vmrss,
    })
}

/// `smaps_rollup`'s `Pss:` field, in bytes. `None` if the file or field is
/// missing; the caller falls back to RSS (this file is read only if
/// configured, i.e. only for `victim.metric = pss`).
pub fn read_pss_bytes(proc_root: &Path, pid: Pid) -> Option<u64> {
    let text = read_capped_string(
        &proc_root.join(pid.to_string()).join("smaps_rollup"),
        MAX_SMALL_FILE_BYTES,
    )
    .ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Pss:") {
            let kb: u64 = rest.trim().trim_end_matches("kB").trim().parse().ok()?;
            return Some(kb * 1024);
        }
    }
    None
}

/// The kernel's own `/proc/<pid>/oom_score` (0..~1000, already folding in
/// `oom_score_adj`; read only if configured, i.e. only for
/// `victim.metric = oom_score`).
pub fn read_oom_score(proc_root: &Path, pid: Pid) -> Option<i32> {
    read_capped_string(
        &proc_root.join(pid.to_string()).join("oom_score"),
        MAX_SMALL_FILE_BYTES,
    )
    .ok()?
    .trim()
    .parse()
    .ok()
}

// ---------------------------------------------------------------------
// Exclusions and scoring
// ---------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exclusion {
    KernelThread,
    Zombie,
    NamespaceInit,
    OomDisabled,
    Protected,
    ContainerRoot,
    TooSmallRss,
}

/// All exclusions that don't require a score to evaluate; the
/// `min_score` exclusion is applied separately once a score has actually
/// been computed (see [`score`]).
pub fn classify(
    facts: &ProcessFacts,
    container_uid: u32,
    cfg: &ContainerConfig,
    protected_by_rule: bool,
) -> Option<Exclusion> {
    if !facts.has_mm {
        return Some(Exclusion::KernelThread);
    }
    if facts.state == 'Z' {
        return Some(Exclusion::Zombie);
    }
    if cfg.victim_protect_init && facts.ns_innermost_pid == 1 {
        return Some(Exclusion::NamespaceInit);
    }
    if facts.oom_score_adj == -1000 {
        return Some(Exclusion::OomDisabled);
    }
    if protected_by_rule {
        return Some(Exclusion::Protected);
    }
    if cfg.victim_protect_uid0 && container_uid == 0 {
        return Some(Exclusion::ContainerRoot);
    }
    if facts.rss_bytes < cfg.victim_min_rss {
        return Some(Exclusion::TooSmallRss);
    }
    None
}

fn permille(amount: u64, limit: u64) -> i64 {
    if limit == 0 {
        return 0;
    }
    let v = (amount as u128) * 1000 / (limit as u128);
    v.min(i64::MAX as u128) as i64
}

/// Score a candidate, higher = more likely to be
/// killed. `pss_bytes`/`oom_score` are `None` unless the caller already
/// read them for this metric (see [`read_pss_bytes`]/[`read_oom_score`]).
///
/// `oom_score` (`victim.metric = oom_score`) is the kernel's
/// own estimate and already folds in `oom_score_adj` by definition, so
/// `victim.respect_oom_score_adj` is not applied a second time on top of
/// it; only `rss_swap`/`pss` add the raw `oom_score_adj` term themselves.
pub fn score(
    facts: &ProcessFacts,
    pss_bytes: Option<u64>,
    oom_score: Option<i32>,
    limit: u64,
    cfg: &ContainerConfig,
    rule_adjust: i32,
) -> i32 {
    let (base, respect_adj) = match cfg.victim_metric {
        VictimMetric::RssSwap => (
            permille(facts.rss_bytes.saturating_add(facts.swap_bytes), limit),
            true,
        ),
        VictimMetric::Pss => (
            permille(
                pss_bytes
                    .unwrap_or(facts.rss_bytes)
                    .saturating_add(facts.swap_bytes),
                limit,
            ),
            true,
        ),
        VictimMetric::OomScore => (oom_score.unwrap_or(0) as i64, false),
    };
    let adj = if respect_adj && cfg.victim_respect_oom_score_adj {
        facts.oom_score_adj as i64
    } else {
        0
    };
    base.saturating_add(adj)
        .saturating_add(rule_adjust as i64)
        .clamp(i32::MIN as i64, i32::MAX as i64) as i32
}

// ---------------------------------------------------------------------
// Top-level selection
// ---------------------------------------------------------------------

/// A scored, still-alive candidate, pinned by an open pidfd (the pidfd
/// is opened before any `/proc` read, so the pid cannot be
/// reused out from under us between scoring and killing it).
pub struct Candidate {
    pub pid: Pid,
    pub pidfd: OwnedFd,
    pub comm: String,
    pub rss_bytes: u64,
    pub score: i32,
    /// The rest of the victim's facts, carried along only for the
    /// `action.hook` environment (`OOMMASTER_*`); selection doesn't use them.
    pub cmdline: String,
    pub swap_bytes: u64,
    pub host_uid: u32,
    /// Pid inside the container's own pid namespace (0 = unknown).
    pub ns_pid: u32,
}

/// Per-PID detail emitted by [`select_victim`] when the caller passes a
/// non-trivial `trace` callback (`victim.debug`), so an
/// admin can see *why* a given process was or wasn't picked without
/// attaching a debugger. Purely informational: never affects selection.
#[derive(Debug)]
pub enum VictimTrace<'a> {
    /// Exited between enumeration and the `/proc` read that would have
    /// produced its facts; not a real exclusion, just a race.
    Gone {
        pid: Pid,
    },
    Excluded {
        pid: Pid,
        comm: &'a str,
        reason: Exclusion,
    },
    BelowMinScore {
        pid: Pid,
        comm: &'a str,
        score: i32,
    },
    Candidate {
        pid: Pid,
        comm: &'a str,
        score: i32,
        rss_bytes: u64,
    },
}

impl fmt::Display for VictimTrace<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VictimTrace::Gone { pid } => write!(f, "pid={pid} result=gone"),
            VictimTrace::Excluded { pid, comm, reason } => {
                write!(f, "pid={pid} comm={comm} result=excluded reason={reason:?}")
            }
            VictimTrace::BelowMinScore { pid, comm, score } => write!(
                f,
                "pid={pid} comm={comm} result=excluded reason=MinScore score={score}"
            ),
            VictimTrace::Candidate {
                pid,
                comm,
                score,
                rss_bytes,
            } => write!(
                f,
                "pid={pid} comm={comm} result=candidate score={score} rss={rss_bytes}"
            ),
        }
    }
}

/// Enumerates, scores and picks the best victim in one container.
/// `exclude_pids` skips pids already tried and found "stuck" in the
/// current escalation chain (signalled but not exited within
/// `action.kill_timeout`). Ties break on larger RSS. `trace` is called
/// once per enumerated PID with the outcome of looking at it
/// (`victim.debug`); pass a no-op closure (`|_| {}`) when that detail
/// isn't wanted (it costs nothing but the call itself).
#[allow(clippy::too_many_arguments)]
pub fn select_victim(
    proc_root: &Path,
    ct_path: &Path,
    vmid: VmId,
    limit: u64,
    cfg: &ContainerConfig,
    rules: &[Rule],
    id_map: &IdMap,
    exclude_pids: &HashSet<Pid>,
    mut trace: impl FnMut(VictimTrace),
) -> Result<Option<Candidate>, VictimError> {
    let locations = enumerate_pids(ct_path)?;
    let mut best: Option<Candidate> = None;

    for loc in locations {
        if exclude_pids.contains(&loc.pid) {
            continue;
        }
        let Some(rpid) = RPid::from_raw(loc.pid as i32) else {
            continue;
        };
        let pidfd = match pidfd_open(rpid, PidfdFlags::empty()) {
            Ok(fd) => fd,
            Err(_) => {
                trace(VictimTrace::Gone { pid: loc.pid }); // exited between enumeration and pidfd_open
                continue;
            }
        };
        let facts = match read_process_facts(proc_root, &loc) {
            Ok(f) => f,
            Err(_) => {
                trace(VictimTrace::Gone { pid: loc.pid }); // exited between pidfd_open and the /proc read
                continue;
            }
        };

        let c_uid = container_uid(facts.host_uid, id_map);
        let uid_match = uid_for_rule_match(facts.host_uid, id_map, cfg.rules_uid_space);
        let effect = apply_rules(
            rules,
            vmid,
            uid_match,
            &facts.comm,
            &facts.cmdline,
            &facts.cgroup_rel,
            cfg,
        );
        if let Some(reason) = classify(&facts, c_uid, cfg, effect.protected) {
            trace(VictimTrace::Excluded {
                pid: loc.pid,
                comm: &facts.comm,
                reason,
            });
            continue;
        }

        let pss_bytes = (cfg.victim_metric == VictimMetric::Pss)
            .then(|| read_pss_bytes(proc_root, loc.pid))
            .flatten();
        let oom_score = (cfg.victim_metric == VictimMetric::OomScore)
            .then(|| read_oom_score(proc_root, loc.pid))
            .flatten();
        let s = score(&facts, pss_bytes, oom_score, limit, cfg, effect.adjust);
        if s < cfg.victim_min_score {
            trace(VictimTrace::BelowMinScore {
                pid: loc.pid,
                comm: &facts.comm,
                score: s,
            });
            continue;
        }
        trace(VictimTrace::Candidate {
            pid: loc.pid,
            comm: &facts.comm,
            score: s,
            rss_bytes: facts.rss_bytes,
        });

        let better = match &best {
            None => true,
            Some(b) => (s, facts.rss_bytes) > (b.score, b.rss_bytes),
        };
        if better {
            best = Some(Candidate {
                pid: loc.pid,
                pidfd,
                comm: facts.comm,
                rss_bytes: facts.rss_bytes,
                score: s,
                cmdline: facts.cmdline,
                swap_bytes: facts.swap_bytes,
                host_uid: facts.host_uid,
                ns_pid: facts.ns_innermost_pid,
            });
        }
    }

    Ok(best)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config;
    use std::path::PathBuf;

    fn base_cfg() -> ContainerConfig {
        config::parse("").unwrap().defaults
    }

    // ---- glob ----

    #[test]
    fn glob_matches_literal() {
        assert!(glob_match("postgres", "postgres"));
        assert!(!glob_match("postgres", "postgresql"));
    }

    #[test]
    fn glob_star_matches_any_run_including_empty() {
        assert!(glob_match("*worker*", "celery-worker-1"));
        assert!(glob_match("java*", "java"));
        assert!(glob_match("*", ""));
        assert!(glob_match("*", "anything"));
    }

    #[test]
    fn glob_question_matches_exactly_one_char() {
        assert!(glob_match("pg_wal?", "pg_wal1"));
        assert!(!glob_match("pg_wal?", "pg_wal"));
        assert!(!glob_match("pg_wal?", "pg_wal12"));
    }

    #[test]
    fn glob_rejects_wrong_length_without_wildcards() {
        assert!(!glob_match("abc", "ab"));
        assert!(!glob_match("abc", "abcd"));
    }

    // ---- uid_map ----

    #[test]
    fn parse_uid_map_detects_privileged_identity_map() {
        let map = parse_uid_map("0 0 4294967295\n").unwrap();
        assert!(map.privileged);
        assert_eq!(map.idmap_base, 0);
    }

    #[test]
    fn parse_uid_map_detects_unprivileged_base() {
        let map = parse_uid_map("0 100000 65536\n").unwrap();
        assert!(!map.privileged);
        assert_eq!(map.idmap_base, 100000);
    }

    #[test]
    fn parse_uid_map_finds_the_zero_line_among_several() {
        // Some setups map the container's root to a dedicated single uid
        // separately from the bulk range; whichever line's inside-id is 0
        // is the one that matters for container_uid translation.
        let map = parse_uid_map("0 1000 1\n1 100000 65535\n").unwrap();
        assert!(!map.privileged);
        assert_eq!(map.idmap_base, 1000);
    }

    #[test]
    fn parse_uid_map_rejects_empty_or_garbage() {
        assert!(parse_uid_map("").is_none());
        assert!(parse_uid_map("not a uid map\n").is_none());
    }

    #[test]
    fn parse_uid_map_none_when_no_line_maps_inner_zero() {
        // Malformed/unexpected: every line's inside-id is non-zero.
        assert!(parse_uid_map("5 100000 10\n").is_none());
    }

    #[test]
    fn container_uid_is_identity_for_privileged() {
        let map = IdMap {
            privileged: true,
            idmap_base: 0,
        };
        assert_eq!(container_uid(1000, &map), 1000);
    }

    #[test]
    fn container_uid_subtracts_idmap_base_for_unprivileged() {
        let map = IdMap {
            privileged: false,
            idmap_base: 100000,
        };
        assert_eq!(container_uid(100000, &map), 0);
        assert_eq!(container_uid(101000, &map), 1000);
    }

    #[test]
    fn uid_for_rule_match_host_space_ignores_mapping() {
        let map = IdMap {
            privileged: false,
            idmap_base: 100000,
        };
        assert_eq!(uid_for_rule_match(100042, &map, UidSpace::Host), 100042);
    }

    #[test]
    fn uid_for_rule_match_container_space_translates() {
        let map = IdMap {
            privileged: false,
            idmap_base: 100000,
        };
        assert_eq!(uid_for_rule_match(100042, &map, UidSpace::Container), 42);
    }

    // ---- rules ----

    fn rule(name: &str, action: RuleAction) -> Rule {
        Rule {
            name: name.to_string(),
            ct: None,
            comm: None,
            cmdline: None,
            uid: None,
            cgroup: None,
            action,
        }
    }

    #[test]
    fn apply_rules_protect_short_circuits() {
        let mut r = rule("keep-db", RuleAction::Effect(Effect::Protect));
        r.comm = Some("postgres".to_string());
        let effect = apply_rules(
            &[r],
            101,
            0,
            "postgres",
            "postgres -D /data",
            "",
            &base_cfg(),
        );
        assert!(effect.protected);
    }

    #[test]
    fn apply_rules_non_matching_rule_has_no_effect() {
        let mut r = rule("keep-db", RuleAction::Effect(Effect::Protect));
        r.comm = Some("postgres".to_string());
        let effect = apply_rules(&[r], 101, 0, "java", "java -jar app.jar", "", &base_cfg());
        assert!(!effect.protected);
        assert_eq!(effect.adjust, 0);
    }

    #[test]
    fn apply_rules_sums_adjustments_from_multiple_matches() {
        let r1 = rule("a", RuleAction::Adjust(100));
        let r2 = rule("b", RuleAction::Adjust(50));
        let effect = apply_rules(&[r1, r2], 101, 0, "x", "x", "", &base_cfg());
        assert_eq!(effect.adjust, 150);
    }

    #[test]
    fn apply_rules_avoid_and_prefer_use_configured_deltas() {
        let cfg = base_cfg(); // avoid=-500, prefer=+500 by default
        let avoid = rule("a", RuleAction::Effect(Effect::Avoid));
        let prefer = rule("b", RuleAction::Effect(Effect::Prefer));
        assert_eq!(
            apply_rules(&[avoid], 101, 0, "x", "x", "", &cfg).adjust,
            -500
        );
        assert_eq!(
            apply_rules(&[prefer], 101, 0, "x", "x", "", &cfg).adjust,
            500
        );
    }

    #[test]
    fn rule_ct_list_restricts_to_listed_vmids() {
        let mut r = rule("a", RuleAction::Adjust(10));
        r.ct = Some(CtMatch::List(vec![101, 102]));
        assert_eq!(
            apply_rules(&[r.clone()], 101, 0, "x", "x", "", &base_cfg()).adjust,
            10
        );
        assert_eq!(
            apply_rules(&[r], 103, 0, "x", "x", "", &base_cfg()).adjust,
            0
        );
    }

    #[test]
    fn rule_uid_range_matches_inclusive_bounds() {
        let mut r = rule("a", RuleAction::Adjust(10));
        r.uid = Some(crate::config::UidRange { min: 100, max: 200 });
        assert_eq!(
            apply_rules(&[r.clone()], 101, 100, "x", "x", "", &base_cfg()).adjust,
            10
        );
        assert_eq!(
            apply_rules(&[r.clone()], 101, 200, "x", "x", "", &base_cfg()).adjust,
            10
        );
        assert_eq!(
            apply_rules(&[r], 101, 201, "x", "x", "", &base_cfg()).adjust,
            0
        );
    }

    #[test]
    fn rule_cgroup_glob_matches_relative_path() {
        let mut r = rule("a", RuleAction::Adjust(10));
        r.cgroup = Some("ns/system.slice/postgres*".to_string());
        assert_eq!(
            apply_rules(
                &[r.clone()],
                101,
                0,
                "x",
                "x",
                "ns/system.slice/postgresql.service",
                &base_cfg()
            )
            .adjust,
            10
        );
        assert_eq!(
            apply_rules(&[r], 101, 0, "x", "x", "ns/systemd", &base_cfg()).adjust,
            0
        );
    }

    #[test]
    fn rule_requires_all_given_keys_to_match() {
        let mut r = rule("a", RuleAction::Adjust(10));
        r.comm = Some("postgres".to_string());
        r.uid = Some(crate::config::UidRange { min: 0, max: 0 });
        // comm matches but uid doesn't -> no match at all.
        assert_eq!(
            apply_rules(&[r], 101, 1000, "postgres", "postgres", "", &base_cfg()).adjust,
            0
        );
    }

    // ---- enumeration ----

    fn make_tempdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "oommaster-victim-test-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn enumerate_pids_walks_nested_subtree() {
        let dir = make_tempdir("enum");
        fs::write(dir.join("cgroup.procs"), "").unwrap();
        let ns = dir.join("ns");
        let systemd = ns.join("systemd");
        fs::create_dir_all(&systemd).unwrap();
        fs::write(ns.join("cgroup.procs"), "10\n").unwrap();
        fs::write(systemd.join("cgroup.procs"), "20\n30\n").unwrap();

        let mut pids: Vec<Pid> = enumerate_pids(&dir)
            .unwrap()
            .into_iter()
            .map(|l| l.pid)
            .collect();
        pids.sort_unstable();
        assert_eq!(pids, vec![10, 20, 30]);

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn enumerate_pids_records_relative_cgroup_path() {
        let dir = make_tempdir("enum-rel");
        let nested = dir.join("ns").join("systemd");
        fs::create_dir_all(&nested).unwrap();
        fs::write(nested.join("cgroup.procs"), "42\n").unwrap();

        let locs = enumerate_pids(&dir).unwrap();
        assert_eq!(locs.len(), 1);
        assert_eq!(locs[0].pid, 42);
        assert_eq!(locs[0].cgroup_rel.replace('\\', "/"), "ns/systemd");

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn enumerate_pids_dedups_and_sorts() {
        let dir = make_tempdir("enum-dedup");
        fs::write(dir.join("cgroup.procs"), "5\n5\n1\n").unwrap();
        let pids: Vec<Pid> = enumerate_pids(&dir)
            .unwrap()
            .into_iter()
            .map(|l| l.pid)
            .collect();
        assert_eq!(pids, vec![1, 5]);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn enumerate_pids_ignores_garbage_lines() {
        let dir = make_tempdir("enum-garbage");
        fs::write(dir.join("cgroup.procs"), "not-a-pid\n7\n\n").unwrap();
        let pids: Vec<Pid> = enumerate_pids(&dir)
            .unwrap()
            .into_iter()
            .map(|l| l.pid)
            .collect();
        assert_eq!(pids, vec![7]);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn enumerate_pids_errors_on_missing_root() {
        let dir = make_tempdir("enum-missing").join("does-not-exist");
        let err = enumerate_pids(&dir).unwrap_err();
        assert!(matches!(err, VictimError::Io { .. }));
    }

    // ---- real /proc reads, against our own test process ----
    //
    // Reading our own running test process's real /proc entry (read-only)
    // lets the enumeration + read_process_facts + pidfd_open path be
    // exercised end-to-end without a PSI-trigger-bearing live container
    // (the fake cgroup tree has no PSI triggers).

    #[test]
    fn read_process_facts_reads_our_own_process() {
        let dir = make_tempdir("selfread");
        fs::write(
            dir.join("cgroup.procs"),
            format!("{}\n", std::process::id()),
        )
        .unwrap();

        let locs = enumerate_pids(&dir).unwrap();
        assert_eq!(locs.len(), 1);
        let facts = read_process_facts(Path::new("/proc"), &locs[0]).unwrap();
        assert_eq!(facts.pid, std::process::id());
        assert!(facts.has_mm);
        assert_ne!(facts.state, 'Z');
        assert!(!facts.comm.is_empty());

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn select_victim_finds_and_pins_our_own_process_as_a_candidate() {
        let dir = make_tempdir("select-self");
        fs::write(
            dir.join("cgroup.procs"),
            format!("{}\n", std::process::id()),
        )
        .unwrap();
        let mut cfg = base_cfg();
        cfg.victim_min_rss = 0; // the test binary's own RSS is unpredictable; don't filter on it
        let id_map = IdMap {
            privileged: true,
            idmap_base: 0,
        };

        let candidate = select_victim(
            Path::new("/proc"),
            &dir,
            101,
            u64::MAX, // huge limit so the permille score doesn't matter here
            &cfg,
            &[],
            &id_map,
            &HashSet::new(),
            |_| {},
        )
        .unwrap();

        let candidate = candidate.expect("our own live process should be a valid candidate");
        assert_eq!(candidate.pid, std::process::id());

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn select_victim_excludes_pid_in_exclude_set() {
        let dir = make_tempdir("select-exclude");
        fs::write(
            dir.join("cgroup.procs"),
            format!("{}\n", std::process::id()),
        )
        .unwrap();
        let mut cfg = base_cfg();
        cfg.victim_min_rss = 0;
        let id_map = IdMap {
            privileged: true,
            idmap_base: 0,
        };
        let mut exclude = HashSet::new();
        exclude.insert(std::process::id());

        let candidate = select_victim(
            Path::new("/proc"),
            &dir,
            101,
            u64::MAX,
            &cfg,
            &[],
            &id_map,
            &exclude,
            |_| {},
        )
        .unwrap();
        assert!(candidate.is_none());

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn select_victim_protect_rule_excludes_the_only_candidate() {
        let dir = make_tempdir("select-protect");
        fs::write(
            dir.join("cgroup.procs"),
            format!("{}\n", std::process::id()),
        )
        .unwrap();
        let mut cfg = base_cfg();
        cfg.victim_min_rss = 0;
        let id_map = IdMap {
            privileged: true,
            idmap_base: 0,
        };
        // Match everything: protect whatever we find.
        let r = rule("protect-all", RuleAction::Effect(Effect::Protect));

        let candidate = select_victim(
            Path::new("/proc"),
            &dir,
            101,
            u64::MAX,
            &cfg,
            &[r],
            &id_map,
            &HashSet::new(),
            |_| {},
        )
        .unwrap();
        assert!(candidate.is_none());

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn select_victim_traces_a_scored_candidate() {
        let dir = make_tempdir("select-trace-candidate");
        fs::write(
            dir.join("cgroup.procs"),
            format!("{}\n", std::process::id()),
        )
        .unwrap();
        let mut cfg = base_cfg();
        cfg.victim_min_rss = 0;
        let id_map = IdMap {
            privileged: true,
            idmap_base: 0,
        };

        let mut traced = Vec::new();
        let candidate = select_victim(
            Path::new("/proc"),
            &dir,
            101,
            u64::MAX,
            &cfg,
            &[],
            &id_map,
            &HashSet::new(),
            |t| traced.push(t.to_string()),
        )
        .unwrap();

        assert!(candidate.is_some());
        assert_eq!(traced.len(), 1);
        assert!(traced[0].contains(&format!("pid={}", std::process::id())));
        assert!(traced[0].contains("result=candidate"));

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn select_victim_traces_the_exclusion_reason() {
        let dir = make_tempdir("select-trace-excluded");
        fs::write(
            dir.join("cgroup.procs"),
            format!("{}\n", std::process::id()),
        )
        .unwrap();
        let mut cfg = base_cfg();
        cfg.victim_min_rss = 0;
        let id_map = IdMap {
            privileged: true,
            idmap_base: 0,
        };
        let r = rule("protect-all", RuleAction::Effect(Effect::Protect));

        let mut traced = Vec::new();
        let candidate = select_victim(
            Path::new("/proc"),
            &dir,
            101,
            u64::MAX,
            &cfg,
            &[r],
            &id_map,
            &HashSet::new(),
            |t| traced.push(t.to_string()),
        )
        .unwrap();

        assert!(candidate.is_none());
        assert_eq!(traced.len(), 1);
        assert!(traced[0].contains("result=excluded"));
        assert!(traced[0].contains("reason=Protected"));

        fs::remove_dir_all(&dir).ok();
    }

    // ---- status/statm parsing ----

    #[test]
    fn parse_status_reads_known_fields() {
        let text = "\
Name:\ttest
State:\tS (sleeping)
Uid:\t1000\t1000\t1000\t1000
VmRSS:\t   4096 kB
VmSwap:\t    512 kB
NSpid:\t55555\t7
";
        let f = parse_status(text);
        assert_eq!(f.uid, Some(1000));
        assert_eq!(f.swap_kb, 512);
        assert_eq!(f.ns_innermost_pid, Some(7));
        assert_eq!(f.state, Some('S'));
        assert!(f.has_vmrss);
    }

    #[test]
    fn parse_status_kernel_thread_has_no_vmrss() {
        let text = "Name:\tkworker/0:1\nState:\tI (idle)\nUid:\t0\t0\t0\t0\n";
        let f = parse_status(text);
        assert!(!f.has_vmrss);
    }

    #[test]
    fn parse_status_tolerates_missing_fields() {
        let f = parse_status("");
        assert_eq!(f.uid, None);
        assert_eq!(f.swap_kb, 0);
        assert_eq!(f.ns_innermost_pid, None);
        assert_eq!(f.state, None);
        assert!(!f.has_vmrss);
    }

    #[test]
    fn parse_statm_resident_reads_second_field() {
        assert_eq!(
            parse_statm_resident_pages("1000 250 100 5 0 300 0\n"),
            Some(250)
        );
    }

    #[test]
    fn parse_statm_resident_tolerates_garbage() {
        assert_eq!(parse_statm_resident_pages(""), None);
        assert_eq!(parse_statm_resident_pages("only-one-field"), None);
    }

    #[test]
    fn parse_cmdline_joins_nul_separated_args_with_spaces() {
        let raw = b"postgres\0-D\0/var/lib/postgresql/data\0";
        assert_eq!(parse_cmdline(raw), "postgres -D /var/lib/postgresql/data");
    }

    #[test]
    fn parse_cmdline_handles_empty() {
        assert_eq!(parse_cmdline(b""), "");
    }

    // ---- classify / score ----

    fn facts_with(rss: u64, swap: u64, adj: i32) -> ProcessFacts {
        ProcessFacts {
            pid: 1234,
            comm: "x".to_string(),
            cmdline: "x".to_string(),
            cgroup_rel: String::new(),
            host_uid: 1000,
            rss_bytes: rss,
            swap_bytes: swap,
            oom_score_adj: adj,
            ns_innermost_pid: 50,
            state: 'S',
            has_mm: true,
        }
    }

    #[test]
    fn classify_excludes_kernel_threads() {
        let mut f = facts_with(1 << 30, 0, 0);
        f.has_mm = false;
        assert_eq!(
            classify(&f, 1000, &base_cfg(), false),
            Some(Exclusion::KernelThread)
        );
    }

    #[test]
    fn classify_excludes_zombies() {
        let mut f = facts_with(1 << 30, 0, 0);
        f.state = 'Z';
        assert_eq!(
            classify(&f, 1000, &base_cfg(), false),
            Some(Exclusion::Zombie)
        );
    }

    #[test]
    fn classify_excludes_namespace_init_by_default() {
        let mut f = facts_with(1 << 30, 0, 0);
        f.ns_innermost_pid = 1;
        assert_eq!(
            classify(&f, 1000, &base_cfg(), false),
            Some(Exclusion::NamespaceInit)
        );
    }

    #[test]
    fn classify_allows_namespace_init_when_protect_init_disabled() {
        let mut cfg = base_cfg();
        cfg.victim_protect_init = false;
        let mut f = facts_with(1 << 30, 0, 0);
        f.ns_innermost_pid = 1;
        assert_eq!(classify(&f, 1000, &cfg, false), None);
    }

    #[test]
    fn classify_excludes_oom_score_adj_minus_1000() {
        let f = facts_with(1 << 30, 0, -1000);
        assert_eq!(
            classify(&f, 1000, &base_cfg(), false),
            Some(Exclusion::OomDisabled)
        );
    }

    #[test]
    fn classify_excludes_protected_by_rule() {
        let f = facts_with(1 << 30, 0, 0);
        assert_eq!(
            classify(&f, 1000, &base_cfg(), true),
            Some(Exclusion::Protected)
        );
    }

    #[test]
    fn classify_excludes_container_root_when_configured() {
        let mut cfg = base_cfg();
        cfg.victim_protect_uid0 = true;
        let f = facts_with(1 << 30, 0, 0);
        assert_eq!(classify(&f, 0, &cfg, false), Some(Exclusion::ContainerRoot));
        assert_eq!(classify(&f, 1000, &cfg, false), None);
    }

    #[test]
    fn classify_allows_container_root_by_default() {
        let f = facts_with(1 << 30, 0, 0);
        assert_eq!(classify(&f, 0, &base_cfg(), false), None);
    }

    #[test]
    fn classify_excludes_rss_below_min() {
        let cfg = base_cfg(); // default min_rss = 32M
        let f = facts_with(1024, 0, 0);
        assert_eq!(
            classify(&f, 1000, &cfg, false),
            Some(Exclusion::TooSmallRss)
        );
    }

    #[test]
    fn classify_passes_a_normal_large_process() {
        let f = facts_with(1 << 30, 0, 0);
        assert_eq!(classify(&f, 1000, &base_cfg(), false), None);
    }

    #[test]
    fn score_rss_swap_is_permille_of_limit_plus_adjustments() {
        let f = facts_with(500, 500, 0);
        // (500+500)*1000/2000 = 500
        assert_eq!(score(&f, None, None, 2000, &base_cfg(), 0), 500);
    }

    #[test]
    fn score_adds_oom_score_adj_when_respected() {
        let f = facts_with(500, 500, 100);
        assert_eq!(score(&f, None, None, 2000, &base_cfg(), 0), 600);
    }

    #[test]
    fn score_ignores_oom_score_adj_when_not_respected() {
        let mut cfg = base_cfg();
        cfg.victim_respect_oom_score_adj = false;
        let f = facts_with(500, 500, 100);
        assert_eq!(score(&f, None, None, 2000, &cfg, 0), 500);
    }

    #[test]
    fn score_adds_rule_adjustment() {
        let f = facts_with(500, 500, 0);
        assert_eq!(score(&f, None, None, 2000, &base_cfg(), 250), 750);
    }

    #[test]
    fn score_pss_uses_pss_bytes_over_rss_when_given() {
        let mut cfg = base_cfg();
        cfg.victim_metric = VictimMetric::Pss;
        let f = facts_with(500, 500, 0); // rss=500, swap=500
        // with pss=100: (100+500)*1000/2000 = 300
        assert_eq!(score(&f, Some(100), None, 2000, &cfg, 0), 300);
    }

    #[test]
    fn score_pss_falls_back_to_rss_when_pss_unavailable() {
        let mut cfg = base_cfg();
        cfg.victim_metric = VictimMetric::Pss;
        let f = facts_with(500, 500, 0);
        assert_eq!(score(&f, None, None, 2000, &cfg, 0), 500);
    }

    #[test]
    fn score_oom_score_metric_uses_kernel_score_without_double_counting_adj() {
        let mut cfg = base_cfg();
        cfg.victim_metric = VictimMetric::OomScore;
        // oom_score_adj=100 but it's already folded into the kernel's
        // oom_score=900, so the final score must be 900, not 1000.
        let f = facts_with(500, 500, 100);
        assert_eq!(score(&f, None, Some(900), 2000, &cfg, 0), 900);
    }

    #[test]
    fn score_clamps_to_i32_range() {
        let f = facts_with(u64::MAX, u64::MAX, i32::MAX);
        let s = score(&f, None, None, 1, &base_cfg(), i32::MAX);
        assert_eq!(s, i32::MAX);
    }
}
