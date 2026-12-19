//! Hand-written INI-subset configuration parser, validator and effective
//! per-container config resolution.
//!
//! No `serde`/`toml`: the binary-size and memory footprint budget rules
//! those out, and the format is intentionally tiny (`[section]`,
//! `key = value`, `#`/`;` comments). Unknown keys are a hard error: a typo
//! must not silently disable protection for a container.
//!
//! Precedence: built-in defaults < `[defaults]` < `[ct.<vmid>]`. We apply
//! this by building a [`ContainerConfig`] from built-in values, folding the
//! `[defaults]` section onto it, then folding each `[ct.N]` section onto a
//! clone of that to get the per-container effective config.

#![deny(unsafe_code)]

use std::collections::HashMap;
use std::fmt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

pub type VmId = u32;

/// Any failure while reading, parsing or validating a config file.
#[derive(Debug)]
pub enum ConfigError {
    Io(std::io::Error),
    /// Config file (or a parent) is group- or world-writable.
    InsecurePermissions {
        mode: u32,
    },
    /// A syntax or semantic problem at a specific line (1-based).
    At {
        line: usize,
        msg: String,
    },
    /// An `action.hook` program fails [`check_hook_executable`].
    #[cfg(feature = "hook")]
    Hook {
        path: String,
        msg: String,
    },
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::Io(e) => write!(f, "I/O error: {e}"),
            ConfigError::InsecurePermissions { mode } => write!(
                f,
                "config file must not be group/world-writable (mode {mode:o})"
            ),
            ConfigError::At { line, msg } => write!(f, "line {line}: {msg}"),
            #[cfg(feature = "hook")]
            ConfigError::Hook { path, msg } => write!(f, "action.hook '{path}': {msg}"),
        }
    }
}

impl From<std::io::Error> for ConfigError {
    fn from(e: std::io::Error) -> Self {
        ConfigError::Io(e)
    }
}

// ---------------------------------------------------------------------
// Value parsing helpers
// ---------------------------------------------------------------------

fn parse_bool(v: &str) -> Result<bool, String> {
    match v.to_ascii_lowercase().as_str() {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(format!("expected true/false, got '{other}'")),
    }
}

/// Sizes use binary multipliers (K=1024, M=1024^2, G=1024^3), matching the
/// kernel's own `memparse()` convention for cgroup files.
fn parse_size(v: &str) -> Result<u64, String> {
    let v = v.trim();
    let (num, mult) = match v.chars().last() {
        Some(c) if c.eq_ignore_ascii_case(&'k') => (&v[..v.len() - 1], 1024u64),
        Some(c) if c.eq_ignore_ascii_case(&'m') => (&v[..v.len() - 1], 1024 * 1024),
        Some(c) if c.eq_ignore_ascii_case(&'g') => (&v[..v.len() - 1], 1024 * 1024 * 1024),
        _ => (v, 1),
    };
    let base: u64 = num
        .trim()
        .parse()
        .map_err(|_| format!("'{v}' is not a valid size (expected e.g. 32M, 512K, 1G)"))?;
    base.checked_mul(mult)
        .ok_or_else(|| format!("'{v}' overflows a 64-bit byte count"))
}

/// Durations require a unit (`ms`, `s`, `m`); a bare number is rejected so
/// a missing suffix can't silently be mistaken for milliseconds.
fn parse_duration(v: &str) -> Result<Duration, String> {
    let v = v.trim();
    let (num, unit) = if let Some(stripped) = v.strip_suffix("ms") {
        (stripped, "ms")
    } else if let Some(stripped) = v.strip_suffix('s') {
        (stripped, "s")
    } else if let Some(stripped) = v.strip_suffix('m') {
        (stripped, "m")
    } else {
        return Err(format!(
            "'{v}' is missing a duration unit (expected ms, s or m)"
        ));
    };
    let n: u64 = num
        .trim()
        .parse()
        .map_err(|_| format!("'{v}' is not a valid duration"))?;
    Ok(match unit {
        "ms" => Duration::from_millis(n),
        "s" => Duration::from_secs(n),
        "m" => Duration::from_secs(n * 60),
        _ => unreachable!(),
    })
}

/// The kernel rejects a PSI trigger window outside 500ms-10s, so this is
/// checked here at parse time (for `hard.psi_window` / `soft.psi_window`)
/// rather than left to surface only as the kernel's own
/// `EINVAL` once the daemon is already running and tries to register the
/// trigger.
const PSI_WINDOW_MIN: Duration = Duration::from_millis(500);
const PSI_WINDOW_MAX: Duration = Duration::from_secs(10);

fn parse_psi_window(v: &str) -> Result<Duration, String> {
    let d = parse_duration(v)?;
    if d < PSI_WINDOW_MIN || d > PSI_WINDOW_MAX {
        return Err(format!(
            "'{v}' is out of range for a PSI trigger window (500ms..=10s, kernel-enforced)"
        ));
    }
    Ok(d)
}

fn parse_pct(v: &str, max: u32) -> Result<u32, String> {
    let n: u32 = v
        .trim()
        .parse()
        .map_err(|_| format!("'{v}' is not a valid percentage"))?;
    if n > max {
        return Err(format!("'{v}' is out of range (0..={max})"));
    }
    Ok(n)
}

fn parse_ranged_i32(v: &str, min: i32, max: i32, what: &str) -> Result<i32, String> {
    let n: i32 = v
        .trim()
        .parse()
        .map_err(|_| format!("'{v}' is not a valid {what}"))?;
    if n < min || n > max {
        return Err(format!("'{v}' is out of range for {what} ({min}..={max})"));
    }
    Ok(n)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PsiKind {
    Some,
    Full,
}

fn parse_psi_kind(v: &str) -> Result<PsiKind, String> {
    match v.to_ascii_lowercase().as_str() {
        "some" => Ok(PsiKind::Some),
        "full" => Ok(PsiKind::Full),
        other => Err(format!("expected 'some' or 'full', got '{other}'")),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signal {
    Term,
    Kill,
}

impl Signal {
    /// Name as written in the config (`TERM`/`KILL`).
    pub fn as_str(self) -> &'static str {
        match self {
            Signal::Term => "TERM",
            Signal::Kill => "KILL",
        }
    }
}

fn parse_signal(v: &str) -> Result<Signal, String> {
    match v.to_ascii_uppercase().as_str() {
        "TERM" => Ok(Signal::Term),
        "KILL" => Ok(Signal::Kill),
        other => Err(format!("expected TERM or KILL, got '{other}'")),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitBasis {
    Min,
    Max,
    High,
}

fn parse_limit_basis(v: &str) -> Result<LimitBasis, String> {
    match v.to_ascii_lowercase().as_str() {
        "min" => Ok(LimitBasis::Min),
        "max" => Ok(LimitBasis::Max),
        "high" => Ok(LimitBasis::High),
        other => Err(format!("expected min/max/high, got '{other}'")),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateMode {
    All,
    Any,
}

fn parse_gate_mode(v: &str) -> Result<GateMode, String> {
    match v.to_ascii_lowercase().as_str() {
        "all" => Ok(GateMode::All),
        "any" => Ok(GateMode::Any),
        other => Err(format!("expected all/any, got '{other}'")),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VictimMetric {
    RssSwap,
    OomScore,
    Pss,
}

fn parse_victim_metric(v: &str) -> Result<VictimMetric, String> {
    match v.to_ascii_lowercase().as_str() {
        "rss_swap" => Ok(VictimMetric::RssSwap),
        "oom_score" => Ok(VictimMetric::OomScore),
        "pss" => Ok(VictimMetric::Pss),
        other => Err(format!("expected rss_swap/oom_score/pss, got '{other}'")),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Escalate {
    None,
    CgroupKill,
}

/// `action.hook = none` or `action.hook = /abs/path [arg ...]`. The value is
/// split on whitespace into an argv array, with no shell and no quoting,
/// so nothing in the value is ever interpreted. The program must be given
/// by absolute path, since it is run with a minimal environment and no
/// `PATH` search.
///
/// Without the `hook` cargo feature only `none` is accepted (so the shipped
/// example config stays valid for both builds); anything else is an error
/// naming the feature, never silently ignored.
fn parse_hook(v: &str) -> Result<Option<Vec<String>>, String> {
    let v = v.trim();
    if v.eq_ignore_ascii_case("none") {
        return Ok(None);
    }
    if !cfg!(feature = "hook") {
        return Err(
            "action.hook: this oommaster was built without the 'hook' feature \
                    (rebuild with --features hook)"
                .to_string(),
        );
    }
    let argv: Vec<String> = v.split_whitespace().map(str::to_string).collect();
    match argv.first() {
        None => Err("expected 'none' or an absolute program path".to_string()),
        Some(prog) if !prog.starts_with('/') => Err(format!(
            "hook program must be an absolute path, got '{prog}'"
        )),
        Some(_) => Ok(Some(argv)),
    }
}

/// Checks that an `action.hook` program is safe to run as root: a regular
/// file, executable, owned by root (or by the user running oommaster, so
/// tests and unprivileged `--check-config` runs work), and not group- or
/// world-writable, for the same reason as the config file's own permission
/// check: anyone who can rewrite the hook gets code execution as root
/// the next time a container is under pressure. Done at load time (so
/// `--check-config` and a `SIGHUP` reload catch it) and again right before
/// every spawn (the file may have changed since).
#[cfg(feature = "hook")]
pub fn check_hook_executable(path: &str) -> Result<(), String> {
    let md = std::fs::metadata(path).map_err(|e| e.to_string())?;
    if !md.is_file() {
        return Err("not a regular file".to_string());
    }
    let mode = md.mode();
    if mode & 0o022 != 0 {
        return Err(format!(
            "must not be group/world-writable (mode {:o})",
            mode & 0o777
        ));
    }
    if mode & 0o111 == 0 {
        return Err(format!("not executable (mode {:o})", mode & 0o777));
    }
    let euid = rustix::process::geteuid().as_raw();
    if md.uid() != 0 && md.uid() != euid {
        return Err(format!("must be owned by root, owner uid is {}", md.uid()));
    }
    Ok(())
}

fn parse_escalate(v: &str) -> Result<Escalate, String> {
    match v.to_ascii_lowercase().as_str() {
        "none" => Ok(Escalate::None),
        "cgroup_kill" => Ok(Escalate::CgroupKill),
        other => Err(format!("expected none/cgroup_kill, got '{other}'")),
    }
}

/// Which space the numbers in a rule's `uid =` match key are written in.
/// Privileged-vs-unprivileged itself is auto-detected from
/// `/proc/<pid>/uid_map` at victim-selection time (not configured here);
/// this only says how to read the config file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UidSpace {
    Host,
    Container,
}

fn parse_uid_space(v: &str) -> Result<UidSpace, String> {
    match v.to_ascii_lowercase().as_str() {
        "host" => Ok(UidSpace::Host),
        "container" => Ok(UidSpace::Container),
        other => Err(format!("expected host/container, got '{other}'")),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnlimitedPolicy {
    Skip,
    Warn,
}

fn parse_unlimited_policy(v: &str) -> Result<UnlimitedPolicy, String> {
    match v.to_ascii_lowercase().as_str() {
        "skip" => Ok(UnlimitedPolicy::Skip),
        "warn" => Ok(UnlimitedPolicy::Warn),
        other => Err(format!("expected skip/warn, got '{other}'")),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
}

fn parse_log_level(v: &str) -> Result<LogLevel, String> {
    match v.to_ascii_lowercase().as_str() {
        "error" => Ok(LogLevel::Error),
        "warn" => Ok(LogLevel::Warn),
        "info" => Ok(LogLevel::Info),
        "debug" => Ok(LogLevel::Debug),
        other => Err(format!("expected error/warn/info/debug, got '{other}'")),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogTarget {
    Stderr,
    Syslog,
    File(PathBuf),
}

fn parse_log_target(v: &str) -> Result<LogTarget, String> {
    match v.to_ascii_lowercase().as_str() {
        "stderr" => Ok(LogTarget::Stderr),
        "syslog" => Ok(LogTarget::Syslog),
        _ => {
            if let Some(path) = v.strip_prefix("file:") {
                if path.is_empty() {
                    return Err("'file:' needs a path".to_string());
                }
                Ok(LogTarget::File(PathBuf::from(path)))
            } else {
                Err(format!("expected stderr/syslog/file:<path>, got '{v}'"))
            }
        }
    }
}

/// Whether, and in which zone, `log.rs` prefixes each line with a
/// timestamp. `None` omits the field entirely so a supervisor like
/// `svlogd`/`runit` can stamp lines itself instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogTimestamp {
    Local,
    Utc,
    None,
}

/// Built-in `log_timestamp`: `local`, or `utc` in a build without the
/// `localtime` feature, so a minimal build with no config file still
/// starts.
const DEFAULT_LOG_TIMESTAMP: LogTimestamp = if cfg!(feature = "localtime") {
    LogTimestamp::Local
} else {
    LogTimestamp::Utc
};

fn parse_log_timestamp(v: &str) -> Result<LogTimestamp, String> {
    match v.to_ascii_lowercase().as_str() {
        "local" if !cfg!(feature = "localtime") => Err(
            "log_timestamp = local: this oommaster was built without the 'localtime' \
             feature; use utc or none (or rebuild with --features localtime)"
                .to_string(),
        ),
        "local" => Ok(LogTimestamp::Local),
        "utc" => Ok(LogTimestamp::Utc),
        "none" => Ok(LogTimestamp::None),
        other => Err(format!("expected local/utc/none, got '{other}'")),
    }
}

// ---------------------------------------------------------------------
// Config model
// ---------------------------------------------------------------------

/// `[global]`: process-wide settings, not overridable per container.
// `Debug` is only needed for `--check-config`'s dump and for tests
// (`assert_eq!`); the derived impls cost ~9 KiB of binary size.
#[cfg_attr(any(test, feature = "config-dump"), derive(Debug))]
#[derive(Clone, PartialEq)]
pub struct GlobalConfig {
    pub cgroup_root: String,
    pub ct_dir: String,
    pub rescan_interval: Duration,
    pub default_enabled: bool,
    pub unlimited_policy: UnlimitedPolicy,
    pub log_target: LogTarget,
    pub log_level: LogLevel,
    pub log_timestamp: LogTimestamp,
    pub dry_run: bool,
    pub mlock: bool,
    pub nice: i32,
    pub oom_score_adj: i32,
    pub rt_priority: u32,
    /// How long an `action.hook` program may run before it (and its whole
    /// process group) is SIGKILLed.
    pub hook_timeout: Duration,
    /// Maximum number of hook programs running at once; further hook
    /// events are dropped (and logged) until one finishes.
    pub hook_max_running: u32,
}

impl Default for GlobalConfig {
    fn default() -> Self {
        GlobalConfig {
            cgroup_root: "auto".to_string(),
            ct_dir: "lxc".to_string(),
            rescan_interval: Duration::from_secs(5),
            default_enabled: true,
            unlimited_policy: UnlimitedPolicy::Skip,
            log_target: LogTarget::Stderr,
            log_level: LogLevel::Info,
            log_timestamp: DEFAULT_LOG_TIMESTAMP,
            dry_run: false,
            mlock: true,
            nice: -20,
            oom_score_adj: -1000,
            rt_priority: 0,
            hook_timeout: Duration::from_secs(10),
            hook_max_running: 4,
        }
    }
}

/// Everything that can live in `[defaults]` and be overridden per
/// `[ct.<vmid>]`. This is the *effective* config shape used at runtime.
// `Debug` is only needed for `--check-config`'s dump and for tests
// (`assert_eq!`); the derived impls cost ~9 KiB of binary size.
#[cfg_attr(any(test, feature = "config-dump"), derive(Debug))]
#[derive(Clone, PartialEq)]
pub struct ContainerConfig {
    pub hard_psi_kind: PsiKind,
    pub hard_psi_stall: Duration,
    pub hard_psi_window: Duration,
    pub hard_signal: Signal,
    pub soft_enabled: bool,
    pub soft_psi_kind: PsiKind,
    pub soft_psi_stall: Duration,
    pub soft_psi_window: Duration,
    pub soft_signal: Signal,
    pub soft_grace: Duration,
    pub sustain_events: u32,
    pub sustain_window: Duration,
    pub limit_basis: LimitBasis,
    pub gate_mode: GateMode,
    pub gate_usage_pct: u32,
    pub gate_unreclaimable_pct: u32,
    pub gate_swap_pct: u32,
    pub gate_refault_rate: u32,
    pub gate_avg10_pct: u32,
    pub gate_avg60_pct: u32,
    pub victim_metric: VictimMetric,
    pub victim_respect_oom_score_adj: bool,
    pub victim_min_rss: u64,
    pub victim_min_score: i32,
    pub victim_protect_init: bool,
    pub victim_protect_uid0: bool,
    pub victim_avoid_adjust: i32,
    pub victim_prefer_adjust: i32,
    pub victim_debug: bool,
    pub rules_uid_space: UidSpace,
    pub action_cooldown: Duration,
    pub action_kill_timeout: Duration,
    pub action_max_kills: u32,
    pub action_max_kills_window: Duration,
    pub action_escalate: Escalate,
    /// `action.hook`: argv of an external program run (asynchronously,
    /// never waited for) on every kill-related event, with the details in
    /// `OOMMASTER_*` environment variables. `None` = no hook.
    pub action_hook: Option<Vec<String>>,
}

impl Default for ContainerConfig {
    fn default() -> Self {
        ContainerConfig {
            hard_psi_kind: PsiKind::Full,
            hard_psi_stall: Duration::from_millis(150),
            hard_psi_window: Duration::from_secs(1),
            hard_signal: Signal::Kill,
            soft_enabled: false,
            soft_psi_kind: PsiKind::Some,
            soft_psi_stall: Duration::from_millis(300),
            soft_psi_window: Duration::from_secs(2),
            soft_signal: Signal::Term,
            soft_grace: Duration::from_secs(30),
            sustain_events: 7,
            sustain_window: Duration::from_secs(30),
            limit_basis: LimitBasis::Min,
            gate_mode: GateMode::All,
            gate_usage_pct: 90,
            gate_unreclaimable_pct: 50,
            gate_swap_pct: 0,
            gate_refault_rate: 0,
            gate_avg10_pct: 20,
            gate_avg60_pct: 0,
            victim_metric: VictimMetric::RssSwap,
            victim_respect_oom_score_adj: true,
            victim_min_rss: 32 * 1024 * 1024,
            victim_min_score: 0,
            victim_protect_init: true,
            victim_protect_uid0: false,
            victim_avoid_adjust: -500,
            victim_prefer_adjust: 500,
            victim_debug: false,
            rules_uid_space: UidSpace::Container,
            action_cooldown: Duration::from_secs(30),
            action_kill_timeout: Duration::from_secs(3),
            action_max_kills: 3,
            action_max_kills_window: Duration::from_secs(60),
            action_escalate: Escalate::None,
            action_hook: None,
        }
    }
}

impl ContainerConfig {
    /// Applies one `key = value` pair from a `[defaults]` or `[ct.N]`
    /// section onto `self`. Returns `Err` with a human-readable message on
    /// an unknown key or an invalid value; never partially-applies on
    /// error (the field is only written once parsing succeeds).
    fn apply(&mut self, key: &str, value: &str) -> Result<(), String> {
        match key {
            "hard.psi_kind" => self.hard_psi_kind = parse_psi_kind(value)?,
            "hard.psi_stall" => self.hard_psi_stall = parse_duration(value)?,
            "hard.psi_window" => self.hard_psi_window = parse_psi_window(value)?,
            "hard.signal" => self.hard_signal = parse_signal(value)?,
            "soft.enabled" => self.soft_enabled = parse_bool(value)?,
            "soft.psi_kind" => self.soft_psi_kind = parse_psi_kind(value)?,
            "soft.psi_stall" => self.soft_psi_stall = parse_duration(value)?,
            "soft.psi_window" => self.soft_psi_window = parse_psi_window(value)?,
            "soft.signal" => self.soft_signal = parse_signal(value)?,
            "soft.grace" => self.soft_grace = parse_duration(value)?,
            "sustain_events" => {
                self.sustain_events = value
                    .trim()
                    .parse()
                    .map_err(|_| format!("'{value}' is not a valid event count"))?
            }
            "sustain_window" => self.sustain_window = parse_duration(value)?,
            "limit_basis" => self.limit_basis = parse_limit_basis(value)?,
            "gate.mode" => self.gate_mode = parse_gate_mode(value)?,
            "gate.usage_pct" => self.gate_usage_pct = parse_pct(value, 100)?,
            "gate.unreclaimable_pct" => self.gate_unreclaimable_pct = parse_pct(value, 100)?,
            "gate.swap_pct" => self.gate_swap_pct = parse_pct(value, 100)?,
            "gate.refault_rate" => {
                self.gate_refault_rate = value
                    .trim()
                    .parse()
                    .map_err(|_| format!("'{value}' is not a valid refault rate"))?
            }
            "gate.avg10_pct" => self.gate_avg10_pct = parse_pct(value, 100)?,
            "gate.avg60_pct" => self.gate_avg60_pct = parse_pct(value, 100)?,
            "victim.metric" => self.victim_metric = parse_victim_metric(value)?,
            "victim.respect_oom_score_adj" => {
                self.victim_respect_oom_score_adj = parse_bool(value)?
            }
            "victim.min_rss" => self.victim_min_rss = parse_size(value)?,
            "victim.min_score" => {
                self.victim_min_score = parse_ranged_i32(value, i32::MIN, i32::MAX, "score")?
            }
            "victim.protect_init" => self.victim_protect_init = parse_bool(value)?,
            "victim.protect_uid0" => self.victim_protect_uid0 = parse_bool(value)?,
            "victim.avoid_adjust" => {
                self.victim_avoid_adjust = parse_ranged_i32(value, -1000, 1000, "adjust")?
            }
            "victim.prefer_adjust" => {
                self.victim_prefer_adjust = parse_ranged_i32(value, -1000, 1000, "adjust")?
            }
            "victim.debug" => self.victim_debug = parse_bool(value)?,
            "rules.uid_space" => self.rules_uid_space = parse_uid_space(value)?,
            "action.cooldown" => self.action_cooldown = parse_duration(value)?,
            "action.kill_timeout" => self.action_kill_timeout = parse_duration(value)?,
            "action.max_kills" => {
                self.action_max_kills = value
                    .trim()
                    .parse()
                    .map_err(|_| format!("'{value}' is not a valid kill count"))?
            }
            "action.max_kills_window" => self.action_max_kills_window = parse_duration(value)?,
            "action.escalate" => self.action_escalate = parse_escalate(value)?,
            "action.hook" => self.action_hook = parse_hook(value)?,
            other => return Err(format!("unknown key '{other}'")),
        }
        Ok(())
    }

    /// Cross-field checks that can't be done per-key in [`apply`](Self::apply)
    /// since they depend on more than one field: the kernel requires a
    /// PSI trigger's `stall_us <= window_us`. Checked
    /// once a [`ContainerConfig`] is fully resolved (built-ins + any
    /// `[defaults]`/`[ct.N]` overrides folded in), not per key, since
    /// either field can be set (or left at its default) independently of
    /// the other.
    fn validate(&self) -> Result<(), String> {
        if self.hard_psi_stall > self.hard_psi_window {
            return Err(format!(
                "hard.psi_stall ({:?}) must not exceed hard.psi_window ({:?})",
                self.hard_psi_stall, self.hard_psi_window
            ));
        }
        if self.soft_psi_stall > self.soft_psi_window {
            return Err(format!(
                "soft.psi_stall ({:?}) must not exceed soft.psi_window ({:?})",
                self.soft_psi_stall, self.soft_psi_window
            ));
        }
        Ok(())
    }
}

impl GlobalConfig {
    fn apply(&mut self, key: &str, value: &str) -> Result<(), String> {
        match key {
            "cgroup_root" => self.cgroup_root = value.to_string(),
            "ct_dir" => self.ct_dir = value.to_string(),
            "rescan_interval" => self.rescan_interval = parse_duration(value)?,
            "default_enabled" => self.default_enabled = parse_bool(value)?,
            "unlimited_policy" => self.unlimited_policy = parse_unlimited_policy(value)?,
            "log_target" => self.log_target = parse_log_target(value)?,
            "log_level" => self.log_level = parse_log_level(value)?,
            "log_timestamp" => self.log_timestamp = parse_log_timestamp(value)?,
            "dry_run" => self.dry_run = parse_bool(value)?,
            "mlock" => self.mlock = parse_bool(value)?,
            "nice" => self.nice = parse_ranged_i32(value, -20, 19, "nice value")?,
            "oom_score_adj" => {
                self.oom_score_adj = parse_ranged_i32(value, -1000, 1000, "oom_score_adj")?
            }
            "rt_priority" => {
                let n = parse_ranged_i32(value, 0, 99, "rt_priority")?;
                self.rt_priority = n as u32;
            }
            "hook_timeout" => self.hook_timeout = parse_duration(value)?,
            "hook_max_running" => {
                self.hook_max_running = parse_ranged_i32(value, 1, 64, "hook_max_running")? as u32
            }
            other => return Err(format!("unknown key '{other}'")),
        }
        Ok(())
    }
}

/// `ct = *` or `ct = 101,102` in a `[rule.*]` section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CtMatch {
    All,
    List(Vec<VmId>),
}

fn parse_ct_match(v: &str) -> Result<CtMatch, String> {
    if v.trim() == "*" {
        return Ok(CtMatch::All);
    }
    let mut ids = Vec::new();
    for part in v.split(',') {
        let id: VmId = part
            .trim()
            .parse()
            .map_err(|_| format!("'{part}' is not a valid vmid in ct list '{v}'"))?;
        ids.push(id);
    }
    if ids.is_empty() {
        return Err("ct list is empty".to_string());
    }
    Ok(CtMatch::List(ids))
}

/// Inclusive uid range; a single uid parses as `min == max`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UidRange {
    pub min: u32,
    pub max: u32,
}

fn parse_uid_range(v: &str) -> Result<UidRange, String> {
    let v = v.trim();
    if let Some((lo, hi)) = v.split_once('-') {
        let min: u32 = lo
            .trim()
            .parse()
            .map_err(|_| format!("'{v}' is not a valid uid range"))?;
        let max: u32 = hi
            .trim()
            .parse()
            .map_err(|_| format!("'{v}' is not a valid uid range"))?;
        if min > max {
            return Err(format!("'{v}' has min > max"));
        }
        Ok(UidRange { min, max })
    } else {
        let uid: u32 = v.parse().map_err(|_| format!("'{v}' is not a valid uid"))?;
        Ok(UidRange { min: uid, max: uid })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    Protect,
    Avoid,
    Prefer,
}

fn parse_effect(v: &str) -> Result<Effect, String> {
    match v.to_ascii_lowercase().as_str() {
        "protect" => Ok(Effect::Protect),
        "avoid" => Ok(Effect::Avoid),
        "prefer" => Ok(Effect::Prefer),
        other => Err(format!("expected protect/avoid/prefer, got '{other}'")),
    }
}

/// What a matching rule does to a candidate's score.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleAction {
    Effect(Effect),
    Adjust(i32),
}

/// One `[rule.<name>]` section. All match fields are optional; an absent
/// field means "don't constrain on this", so a rule with no match keys at
/// all matches every process (unusual, but not rejected: the user may
/// want a blanket default adjustment).
// `Debug` is only needed for `--check-config`'s dump and for tests
// (`assert_eq!`); the derived impls cost ~9 KiB of binary size.
#[cfg_attr(any(test, feature = "config-dump"), derive(Debug))]
#[derive(Clone, PartialEq)]
pub struct Rule {
    pub name: String,
    pub ct: Option<CtMatch>,
    pub comm: Option<String>,
    pub cmdline: Option<String>,
    pub uid: Option<UidRange>,
    pub cgroup: Option<String>,
    pub action: RuleAction,
}

/// Fully resolved configuration: ready for the daemon to run with.
// `Debug` is only needed for `--check-config`'s dump and for tests
// (`assert_eq!`); the derived impls cost ~9 KiB of binary size.
#[cfg_attr(any(test, feature = "config-dump"), derive(Debug))]
#[derive(Clone, PartialEq)]
pub struct Config {
    pub global: GlobalConfig,
    /// Resolved `[defaults]` (built-ins folded with the `[defaults]` section).
    pub defaults: ContainerConfig,
    /// Per-container effective config: `defaults` folded with `[ct.N]`.
    pub containers: HashMap<VmId, ContainerConfig>,
    /// Whether each container with a `[ct.N]` section is enabled. A vmid
    /// absent from this map has no section and falls back to
    /// `global.default_enabled`.
    pub container_enabled: HashMap<VmId, bool>,
    pub rules: Vec<Rule>,
}

impl Config {
    /// True if `vmid` should be watched at all.
    pub fn is_enabled(&self, vmid: VmId) -> bool {
        self.container_enabled
            .get(&vmid)
            .copied()
            .unwrap_or(self.global.default_enabled)
    }

    /// The effective per-container config: `[ct.N]` overrides folded onto
    /// `[defaults]`, or `[defaults]` itself if there is no `[ct.N]` section.
    pub fn effective_for(&self, vmid: VmId) -> &ContainerConfig {
        self.containers.get(&vmid).unwrap_or(&self.defaults)
    }
}

// ---------------------------------------------------------------------
// INI lexing
// ---------------------------------------------------------------------

enum Section {
    Global,
    Defaults,
    Ct(VmId),
    Rule(String),
}

fn parse_section_header(line_no: usize, raw: &str) -> Result<Section, ConfigError> {
    let inner = raw
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or_else(|| ConfigError::At {
            line: line_no,
            msg: format!("malformed section header '{raw}'"),
        })?
        .trim();
    match inner {
        "global" => Ok(Section::Global),
        "defaults" => Ok(Section::Defaults),
        _ => {
            if let Some(rest) = inner.strip_prefix("ct.") {
                let vmid: VmId = rest.parse().map_err(|_| ConfigError::At {
                    line: line_no,
                    msg: format!("'{rest}' is not a valid vmid in section '[{inner}]'"),
                })?;
                Ok(Section::Ct(vmid))
            } else if let Some(rest) = inner.strip_prefix("rule.") {
                if rest.is_empty() {
                    return Err(ConfigError::At {
                        line: line_no,
                        msg: "rule section needs a name, e.g. [rule.keep-db]".to_string(),
                    });
                }
                Ok(Section::Rule(rest.to_string()))
            } else {
                Err(ConfigError::At {
                    line: line_no,
                    msg: format!("unknown section '[{inner}]'"),
                })
            }
        }
    }
}

/// Splits a `key = value` line. Comments (`#`, `;`) and blank lines must
/// already have been filtered out by the caller.
fn parse_kv(line_no: usize, line: &str) -> Result<(&str, &str), ConfigError> {
    let (key, value) = line.split_once('=').ok_or_else(|| ConfigError::At {
        line: line_no,
        msg: format!("expected 'key = value', got '{line}'"),
    })?;
    let key = key.trim();
    let value = value.trim();
    if key.is_empty() {
        return Err(ConfigError::At {
            line: line_no,
            msg: "empty key".to_string(),
        });
    }
    Ok((key, value))
}

/// Strips a trailing `#` or `;` comment that starts a token (comments must
/// be their own line or trail after whitespace; this is not a full
/// quoting-aware scanner, which is fine: no config value here needs `#`/`;`
/// characters).
fn strip_comment(line: &str) -> &str {
    for (i, c) in line.char_indices() {
        if c == '#' || c == ';' {
            return &line[..i];
        }
    }
    line
}

struct RuleBuilder {
    name: String,
    ct: Option<CtMatch>,
    comm: Option<String>,
    cmdline: Option<String>,
    uid: Option<UidRange>,
    cgroup: Option<String>,
    effect: Option<Effect>,
    adjust: Option<i32>,
}

impl RuleBuilder {
    fn new(name: String) -> Self {
        RuleBuilder {
            name,
            ct: None,
            comm: None,
            cmdline: None,
            uid: None,
            cgroup: None,
            effect: None,
            adjust: None,
        }
    }

    fn apply(&mut self, key: &str, value: &str) -> Result<(), String> {
        match key {
            "ct" => self.ct = Some(parse_ct_match(value)?),
            "comm" => self.comm = Some(value.to_string()),
            "cmdline" => self.cmdline = Some(value.to_string()),
            "uid" => self.uid = Some(parse_uid_range(value)?),
            "cgroup" => self.cgroup = Some(value.to_string()),
            "effect" => self.effect = Some(parse_effect(value)?),
            "adjust" => self.adjust = Some(parse_ranged_i32(value, -1000, 1000, "adjust")?),
            other => return Err(format!("unknown key '{other}'")),
        }
        Ok(())
    }

    fn build(self, line: usize) -> Result<Rule, ConfigError> {
        let action = match (self.effect, self.adjust) {
            (Some(e), None) => RuleAction::Effect(e),
            (None, Some(a)) => RuleAction::Adjust(a),
            (None, None) => {
                return Err(ConfigError::At {
                    line,
                    msg: format!("rule '{}' needs either 'effect' or 'adjust'", self.name),
                });
            }
            (Some(_), Some(_)) => {
                return Err(ConfigError::At {
                    line,
                    msg: format!("rule '{}' cannot set both 'effect' and 'adjust'", self.name),
                });
            }
        };
        Ok(Rule {
            name: self.name,
            ct: self.ct,
            comm: self.comm,
            cmdline: self.cmdline,
            uid: self.uid,
            cgroup: self.cgroup,
            action,
        })
    }
}

/// Parses `text` (the whole config file contents) into a [`Config`].
///
/// Pure and filesystem-free so it can be unit-tested without touching
/// disk; [`load`] wraps this with file reading and the permission check.
pub fn parse(text: &str) -> Result<Config, ConfigError> {
    let mut global = GlobalConfig::default();
    let mut defaults = ContainerConfig::default();
    // Last line that touched `[defaults]`, for attributing a post-loop
    // `validate()` error (0 = `[defaults]` was never written, i.e. an
    // all-built-in config, which always validates).
    let mut defaults_last_line: usize = 0;
    let mut ct_overrides: HashMap<VmId, Vec<(usize, String, String)>> = HashMap::new();
    let mut ct_enabled: HashMap<VmId, bool> = HashMap::new();
    let mut rule_builders: Vec<RuleBuilder> = Vec::new();

    let mut section: Option<Section> = None;

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = strip_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            section = Some(parse_section_header(line_no, line)?);
            if let Some(Section::Rule(name)) = &section {
                rule_builders.push(RuleBuilder::new(name.clone()));
            }
            continue;
        }
        let (key, value) = parse_kv(line_no, line)?;
        match &section {
            None => {
                return Err(ConfigError::At {
                    line: line_no,
                    msg: "key = value outside of any [section]".to_string(),
                });
            }
            Some(Section::Global) => {
                global
                    .apply(key, value)
                    .map_err(|msg| ConfigError::At { line: line_no, msg })?;
            }
            Some(Section::Defaults) => {
                defaults
                    .apply(key, value)
                    .map_err(|msg| ConfigError::At { line: line_no, msg })?;
                defaults_last_line = line_no;
            }
            Some(Section::Ct(vmid)) => {
                if key == "enabled" {
                    let v =
                        parse_bool(value).map_err(|msg| ConfigError::At { line: line_no, msg })?;
                    ct_enabled.insert(*vmid, v);
                } else {
                    ct_overrides.entry(*vmid).or_default().push((
                        line_no,
                        key.to_string(),
                        value.to_string(),
                    ));
                }
            }
            Some(Section::Rule(_)) => {
                let builder = rule_builders.last_mut().expect("pushed on section entry");
                builder
                    .apply(key, value)
                    .map_err(|msg| ConfigError::At { line: line_no, msg })?;
            }
        }
    }

    defaults.validate().map_err(|msg| ConfigError::At {
        line: defaults_last_line,
        msg,
    })?;

    let mut containers = HashMap::new();
    for (vmid, overrides) in &ct_overrides {
        let mut cfg = defaults.clone();
        let mut last_line = defaults_last_line;
        for (line_no, key, value) in overrides {
            cfg.apply(key, value).map_err(|msg| ConfigError::At {
                line: *line_no,
                msg,
            })?;
            last_line = *line_no;
        }
        cfg.validate().map_err(|msg| ConfigError::At {
            line: last_line,
            msg,
        })?;
        containers.insert(*vmid, cfg);
    }
    // A `[ct.N]` section with only `enabled = ...` (no other overrides)
    // still needs an entry so `container_enabled` and `containers` agree
    // on which vmids have an explicit section.
    for vmid in ct_enabled.keys() {
        containers.entry(*vmid).or_insert_with(|| defaults.clone());
    }

    let mut rules = Vec::with_capacity(rule_builders.len());
    for builder in rule_builders {
        // Rule validation errors don't carry a precise line easily here
        // since RuleBuilder doesn't track it; attribute to 0 (unknown),
        // acceptable since the message already names the rule.
        rules.push(builder.build(0)?);
    }

    Ok(Config {
        global,
        defaults,
        containers,
        container_enabled: ct_enabled,
        rules,
    })
}

/// Loads and validates a config file from `path`, refusing group/world
/// writable files (anyone who can rewrite the config can disable
/// protection or set a hook that runs as root).
///
/// A `path` that doesn't exist at all is treated the same as an existing,
/// empty file: all built-in defaults, no containers, no rules. This makes
/// oommaster usable out of the box with no config file in place (including
/// the default `/etc/oommaster/oommaster.conf`); only a file that exists but is
/// insecurely permissioned, unreadable, or fails to parse is an error.
pub fn load(path: &Path) -> Result<Config, ConfigError> {
    let metadata = match std::fs::metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return parse(""),
        Err(e) => return Err(e.into()),
    };
    let mode = metadata.mode();
    if mode & 0o022 != 0 {
        return Err(ConfigError::InsecurePermissions { mode: mode & 0o777 });
    }
    let text = std::fs::read_to_string(path)?;
    let cfg = parse(&text)?;
    #[cfg(feature = "hook")]
    check_hooks(&cfg)?;
    Ok(cfg)
}

/// Runs [`check_hook_executable`] on every distinct `action.hook` program
/// the config can resolve to (`[defaults]` and each `[ct.N]`).
#[cfg(feature = "hook")]
fn check_hooks(cfg: &Config) -> Result<(), ConfigError> {
    let hooks = std::iter::once(&cfg.defaults)
        .chain(cfg.containers.values())
        .filter_map(|c| c.action_hook.as_ref())
        .filter_map(|argv| argv.first());
    for prog in hooks {
        check_hook_executable(prog).map_err(|msg| ConfigError::Hook {
            path: prog.clone(),
            msg,
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The full annotated example configuration must parse cleanly end to
    /// end.
    const SPEC_EXAMPLE: &str = r#"
[global]
cgroup_root      = auto        # find cgroup2 mount via /proc/self/mountinfo
ct_dir           = lxc         # <cgroup_root>/<ct_dir>/<vmid>
rescan_interval  = 5s
default_enabled  = true        # watch containers without a [ct.N] section
unlimited_policy = skip        # skip | warn
log_target       = stderr      # stderr | syslog | file:/path
log_level        = info        # error | warn | info | debug
log_timestamp    = local       # local | utc | none (none: let a supervisor like svlogd stamp lines)
dry_run          = false
mlock            = true
nice             = -20
oom_score_adj    = -1000
rt_priority      = 0           # 0 = off, 1..99 = SCHED_FIFO
hook_timeout     = 10s         # action.hook is SIGKILLed (whole process group) after this
hook_max_running = 4           # further hook events are dropped (warn) while this many run

[defaults]
# detection
hard.psi_kind      = full
hard.psi_stall     = 150ms
hard.psi_window    = 1s
hard.signal        = KILL
soft.enabled       = false
soft.psi_kind      = some
soft.psi_stall     = 300ms
soft.psi_window    = 2s
soft.signal        = TERM
soft.grace         = 30s
sustain_events     = 7
sustain_window     = 30s
# gates
limit_basis        = min       # min | max | high
gate.mode          = all       # all | any
gate.usage_pct     = 90
gate.unreclaimable_pct = 50
gate.swap_pct      = 0
gate.refault_rate  = 0
gate.avg10_pct     = 20
gate.avg60_pct     = 0
# victim
victim.metric      = rss_swap  # rss_swap | oom_score | pss
victim.respect_oom_score_adj = true
victim.min_rss     = 32M
victim.min_score   = 0
victim.protect_init = true
victim.protect_uid0 = false
victim.avoid_adjust  = -500
victim.prefer_adjust = 500
victim.debug       = false
# rules
rules.uid_space    = container
# action
action.cooldown    = 30s
action.kill_timeout = 3s
action.max_kills   = 3
action.max_kills_window = 60s
action.escalate    = none      # none | cgroup_kill
action.hook        = none      # none | /abs/path [args...] (no shell; details in OOMMASTER_* env)

[ct.101]                       # per-container override
hard.psi_stall   = 300ms
gate.usage_pct   = 95
action.escalate  = cgroup_kill

[ct.105]
enabled = false

[rule.keep-db]
ct     = *
comm   = postgres
effect = protect

[rule.kill-workers-first]
ct     = 101,102
cmdline = *worker*
effect = prefer
"#;

    /// The shipped example config (repo root) must keep parsing, and its
    /// cooldown line must stay in sync with the built-in default it
    /// claims to show.
    #[test]
    fn shipped_example_config_parses() {
        let cfg = parse(include_str!("../oommaster.conf.example"))
            .expect("oommaster.conf.example must parse");
        // The example's header promises every value shown is the built-in
        // default: the whole [global]/[defaults] must round-trip.
        assert_eq!(cfg.defaults, ContainerConfig::default());
        assert_eq!(cfg.global, GlobalConfig::default());
        assert_eq!(cfg.defaults.action_cooldown, Duration::from_secs(30));
        assert_eq!(cfg.defaults.soft_grace, Duration::from_secs(30));
    }

    #[test]
    fn rejects_cooldown_without_unit() {
        assert!(parse("[defaults]\naction.cooldown = 30\n").is_err());
    }

    #[test]
    fn parses_spec_example() {
        // The spec example sets `log_timestamp = local`, which a build
        // without the `localtime` feature rejects.
        let text = if cfg!(feature = "localtime") {
            SPEC_EXAMPLE.to_string()
        } else {
            SPEC_EXAMPLE.replacen("log_timestamp    = local", "log_timestamp    = utc", 1)
        };
        let cfg = parse(&text).expect("spec example must parse");
        assert_eq!(cfg.global.cgroup_root, "auto");
        assert_eq!(cfg.global.rescan_interval, Duration::from_secs(5));
        assert_eq!(cfg.global.nice, -20);
        assert_eq!(cfg.defaults.hard_psi_stall, Duration::from_millis(150));
        assert_eq!(cfg.defaults.victim_min_rss, 32 * 1024 * 1024);
        assert_eq!(cfg.defaults.rules_uid_space, UidSpace::Container);

        let ct101 = cfg.effective_for(101);
        assert_eq!(ct101.hard_psi_stall, Duration::from_millis(300));
        assert_eq!(ct101.gate_usage_pct, 95);
        assert_eq!(ct101.action_escalate, Escalate::CgroupKill);
        // Unoverridden fields still come from [defaults].
        assert_eq!(ct101.victim_min_rss, 32 * 1024 * 1024);

        assert!(cfg.is_enabled(101));
        assert!(!cfg.is_enabled(105));
        assert!(cfg.is_enabled(999)); // no section -> default_enabled

        assert_eq!(cfg.rules.len(), 2);
        assert_eq!(cfg.rules[0].name, "keep-db");
        assert_eq!(cfg.rules[0].ct, Some(CtMatch::All));
        assert_eq!(cfg.rules[0].action, RuleAction::Effect(Effect::Protect));
        assert_eq!(cfg.rules[1].ct, Some(CtMatch::List(vec![101, 102])));
    }

    #[test]
    fn victim_debug_parses_and_defaults_to_false() {
        let cfg = parse("").unwrap();
        assert!(!cfg.defaults.victim_debug);

        let cfg = parse("[ct.101]\nvictim.debug = true\n").unwrap();
        assert!(cfg.effective_for(101).victim_debug);
        assert!(!cfg.defaults.victim_debug); // per-container override doesn't leak into defaults
    }

    #[test]
    fn defaults_match_builtin_without_a_file() {
        let cfg = parse("").expect("empty config is valid");
        assert_eq!(cfg.global, GlobalConfig::default());
        assert_eq!(cfg.defaults, ContainerConfig::default());
        assert!(cfg.containers.is_empty());
        assert!(cfg.rules.is_empty());
    }

    #[test]
    fn rejects_unknown_global_key() {
        let err = parse("[global]\nnice_level = 5\n").unwrap_err();
        assert!(matches!(err, ConfigError::At { .. }));
        assert!(err.to_string().contains("unknown key"));
    }

    #[test]
    fn rejects_unknown_defaults_key() {
        let err = parse("[defaults]\ngate.usagepct = 90\n").unwrap_err();
        assert!(err.to_string().contains("unknown key"));
    }

    #[test]
    fn rejects_unknown_section() {
        let err = parse("[bogus]\nfoo = bar\n").unwrap_err();
        assert!(err.to_string().contains("unknown section"));
    }

    #[test]
    fn rejects_malformed_ct_section() {
        let err = parse("[ct.abc]\ngate.usage_pct = 90\n").unwrap_err();
        assert!(err.to_string().contains("not a valid vmid"));
    }

    #[test]
    fn rejects_duration_without_unit() {
        let err = parse("[defaults]\nhard.psi_stall = 150\n").unwrap_err();
        assert!(err.to_string().contains("missing a duration unit"));
    }

    #[test]
    fn rejects_out_of_range_percentage() {
        let err = parse("[defaults]\ngate.usage_pct = 150\n").unwrap_err();
        assert!(err.to_string().contains("out of range"));
    }

    #[test]
    fn rejects_psi_window_below_kernel_minimum() {
        let err = parse("[defaults]\nhard.psi_window = 100ms\n").unwrap_err();
        assert!(err.to_string().contains("PSI trigger window"));
    }

    #[test]
    fn rejects_psi_window_above_kernel_maximum() {
        let err = parse("[defaults]\nsoft.psi_window = 11s\n").unwrap_err();
        assert!(err.to_string().contains("PSI trigger window"));
    }

    #[test]
    fn accepts_psi_window_at_kernel_bounds() {
        let cfg = parse("[defaults]\nhard.psi_window = 500ms\nsoft.psi_window = 10s\n").unwrap();
        assert_eq!(cfg.defaults.hard_psi_window, Duration::from_millis(500));
        assert_eq!(cfg.defaults.soft_psi_window, Duration::from_secs(10));
    }

    #[test]
    fn rejects_hard_psi_stall_exceeding_hard_psi_window() {
        // Both individually valid (500ms..=10s), but stall > window.
        let err = parse("[defaults]\nhard.psi_stall = 2s\nhard.psi_window = 1s\n").unwrap_err();
        assert!(err.to_string().contains("hard.psi_stall"));
        assert!(err.to_string().contains("must not exceed"));
    }

    #[test]
    fn rejects_soft_psi_stall_exceeding_soft_psi_window_in_a_ct_override() {
        // Valid in [defaults] (soft.psi_window stays at its 2s default);
        // the [ct.N] override alone makes stall > window, so the
        // per-container resolved config must be checked too, not just
        // [defaults].
        let err = parse("[defaults]\nsoft.psi_stall = 300ms\n\n[ct.101]\nsoft.psi_stall = 3s\n")
            .unwrap_err();
        assert!(err.to_string().contains("soft.psi_stall"));
    }

    #[test]
    fn accepts_hard_psi_stall_equal_to_hard_psi_window() {
        // Boundary: stall == window is allowed, only stall > window isn't.
        let cfg = parse("[defaults]\nhard.psi_stall = 1s\nhard.psi_window = 1s\n").unwrap();
        assert_eq!(cfg.defaults.hard_psi_stall, cfg.defaults.hard_psi_window);
    }

    #[test]
    fn rejects_invalid_signal() {
        let err = parse("[defaults]\nhard.signal = HUP\n").unwrap_err();
        assert!(err.to_string().contains("expected TERM or KILL"));
    }

    #[test]
    fn uid_space_defaults_to_container_and_can_be_overridden() {
        let cfg = parse("").unwrap();
        assert_eq!(cfg.defaults.rules_uid_space, UidSpace::Container);

        let cfg = parse("[defaults]\nrules.uid_space = host\n").unwrap();
        assert_eq!(cfg.defaults.rules_uid_space, UidSpace::Host);
    }

    #[test]
    fn rejects_invalid_uid_space() {
        let err = parse("[defaults]\nrules.uid_space = namespace\n").unwrap_err();
        assert!(err.to_string().contains("expected host/container"));
    }

    #[test]
    fn rejects_rule_without_effect_or_adjust() {
        let err = parse("[rule.x]\ncomm = java\n").unwrap_err();
        assert!(
            err.to_string()
                .contains("needs either 'effect' or 'adjust'")
        );
    }

    #[test]
    fn rejects_rule_with_both_effect_and_adjust() {
        let err = parse("[rule.x]\neffect = avoid\nadjust = 100\n").unwrap_err();
        assert!(
            err.to_string()
                .contains("cannot set both 'effect' and 'adjust'")
        );
    }

    #[test]
    fn rejects_key_value_outside_section() {
        let err = parse("nice = -20\n").unwrap_err();
        assert!(err.to_string().contains("outside of any"));
    }

    #[test]
    fn rejects_out_of_range_nice() {
        let err = parse("[global]\nnice = 50\n").unwrap_err();
        assert!(err.to_string().contains("out of range"));
    }

    #[test]
    fn rejects_bad_rt_priority() {
        let err = parse("[global]\nrt_priority = 100\n").unwrap_err();
        assert!(err.to_string().contains("out of range"));
    }

    #[test]
    fn accepts_adjust_rule() {
        let cfg = parse("[rule.x]\ncomm = *worker*\nadjust = -200\n").unwrap();
        assert_eq!(cfg.rules[0].action, RuleAction::Adjust(-200));
    }

    #[test]
    fn parses_uid_range_and_single_uid() {
        let cfg = parse("[rule.a]\nuid = 100-200\neffect = avoid\n").unwrap();
        assert_eq!(cfg.rules[0].uid, Some(UidRange { min: 100, max: 200 }));

        let cfg = parse("[rule.b]\nuid = 0\neffect = protect\n").unwrap();
        assert_eq!(cfg.rules[0].uid, Some(UidRange { min: 0, max: 0 }));
    }

    #[test]
    fn rejects_inverted_uid_range() {
        let err = parse("[rule.a]\nuid = 200-100\neffect = avoid\n").unwrap_err();
        assert!(err.to_string().contains("min > max"));
    }

    #[test]
    fn size_units_are_binary() {
        let cfg = parse("[defaults]\nvictim.min_rss = 1G\n").unwrap();
        assert_eq!(cfg.defaults.victim_min_rss, 1024 * 1024 * 1024);
    }

    #[test]
    fn file_target_requires_path() {
        let err = parse("[global]\nlog_target = file:\n").unwrap_err();
        assert!(err.to_string().contains("needs a path"));
    }

    #[test]
    fn log_timestamp_parses_all_variants() {
        let cfg = parse("[global]\nlog_timestamp = utc\n").unwrap();
        assert_eq!(cfg.global.log_timestamp, LogTimestamp::Utc);
        let cfg = parse("[global]\nlog_timestamp = none\n").unwrap();
        assert_eq!(cfg.global.log_timestamp, LogTimestamp::None);
    }

    #[test]
    #[cfg(feature = "localtime")]
    fn log_timestamp_local_is_the_default_with_the_feature() {
        let cfg = parse("[global]\nlog_timestamp = Local\n").unwrap();
        assert_eq!(cfg.global.log_timestamp, LogTimestamp::Local);
        assert_eq!(GlobalConfig::default().log_timestamp, LogTimestamp::Local);
    }

    #[test]
    #[cfg(not(feature = "localtime"))]
    fn log_timestamp_local_is_rejected_and_utc_is_the_default_without_the_feature() {
        for v in ["local", "LOCAL"] {
            let err = parse(&format!("[global]\nlog_timestamp = {v}\n")).unwrap_err();
            let msg = err.to_string();
            assert!(msg.contains("'localtime' feature"), "{msg}");
            assert!(msg.contains("use utc or none"), "{msg}");
            assert!(msg.contains("line 2"), "{msg}");
        }
        assert_eq!(GlobalConfig::default().log_timestamp, LogTimestamp::Utc);
        assert_eq!(parse("").unwrap().global.log_timestamp, LogTimestamp::Utc);
    }

    #[test]
    fn log_timestamp_rejects_unknown_value() {
        let err = parse("[global]\nlog_timestamp = sometimes\n").unwrap_err();
        assert!(err.to_string().contains("local/utc/none"));
    }

    #[test]
    fn ct_only_enabled_still_resolves_to_defaults() {
        let cfg = parse("[ct.42]\nenabled = true\n").unwrap();
        assert!(cfg.is_enabled(42));
        assert_eq!(cfg.effective_for(42), &ContainerConfig::default());
    }

    #[test]
    fn load_rejects_group_writable_file() {
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "oommaster-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("oommaster.conf");
        {
            let mut f = std::fs::File::create(&path).unwrap();
            writeln!(f, "[global]\nnice = -10\n").unwrap();
        }
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).unwrap();
        load(&path).expect("0640 must be accepted");

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o646)).unwrap();
        let err = load(&path).expect_err("world-writable must be rejected");
        assert!(matches!(err, ConfigError::InsecurePermissions { .. }));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn load_missing_file_uses_defaults() {
        let dir = std::env::temp_dir().join(format!(
            "oommaster-test-missing-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        // `dir` itself is never created, so the path below cannot exist.
        let path = dir.join("oommaster.conf");

        let cfg = load(&path).expect("a missing config file must fall back to defaults");
        assert_eq!(cfg, parse("").unwrap());
    }

    #[test]
    fn load_rejects_unreadable_existing_path() {
        // A path that exists but isn't a regular file (here: a directory)
        // must still be a hard error, not silently fall back to defaults
        // the way a genuinely *missing* path does.
        let dir = std::env::temp_dir().join(format!(
            "oommaster-test-isdir-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let err = load(&dir).expect_err("a directory is not a valid config file");
        assert!(matches!(err, ConfigError::Io(_)));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[cfg(feature = "hook")]
    fn hook_test_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "oommaster-hook-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[cfg(feature = "hook")]
    fn write_file(path: &Path, text: &str, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(path, text).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn hook_defaults_to_none_and_global_limits_have_safe_defaults() {
        let cfg = parse("").unwrap();
        assert_eq!(cfg.defaults.action_hook, None);
        assert_eq!(cfg.global.hook_timeout, Duration::from_secs(10));
        assert_eq!(cfg.global.hook_max_running, 4);
    }

    #[test]
    #[cfg(feature = "hook")]
    fn hook_splits_argv_on_whitespace_without_any_shell_interpretation() {
        let cfg = parse("[defaults]\naction.hook = /usr/local/bin/alert  --to   ops $(rm -rf /)\n")
            .unwrap();
        assert_eq!(
            cfg.defaults.action_hook,
            Some(vec![
                "/usr/local/bin/alert".to_string(),
                "--to".to_string(),
                "ops".to_string(),
                "$(rm".to_string(),
                "-rf".to_string(),
                "/)".to_string(),
            ])
        );
    }

    #[test]
    #[cfg(feature = "hook")]
    fn hook_can_be_disabled_per_container() {
        let cfg =
            parse("[defaults]\naction.hook = /bin/true\n[ct.101]\naction.hook = none\n").unwrap();
        assert!(cfg.effective_for(100).action_hook.is_some());
        assert_eq!(cfg.effective_for(101).action_hook, None);
    }

    #[test]
    #[cfg(feature = "hook")]
    fn hook_rejects_relative_path_and_empty_value() {
        let err = parse("[defaults]\naction.hook = alert.sh\n").unwrap_err();
        assert!(err.to_string().contains("absolute path"), "{err}");
        let err = parse("[defaults]\naction.hook =\n").unwrap_err();
        assert!(err.to_string().contains("line 2"), "{err}");
    }

    #[test]
    fn hook_global_limits_reject_out_of_range_and_bad_units() {
        assert!(parse("[global]\nhook_max_running = 0\n").is_err());
        assert!(parse("[global]\nhook_max_running = 65\n").is_err());
        assert!(parse("[global]\nhook_timeout = 10\n").is_err());
        let cfg = parse("[global]\nhook_timeout = 2m\nhook_max_running = 1\n").unwrap();
        assert_eq!(cfg.global.hook_timeout, Duration::from_secs(120));
        assert_eq!(cfg.global.hook_max_running, 1);
    }

    #[test]
    #[cfg(feature = "hook")]
    fn check_hook_executable_accepts_a_safe_script() {
        let dir = hook_test_dir("ok");
        let prog = dir.join("alert.sh");
        write_file(&prog, "#!/bin/sh\n", 0o750);
        check_hook_executable(prog.to_str().unwrap()).unwrap();
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    #[cfg(feature = "hook")]
    fn check_hook_executable_rejects_unsafe_or_unusable_files() {
        let dir = hook_test_dir("bad");
        let prog = dir.join("alert.sh");

        write_file(&prog, "#!/bin/sh\n", 0o757);
        let e = check_hook_executable(prog.to_str().unwrap()).unwrap_err();
        assert!(e.contains("group/world-writable"), "{e}");

        write_file(&prog, "#!/bin/sh\n", 0o770);
        let e = check_hook_executable(prog.to_str().unwrap()).unwrap_err();
        assert!(e.contains("group/world-writable"), "{e}");

        write_file(&prog, "#!/bin/sh\n", 0o644);
        let e = check_hook_executable(prog.to_str().unwrap()).unwrap_err();
        assert!(e.contains("not executable"), "{e}");

        let e = check_hook_executable(dir.to_str().unwrap()).unwrap_err();
        assert!(e.contains("not a regular file"), "{e}");

        assert!(check_hook_executable(dir.join("missing").to_str().unwrap()).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    #[cfg(feature = "hook")]
    fn load_rejects_a_world_writable_hook_in_a_ct_section() {
        let dir = hook_test_dir("load");
        let prog = dir.join("alert.sh");
        write_file(&prog, "#!/bin/sh\n", 0o777);
        let conf = dir.join("oommaster.conf");
        write_file(
            &conf,
            &format!("[ct.101]\naction.hook = {} x\n", prog.display()),
            0o600,
        );
        let err = load(&conf).expect_err("unsafe hook must fail the load");
        assert!(matches!(err, ConfigError::Hook { .. }), "{err}");

        write_file(&prog, "#!/bin/sh\n", 0o700);
        let cfg = load(&conf).expect("safe hook must load");
        assert!(cfg.effective_for(101).action_hook.is_some());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    #[cfg(not(feature = "hook"))]
    fn hook_without_the_feature_rejects_a_program_but_accepts_none() {
        for text in [
            "[defaults]\naction.hook = /bin/true\n",
            "[ct.101]\naction.hook = /usr/local/bin/alert --to ops\n",
        ] {
            let err = parse(text).expect_err("a hook must not be silently ignored");
            let msg = err.to_string();
            assert!(msg.contains("action.hook: "), "{msg}");
            assert!(msg.contains("'hook' feature"), "{msg}");
            assert!(msg.contains("--features hook"), "{msg}");
            assert!(msg.contains("line 2"), "{msg}");
        }
        let cfg = parse("[defaults]\naction.hook = none\n[ct.101]\naction.hook = NONE\n").unwrap();
        assert_eq!(cfg.defaults.action_hook, None);
        assert_eq!(cfg.effective_for(101).action_hook, None);
    }
}
