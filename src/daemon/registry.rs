//! Container lifecycle: the per-container runtime
//! state (`ContainerState`), arming its PSI triggers or, failing that,
//! setting up polling (`register_container`), reconciling the tracked set
//! against the cgroup tree (`rescan`), dropping a container whose fds
//! report an error (`drop_on_fd_error`) or whose pressure can no longer be
//! polled (`drop_unreadable`) and the
//! `SIGUSR1` state dump (`dump_state`). Owns `ContainerState`; the other
//! `daemon` submodules read and update its fields but never create or
//! remove one. Depends only on `token` inside `daemon`.

use super::token::{TokenKind, encode_token};
use crate::config::{Config, ContainerConfig, LogLevel, PsiKind, VmId};
use crate::log::Logger;
use crate::{act, cg, hook, psi, victim};
use rustix::event::epoll::{self, EventData, EventFlags};
use rustix::fd::OwnedFd;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Which of a container's (at most two) armed PSI triggers an epoll event
/// came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TriggerLevel {
    Hard,
    Soft,
}

impl TriggerLevel {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            TriggerLevel::Hard => "hard",
            TriggerLevel::Soft => "soft",
        }
    }

    fn token_kind(self) -> TokenKind {
        match self {
            TriggerLevel::Hard => TokenKind::Hard,
            TriggerLevel::Soft => TokenKind::Soft,
        }
    }
}

/// `true` if `flags` reports a fd-level error/hangup rather than a normal
/// notification, in which case `vmid`'s entire `ContainerState` is dropped
/// immediately rather than dispatched to `handle_psi_event`/
/// `handle_victim_exit`. The kernel's behavior for an armed trigger fd
/// once its cgroup is gone is not documented, so the design must not
/// depend on it. Observed on a real host: once a container's cgroup is
/// removed (e.g. right after a `cgroup.kill` escalation), its trigger fd
/// starts reporting `EPOLLERR` on *every single* `epoll_wait` call.
/// Dispatching that into `handle_psi_event` busy-loops this container's
/// gate evaluation (and its `ENOENT` error log line) until the next
/// `rescan` tick finally notices (~18000 log lines in a few seconds).
/// Dropping the state here instead closes its fds,
/// which removes them from `epoll` too, ending any spin immediately;
/// `rescan` reconciles the rest as usual.
pub(super) fn drop_on_fd_error(
    flags: EventFlags,
    vmid: VmId,
    states: &mut HashMap<VmId, ContainerState>,
    logger: &mut Logger,
) -> bool {
    if !flags.intersects(EventFlags::ERR | EventFlags::HUP) {
        return false;
    }
    if states.remove(&vmid).is_some() {
        logger.log(
            LogLevel::Info,
            format_args!("ev=container_removed ct={vmid} reason=fd_error"),
        );
    }
    true
}

/// Drops a container whose `memory.pressure` could not be polled. The next
/// `rescan` registers it again, trying a real trigger first, or notices
/// that the container is gone.
pub(super) fn drop_unreadable(
    vmid: VmId,
    error: &psi::PsiError,
    states: &mut HashMap<VmId, ContainerState>,
    logger: &mut Logger,
) {
    if states.remove(&vmid).is_some() {
        logger.log(
            LogLevel::Warn,
            format_args!("ev=container_removed ct={vmid} reason=poll_error error=\"{error}\""),
        );
    }
}

/// Tracks PSI notification timestamps within a sliding window to
/// implement the "N events within window" sustain filter. Capacity is
/// reserved for `threshold` entries up front so the steady-state
/// prune/push/check cycle below does not reallocate.
pub(super) struct SustainRing {
    pub(super) threshold: u32,
    pub(super) window: Duration,
    pub(super) events: VecDeque<Instant>,
}

impl SustainRing {
    pub(super) fn new(threshold: u32, window: Duration) -> SustainRing {
        SustainRing {
            threshold,
            window,
            events: VecDeque::with_capacity(threshold.max(1) as usize),
        }
    }

    /// Records one PSI notification at `now`. Returns `true` once
    /// `threshold` events have landed within `window` of each other, and
    /// resets, so sustained pressure must re-accumulate before firing
    /// again (there is no separate cooldown here; re-accumulation is the
    /// natural reset point between one sustained episode and the
    /// next).
    pub(super) fn record(&mut self, now: Instant) -> bool {
        while let Some(&front) = self.events.front() {
            if now.duration_since(front) > self.window {
                self.events.pop_front();
            } else {
                break;
            }
        }
        self.events.push_back(now);
        if self.events.len() as u32 >= self.threshold.max(1) {
            self.events.clear();
            true
        } else {
            false
        }
    }
}

/// What one level's PSI condition is: "`kind` stall time reaches `stall`
/// within `window`".
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct LevelParams {
    pub(super) kind: PsiKind,
    pub(super) stall: Duration,
    pub(super) window: Duration,
}

/// The subset of a container's effective config that determines what PSI
/// triggers and sustain rings are armed for it. Snapshotted into
/// `ContainerState` at registration time so `rescan` can tell whether a
/// `SIGHUP` reload actually changed anything trigger-related for an
/// already-tracked container (only triggers whose parameters changed are
/// re-registered) instead of unconditionally tearing down and
/// rearming every container on every reload.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct TriggerParams {
    hard: LevelParams,
    /// `None` when the soft level is disabled.
    soft: Option<LevelParams>,
    sustain_events: u32,
    sustain_window: Duration,
}

impl TriggerParams {
    pub(super) fn from_cfg(cfg: &ContainerConfig) -> TriggerParams {
        TriggerParams {
            hard: LevelParams {
                kind: cfg.hard_psi_kind,
                stall: cfg.hard_psi_stall,
                window: cfg.hard_psi_window,
            },
            soft: cfg.soft_enabled.then_some(LevelParams {
                kind: cfg.soft_psi_kind,
                stall: cfg.soft_psi_stall,
                window: cfg.soft_psi_window,
            }),
            sustain_events: cfg.sustain_events,
            sustain_window: cfg.sustain_window,
        }
    }
}

/// Where a level's pressure events come from.
pub(super) enum StallSource {
    /// A kernel PSI trigger. The fd is only held open, never read: the
    /// kernel keeps the trigger armed (and `epoll` keeps reporting it)
    /// until it is closed, i.e. until the container is removed or
    /// re-registered.
    Trigger { _fd: File },
    /// Fallback when no trigger could be registered: the 1 Hz tick reads
    /// `memory.pressure` and feeds the `kind` line's counter to `meter`.
    Polled {
        kind: PsiKind,
        meter: psi::StallMeter,
    },
}

impl StallSource {
    /// The `source=` value in log lines.
    pub(super) fn as_str(&self) -> &'static str {
        match self {
            StallSource::Trigger { .. } => "trigger",
            StallSource::Polled { .. } => "poll",
        }
    }
}

/// One armed detection level: its event source and its sustain filter.
pub(super) struct Level {
    pub(super) source: StallSource,
    pub(super) sustain: SustainRing,
}

/// Per-container runtime state the event loop owns: its armed detection
/// level(s), and enough history to compute the refault-rate gate on the
/// next sample.
pub(super) struct ContainerState {
    pub(super) path: PathBuf,
    /// Cached directory fd for `path`: `evaluate_gates`/
    /// `check_oom_kill_delta`/the kill path read `memory.*` through this
    /// instead of reopening `path` by name on every call. Opened once at
    /// registration (see its `ino()`, used for the `ino` field below) and
    /// lives for this `ContainerState`'s lifetime; a restart gets a fresh
    /// one via a fresh `ContainerState` (`register_container` always
    /// builds one), not a reopen of this field.
    pub(super) dir: cg::ContainerDir,
    /// The trigger/sustain parameters this state was registered with, kept
    /// so a later `rescan` can detect a `SIGHUP`-driven config change for
    /// this container (see `TriggerParams`).
    pub(super) trigger_params: TriggerParams,
    /// `st_ino` of `path` at registration time, used to detect "same vmid,
    /// different cgroup instance" across a container restart.
    pub(super) ino: u64,
    pub(super) hard: Level,
    /// `None` if the soft level is disabled or could not be armed.
    pub(super) soft: Option<Level>,
    /// `(sampled_at, refault_total)` from the previous gate evaluation;
    /// `None` until this container has been evaluated once.
    pub(super) prev_refault: Option<(Instant, u64)>,
    /// Set once `unlimited_policy = skip` has logged for this container,
    /// so the (expected, permanent) "no limit configured" condition logs
    /// once at startup rather than on every sustained pressure episode.
    pub(super) logged_unlimited: bool,
    /// Cooldown/rate-limit/pending-kill state.
    pub(super) action: act::ActionState,
    /// Privileged/unprivileged id mapping, lazily resolved from any live
    /// process's `uid_map` on first use and cached here until this
    /// `ContainerState` itself is replaced (i.e. until a restart:
    /// `register_container` always builds a fresh one with this `None`).
    pub(super) id_map: Option<victim::IdMap>,
    /// `memory.events`' `oom_kill` counter from the previous housekeeping
    /// tick; `None` until sampled once, so the first sample never reports
    /// a spurious delta for kills that happened before the daemon started
    /// watching.
    pub(super) prev_oom_kill: Option<u64>,
    /// `action.hook` invocations queued by the kill path/housekeeping for
    /// this container, handed to the `HookRunner` by `flush_hooks` right
    /// after the event that queued them. Queuing (rather than threading a
    /// `&mut HookRunner` through every action function) keeps those
    /// functions' signatures unchanged and lets tests assert on exactly
    /// what would be run without spawning anything.
    pub(super) hook_queue: Vec<hook::HookEvent>,
}

impl ContainerState {
    /// The armed level `level`, or `None` for a soft level that isn't.
    pub(super) fn level_mut(&mut self, level: TriggerLevel) -> Option<&mut Level> {
        match level {
            TriggerLevel::Hard => Some(&mut self.hard),
            TriggerLevel::Soft => self.soft.as_mut(),
        }
    }
}

fn container_ino(path: &Path) -> std::io::Result<u64> {
    Ok(std::fs::metadata(path)?.ino())
}

/// Registers a PSI trigger for one level and adds its fd to `epoll`.
fn arm_trigger(
    epoll: &OwnedFd,
    path: &Path,
    vmid: VmId,
    level: TriggerLevel,
    params: LevelParams,
) -> Result<File, String> {
    let fd = psi::register_trigger(path, params.kind, params.stall, params.window)
        .map_err(|e| e.to_string())?;
    epoll::add(
        epoll,
        &fd,
        EventData::new_u64(encode_token(vmid, level.token_kind())),
        EventFlags::PRI,
    )
    .map_err(|e| format!("epoll_ctl: {e}"))?;
    Ok(fd)
}

/// Starts polling `path`'s `memory.pressure` for one level. `None` if the
/// file can't be read or lacks the needed line: then polling is as blind
/// as the failed trigger.
fn start_polling(path: &Path, params: LevelParams) -> Option<StallSource> {
    let total_us = psi::read_pressure(path).ok()?.total_us(params.kind)?;
    Some(StallSource::Polled {
        kind: params.kind,
        meter: psi::StallMeter::new(params.stall, params.window, Instant::now(), total_us),
    })
}

/// Arms one detection level: a kernel trigger if possible, else polling.
/// `None` if neither works. `suppress_log` mutes only that last case.
fn arm_level(
    epoll: &OwnedFd,
    path: &Path,
    vmid: VmId,
    level: TriggerLevel,
    params: LevelParams,
    logger: &mut Logger,
    suppress_log: bool,
) -> Option<StallSource> {
    let error = match arm_trigger(epoll, path, vmid, level, params) {
        Ok(fd) => return Some(StallSource::Trigger { _fd: fd }),
        Err(e) => e,
    };
    let level = level.as_str();
    let polled = start_polling(path, params);
    if polled.is_some() {
        logger.log(
            LogLevel::Warn,
            format_args!(
                "ev=trigger_register ct={vmid} level={level} fallback=poll error=\"{error}\""
            ),
        );
    } else if !suppress_log {
        logger.log(
            LogLevel::Error,
            format_args!("ev=trigger_register ct={vmid} level={level} error=\"{error}\""),
        );
    }
    polled
}

/// Opens and arms a container's hard (and, if enabled, soft) detection
/// level(s). Returns `None` if the
/// container's cgroup is gone or the hard level can't be armed; the caller
/// just skips it this rescan; it will be retried next time.
///
/// `suppress_trigger_log` mutes only the trigger-registration error lines
/// (log-once dedup): the caller sets it once it has already logged an
/// identical failure for this vmid on a previous rescan, so a persistently
/// misconfigured container (e.g. an out-of-range PSI value that somehow
/// reached the kernel) doesn't log the same `ev=trigger_register` line on
/// every single `rescan_interval` tick forever. The `ev=register` line
/// (the container's cgroup itself disappearing, a startup-removal race,
/// not a trigger problem) is unaffected and always logged.
fn register_container(
    epoll: &OwnedFd,
    ct_root: &Path,
    vmid: VmId,
    cfg: &ContainerConfig,
    logger: &mut Logger,
    suppress_trigger_log: bool,
) -> Option<ContainerState> {
    let path = ct_root.join(vmid.to_string());
    let dir = match cg::ContainerDir::open(&path) {
        Ok(d) => d,
        Err(e) => {
            logger.log(
                LogLevel::Warn,
                format_args!("ev=register ct={vmid} error=\"{e}\""),
            );
            return None;
        }
    };
    let ino = match dir.ino() {
        Ok(i) => i,
        Err(e) => {
            logger.log(
                LogLevel::Warn,
                format_args!("ev=register ct={vmid} error=\"{e}\""),
            );
            return None;
        }
    };

    let trigger_params = TriggerParams::from_cfg(cfg);
    let mut arm = |level: TriggerLevel, params: LevelParams| -> Option<Level> {
        let source = arm_level(
            epoll,
            &path,
            vmid,
            level,
            params,
            logger,
            suppress_trigger_log,
        )?;
        Some(Level {
            source,
            sustain: SustainRing::new(cfg.sustain_events, cfg.sustain_window),
        })
    };
    let hard = arm(TriggerLevel::Hard, trigger_params.hard)?;
    let soft = trigger_params
        .soft
        .and_then(|params| arm(TriggerLevel::Soft, params));

    Some(ContainerState {
        path,
        dir,
        trigger_params,
        ino,
        hard,
        soft,
        prev_refault: None,
        logged_unlimited: false,
        action: act::ActionState::default(),
        id_map: None,
        prev_oom_kill: None,
        hook_queue: Vec::new(),
    })
}

/// Reconciles `states` against the containers actually present under
/// `ct_root`: registers newly-discovered/newly-enabled
/// containers, drops ones that disappeared, and re-registers any whose
/// `st_ino` changed (stopped and restarted under the same vmid: its old
/// triggers point at a now-defunct cgroup). Runs at startup and on every
/// `rescan_interval` timer tick; this is also what notices a container
/// started after the daemon did.
///
/// `failed_registrations` is the log-once dedup: it remembers, per
/// vmid that currently has no `ContainerState` because its last
/// registration attempt failed, the `TriggerParams` that attempt was made
/// with. A vmid is still retried every single tick (registration itself
/// is cheap and this keeps self-healing once the underlying condition
/// clears), but its `ev=trigger_register` failure is only logged again
/// once `new_params` no longer matches what's recorded here, i.e. once
/// its config actually changes, not on every identical repeat.
pub(super) fn rescan(
    epoll: &OwnedFd,
    cfg: &Config,
    ct_root: &Path,
    states: &mut HashMap<VmId, ContainerState>,
    failed_registrations: &mut HashMap<VmId, TriggerParams>,
    logger: &mut Logger,
) {
    let vmids = match cg::discover(ct_root) {
        Ok(v) => v,
        Err(e) => {
            logger.log(LogLevel::Error, format_args!("ev=rescan error=\"{e}\""));
            return;
        }
    };
    let present: HashSet<VmId> = vmids.iter().copied().collect();

    states.retain(|vmid, _| {
        let keep = present.contains(vmid) && cfg.is_enabled(*vmid);
        if !keep {
            logger.log(
                LogLevel::Info,
                format_args!("ev=container_removed ct={vmid}"),
            );
        }
        keep
    });
    failed_registrations.retain(|vmid, _| present.contains(vmid) && cfg.is_enabled(*vmid));

    for vmid in vmids {
        if !cfg.is_enabled(vmid) {
            continue;
        }
        let path = ct_root.join(vmid.to_string());
        let ino = match container_ino(&path) {
            Ok(i) => i,
            Err(_) => continue, // raced with removal; next rescan reconciles
        };
        let ct_cfg = cfg.effective_for(vmid);
        let new_params = TriggerParams::from_cfg(ct_cfg);
        let restarted = states.get(&vmid).is_some_and(|s| s.ino != ino);
        let reconfigured = !restarted
            && states
                .get(&vmid)
                .is_some_and(|s| s.trigger_params != new_params);
        if restarted {
            logger.log(
                LogLevel::Info,
                format_args!("ev=container_restarted ct={vmid}"),
            );
        } else if reconfigured {
            logger.log(
                LogLevel::Info,
                format_args!("ev=container_reconfigured ct={vmid}"),
            );
        }
        if restarted || reconfigured || !states.contains_key(&vmid) {
            let suppress_trigger_log = failed_registrations.get(&vmid) == Some(&new_params);
            match register_container(epoll, ct_root, vmid, ct_cfg, logger, suppress_trigger_log) {
                Some(state) => {
                    logger.log(LogLevel::Info, format_args!("ev=container_added ct={vmid}"));
                    states.insert(vmid, state);
                    failed_registrations.remove(&vmid);
                }
                None => {
                    failed_registrations.insert(vmid, new_params);
                }
            }
        }
    }
}

/// Handles `SIGUSR1` (dump state to log): one summary line
/// plus one line per tracked container, giving a live look at the
/// daemon's internal state (sustain-ring fill, unlimited/armed status)
/// without attaching a debugger or restarting it.
pub(super) fn dump_state(
    cfg: &Config,
    states: &HashMap<VmId, ContainerState>,
    logger: &mut Logger,
) {
    logger.log(
        LogLevel::Info,
        format_args!(
            "ev=dump containers={} dry_run={}",
            states.len(),
            cfg.global.dry_run
        ),
    );
    let mut vmids: Vec<VmId> = states.keys().copied().collect();
    vmids.sort_unstable();
    for vmid in vmids {
        let state = &states[&vmid];
        let soft_ring = state
            .soft
            .as_ref()
            .map(|l| format!("{}/{}", l.sustain.events.len(), l.sustain.threshold))
            .unwrap_or_else(|| "-".to_string());
        let soft_source = state.soft.as_ref().map_or("-", |l| l.source.as_str());
        let pending = state
            .action
            .pending
            .as_ref()
            .map(|p| format!("pid={} comm={}", p.pid, p.comm))
            .unwrap_or_else(|| "-".to_string());
        logger.log(
            LogLevel::Info,
            format_args!(
                "ev=dump_ct ct={vmid} ino={} soft_armed={} hard_ring={}/{} soft_ring={soft_ring} logged_unlimited={} hard_source={} soft_source={soft_source} pending={pending}",
                state.ino,
                state.soft.is_some(),
                state.hard.sustain.events.len(),
                state.hard.sustain.threshold,
                state.logged_unlimited,
                state.hard.source.as_str(),
            ),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{LogTarget, LogTimestamp};

    use super::super::testutil::*;
    use crate::{config, log};

    fn base_container_config() -> ContainerConfig {
        config::parse("").unwrap().defaults
    }

    #[test]
    fn trigger_params_unchanged_by_an_unrelated_gate_threshold_edit() {
        let a = base_container_config();
        let mut b = a.clone();
        b.gate_usage_pct = 50; // not a trigger/sustain parameter
        assert_eq!(TriggerParams::from_cfg(&a), TriggerParams::from_cfg(&b));
    }

    #[test]
    fn trigger_params_change_when_hard_psi_stall_changes() {
        let a = base_container_config();
        let mut b = a.clone();
        b.hard_psi_stall += Duration::from_millis(1);
        assert_ne!(TriggerParams::from_cfg(&a), TriggerParams::from_cfg(&b));
    }

    #[test]
    fn trigger_params_change_when_sustain_window_changes() {
        let a = base_container_config();
        let mut b = a.clone();
        b.sustain_window += Duration::from_secs(1);
        assert_ne!(TriggerParams::from_cfg(&a), TriggerParams::from_cfg(&b));
    }

    /// A container directory whose `memory.pressure` is readable but
    /// refuses the trigger write, as when the kernel can't create one.
    /// `None` for root, whom file permissions don't stop.
    fn untriggerable_ct(tag: &str, vmid: VmId) -> Option<PathBuf> {
        use std::os::unix::fs::PermissionsExt as _;
        if rustix::process::geteuid().is_root() {
            return None;
        }
        let ct_root = test_dir(tag);
        let ct = ct_root.join(vmid.to_string());
        std::fs::create_dir_all(&ct).unwrap();
        let file = ct.join("memory.pressure");
        std::fs::write(&file, "full avg10=0.00 avg60=0.00 avg300=0.00 total=7\n").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o444)).unwrap();
        Some(ct_root)
    }

    #[test]
    fn a_container_without_a_trigger_is_polled_and_says_so_once() {
        let Some(ct_root) = untriggerable_ct("poll-fallback", 101) else {
            return;
        };
        let mut logger = null_logger(&ct_root);
        let mut states = HashMap::new();
        let mut failed = HashMap::new();

        rescan_against_fixture_tree(&ct_root, &mut states, &mut failed, &mut logger);
        rescan_against_fixture_tree(&ct_root, &mut states, &mut failed, &mut logger);

        assert_eq!(states[&101].hard.source.as_str(), "poll");
        assert!(failed.is_empty());
        let log = std::fs::read_to_string(ct_root.join("log")).unwrap();
        assert_eq!(log.matches("level=hard fallback=poll").count(), 1, "{log}");
        assert!(!log.contains("lvl=error"), "{log}");
        std::fs::remove_dir_all(&ct_root).ok();
    }

    #[test]
    fn a_soft_level_that_can_be_neither_triggered_nor_polled_leaves_hard_working() {
        let Some(ct_root) = untriggerable_ct("poll-soft-blind", 101) else {
            return;
        };
        let mut logger = null_logger(&ct_root);
        let epoll = epoll::create(epoll::CreateFlags::CLOEXEC).unwrap();
        // soft uses `some`, a line the file does not have.
        let cfg = config::parse("[defaults]\nsoft.enabled = true\n").unwrap();
        let state =
            register_container(&epoll, &ct_root, 101, &cfg.defaults, &mut logger, false).unwrap();
        assert_eq!(state.hard.source.as_str(), "poll");
        assert!(state.soft.is_none());
        let log = std::fs::read_to_string(ct_root.join("log")).unwrap();
        assert!(
            log.contains("lvl=error ev=trigger_register ct=101 level=soft error="),
            "{log}"
        );
        std::fs::remove_dir_all(&ct_root).ok();
    }

    #[test]
    fn drop_unreadable_removes_only_that_container() {
        let dir = test_dir("drop-unreadable");
        let mut states = HashMap::new();
        states.insert(101, fixture_ct_state(&dir, 1));
        states.insert(102, fixture_ct_state(&dir, 1));
        let mut logger = null_logger(&dir);
        let error = psi::read_pressure(&dir).unwrap_err();

        drop_unreadable(101, &error, &mut states, &mut logger);
        drop_unreadable(101, &error, &mut states, &mut logger);

        assert!(!states.contains_key(&101) && states.contains_key(&102));
        let log = std::fs::read_to_string(dir.join("log")).unwrap();
        assert_eq!(log.matches("reason=poll_error").count(), 1, "{log}");
        std::fs::remove_dir_all(&dir).ok();
    }

    fn rescan_against_fixture_tree(
        ct_root: &Path,
        states: &mut HashMap<VmId, ContainerState>,
        failed_registrations: &mut HashMap<VmId, TriggerParams>,
        logger: &mut Logger,
    ) {
        let epoll = epoll::create(epoll::CreateFlags::CLOEXEC).unwrap();
        let cfg = config::parse("").unwrap();
        rescan(&epoll, &cfg, ct_root, states, failed_registrations, logger);
    }

    #[test]
    fn rescan_suppresses_repeated_identical_trigger_registration_failures() {
        let log_path = test_dir("rescan-td7-repeat").join("rescan.log");
        let mut logger = log::Logger::new(
            &LogTarget::File(log_path.clone()),
            LogLevel::Error,
            LogTimestamp::None,
        )
        .unwrap();
        let ct_root = copy_fixture_tree("td7-repeat");
        let mut states: HashMap<VmId, ContainerState> = HashMap::new();
        let mut failed_registrations: HashMap<VmId, TriggerParams> = HashMap::new();

        rescan_against_fixture_tree(
            &ct_root,
            &mut states,
            &mut failed_registrations,
            &mut logger,
        );
        assert!(
            states.is_empty(),
            "no trigger can actually be armed against the captured fixture files"
        );
        let first_count = std::fs::read_to_string(&log_path)
            .unwrap()
            .matches("ev=trigger_register")
            .count();
        assert!(
            first_count > 0,
            "expected the fixture tree to fail trigger registration at least once"
        );
        assert_eq!(failed_registrations.len(), first_count);

        // Second rescan, identical config: still fails the same way for
        // every container, but must not log any of it again.
        rescan_against_fixture_tree(
            &ct_root,
            &mut states,
            &mut failed_registrations,
            &mut logger,
        );
        let second_count = std::fs::read_to_string(&log_path)
            .unwrap()
            .matches("ev=trigger_register")
            .count();
        assert_eq!(
            second_count, first_count,
            "an identical repeat failure must not be logged again"
        );

        let _ = std::fs::remove_file(&log_path);
        let _ = std::fs::remove_dir_all(&ct_root);
    }

    #[test]
    fn rescan_logs_again_once_a_failing_containers_trigger_params_change() {
        let log_path = test_dir("rescan-td7-reconfig").join("rescan.log");
        let mut logger = log::Logger::new(
            &LogTarget::File(log_path.clone()),
            LogLevel::Error,
            LogTimestamp::None,
        )
        .unwrap();
        let ct_root = copy_fixture_tree("td7-reconfig");
        let mut states: HashMap<VmId, ContainerState> = HashMap::new();
        let mut failed_registrations: HashMap<VmId, TriggerParams> = HashMap::new();

        rescan_against_fixture_tree(
            &ct_root,
            &mut states,
            &mut failed_registrations,
            &mut logger,
        );
        let first_count = std::fs::read_to_string(&log_path)
            .unwrap()
            .matches("ev=trigger_register")
            .count();
        assert!(first_count > 0);

        // Simulate a config change for one still-failing container by
        // hand: its stored `TriggerParams` no longer match what the next
        // rescan would compute, the same observable effect a `[ct.N]`
        // edit would have.
        let (&changed_vmid, _) = failed_registrations.iter().next().unwrap();
        let mut stale = failed_registrations.get(&changed_vmid).unwrap().clone();
        stale.hard.stall += Duration::from_millis(1);
        failed_registrations.insert(changed_vmid, stale);

        rescan_against_fixture_tree(
            &ct_root,
            &mut states,
            &mut failed_registrations,
            &mut logger,
        );
        let second_count = std::fs::read_to_string(&log_path)
            .unwrap()
            .matches("ev=trigger_register")
            .count();
        assert_eq!(
            second_count,
            first_count + 1,
            "a changed vmid must log fresh even though it still fails"
        );

        let _ = std::fs::remove_file(&log_path);
        let _ = std::fs::remove_dir_all(&ct_root);
    }

    #[test]
    fn dump_state_logs_a_summary_line_and_one_line_per_container() {
        let dir = test_dir("dump");
        let log_path = dir.join("dump.log");
        let mut logger = log::Logger::new(
            &LogTarget::File(log_path.clone()),
            LogLevel::Info,
            LogTimestamp::None,
        )
        .unwrap();
        let cfg = config::parse("").unwrap();

        let mut states: HashMap<VmId, ContainerState> = HashMap::new();
        states.insert(
            101,
            ContainerState {
                path: dir.clone(),
                dir: cg::ContainerDir::open(&dir).unwrap(),
                trigger_params: TriggerParams::from_cfg(&cfg.defaults),
                ino: 42,
                hard: fixture_level(),
                soft: None,
                prev_refault: None,
                logged_unlimited: false,
                action: act::ActionState::default(),
                id_map: None,
                prev_oom_kill: None,
                hook_queue: Vec::new(),
            },
        );

        dump_state(&cfg, &states, &mut logger);
        drop(logger);

        let contents = std::fs::read_to_string(&log_path).unwrap();
        assert!(contents.contains("ev=dump containers=1 dry_run=false"));
        assert!(contents.contains("ev=dump_ct ct=101 ino=42 soft_armed=false"));
        assert!(contents.contains("soft_ring=-"));
        assert!(contents.contains("logged_unlimited=false"));
        assert!(contents.contains("hard_source=trigger soft_source=-"));

        let _ = std::fs::remove_file(&log_path);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn dump_state_with_no_tracked_containers_logs_only_the_summary() {
        let dir = test_dir("dump-empty");
        let log_path = dir.join("dump.log");
        let mut logger = log::Logger::new(
            &LogTarget::File(log_path.clone()),
            LogLevel::Info,
            LogTimestamp::None,
        )
        .unwrap();
        let cfg = config::parse("").unwrap();
        let states: HashMap<VmId, ContainerState> = HashMap::new();

        dump_state(&cfg, &states, &mut logger);
        drop(logger);

        let contents = std::fs::read_to_string(&log_path).unwrap();
        assert_eq!(contents, "lvl=info ev=dump containers=0 dry_run=false\n");

        let _ = std::fs::remove_file(&log_path);
        let _ = std::fs::remove_dir(&dir);
    }

    // ---- drop_on_fd_error: the real-host EPOLLERR busy-loop fix ----

    #[test]
    fn drop_on_fd_error_ignores_normal_flags() {
        let dir = test_dir("fd-error-normal");
        let mut states = HashMap::new();
        states.insert(101, fixture_ct_state(&dir, 1));
        let mut logger =
            log::Logger::new(&LogTarget::Stderr, LogLevel::Info, LogTimestamp::None).unwrap();

        let handled = drop_on_fd_error(EventFlags::PRI, 101, &mut states, &mut logger);

        assert!(!handled);
        assert!(states.contains_key(&101));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn drop_on_fd_error_removes_state_on_err_flag() {
        let dir = test_dir("fd-error-err");
        let mut states = HashMap::new();
        states.insert(101, fixture_ct_state(&dir, 1));
        let log_path = dir.join("log");
        let mut logger = log::Logger::new(
            &LogTarget::File(log_path.clone()),
            LogLevel::Info,
            LogTimestamp::None,
        )
        .unwrap();

        let handled = drop_on_fd_error(EventFlags::ERR, 101, &mut states, &mut logger);
        drop(logger);

        assert!(handled);
        assert!(
            !states.contains_key(&101),
            "the busy-loop only stops once the container's trigger fds are actually dropped"
        );
        let contents = std::fs::read_to_string(&log_path).unwrap();
        assert!(contents.contains("ev=container_removed ct=101 reason=fd_error"));

        std::fs::remove_file(&log_path).ok();
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn drop_on_fd_error_removes_state_on_hup_flag() {
        let dir = test_dir("fd-error-hup");
        let mut states = HashMap::new();
        states.insert(101, fixture_ct_state(&dir, 1));
        let mut logger =
            log::Logger::new(&LogTarget::Stderr, LogLevel::Info, LogTimestamp::None).unwrap();

        let handled = drop_on_fd_error(EventFlags::HUP, 101, &mut states, &mut logger);

        assert!(handled);
        assert!(!states.contains_key(&101));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn drop_on_fd_error_handles_an_already_untracked_vmid_without_logging() {
        // Can legitimately happen if two of the same container's fds both
        // error in the same epoll_wait batch: the first one already
        // removed the state, so the second's lookup just finds nothing to
        // drop. Must still report `true` (skip dispatch) without logging
        // a second, misleading `container_removed` line.
        let dir = test_dir("fd-error-already-gone");
        let mut states: HashMap<VmId, ContainerState> = HashMap::new();
        let log_path = dir.join("log");
        let mut logger = log::Logger::new(
            &LogTarget::File(log_path.clone()),
            LogLevel::Info,
            LogTimestamp::None,
        )
        .unwrap();

        let handled = drop_on_fd_error(EventFlags::ERR, 999, &mut states, &mut logger);
        drop(logger);

        assert!(handled);
        let contents = std::fs::read_to_string(&log_path).unwrap();
        assert!(contents.is_empty());

        std::fs::remove_file(&log_path).ok();
        std::fs::remove_dir_all(&dir).ok();
    }
}
