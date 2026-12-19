//! Everything after the gates passed: victim
//! selection, signalling through the pidfd, exit confirmation, the
//! grace/kill-timeout/stuck state machine, escalation, kernel-OOM-kill
//! logging, and queuing/flushing `action.hook` events. The pure
//! bookkeeping (cooldown, rate limit, pending kill) lives in `act`; this
//! file drives it against a live `ContainerState`. Depends on `registry`
//! and `token` inside `daemon`, never on `pressure` or the loop.

use super::registry::{ContainerState, TriggerLevel};
use super::token::{TokenKind, encode_token};
use crate::config::{Config, ContainerConfig, LogLevel, VmId};
use crate::log::Logger;
use crate::{act, hook, victim};
use rustix::event::epoll::{self, EventData, EventFlags};
use rustix::fd::OwnedFd;
use std::path::Path;
use std::time::Instant;

/// On a failed gate check (`ev=gates ... result=fail`) with `victim.debug`
/// enabled, runs victim selection read-only and logs the one process that
/// would have been picked, in the same `VictimTrace::Candidate` format as
/// `try_select_and_kill`'s per-PID trace. Nothing is signalled, and no
/// kill is ever attempted off the back of a failed gate. Lets an admin tuning gate
/// thresholds see whether the daemon is "about to" pick the right target
/// without actually having to trip the gate first.
pub(super) fn log_would_be_victim(
    cfg: &Config,
    vmid: VmId,
    limit: u64,
    state: &mut ContainerState,
    logger: &mut Logger,
) {
    if state.id_map.is_none() {
        state.id_map = resolve_id_map(&state.path, vmid, logger);
    }
    let Some(id_map) = state.id_map else {
        return; // no live process to inspect yet; the next episode retries
    };
    let ct_cfg = cfg.effective_for(vmid);
    let candidate = victim::select_victim(
        Path::new("/proc"),
        &state.path,
        vmid,
        limit,
        ct_cfg,
        &cfg.rules,
        &id_map,
        &state.action.excluded_stuck,
        |_| {},
    );
    if let Ok(Some(c)) = candidate {
        logger.log(
            LogLevel::Debug,
            format_args!(
                "ev=victim_debug ct={vmid} {}",
                victim::VictimTrace::Candidate {
                    pid: c.pid,
                    comm: &c.comm,
                    score: c.score,
                    rss_bytes: c.rss_bytes,
                }
            ),
        );
    }
}

/// Picks any live pid from the container and reads its `uid_map` to
/// determine the privileged/unprivileged id mapping. `None` if the
/// container currently has no live, readable process; the caller just
/// skips acting this time; the next sustained-pressure episode retries.
fn resolve_id_map(ct_path: &Path, vmid: VmId, logger: &mut Logger) -> Option<victim::IdMap> {
    let locations = match victim::enumerate_pids(ct_path) {
        Ok(l) => l,
        Err(e) => {
            logger.log(
                LogLevel::Warn,
                format_args!("ev=victim ct={vmid} result=error reason=\"{e}\""),
            );
            return None;
        }
    };
    locations
        .iter()
        .find_map(|loc| victim::read_uid_map(Path::new("/proc"), loc.pid).ok())
}

/// Entry point once gates have passed: skips if a
/// kill is already pending or the container is still in cooldown, lazily
/// resolves+caches the id mapping, then hands off to victim
/// selection.
pub(super) fn initiate_action(
    cfg: &Config,
    vmid: VmId,
    level: TriggerLevel,
    limit: u64,
    state: &mut ContainerState,
    epoll: &OwnedFd,
    logger: &mut Logger,
) {
    if state.action.pending.is_some() {
        logger.log(
            LogLevel::Debug,
            format_args!("ev=action ct={vmid} result=skip reason=pending"),
        );
        return;
    }
    let now = Instant::now();
    if state.action.in_cooldown(now) {
        logger.log(
            LogLevel::Debug,
            format_args!("ev=action ct={vmid} result=skip reason=cooldown"),
        );
        return;
    }

    if state.id_map.is_none() {
        state.id_map = resolve_id_map(&state.path, vmid, logger);
    }
    let Some(id_map) = state.id_map else {
        logger.log(
            LogLevel::Warn,
            format_args!(
                "ev=victim ct={vmid} result=error reason=\"no live process to determine uid mapping\""
            ),
        );
        return;
    };

    let ct_cfg = cfg.effective_for(vmid);
    try_select_and_kill(
        cfg, vmid, limit, ct_cfg, level, &id_map, state, epoll, logger,
    );
}

/// Writes `1` to `<ct>/cgroup.kill` if `action.escalate = cgroup_kill` is
/// configured for this container; a no-op otherwise.
/// `reason` (`rate_limited`/`no_victim`) is only passed on to the hook.
fn maybe_escalate(
    cfg: &ContainerConfig,
    ct_path: &Path,
    hook_queue: &mut Vec<hook::HookEvent>,
    vmid: VmId,
    reason: &'static str,
    dry_run: bool,
    logger: &mut Logger,
) {
    if !act::escalation_enabled(cfg) {
        return;
    }
    let result = if dry_run {
        logger.log(
            LogLevel::Warn,
            format_args!("ev=escalate ct={vmid} action=cgroup_kill dry=true"),
        );
        Ok(())
    } else {
        act::escalate_cgroup_kill(ct_path)
    };
    match &result {
        Ok(()) if dry_run => {}
        Ok(()) => logger.log(
            LogLevel::Warn,
            format_args!("ev=escalate ct={vmid} action=cgroup_kill dry=false"),
        ),
        Err(e) => logger.log(
            LogLevel::Error,
            format_args!("ev=escalate ct={vmid} action=cgroup_kill result=error error=\"{e}\""),
        ),
    }
    queue_hook(cfg, hook_queue, vmid, hook::HookEventKind::Escalate, || {
        let mut vars = vec![
            ("OOMMASTER_ACTION", "cgroup_kill".to_string()),
            ("OOMMASTER_REASON", reason.to_string()),
            (
                "OOMMASTER_RESULT",
                if result.is_ok() { "ok" } else { "error" }.to_string(),
            ),
        ];
        if let Err(e) = &result {
            vars.push(("OOMMASTER_ERROR", e.to_string()));
        }
        vars
    });
}

/// Queues an `action.hook` invocation for `vmid` if this container has a
/// hook configured; `vars` is only evaluated (allocated) in that case.
/// Without the `hook` feature this never queues: the `cfg!` makes every
/// caller's `vars` closure dead code, which LTO then drops from the
/// smaller build.
fn queue_hook(
    ct_cfg: &ContainerConfig,
    queue: &mut Vec<hook::HookEvent>,
    vmid: VmId,
    kind: hook::HookEventKind,
    vars: impl FnOnce() -> Vec<(&'static str, String)>,
) {
    if cfg!(feature = "hook") && ct_cfg.action_hook.is_some() {
        queue.push(hook::HookEvent {
            vmid,
            kind,
            vars: vars(),
        });
    }
}

/// Hands `state`'s queued hook events to `runner` (spawned, never waited
/// for). Uses the container's *current* `action.hook`, so a `SIGHUP` that
/// removed the hook in between also drops anything still queued.
#[cfg(feature = "hook")]
pub(super) fn flush_hooks(
    cfg: &Config,
    vmid: VmId,
    state: &mut ContainerState,
    runner: &mut hook::HookRunner,
    logger: &mut Logger,
) {
    if state.hook_queue.is_empty() {
        return;
    }
    let argv = cfg.effective_for(vmid).action_hook.as_deref();
    for ev in state.hook_queue.drain(..) {
        if let Some(argv) = argv {
            runner.spawn(
                argv,
                &ev,
                cfg.global.dry_run,
                cfg.global.hook_max_running,
                logger,
            );
        }
    }
}

/// Runs victim selection and, if it finds a candidate and
/// the rate limit allows it, signals it and registers its pidfd for exit
/// notification. Shared by the initial kill for a
/// sustained-pressure episode and by `tick_pending_kill`'s "victim got
/// stuck, try the next one" retry.
#[allow(clippy::too_many_arguments)]
fn try_select_and_kill(
    cfg: &Config,
    vmid: VmId,
    limit: u64,
    ct_cfg: &ContainerConfig,
    level: TriggerLevel,
    id_map: &victim::IdMap,
    state: &mut ContainerState,
    epoll: &OwnedFd,
    logger: &mut Logger,
) {
    let now = Instant::now();
    if state.action.rate_limited(now, ct_cfg) {
        logger.log(
            LogLevel::Warn,
            format_args!("ev=action ct={vmid} result=rate_limited"),
        );
        maybe_escalate(
            ct_cfg,
            &state.path,
            &mut state.hook_queue,
            vmid,
            "rate_limited",
            cfg.global.dry_run,
            logger,
        );
        return;
    }

    let candidate = match victim::select_victim(
        Path::new("/proc"),
        &state.path,
        vmid,
        limit,
        ct_cfg,
        &cfg.rules,
        id_map,
        &state.action.excluded_stuck,
        |t| {
            if ct_cfg.victim_debug {
                logger.log(
                    LogLevel::Debug,
                    format_args!("ev=victim_debug ct={vmid} {t}"),
                );
            }
        },
    ) {
        Ok(c) => c,
        Err(e) => {
            logger.log(
                LogLevel::Warn,
                format_args!("ev=victim ct={vmid} result=error reason=\"{e}\""),
            );
            return;
        }
    };

    let Some(candidate) = candidate else {
        logger.log(
            LogLevel::Warn,
            format_args!("ev=victim ct={vmid} result=none"),
        );
        maybe_escalate(
            ct_cfg,
            &state.path,
            &mut state.hook_queue,
            vmid,
            "no_victim",
            cfg.global.dry_run,
            logger,
        );
        return;
    };

    let plan = match level {
        TriggerLevel::Hard => act::kill_plan_for_hard(ct_cfg),
        TriggerLevel::Soft => act::kill_plan_for_soft(ct_cfg),
    };
    let mem_before = state.dir.read_memory_current().unwrap_or(0);
    let kill_vars = || {
        vec![
            ("OOMMASTER_PID", candidate.pid.to_string()),
            ("OOMMASTER_NSPID", candidate.ns_pid.to_string()),
            ("OOMMASTER_COMM", candidate.comm.clone()),
            ("OOMMASTER_CMDLINE", candidate.cmdline.clone()),
            ("OOMMASTER_UID", candidate.host_uid.to_string()),
            (
                "OOMMASTER_CT_UID",
                victim::container_uid(candidate.host_uid, id_map).to_string(),
            ),
            ("OOMMASTER_RSS", candidate.rss_bytes.to_string()),
            ("OOMMASTER_SWAP", candidate.swap_bytes.to_string()),
            ("OOMMASTER_SCORE", candidate.score.to_string()),
            ("OOMMASTER_SIGNAL", plan.signal.as_str().to_string()),
            ("OOMMASTER_LEVEL", level.as_str().to_string()),
            ("OOMMASTER_MEM_CURRENT", mem_before.to_string()),
            ("OOMMASTER_LIMIT", limit.to_string()),
        ]
    };

    if cfg.global.dry_run {
        logger.log(
            LogLevel::Warn,
            format_args!(
                "ev=kill ct={vmid} pid={} comm={} rss={} score={} signal={:?} dry=true",
                candidate.pid, candidate.comm, candidate.rss_bytes, candidate.score, plan.signal,
            ),
        );
        // Dry-run never signals and never registers a pending kill, but
        // still starts the cooldown/rate-limit bookkeeping as if the kill
        // had been confirmed, so `dry=true` lines show the same cadence a
        // real run would produce instead of one line per sustained event.
        state.action.record_kill_confirmed(now, ct_cfg);
        queue_hook(
            ct_cfg,
            &mut state.hook_queue,
            vmid,
            hook::HookEventKind::Kill,
            kill_vars,
        );
        return;
    }

    if let Err(e) = act::send_signal(&candidate.pidfd, plan.signal) {
        logger.log(
            LogLevel::Error,
            format_args!(
                "ev=kill ct={vmid} pid={} result=error error=\"{e}\"",
                candidate.pid
            ),
        );
        return;
    }
    logger.log(
        LogLevel::Warn,
        format_args!(
            "ev=kill ct={vmid} pid={} comm={} rss={} score={} signal={:?} dry=false",
            candidate.pid, candidate.comm, candidate.rss_bytes, candidate.score, plan.signal,
        ),
    );
    queue_hook(
        ct_cfg,
        &mut state.hook_queue,
        vmid,
        hook::HookEventKind::Kill,
        kill_vars,
    );

    if let Err(e) = epoll::add(
        epoll,
        &candidate.pidfd,
        EventData::new_u64(encode_token(vmid, TokenKind::PendingKill)),
        EventFlags::IN,
    ) {
        logger.log(
            LogLevel::Error,
            format_args!(
                "ev=kill ct={vmid} pid={} error=\"epoll_ctl: {e}\"",
                candidate.pid
            ),
        );
        // Can't observe the exit via epoll; still count the kill as
        // confirmed for cooldown/rate-limit purposes rather than leaving
        // it "pending" forever with no way to ever clear it.
        state.action.record_kill_confirmed(now, ct_cfg);
        return;
    }

    state.action.pending = Some(act::PendingKill {
        pidfd: candidate.pidfd,
        pid: candidate.pid,
        comm: candidate.comm,
        mem_before,
        started_at: now,
        stage: plan.stage_after_send,
        deadline: now + plan.deadline_after_send,
    });
}

/// `EPOLLIN` on a pending kill's pidfd (a pidfd becomes readable when the
/// process it refers to terminates): confirms the kill, logs the
/// memory delta, and starts the cooldown.
pub(super) fn handle_victim_exit(
    vmid: VmId,
    ct_cfg: &ContainerConfig,
    state: &mut ContainerState,
    epoll: &OwnedFd,
    logger: &mut Logger,
) {
    let Some(pending) = state.action.pending.take() else {
        return;
    };
    let _ = epoll::delete(epoll, &pending.pidfd);
    let mem_after = state.dir.read_memory_current().unwrap_or(0);
    let after_ms = Instant::now()
        .saturating_duration_since(pending.started_at)
        .as_millis();
    logger.log(
        LogLevel::Info,
        format_args!(
            "ev=victim_exit ct={vmid} pid={} after_ms={after_ms} mem_before={} mem_after={}",
            pending.pid, pending.mem_before, mem_after,
        ),
    );
    queue_hook(
        ct_cfg,
        &mut state.hook_queue,
        vmid,
        hook::HookEventKind::VictimExit,
        || {
            vec![
                ("OOMMASTER_PID", pending.pid.to_string()),
                ("OOMMASTER_COMM", pending.comm.clone()),
                ("OOMMASTER_AFTER_MS", after_ms.to_string()),
                ("OOMMASTER_MEM_BEFORE", pending.mem_before.to_string()),
                ("OOMMASTER_MEM_AFTER", mem_after.to_string()),
            ]
        },
    );
    state.action.record_kill_confirmed(Instant::now(), ct_cfg);
}

/// Checked once per container per housekeeping tick: has
/// a pending kill's current deadline (grace or kill-timeout) elapsed? A
/// `Grace` elapse escalates to the hard signal on the same process; a
/// `KillTimeout` elapse marks the process "stuck" and starts the
/// container's cooldown (see `give_up_on_pending`).
pub(super) fn tick_pending_kill(
    cfg: &Config,
    vmid: VmId,
    state: &mut ContainerState,
    epoll: &OwnedFd,
    logger: &mut Logger,
    now: Instant,
) {
    let ct_cfg = cfg.effective_for(vmid);
    let elapsed = state
        .action
        .pending
        .as_ref()
        .is_some_and(|p| now >= p.deadline);
    if !elapsed {
        return;
    }
    let stage = state.action.pending.as_ref().unwrap().stage;
    match stage {
        act::PendingStage::Grace => {
            let pending = state.action.pending.as_mut().unwrap();
            logger.log(
                LogLevel::Warn,
                format_args!(
                    "ev=kill_escalate ct={vmid} pid={} comm={} signal={:?}",
                    pending.pid, pending.comm, ct_cfg.hard_signal,
                ),
            );
            match act::send_signal(&pending.pidfd, ct_cfg.hard_signal) {
                Ok(()) => {
                    pending.stage = act::PendingStage::KillTimeout;
                    pending.deadline = now + ct_cfg.action_kill_timeout;
                }
                Err(e) => {
                    // The send itself failed outright (e.g. the process is
                    // already gone and we just haven't seen its pidfd fire
                    // EPOLLIN yet): waiting out a full kill_timeout here
                    // would gain nothing, since there is nothing left to
                    // wait for. Go straight to "stuck" (and its cooldown)
                    // instead.
                    logger.log(
                        LogLevel::Error,
                        format_args!(
                            "ev=kill_escalate ct={vmid} pid={} result=error error=\"{e}\"",
                            pending.pid
                        ),
                    );
                    give_up_on_pending(ct_cfg, vmid, state, epoll, logger);
                }
            }
        }
        act::PendingStage::KillTimeout => give_up_on_pending(ct_cfg, vmid, state, epoll, logger),
    }
}

/// Marks the current pending kill "stuck" and excludes its pid from
/// re-selection until a later kill is confirmed. Does
/// *not* pick the next candidate right away: the container gets the same
/// `action.cooldown` as after a confirmed kill, because a signalled
/// process stuck in D-state usually still exits and frees its memory a
/// little later. The next victim, if still needed, is chosen by the next
/// sustained-pressure event after the cooldown, with gates re-checked.
fn give_up_on_pending(
    ct_cfg: &ContainerConfig,
    vmid: VmId,
    state: &mut ContainerState,
    epoll: &OwnedFd,
    logger: &mut Logger,
) {
    let pending = state.action.pending.take().unwrap();
    logger.log(
        LogLevel::Warn,
        format_args!(
            "ev=kill_stuck ct={vmid} pid={} comm={} cooldown_ms={}",
            pending.pid,
            pending.comm,
            ct_cfg.action_cooldown.as_millis()
        ),
    );
    let _ = epoll::delete(epoll, &pending.pidfd);
    queue_hook(
        ct_cfg,
        &mut state.hook_queue,
        vmid,
        hook::HookEventKind::KillStuck,
        || {
            vec![
                ("OOMMASTER_PID", pending.pid.to_string()),
                ("OOMMASTER_COMM", pending.comm.clone()),
                (
                    "OOMMASTER_COOLDOWN_MS",
                    ct_cfg.action_cooldown.as_millis().to_string(),
                ),
            ]
        },
    );
    state.action.excluded_stuck.insert(pending.pid);
    state.action.record_kill_unconfirmed(Instant::now(), ct_cfg);
}

/// Logs a kernel OOM kill the daemon didn't itself cause. Kernel OOM kills
/// are only logged; the daemon does not interfere with them.
pub(super) fn check_oom_kill_delta(
    ct_cfg: &ContainerConfig,
    vmid: VmId,
    state: &mut ContainerState,
    logger: &mut Logger,
) {
    let Ok(events) = state.dir.read_memory_events() else {
        return;
    };
    if let Some(prev) = state.prev_oom_kill {
        let delta = events.oom_kill.saturating_sub(prev);
        if delta > 0 {
            logger.log(
                LogLevel::Warn,
                format_args!("ev=kernel_oom ct={vmid} oom_kill_delta={delta}"),
            );
            queue_hook(
                ct_cfg,
                &mut state.hook_queue,
                vmid,
                hook::HookEventKind::KernelOom,
                || vec![("OOMMASTER_OOM_KILL_DELTA", delta.to_string())],
            );
        }
    }
    state.prev_oom_kill = Some(events.oom_kill);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{LogTarget, LogTimestamp};

    use super::super::testutil::*;
    use super::super::token::decode_token;
    use crate::{config, log};
    use std::time::Duration;

    // ---- initiate_action / try_select_and_kill / handle_victim_exit ----
    //
    // A throwaway `sleep` child stands in for a container process: its
    // cgroup.procs fixture just lists the child's real pid, so
    // victim::select_victim's pidfd_open/`/proc` reads hit the real,
    // live child rather than a fake PSI-triggering cgroup (which, per the
    // `daemon::testutil::copy_fixture_tree` note, needs the real target
    // host to exercise at all).

    #[test]
    fn initiate_action_dry_run_never_signals_the_candidate() {
        let dir = test_dir("initiate-dry-run");
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let mut state = fixture_ct_state(&dir, child.id());
        let mut cfg = low_min_rss_cfg();
        cfg.global.dry_run = true;
        let log_path = dir.join("log");
        let mut logger = log::Logger::new(
            &LogTarget::File(log_path.clone()),
            LogLevel::Info,
            LogTimestamp::None,
        )
        .unwrap();
        let epoll = epoll::create(epoll::CreateFlags::CLOEXEC).unwrap();

        initiate_action(
            &cfg,
            101,
            TriggerLevel::Hard,
            u64::MAX,
            &mut state,
            &epoll,
            &mut logger,
        );
        drop(logger);

        let contents = std::fs::read_to_string(&log_path).unwrap();
        assert!(contents.contains("ev=kill ct=101"));
        assert!(contents.contains("dry=true"));
        assert!(state.action.pending.is_none()); // dry-run never registers a pending kill
        assert!(
            state.action.in_cooldown(Instant::now()),
            "dry-run must start the cooldown like a real kill"
        );

        assert_eq!(
            child.try_wait().unwrap(),
            None,
            "dry-run must not actually signal the child"
        );
        child.kill().ok();
        child.wait().ok();
        std::fs::remove_file(&log_path).ok();
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn initiate_action_dry_run_second_attempt_is_suppressed_by_cooldown() {
        let dir = test_dir("initiate-dry-run-cooldown");
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let mut state = fixture_ct_state(&dir, child.id());
        let mut cfg = low_min_rss_cfg();
        cfg.global.dry_run = true;
        let log_path = dir.join("log");
        let mut logger = log::Logger::new(
            &LogTarget::File(log_path.clone()),
            LogLevel::Debug,
            LogTimestamp::None,
        )
        .unwrap();
        let epoll = epoll::create(epoll::CreateFlags::CLOEXEC).unwrap();

        for _ in 0..2 {
            initiate_action(
                &cfg,
                101,
                TriggerLevel::Hard,
                u64::MAX,
                &mut state,
                &epoll,
                &mut logger,
            );
        }
        drop(logger);

        let contents = std::fs::read_to_string(&log_path).unwrap();
        assert_eq!(
            contents.matches("ev=kill ct=101").count(),
            1,
            "only the first attempt may produce a kill line: {contents}"
        );
        assert!(contents.contains("reason=cooldown"));

        child.kill().ok();
        child.wait().ok();
        std::fs::remove_file(&log_path).ok();
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn initiate_action_acts_again_once_cooldown_has_expired() {
        let dir = test_dir("initiate-cooldown-expired");
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let mut state = fixture_ct_state(&dir, child.id());
        let mut cfg = low_min_rss_cfg();
        cfg.global.dry_run = true;
        cfg.defaults.action_cooldown = Duration::from_millis(1);
        let ct_cfg = cfg.effective_for(101).clone();
        state
            .action
            .record_kill_confirmed(Instant::now() - Duration::from_secs(1), &ct_cfg);
        let log_path = dir.join("log");
        let mut logger = log::Logger::new(
            &LogTarget::File(log_path.clone()),
            LogLevel::Debug,
            LogTimestamp::None,
        )
        .unwrap();
        let epoll = epoll::create(epoll::CreateFlags::CLOEXEC).unwrap();

        initiate_action(
            &cfg,
            101,
            TriggerLevel::Hard,
            u64::MAX,
            &mut state,
            &epoll,
            &mut logger,
        );
        drop(logger);

        let contents = std::fs::read_to_string(&log_path).unwrap();
        assert!(!contents.contains("reason=cooldown"), "{contents}");
        assert!(contents.contains("ev=kill ct=101"));

        child.kill().ok();
        child.wait().ok();
        std::fs::remove_file(&log_path).ok();
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn log_would_be_victim_logs_the_top_candidate_at_debug_level() {
        let dir = test_dir("would-be-victim-found");
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let mut state = fixture_ct_state(&dir, child.id());
        let cfg = low_min_rss_cfg();
        let log_path = dir.join("log");
        let mut logger = log::Logger::new(
            &LogTarget::File(log_path.clone()),
            LogLevel::Debug,
            LogTimestamp::None,
        )
        .unwrap();

        log_would_be_victim(&cfg, 101, u64::MAX, &mut state, &mut logger);
        drop(logger);

        let contents = std::fs::read_to_string(&log_path).unwrap();
        assert!(contents.contains("ev=victim_debug ct=101"));
        assert!(contents.contains(&format!("pid={}", child.id())));
        assert!(contents.contains("result=candidate"));

        child.kill().ok();
        child.wait().ok();
        std::fs::remove_file(&log_path).ok();
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn log_would_be_victim_logs_nothing_without_a_live_process() {
        let dir = test_dir("would-be-victim-none");
        let mut state = fixture_ct_state(&dir, std::process::id());
        std::fs::write(dir.join("cgroup.procs"), "").unwrap(); // empty: no candidate, no id_map source
        state.id_map = None;
        let cfg = low_min_rss_cfg();
        let log_path = dir.join("log");
        let mut logger = log::Logger::new(
            &LogTarget::File(log_path.clone()),
            LogLevel::Debug,
            LogTimestamp::None,
        )
        .unwrap();

        log_would_be_victim(&cfg, 101, u64::MAX, &mut state, &mut logger);
        drop(logger);

        let contents = std::fs::read_to_string(&log_path).unwrap_or_default();
        assert!(!contents.contains("ev=victim_debug"));

        std::fs::remove_file(&log_path).ok();
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn initiate_action_real_kill_round_trips_through_epoll_to_handle_victim_exit() {
        use std::os::unix::process::ExitStatusExt;

        let dir = test_dir("initiate-real-kill");
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let mut state = fixture_ct_state(&dir, child.id());
        let cfg = low_min_rss_cfg(); // dry_run = false by default
        let log_path = dir.join("log");
        let mut logger = log::Logger::new(
            &LogTarget::File(log_path.clone()),
            LogLevel::Info,
            LogTimestamp::None,
        )
        .unwrap();
        let epoll = epoll::create(epoll::CreateFlags::CLOEXEC).unwrap();

        initiate_action(
            &cfg,
            101,
            TriggerLevel::Hard,
            u64::MAX,
            &mut state,
            &epoll,
            &mut logger,
        );
        assert!(
            state.action.pending.is_some(),
            "a real kill must register a pending entry"
        );
        assert!(!state.action.in_cooldown(Instant::now()));

        // Wait for the pidfd epoll registered above to report the child's
        // exit, exactly as `run_daemon`'s event loop would.
        let mut event_list: Vec<epoll::Event> = Vec::with_capacity(4);
        epoll::wait(
            &epoll,
            rustix::buffer::spare_capacity(&mut event_list),
            None,
        )
        .unwrap();
        assert_eq!(event_list.len(), 1);
        let (vmid, kind) = decode_token(event_list[0].data.u64());
        assert_eq!(vmid, 101);
        assert_eq!(kind, TokenKind::PendingKill);

        let ct_cfg = cfg.effective_for(101);
        handle_victim_exit(101, ct_cfg, &mut state, &epoll, &mut logger);
        drop(logger);

        assert!(state.action.pending.is_none());
        assert!(state.action.in_cooldown(Instant::now()));

        let status = child.wait().unwrap();
        assert_eq!(status.signal(), Some(libc::SIGKILL));

        let contents = std::fs::read_to_string(&log_path).unwrap();
        assert!(contents.contains("ev=kill ct=101"));
        assert!(contents.contains("dry=false"));
        assert!(contents.contains("ev=victim_exit ct=101"));

        std::fs::remove_file(&log_path).ok();
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn initiate_action_skips_while_in_cooldown() {
        let dir = test_dir("initiate-cooldown");
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let mut state = fixture_ct_state(&dir, child.id());
        let cfg = low_min_rss_cfg();
        state
            .action
            .record_kill_confirmed(Instant::now(), cfg.effective_for(101));
        let log_path = dir.join("log");
        let mut logger = log::Logger::new(
            &LogTarget::File(log_path.clone()),
            LogLevel::Debug,
            LogTimestamp::None,
        )
        .unwrap();
        let epoll = epoll::create(epoll::CreateFlags::CLOEXEC).unwrap();

        initiate_action(
            &cfg,
            101,
            TriggerLevel::Hard,
            u64::MAX,
            &mut state,
            &epoll,
            &mut logger,
        );
        drop(logger);

        let contents = std::fs::read_to_string(&log_path).unwrap();
        assert!(contents.contains("reason=cooldown"));
        assert_eq!(
            child.try_wait().unwrap(),
            None,
            "cooldown must prevent a new kill"
        );

        child.kill().ok();
        child.wait().ok();
        std::fs::remove_file(&log_path).ok();
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn initiate_action_protect_rule_prevents_any_kill() {
        let dir = test_dir("initiate-protect");
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let mut state = fixture_ct_state(&dir, child.id());
        let mut cfg = low_min_rss_cfg();
        cfg.rules.push(config::Rule {
            name: "protect-all".to_string(),
            ct: None,
            comm: None,
            cmdline: None,
            uid: None,
            cgroup: None,
            action: config::RuleAction::Effect(config::Effect::Protect),
        });
        let log_path = dir.join("log");
        let mut logger = log::Logger::new(
            &LogTarget::File(log_path.clone()),
            LogLevel::Warn,
            LogTimestamp::None,
        )
        .unwrap();
        let epoll = epoll::create(epoll::CreateFlags::CLOEXEC).unwrap();

        initiate_action(
            &cfg,
            101,
            TriggerLevel::Hard,
            u64::MAX,
            &mut state,
            &epoll,
            &mut logger,
        );
        drop(logger);

        let contents = std::fs::read_to_string(&log_path).unwrap();
        assert!(contents.contains("ev=victim ct=101 result=none"));
        assert_eq!(
            child.try_wait().unwrap(),
            None,
            "a protected process must never be signalled"
        );

        child.kill().ok();
        child.wait().ok();
        std::fs::remove_file(&log_path).ok();
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A `Grace`-stage escalation whose signal send itself fails (not just
    /// "unconfirmed yet") must give up right away (stuck + cooldown), not
    /// sit out a whole extra `action.kill_timeout` first, since there is
    /// nothing left to wait for. `pidfd_send_signal` only fails with
    /// `ESRCH` once its target has been fully reaped (signalling an
    /// unreaped zombie still succeeds as a no-op, confirmed empirically):
    /// reaping our own throwaway child before signalling it through the
    /// still-open pidfd gives a deterministic way to force that failure
    /// without racing real process cleanup.
    #[test]
    fn tick_pending_kill_grace_send_failure_gives_up_without_waiting_out_kill_timeout() {
        let dir = test_dir("tick-grace-failure");
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let pidfd = rustix::process::pidfd_open(
            rustix::process::Pid::from_raw(child.id() as i32).unwrap(),
            rustix::process::PidfdFlags::empty(),
        )
        .unwrap();
        child.wait().unwrap(); // fully reap it: the pidfd now refers to nothing signallable

        let mut state = fixture_ct_state(&dir, child.id());
        state.action.pending = Some(act::PendingKill {
            pidfd,
            pid: child.id(),
            comm: "true".to_string(),
            mem_before: 0,
            started_at: Instant::now(),
            stage: act::PendingStage::Grace,
            deadline: Instant::now() - Duration::from_secs(1), // already elapsed
        });
        let cfg = low_min_rss_cfg();
        let log_path = dir.join("log");
        let mut logger = log::Logger::new(
            &LogTarget::File(log_path.clone()),
            LogLevel::Debug,
            LogTimestamp::None,
        )
        .unwrap();
        let epoll = epoll::create(epoll::CreateFlags::CLOEXEC).unwrap();

        tick_pending_kill(&cfg, 101, &mut state, &epoll, &mut logger, Instant::now());
        drop(logger);

        // Gave up in this same tick: no new deadline was armed, and no
        // replacement candidate existed (the only process is the dead
        // one), so pending must already be clear rather than still
        // waiting out a fresh `kill_timeout`.
        assert!(state.action.pending.is_none());
        assert!(state.action.excluded_stuck.contains(&child.id()));
        assert!(state.action.in_cooldown(Instant::now()));

        let contents = std::fs::read_to_string(&log_path).unwrap();
        assert!(contents.contains("ev=kill_escalate ct=101"));
        assert!(contents.contains("result=error"));
        assert!(contents.contains("ev=kill_stuck ct=101"));

        child.wait().ok();
        std::fs::remove_file(&log_path).ok();
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A victim that doesn't exit within `action.kill_timeout` must start
    /// the cooldown instead of immediately signalling the next candidate;
    /// once the cooldown is over, the next attempt skips the stuck pid.
    #[test]
    fn stuck_victim_starts_cooldown_instead_of_killing_the_next_candidate() {
        let dir = test_dir("tick-stuck-cooldown");
        let mut stuck = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let mut next = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let mut state = fixture_ct_state(&dir, stuck.id());
        std::fs::write(
            dir.join("cgroup.procs"),
            format!("{}\n{}\n", stuck.id(), next.id()),
        )
        .unwrap();
        let pidfd = rustix::process::pidfd_open(
            rustix::process::Pid::from_raw(stuck.id() as i32).unwrap(),
            rustix::process::PidfdFlags::empty(),
        )
        .unwrap();
        state.action.pending = Some(act::PendingKill {
            pidfd,
            pid: stuck.id(),
            comm: "sleep".to_string(),
            mem_before: 0,
            started_at: Instant::now(),
            stage: act::PendingStage::KillTimeout,
            deadline: Instant::now() - Duration::from_secs(1), // already elapsed
        });
        let mut cfg = low_min_rss_cfg(); // real (non-dry) run
        let log_path = dir.join("log");
        let mut logger = log::Logger::new(
            &LogTarget::File(log_path.clone()),
            LogLevel::Debug,
            LogTimestamp::None,
        )
        .unwrap();
        let epoll = epoll::create(epoll::CreateFlags::CLOEXEC).unwrap();

        tick_pending_kill(&cfg, 101, &mut state, &epoll, &mut logger, Instant::now());

        assert!(state.action.pending.is_none());
        assert!(state.action.excluded_stuck.contains(&stuck.id()));
        assert!(state.action.in_cooldown(Instant::now()));
        assert_eq!(
            next.try_wait().unwrap(),
            None,
            "the next candidate must not be signalled during the cooldown"
        );

        // A pressure event during the cooldown is skipped, too.
        initiate_action(
            &cfg,
            101,
            TriggerLevel::Hard,
            u64::MAX,
            &mut state,
            &epoll,
            &mut logger,
        );
        assert_eq!(next.try_wait().unwrap(), None);

        // After the cooldown (simulated: zero cooldown, rearmed), a dry-run
        // attempt picks the other process, never the stuck one.
        cfg.global.dry_run = true;
        cfg.defaults.action_cooldown = Duration::ZERO;
        state.action = act::ActionState::default();
        state.action.excluded_stuck.insert(stuck.id());
        initiate_action(
            &cfg,
            101,
            TriggerLevel::Hard,
            u64::MAX,
            &mut state,
            &epoll,
            &mut logger,
        );
        drop(logger);

        let contents = std::fs::read_to_string(&log_path).unwrap();
        assert!(contents.contains("ev=kill_stuck ct=101"), "{contents}");
        assert!(contents.contains("reason=cooldown"), "{contents}");
        assert_eq!(contents.matches("ev=kill ct=101").count(), 1, "{contents}");
        assert!(
            contents.contains(&format!("ev=kill ct=101 pid={} ", next.id())),
            "{contents}"
        );

        stuck.kill().ok();
        stuck.wait().ok();
        next.kill().ok();
        next.wait().ok();
        std::fs::remove_file(&log_path).ok();
        std::fs::remove_dir_all(&dir).ok();
    }

    // -----------------------------------------------------------------
    // action.hook queuing (what each event hands to the HookRunner)
    // -----------------------------------------------------------------

    #[cfg(feature = "hook")]
    fn hook_kinds(state: &ContainerState) -> Vec<hook::HookEventKind> {
        state.hook_queue.iter().map(|e| e.kind).collect()
    }

    #[test]
    #[cfg(not(feature = "hook"))]
    fn without_the_hook_feature_nothing_is_ever_queued() {
        // The config can't carry a hook in such a build, but even if one got
        // in (set directly here), queuing must stay a no-op.
        let cfg = ContainerConfig {
            action_hook: Some(vec!["/bin/true".to_string()]),
            ..ContainerConfig::default()
        };
        let mut queue = Vec::new();
        queue_hook(
            &cfg,
            &mut queue,
            101,
            hook::HookEventKind::KernelOom,
            || panic!("vars must not be built without the hook feature"),
        );
        assert!(queue.is_empty());
    }

    #[test]
    fn dry_run_kill_without_a_hook_queues_nothing() {
        let dir = test_dir("hook-none");
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let mut state = fixture_ct_state(&dir, child.id());
        let mut cfg = low_min_rss_cfg();
        cfg.global.dry_run = true;
        let mut logger = null_logger(&dir);
        let epoll = epoll::create(epoll::CreateFlags::CLOEXEC).unwrap();
        initiate_action(
            &cfg,
            101,
            TriggerLevel::Hard,
            1 << 30,
            &mut state,
            &epoll,
            &mut logger,
        );
        assert!(
            state.action.in_cooldown(Instant::now()),
            "the kill itself must have happened"
        );
        assert!(state.hook_queue.is_empty());
        child.kill().ok();
        child.wait().ok();
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    #[cfg(feature = "hook")]
    fn dry_run_kill_queues_a_kill_hook_with_the_victims_details() {
        let dir = test_dir("hook-dry-kill");
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        // `spawn` returns once exec has begun, not once it has finished: the
        // kernel sets comm first, but only fills in /proc/<pid>/cmdline
        // (arg_start) later, when it builds the new process's stack. Wait
        // for the cmdline itself, or it can read back empty.
        let cmdline_path = format!("/proc/{}/cmdline", child.id());
        for _ in 0..500 {
            if std::fs::read(&cmdline_path).is_ok_and(|c| c.starts_with(b"sleep\0")) {
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        let mut state = fixture_ct_state(&dir, child.id());
        let mut cfg = low_min_rss_cfg();
        cfg.global.dry_run = true;
        cfg.defaults.action_hook = Some(vec!["/bin/true".to_string()]);
        let mut logger = null_logger(&dir);
        let epoll = epoll::create(epoll::CreateFlags::CLOEXEC).unwrap();
        initiate_action(
            &cfg,
            101,
            TriggerLevel::Hard,
            1 << 30,
            &mut state,
            &epoll,
            &mut logger,
        );

        assert_eq!(hook_kinds(&state), vec![hook::HookEventKind::Kill]);
        let ev = &state.hook_queue[0];
        assert_eq!(ev.vmid, 101);
        let pid = child.id().to_string();
        assert_eq!(ev.var("OOMMASTER_PID"), Some(pid.as_str()));
        assert_eq!(ev.var("OOMMASTER_COMM"), Some("sleep"));
        assert_eq!(ev.var("OOMMASTER_CMDLINE"), Some("sleep 30"));
        assert_eq!(ev.var("OOMMASTER_SIGNAL"), Some("KILL"));
        assert_eq!(ev.var("OOMMASTER_LEVEL"), Some("hard"));
        assert_eq!(ev.var("OOMMASTER_LIMIT"), Some("1073741824"));
        let uid = rustix::process::getuid().as_raw().to_string();
        assert_eq!(ev.var("OOMMASTER_UID"), Some(uid.as_str()));
        assert_eq!(ev.var("OOMMASTER_CT_UID"), Some(uid.as_str())); // privileged fixture map
        for key in [
            "OOMMASTER_NSPID",
            "OOMMASTER_RSS",
            "OOMMASTER_SWAP",
            "OOMMASTER_SCORE",
            "OOMMASTER_MEM_CURRENT",
        ] {
            assert!(ev.var(key).is_some(), "{key} missing");
        }
        assert_eq!(child.try_wait().unwrap(), None, "dry-run must not signal");
        child.kill().ok();
        child.wait().ok();
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    #[cfg(feature = "hook")]
    fn real_kill_queues_kill_then_victim_exit_hooks() {
        let dir = test_dir("hook-real-kill");
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let mut state = fixture_ct_state(&dir, child.id());
        let mut cfg = low_min_rss_cfg();
        cfg.defaults.action_hook = Some(vec!["/bin/true".to_string()]);
        let mut logger = null_logger(&dir);
        let epoll = epoll::create(epoll::CreateFlags::CLOEXEC).unwrap();
        initiate_action(
            &cfg,
            101,
            TriggerLevel::Hard,
            u64::MAX,
            &mut state,
            &epoll,
            &mut logger,
        );
        assert_eq!(hook_kinds(&state), vec![hook::HookEventKind::Kill]);

        let mut event_list: Vec<epoll::Event> = Vec::with_capacity(4);
        epoll::wait(
            &epoll,
            rustix::buffer::spare_capacity(&mut event_list),
            None,
        )
        .unwrap();
        handle_victim_exit(101, cfg.effective_for(101), &mut state, &epoll, &mut logger);

        assert_eq!(
            hook_kinds(&state),
            vec![hook::HookEventKind::Kill, hook::HookEventKind::VictimExit]
        );
        let exit = &state.hook_queue[1];
        let pid = child.id().to_string();
        assert_eq!(exit.var("OOMMASTER_PID"), Some(pid.as_str()));
        for key in [
            "OOMMASTER_AFTER_MS",
            "OOMMASTER_MEM_BEFORE",
            "OOMMASTER_MEM_AFTER",
        ] {
            assert!(exit.var(key).is_some(), "{key} missing");
        }
        child.wait().ok();
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    #[cfg(feature = "hook")]
    fn stuck_victim_queues_a_kill_stuck_hook() {
        let dir = test_dir("hook-stuck");
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pidfd = rustix::process::pidfd_open(
            rustix::process::Pid::from_raw(child.id() as i32).unwrap(),
            rustix::process::PidfdFlags::empty(),
        )
        .unwrap();
        let mut state = fixture_ct_state(&dir, child.id());
        state.action.pending = Some(act::PendingKill {
            pidfd,
            pid: child.id(),
            comm: "sleep".to_string(),
            mem_before: 0,
            started_at: Instant::now(),
            stage: act::PendingStage::KillTimeout,
            deadline: Instant::now() - Duration::from_secs(1),
        });
        let mut cfg = low_min_rss_cfg();
        cfg.defaults.action_hook = Some(vec!["/bin/true".to_string()]);
        let mut logger = null_logger(&dir);
        let epoll = epoll::create(epoll::CreateFlags::CLOEXEC).unwrap();
        tick_pending_kill(&cfg, 101, &mut state, &epoll, &mut logger, Instant::now());

        assert_eq!(hook_kinds(&state), vec![hook::HookEventKind::KillStuck]);
        assert_eq!(state.hook_queue[0].var("OOMMASTER_COMM"), Some("sleep"));
        assert_eq!(
            state.hook_queue[0].var("OOMMASTER_COOLDOWN_MS"),
            Some("30000")
        );
        child.kill().ok();
        child.wait().ok();
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    #[cfg(feature = "hook")]
    fn escalation_queues_an_escalate_hook_only_when_escalation_is_enabled() {
        let dir = test_dir("hook-escalate");
        let mut cfg = config::parse("").unwrap().defaults;
        cfg.action_hook = Some(vec!["/bin/true".to_string()]);
        let mut queue = Vec::new();
        let mut logger = null_logger(&dir);

        maybe_escalate(&cfg, &dir, &mut queue, 101, "no_victim", true, &mut logger);
        assert!(queue.is_empty(), "escalate=none must not fire the hook");

        cfg.action_escalate = config::Escalate::CgroupKill;
        maybe_escalate(&cfg, &dir, &mut queue, 101, "no_victim", true, &mut logger);
        assert_eq!(queue.len(), 1);
        assert_eq!(queue[0].kind, hook::HookEventKind::Escalate);
        assert_eq!(queue[0].var("OOMMASTER_REASON"), Some("no_victim"));
        assert_eq!(queue[0].var("OOMMASTER_RESULT"), Some("ok"));
        assert!(
            !dir.join("cgroup.kill").exists(),
            "dry-run must not write cgroup.kill"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    #[cfg(feature = "hook")]
    fn flush_hooks_runs_the_configured_program_and_empties_the_queue() {
        use std::os::unix::fs::PermissionsExt;
        let dir = test_dir("hook-flush");
        let out = dir.join("out");
        let prog = dir.join("hook.sh");
        std::fs::write(
            &prog,
            format!("#!/bin/sh\necho \"$OOMMASTER_EVENT $OOMMASTER_CT $OOMMASTER_DRY_RUN $OOMMASTER_OOM_KILL_DELTA\" > {}\n", out.display()),
        )
        .unwrap();
        std::fs::set_permissions(&prog, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut state = fixture_ct_state(&dir, std::process::id());
        let mut cfg = config::parse("").unwrap();
        // Via /bin/sh, not exec'd directly: see hook.rs's test `script()` (ETXTBSY race).
        cfg.defaults.action_hook = Some(vec![
            "/bin/sh".to_string(),
            prog.to_str().unwrap().to_string(),
        ]);
        let ct_cfg = cfg.effective_for(101).clone();
        queue_hook(
            &ct_cfg,
            &mut state.hook_queue,
            101,
            hook::HookEventKind::KernelOom,
            || vec![("OOMMASTER_OOM_KILL_DELTA", "2".to_string())],
        );
        let mut runner = hook::HookRunner::new();
        let mut logger = null_logger(&dir);
        flush_hooks(&cfg, 101, &mut state, &mut runner, &mut logger);
        assert!(state.hook_queue.is_empty());
        assert_eq!(runner.running(), 1);
        for _ in 0..500 {
            runner.tick(Instant::now(), Duration::from_secs(10), &mut logger);
            if runner.running() == 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            std::fs::read_to_string(&out).unwrap(),
            "kernel_oom 101 0 2\n"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    #[cfg(feature = "hook")]
    fn flush_hooks_drops_queued_events_once_the_hook_was_removed_by_reload() {
        let dir = test_dir("hook-flush-removed");
        let mut state = fixture_ct_state(&dir, std::process::id());
        let mut cfg = config::parse("").unwrap();
        cfg.defaults.action_hook = Some(vec!["/bin/true".to_string()]);
        let ct_cfg = cfg.effective_for(101).clone();
        queue_hook(
            &ct_cfg,
            &mut state.hook_queue,
            101,
            hook::HookEventKind::KernelOom,
            Vec::new,
        );
        cfg.defaults.action_hook = None; // SIGHUP reload removed it
        let mut runner = hook::HookRunner::new();
        let mut logger = null_logger(&dir);
        flush_hooks(&cfg, 101, &mut state, &mut runner, &mut logger);
        assert!(state.hook_queue.is_empty());
        assert_eq!(runner.running(), 0);
        std::fs::remove_dir_all(&dir).ok();
    }
}
