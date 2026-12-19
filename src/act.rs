//! Kill-path actions: sending the actual signal through a
//! pidfd, the per-container cooldown/rate-limit/pending-kill state
//! machine, and the opt-in whole-container `cgroup.kill` escalation.
//! Victim *selection* lives in `victim.rs`; this module only acts once a
//! candidate has been chosen.

#![deny(unsafe_code)]

use crate::config::{ContainerConfig, Escalate, Signal as CfgSignal};
use rustix::process::{Signal as RSignal, pidfd_send_signal};
use std::collections::{HashSet, VecDeque};
use std::fs;
use std::io;
use std::os::fd::OwnedFd;
use std::path::Path;
use std::time::{Duration, Instant};

pub type Pid = u32;

fn to_rustix_signal(sig: CfgSignal) -> RSignal {
    match sig {
        CfgSignal::Term => RSignal::TERM,
        CfgSignal::Kill => RSignal::KILL,
    }
}

/// Sends `sig` to the process pinned by `pidfd`. The
/// pidfd (not a raw pid) is what guarantees this signals the exact
/// process `victim::select_victim` scored, even if its pid has since been
/// reused by an unrelated process.
pub fn send_signal(pidfd: &OwnedFd, sig: CfgSignal) -> io::Result<()> {
    pidfd_send_signal(pidfd, to_rustix_signal(sig)).map_err(Into::into)
}

/// Writes `1` to `<ct>/cgroup.kill`: the kernel kills
/// every process in the container's cgroup at once. Opt-in
/// (`action.escalate = cgroup_kill`) and used only as a last resort, when
/// the rate limit has tripped or no victim candidate exists while gates
/// still pass.
pub fn escalate_cgroup_kill(ct_path: &Path) -> io::Result<()> {
    fs::write(ct_path.join("cgroup.kill"), b"1")
}

pub fn escalation_enabled(cfg: &ContainerConfig) -> bool {
    matches!(cfg.action_escalate, Escalate::CgroupKill)
}

/// Which deadline a [`PendingKill`] is currently waiting against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingStage {
    /// Soft level only: `soft.signal` (`TERM` by default) was sent;
    /// waiting up to `soft.grace` before escalating to the container's
    /// `hard.signal` on the same process.
    Grace,
    /// Waiting up to `action.kill_timeout` for the signalled process to
    /// actually exit: either the hard signal was sent directly (hard
    /// level), or the grace period just elapsed and the escalation signal
    /// was just sent (soft level).
    KillTimeout,
}

/// One signal sent and not yet confirmed to have taken effect.
pub struct PendingKill {
    pub pidfd: OwnedFd,
    pub pid: Pid,
    pub comm: String,
    /// `memory.current` read right before the first signal was sent, for
    /// the `ev=victim_exit` log line's before/after delta.
    pub mem_before: u64,
    /// When the first signal was sent, for the `after_ms` field logged on
    /// exit, kept fixed across a `Grace` -> `KillTimeout` escalation.
    pub started_at: Instant,
    pub stage: PendingStage,
    pub deadline: Instant,
}

/// What to send and how long to wait, for a given trigger level.
/// Hard waits only for `action.kill_timeout`; soft
/// waits `soft.grace` first, with a `Grace` -> `KillTimeout` escalation to
/// `hard.signal` handled by the caller when the grace deadline elapses
/// without the process exiting.
pub struct KillPlan {
    pub signal: CfgSignal,
    pub stage_after_send: PendingStage,
    pub deadline_after_send: Duration,
}

pub fn kill_plan_for_hard(cfg: &ContainerConfig) -> KillPlan {
    KillPlan {
        signal: cfg.hard_signal,
        stage_after_send: PendingStage::KillTimeout,
        deadline_after_send: cfg.action_kill_timeout,
    }
}

pub fn kill_plan_for_soft(cfg: &ContainerConfig) -> KillPlan {
    KillPlan {
        signal: cfg.soft_signal,
        stage_after_send: PendingStage::Grace,
        deadline_after_send: cfg.soft_grace,
    }
}

/// Per-container cooldown/rate-limit/pending-kill state.
#[derive(Default)]
pub struct ActionState {
    pub pending: Option<PendingKill>,
    cooldown_until: Option<Instant>,
    /// Timestamps of confirmed kills, pruned to `action.max_kills_window`
    /// on every check; enforces `action.max_kills`.
    kill_times: VecDeque<Instant>,
    /// Pids already tried and found "stuck" (not exited by
    /// `action.kill_timeout`) during the
    /// current escalation chain, excluded from re-selection so a retry
    /// doesn't just pick the same unresponsive process again. Cleared
    /// once a kill actually completes.
    pub excluded_stuck: HashSet<Pid>,
}

impl ActionState {
    pub fn in_cooldown(&self, now: Instant) -> bool {
        self.cooldown_until.is_some_and(|t| now < t)
    }

    fn prune_kill_times(&mut self, now: Instant, window: Duration) {
        while let Some(&front) = self.kill_times.front() {
            if now.duration_since(front) > window {
                self.kill_times.pop_front();
            } else {
                break;
            }
        }
    }

    /// True if starting one more kill right now would exceed
    /// `action.max_kills` within `action.max_kills_window`.
    pub fn rate_limited(&mut self, now: Instant, cfg: &ContainerConfig) -> bool {
        self.prune_kill_times(now, cfg.action_max_kills_window);
        self.kill_times.len() as u32 >= cfg.action_max_kills
    }

    /// Records a confirmed kill (the victim actually exited): starts the
    /// cooldown, counts it against the rate limit, and ends the current
    /// escalation chain (a completed kill is a fresh start for the next
    /// episode).
    pub fn record_kill_confirmed(&mut self, now: Instant, cfg: &ContainerConfig) {
        self.cooldown_until = Some(now + cfg.action_cooldown);
        self.kill_times.push_back(now);
        self.excluded_stuck.clear();
    }

    /// Records a signal that was sent but never confirmed to have ended
    /// its target within `action.kill_timeout` (a "stuck" victim, e.g. in
    /// uninterruptible D-state). Starts the same cooldown and counts
    /// against the same rate limit as a confirmed kill: a SIGKILLed
    /// process still frees its memory once it leaves D-state, so picking
    /// the next victim immediately risks killing a second process for
    /// nothing. Unlike [`Self::record_kill_confirmed`] the stuck-pid
    /// exclusion set is kept, so the next attempt after the cooldown
    /// won't pick the same unresponsive process again.
    pub fn record_kill_unconfirmed(&mut self, now: Instant, cfg: &ContainerConfig) {
        self.cooldown_until = Some(now + cfg.action_cooldown);
        self.kill_times.push_back(now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config;

    fn base_cfg() -> ContainerConfig {
        config::parse("").unwrap().defaults
    }

    #[test]
    fn not_in_cooldown_initially() {
        let state = ActionState::default();
        assert!(!state.in_cooldown(Instant::now()));
    }

    #[test]
    fn in_cooldown_right_after_a_confirmed_kill() {
        let cfg = base_cfg(); // action_cooldown defaults to 30s
        let mut state = ActionState::default();
        let now = Instant::now();
        state.record_kill_confirmed(now, &cfg);
        assert!(state.in_cooldown(now));
        assert!(state.in_cooldown(now + Duration::from_secs(1)));
    }

    #[test]
    fn cooldown_expires_after_action_cooldown() {
        let mut cfg = base_cfg();
        cfg.action_cooldown = Duration::from_secs(1);
        let mut state = ActionState::default();
        let now = Instant::now();
        state.record_kill_confirmed(now, &cfg);
        assert!(!state.in_cooldown(now + Duration::from_secs(2)));
    }

    #[test]
    fn not_rate_limited_before_max_kills() {
        let mut cfg = base_cfg();
        cfg.action_max_kills = 3;
        let mut state = ActionState::default();
        let now = Instant::now();
        state.record_kill_confirmed(now, &cfg);
        state.record_kill_confirmed(now, &cfg);
        assert!(!state.rate_limited(now, &cfg));
    }

    #[test]
    fn rate_limited_once_max_kills_reached_within_window() {
        let mut cfg = base_cfg();
        cfg.action_max_kills = 2;
        cfg.action_max_kills_window = Duration::from_secs(60);
        let mut state = ActionState::default();
        let now = Instant::now();
        state.record_kill_confirmed(now, &cfg);
        state.record_kill_confirmed(now, &cfg);
        assert!(state.rate_limited(now, &cfg));
    }

    #[test]
    fn rate_limit_resets_once_old_kills_fall_outside_the_window() {
        let mut cfg = base_cfg();
        cfg.action_max_kills = 1;
        cfg.action_max_kills_window = Duration::from_secs(10);
        let mut state = ActionState::default();
        let now = Instant::now();
        state.record_kill_confirmed(now, &cfg);
        assert!(state.rate_limited(now, &cfg));
        assert!(!state.rate_limited(now + Duration::from_secs(11), &cfg));
    }

    #[test]
    fn record_kill_confirmed_clears_the_stuck_exclusion_set() {
        let cfg = base_cfg();
        let mut state = ActionState::default();
        state.excluded_stuck.insert(12345);
        state.record_kill_confirmed(Instant::now(), &cfg);
        assert!(state.excluded_stuck.is_empty());
    }

    #[test]
    fn record_kill_unconfirmed_starts_cooldown_and_keeps_stuck_exclusions() {
        let cfg = base_cfg();
        let mut state = ActionState::default();
        let now = Instant::now();
        state.excluded_stuck.insert(12345);
        state.record_kill_unconfirmed(now, &cfg);
        assert!(state.in_cooldown(now));
        assert!(state.in_cooldown(now + cfg.action_cooldown - Duration::from_millis(1)));
        assert!(!state.in_cooldown(now + cfg.action_cooldown));
        assert!(state.excluded_stuck.contains(&12345));
    }

    #[test]
    fn record_kill_unconfirmed_counts_against_the_rate_limit() {
        let mut cfg = base_cfg();
        cfg.action_max_kills = 1;
        let mut state = ActionState::default();
        let now = Instant::now();
        assert!(!state.rate_limited(now, &cfg));
        state.record_kill_unconfirmed(now, &cfg);
        assert!(state.rate_limited(now, &cfg));
    }

    #[test]
    fn kill_plan_for_hard_uses_configured_hard_signal_and_kill_timeout() {
        let mut cfg = base_cfg();
        cfg.hard_signal = CfgSignal::Kill;
        cfg.action_kill_timeout = Duration::from_secs(7);
        let plan = kill_plan_for_hard(&cfg);
        assert_eq!(plan.signal, CfgSignal::Kill);
        assert_eq!(plan.stage_after_send, PendingStage::KillTimeout);
        assert_eq!(plan.deadline_after_send, Duration::from_secs(7));
    }

    #[test]
    fn kill_plan_for_soft_uses_configured_soft_signal_and_grace() {
        let mut cfg = base_cfg();
        cfg.soft_signal = CfgSignal::Term;
        cfg.soft_grace = Duration::from_secs(4);
        let plan = kill_plan_for_soft(&cfg);
        assert_eq!(plan.signal, CfgSignal::Term);
        assert_eq!(plan.stage_after_send, PendingStage::Grace);
        assert_eq!(plan.deadline_after_send, Duration::from_secs(4));
    }

    #[test]
    fn escalation_enabled_reflects_config() {
        let mut cfg = base_cfg();
        assert!(!escalation_enabled(&cfg));
        cfg.action_escalate = Escalate::CgroupKill;
        assert!(escalation_enabled(&cfg));
    }

    #[test]
    fn to_rustix_signal_maps_term_and_kill() {
        assert_eq!(to_rustix_signal(CfgSignal::Term), RSignal::TERM);
        assert_eq!(to_rustix_signal(CfgSignal::Kill), RSignal::KILL);
    }

    #[test]
    fn send_signal_kills_a_real_child_process_via_pidfd() {
        // A throwaway child (never the test process itself) lets this
        // exercise the real pidfd_open + pidfd_send_signal path without
        // any unsafe code in this module (all unsafe is confined to
        // `sys.rs`) and without risking the test binary itself.
        use std::os::unix::process::ExitStatusExt;

        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep");
        let pid = rustix::process::Pid::from_raw(child.id() as i32).unwrap();
        let pidfd = rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty()).unwrap();

        send_signal(&pidfd, CfgSignal::Kill).unwrap();

        let status = child.wait().expect("wait for child");
        assert_eq!(status.signal(), Some(libc::SIGKILL));
    }
}
