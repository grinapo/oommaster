//! From a PSI event (a trigger wakeup, or a poll that found the same
//! condition) to a gate verdict: the sustain filter, then a fresh memory/pressure snapshot run through
//! `gate::evaluate`. Its only outputs are log lines and, on the verdict,
//! one call into `respond`: `initiate_action` when the gates pass,
//! `log_would_be_victim` when they fail with `victim.debug` on.

use super::registry::{ContainerState, Level, StallSource, TriggerLevel};
use super::respond::{initiate_action, log_would_be_victim};
use crate::config::{Config, LogLevel, UnlimitedPolicy, VmId};
use crate::log::Logger;
use crate::{cg, gate, psi};
use rustix::fd::OwnedFd;
use std::time::Instant;

/// Polls the levels of `vmid` that have no kernel trigger and handles each
/// one whose stall threshold was reached like a trigger wakeup. Called on
/// every 1 Hz tick; does nothing for a container with working triggers.
/// `Err` means the container's pressure is no longer readable and it
/// should be dropped.
pub(super) fn poll_stalls(
    cfg: &Config,
    vmid: VmId,
    state: &mut ContainerState,
    epoll: &OwnedFd,
    logger: &mut Logger,
    now: Instant,
) -> Result<(), psi::PsiError> {
    for level in [TriggerLevel::Hard, TriggerLevel::Soft] {
        let path = &state.path;
        let armed = match level {
            TriggerLevel::Hard => Some(&mut state.hard),
            TriggerLevel::Soft => state.soft.as_mut(),
        };
        let Some(Level {
            source: StallSource::Polled { kind, meter },
            ..
        }) = armed
        else {
            continue;
        };
        let total_us = psi::read_pressure(path)?.total_us(*kind);
        if total_us.is_some_and(|total| meter.record(now, total)) {
            handle_psi_event(cfg, vmid, level, state, epoll, logger);
        }
    }
    Ok(())
}

/// Handles one PSI event for `vmid`'s `level`: feeds the
/// sustain filter, and once it reports `sustain_events` within
/// `sustain_window`, logs the `ev=pressure` line and runs the gates. No
/// read of the trigger fd is needed here: per
/// `Documentation/accounting/psi.rst` the kernel already rate-limits and
/// clears the condition itself.
pub(super) fn handle_psi_event(
    cfg: &Config,
    vmid: VmId,
    level: TriggerLevel,
    state: &mut ContainerState,
    epoll: &OwnedFd,
    logger: &mut Logger,
) {
    let now = Instant::now();
    let Some(Level { source, sustain }) = state.level_mut(level) else {
        return; // no soft level armed for this container
    };
    if !sustain.record(now) {
        return;
    }
    logger.log(
        LogLevel::Info,
        format_args!(
            "ev=pressure ct={vmid} level={} events={}/{}s source={}",
            level.as_str(),
            sustain.threshold,
            sustain.window.as_secs(),
            source.as_str()
        ),
    );
    evaluate_gates(cfg, vmid, level, state, epoll, logger);
}

/// Logs a `memory.*` read failure at the `ev=gates` call site, shared by
/// every `state.dir.read_*` call in `evaluate_gates` below.
fn log_gate_io_err(vmid: VmId, e: cg::CgError, logger: &mut Logger) {
    logger.log(
        LogLevel::Warn,
        format_args!("ev=gates ct={vmid} error=\"{e}\""),
    );
}

/// Reads a fresh memory/pressure/refault snapshot for `vmid` and runs the
/// gates. Handles the unlimited-limit case (`unlimited_policy`)
/// before that, since there is no percentage to gate on without a limit.
fn evaluate_gates(
    cfg: &Config,
    vmid: VmId,
    level: TriggerLevel,
    state: &mut ContainerState,
    epoll: &OwnedFd,
    logger: &mut Logger,
) {
    let ct_cfg = cfg.effective_for(vmid);

    let memory_max = match state.dir.read_memory_max() {
        Ok(v) => v,
        Err(e) => return log_gate_io_err(vmid, e, logger),
    };
    let memory_high = match state.dir.read_memory_high() {
        Ok(v) => v,
        Err(e) => return log_gate_io_err(vmid, e, logger),
    };
    let limit = match cg::effective_limit(memory_max, memory_high, ct_cfg.limit_basis) {
        Some(l) => l,
        None => {
            match cfg.global.unlimited_policy {
                UnlimitedPolicy::Skip if state.logged_unlimited => {}
                UnlimitedPolicy::Skip => {
                    logger.log(
                        LogLevel::Info,
                        format_args!("ev=gates ct={vmid} result=skip reason=unlimited"),
                    );
                    state.logged_unlimited = true;
                }
                UnlimitedPolicy::Warn => {
                    logger.log(
                        LogLevel::Warn,
                        format_args!("ev=gates ct={vmid} result=skip reason=unlimited"),
                    );
                }
            }
            return;
        }
    };

    let current = match state.dir.read_memory_current() {
        Ok(v) => v,
        Err(e) => return log_gate_io_err(vmid, e, logger),
    };
    let stat = match state.dir.read_memory_stat() {
        Ok(v) => v,
        Err(e) => return log_gate_io_err(vmid, e, logger),
    };
    let swap = match state.dir.read_swap_info() {
        Ok(v) => v,
        Err(e) => return log_gate_io_err(vmid, e, logger),
    };
    let pressure_full = psi::read_pressure(&state.path).ok().and_then(|p| p.full);
    let pressure_full_avg10_pct = pressure_full.map(|a| a.avg10 as f64);
    let pressure_full_avg60_pct = pressure_full.map(|a| a.avg60 as f64);

    let now = Instant::now();
    let refault_total = stat.refault_total();
    let refault_rate = match state.prev_refault.replace((now, refault_total)) {
        Some((prev_now, prev_total)) => {
            let dt = now.duration_since(prev_now).as_secs_f64();
            (dt > 0.0).then(|| refault_total.saturating_sub(prev_total) as f64 / dt)
        }
        None => None,
    };

    let snap = gate::Snapshot {
        current,
        stat,
        swap,
        pressure_full_avg10_pct,
        pressure_full_avg60_pct,
        refault_rate,
    };
    let eval = gate::evaluate(limit, ct_cfg, &snap);
    let passed = eval.passed(ct_cfg.gate_mode);

    logger.log(
        if passed { LogLevel::Info } else { LogLevel::Debug },
        format_args!(
            "ev=gates ct={vmid} usage_pct={} unreclaimable_pct={} swap_pct={} refault={} avg10_pct={} avg60_pct={} result={}",
            eval.metrics.usage_pct,
            eval.metrics.unreclaimable_pct,
            eval.metrics.swap_pct,
            eval.metrics.refault_rate.map(|r| r as u64).unwrap_or(0),
            eval.metrics.avg10_pct.unwrap_or(0.0),
            eval.metrics.avg60_pct.unwrap_or(0.0),
            if passed { "pass" } else { "fail" },
        ),
    );

    if passed {
        initiate_action(cfg, vmid, level, limit, state, epoll, logger);
    } else if ct_cfg.victim_debug {
        log_would_be_victim(cfg, vmid, limit, state, logger);
    }
}

#[cfg(test)]
mod tests {
    use super::super::testutil::*;
    use super::*;
    use rustix::event::epoll;
    use std::path::Path;
    use std::time::Duration;

    fn write_total(dir: &Path, total_us: u64) {
        std::fs::write(
            dir.join("memory.pressure"),
            format!("full avg10=0.00 avg60=0.00 avg300=0.00 total={total_us}\n"),
        )
        .unwrap();
    }

    /// A hard level polled for 150 ms in 1 s; the fixture's sustain filter
    /// wants 3 events.
    fn polled_state(dir: &Path, t0: Instant) -> ContainerState {
        let mut state = fixture_ct_state(dir, 1);
        state.hard.source = StallSource::Polled {
            kind: crate::config::PsiKind::Full,
            meter: psi::StallMeter::new(Duration::from_millis(150), Duration::from_secs(1), t0, 0),
        };
        state
    }

    fn pressure_lines(dir: &Path) -> usize {
        std::fs::read_to_string(dir.join("log"))
            .unwrap()
            .matches("ev=pressure ct=101 level=hard events=3/10s source=poll")
            .count()
    }

    /// Polls once per simulated second, adding `stall_us` before each.
    fn poll_seconds(tag: &str, seconds: u64, stall_us: u64) -> usize {
        let dir = test_dir(tag);
        let cfg = low_min_rss_cfg();
        let mut logger = null_logger(&dir);
        let epoll = epoll::create(epoll::CreateFlags::CLOEXEC).unwrap();
        let t0 = Instant::now();
        let mut state = polled_state(&dir, t0);
        for i in 1..=seconds {
            write_total(&dir, i * stall_us);
            let now = t0 + Duration::from_secs(i);
            poll_stalls(&cfg, 101, &mut state, &epoll, &mut logger, now).unwrap();
        }
        let lines = pressure_lines(&dir);
        std::fs::remove_dir_all(&dir).ok();
        lines
    }

    #[test]
    fn polled_stall_goes_through_the_sustain_filter() {
        assert_eq!(poll_seconds("poll-two", 2, 200_000), 0);
        assert_eq!(poll_seconds("poll-three", 3, 200_000), 1);
    }

    #[test]
    fn polled_stall_below_the_threshold_is_never_an_event() {
        assert_eq!(poll_seconds("poll-below", 10, 100_000), 0);
    }

    #[test]
    fn a_container_with_a_trigger_is_not_polled() {
        let dir = test_dir("poll-not-needed");
        let cfg = low_min_rss_cfg();
        let mut logger = null_logger(&dir);
        let epoll = epoll::create(epoll::CreateFlags::CLOEXEC).unwrap();
        let mut state = fixture_ct_state(&dir, 1);
        // No memory.pressure exists here: reading it would be an error.
        poll_stalls(&cfg, 101, &mut state, &epoll, &mut logger, Instant::now()).unwrap();
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn polling_reports_a_missing_or_corrupt_pressure_file() {
        let dir = test_dir("poll-corrupt");
        let cfg = low_min_rss_cfg();
        let mut logger = null_logger(&dir);
        let epoll = epoll::create(epoll::CreateFlags::CLOEXEC).unwrap();
        let t0 = Instant::now();
        let mut state = polled_state(&dir, t0);
        let mut poll = || poll_stalls(&cfg, 101, &mut state, &epoll, &mut logger, t0);
        assert!(poll().is_err());
        std::fs::write(dir.join("memory.pressure"), "full avg10=0.00 total=-5\n").unwrap();
        assert!(poll().is_err());
        write_total(&dir, 0);
        assert!(poll().is_ok());
        std::fs::remove_dir_all(&dir).ok();
    }
}
