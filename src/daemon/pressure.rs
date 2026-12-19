//! From a PSI trigger wakeup to a gate verdict:
//! the sustain filter, then a fresh memory/pressure snapshot run through
//! `gate::evaluate`. Its only outputs are log lines and, on the verdict,
//! one call into `respond`: `initiate_action` when the gates pass,
//! `log_would_be_victim` when they fail with `victim.debug` on.

use super::registry::{ContainerState, TriggerLevel};
use super::respond::{initiate_action, log_would_be_victim};
use crate::config::{Config, LogLevel, UnlimitedPolicy, VmId};
use crate::log::Logger;
use crate::{cg, gate, psi};
use rustix::fd::OwnedFd;
use std::time::Instant;

/// Handles one `EPOLLPRI` wakeup for `vmid`'s `level` trigger: feeds the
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
    let (sustain, level_name) = match level {
        TriggerLevel::Hard => (&mut state.hard_sustain, "hard"),
        TriggerLevel::Soft => match &mut state.soft_sustain {
            Some(s) => (s, "soft"),
            None => return, // no soft trigger armed for this container
        },
    };
    if !sustain.record(now) {
        return;
    }
    logger.log(
        LogLevel::Info,
        format_args!(
            "ev=pressure ct={vmid} level={level_name} events={}/{}s",
            sustain.threshold,
            sustain.window.as_secs()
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
