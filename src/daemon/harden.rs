//! Startup self-protection: nice, `oom_score_adj`,
//! optional SCHED_FIFO, `mlockall`, the footprint log line and the
//! capability drop. Run once by `run_daemon`; no daemon state involved.

use crate::config::{GlobalConfig, LogLevel};
use crate::log::Logger;
use crate::sys;

/// `VmRSS`/`VmLck` (both in kB, as `/proc/<pid>/status` reports them) for
/// the calling process, for the one-time startup footprint log line
/// (`VmLck` shows whether `mlockall` took effect). `None` for either
/// field if its line is missing, which shouldn't happen for a userspace
/// process (only kernel threads lack these lines).
fn read_self_vmrss_vmlck_kb() -> (Option<u64>, Option<u64>) {
    let Ok(text) = std::fs::read_to_string("/proc/self/status") else {
        return (None, None);
    };
    let mut vmrss_kb = None;
    let mut vmlck_kb = None;
    for line in text.lines() {
        let mut tok = line.split_whitespace();
        match tok.next() {
            Some("VmRSS:") => vmrss_kb = tok.next().and_then(|s| s.parse().ok()),
            Some("VmLck:") => vmlck_kb = tok.next().and_then(|s| s.parse().ok()),
            _ => {}
        }
    }
    (vmrss_kb, vmlck_kb)
}

/// Startup self-protection: priority/OOM-score tuning, optional RT
/// scheduling, `mlockall`, and finally (since it's irreversible for the
/// life of the process) dropping every capability
/// the daemon doesn't need afterward. Each step is independently
/// best-effort: a failure is logged and the daemon keeps starting, since
/// none of this is required for detection/kill logic to work, only for
/// the daemon's own resilience under the exact memory pressure it polices.
/// Call once, after signals are blocked (`sys::signal_fd`) and before the
/// first `rescan` registers any triggers.
pub(super) fn harden_self(global: &GlobalConfig, logger: &mut Logger) {
    if let Err(e) = rustix::process::setpriority_process(None, global.nice) {
        logger.log(
            LogLevel::Warn,
            format_args!("ev=harden step=nice value={} error=\"{e}\"", global.nice),
        );
    }

    if let Err(e) = std::fs::write("/proc/self/oom_score_adj", global.oom_score_adj.to_string()) {
        logger.log(
            LogLevel::Warn,
            format_args!(
                "ev=harden step=oom_score_adj value={} error=\"{e}\"",
                global.oom_score_adj
            ),
        );
    }

    if global.rt_priority > 0
        && let Err(e) = sys::set_rt_fifo_priority(global.rt_priority as i32)
    {
        logger.log(
            LogLevel::Warn,
            format_args!(
                "ev=harden step=rt_priority value={} error=\"{e}\"",
                global.rt_priority
            ),
        );
    }

    if global.mlock {
        let flags = rustix::mm::MlockAllFlags::CURRENT | rustix::mm::MlockAllFlags::FUTURE;
        if let Err(e) = rustix::mm::mlockall(flags) {
            logger.log(
                LogLevel::Warn,
                format_args!("ev=harden step=mlockall error=\"{e}\""),
            );
        }
    }

    let (vmrss_kb, vmlck_kb) = read_self_vmrss_vmlck_kb();
    logger.log(
        LogLevel::Info,
        format_args!(
            "ev=harden vmrss_kb={} vmlck_kb={}",
            vmrss_kb.map_or_else(|| "?".to_string(), |v| v.to_string()),
            vmlck_kb.map_or_else(|| "?".to_string(), |v| v.to_string()),
        ),
    );

    // Last: irreversible, so every other step that needs a capability
    // we're about to drop (CAP_SYS_NICE for nice/rt_priority above,
    // CAP_IPC_LOCK for mlockall) has already run.
    if let Err(e) = sys::drop_capabilities_to_minimum() {
        logger.log(
            LogLevel::Warn,
            format_args!("ev=harden step=drop_caps error=\"{e}\""),
        );
    }
}
