//! The daemon: one `epoll` loop over every container's PSI
//! trigger fds, pending-kill pidfds, a 1 Hz housekeeping timerfd and a
//! signalfd for `SIGHUP`/`SIGUSR1`/`SIGTERM`/`SIGINT`. This file holds only
//! the loop, its dispatch and `SIGHUP` reload; the work is in submodules.
//!
//! Dependency direction inside `daemon` is one-way; no submodule calls back
//! up into this file, and siblings only call "downstream":
//!
//! ```text
//! mod.rs   -> registry, pressure, respond, harden, token
//! pressure -> respond, registry     (PSI event or poll -> sustain -> gates)
//! respond  -> registry, token       (victim, kill, confirm, escalate, hooks)
//! registry -> token                 (ContainerState lifecycle, rescan)
//! harden, token: leaves
//! ```
//!
//! Every submodule may use the crate-level building blocks (`cg`, `psi`,
//! `gate`, `victim`, `act`, `hook`, `config`, `log`, `sys`), which in turn
//! know nothing about `daemon`.

mod harden;
mod pressure;
mod registry;
mod respond;
#[cfg(test)]
mod testutil;
mod token;

use crate::cli::{Cli, apply_cli_overrides};
use crate::config::{self, Config, LogLevel, VmId};
use crate::log::{self, Logger};
use crate::{cg, psi, sys};
use registry::{ContainerState, TriggerLevel, TriggerParams};
use rustix::event::epoll::{self, EventData, EventFlags};
use rustix::fd::OwnedFd;
use rustix::time::{self, Itimerspec, TimerfdClockId, TimerfdFlags, TimerfdTimerFlags, Timespec};
use std::collections::HashMap;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};
use token::{SIGNAL_TOKEN, TIMER_TOKEN, TokenKind, decode_token};

/// Runs every housekeeping timerfd tick (1 Hz): pending-kill deadline
/// checks, kernel-OOM-kill delta logging and, for a container whose PSI
/// trigger could not be registered, pressure polling.
/// Rescanning for new/removed containers is driven separately by
/// `rescan_interval` (see `run_daemon`); this function always runs at the
/// full 1 Hz rate regardless of that setting, since cooldown/kill-timeout
/// bookkeeping needs finer granularity than a (potentially much longer)
/// rescan interval.
fn housekeeping_tick(
    cfg: &Config,
    states: &mut HashMap<VmId, ContainerState>,
    epoll: &OwnedFd,
    logger: &mut Logger,
) {
    let now = Instant::now();
    let vmids: Vec<VmId> = states.keys().copied().collect();
    for vmid in vmids {
        let Some(state) = states.get_mut(&vmid) else {
            continue;
        };
        respond::check_oom_kill_delta(cfg.effective_for(vmid), vmid, state, logger);
        respond::tick_pending_kill(cfg, vmid, state, epoll, logger, now);
        if let Err(e) = pressure::poll_stalls(cfg, vmid, state, epoll, logger, now) {
            registry::drop_unreadable(vmid, &e, states, logger);
        }
    }
}

fn to_timespec(d: Duration) -> Timespec {
    Timespec {
        tv_sec: d.as_secs() as i64,
        tv_nsec: d.subsec_nanos() as _,
    }
}

/// Drains a timerfd's expiration counter so `epoll` reports it as
/// readable only once per actual tick. Best-effort: a failed read just
/// means the next `epoll_wait` call sees it ready again immediately,
/// which is harmless.
fn drain_timerfd(fd: &OwnedFd) {
    let mut buf = [0u8; 8];
    let _ = rustix::io::read(fd, &mut buf[..]);
}

/// Handles `SIGHUP`: re-parse, validate and swap atomically, keeping the
/// old config on error. Re-parses
/// `cli.config_path`, resolves its cgroup root and opens its log target;
/// only if every step succeeds are `cfg`/`ct_root`/`logger` replaced, and
/// `rescan` is run immediately (instead of waiting up to
/// `rescan_interval`) so containers whose trigger parameters changed are
/// re-registered right away. On any failure the previous config, root and
/// logger are left untouched and the error is logged through the *old*
/// logger.
fn handle_reload(
    cli: &Cli,
    cfg: &mut Config,
    ct_root: &mut PathBuf,
    logger: &mut Logger,
    epoll: &OwnedFd,
    states: &mut HashMap<VmId, ContainerState>,
    failed_registrations: &mut HashMap<VmId, TriggerParams>,
) {
    let mut new_cfg = match config::load(&cli.config_path) {
        Ok(c) => c,
        Err(e) => {
            logger.log(
                LogLevel::Error,
                format_args!(
                    "ev=reload result=error error=\"{}: {e}\"",
                    cli.config_path.display()
                ),
            );
            return;
        }
    };
    apply_cli_overrides(&mut new_cfg, cli);

    let new_ct_root = match cg::resolve_ct_root(&new_cfg.global) {
        Ok(p) => p,
        Err(e) => {
            logger.log(
                LogLevel::Error,
                format_args!("ev=reload result=error error=\"{e}\""),
            );
            return;
        }
    };
    let new_logger = match log::Logger::new(
        &new_cfg.global.log_target,
        new_cfg.global.log_level,
        new_cfg.global.log_timestamp,
    ) {
        Ok(l) => l,
        Err(e) => {
            logger.log(
                LogLevel::Error,
                format_args!("ev=reload result=error error=\"log target: {e}\""),
            );
            return;
        }
    };

    *cfg = new_cfg;
    *ct_root = new_ct_root;
    *logger = new_logger;
    logger.log(LogLevel::Info, format_args!("ev=reload result=ok"));
    registry::rescan(epoll, cfg, ct_root, states, failed_registrations, logger);
}

/// The event loop: one `epoll` over all containers' PSI trigger fds, a
/// housekeeping timerfd (rescan) and a signalfd for `SIGHUP`/`SIGUSR1`/
/// `SIGTERM`/`SIGINT`.
pub fn run_daemon(cli: &Cli, mut cfg: Config, mut ct_root: PathBuf) -> ExitCode {
    if let Err(e) = psi::check_available(&ct_root) {
        eprintln!(
            "oommaster: {e}\n\
             oommaster needs per-cgroup pressure information (PSI). Check that the kernel has \
             CONFIG_PSI and was not booted with psi=0 or cgroup_disable=pressure; some kernels \
             need psi=1 on the kernel command line."
        );
        return ExitCode::FAILURE;
    }
    let mut logger = match log::Logger::new(
        &cfg.global.log_target,
        cfg.global.log_level,
        cfg.global.log_timestamp,
    ) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("oommaster: log target: {e}");
            return ExitCode::FAILURE;
        }
    };

    let epoll = match epoll::create(epoll::CreateFlags::CLOEXEC) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("oommaster: epoll_create: {e}");
            return ExitCode::FAILURE;
        }
    };

    let timer = match time::timerfd_create(TimerfdClockId::Monotonic, TimerfdFlags::empty()) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("oommaster: timerfd_create: {e}");
            return ExitCode::FAILURE;
        }
    };
    // Fixed 1 Hz housekeeping tick:
    // pending-kill deadlines and kernel-OOM-kill logging need finer
    // granularity than `rescan_interval` (default 5s, user-configurable up
    // to much longer), so the timerfd always fires once a second and
    // `rescan` itself only actually runs every `rescan_interval` (tracked
    // via `next_rescan` below), not on every tick.
    let interval = to_timespec(Duration::from_secs(1));
    if let Err(e) = time::timerfd_settime(
        &timer,
        TimerfdTimerFlags::empty(),
        &Itimerspec {
            it_interval: interval,
            it_value: interval,
        },
    ) {
        eprintln!("oommaster: timerfd_settime: {e}");
        return ExitCode::FAILURE;
    }
    if let Err(e) = epoll::add(
        &epoll,
        &timer,
        EventData::new_u64(TIMER_TOKEN),
        EventFlags::IN,
    ) {
        eprintln!("oommaster: epoll_ctl(timer): {e}");
        return ExitCode::FAILURE;
    }

    let sigfd = match sys::signal_fd() {
        Ok(f) => f,
        Err(e) => {
            eprintln!("oommaster: signalfd: {e}");
            return ExitCode::FAILURE;
        }
    };
    if let Err(e) = epoll::add(
        &epoll,
        &sigfd,
        EventData::new_u64(SIGNAL_TOKEN),
        EventFlags::IN,
    ) {
        eprintln!("oommaster: epoll_ctl(signalfd): {e}");
        return ExitCode::FAILURE;
    }

    // Self-protection setup, done once before the event
    // loop starts (after signals are blocked, so a signal arriving
    // mid-setup is queued on `sigfd` rather than hitting a default
    // disposition) and before the first `rescan` registers any triggers.
    harden::harden_self(&cfg.global, &mut logger);

    let mut states: HashMap<VmId, ContainerState> = HashMap::new();
    #[cfg(feature = "hook")]
    let mut hooks = crate::hook::HookRunner::new();
    let mut failed_registrations: HashMap<VmId, TriggerParams> = HashMap::new();
    registry::rescan(
        &epoll,
        &cfg,
        &ct_root,
        &mut states,
        &mut failed_registrations,
        &mut logger,
    );
    let mut next_rescan = Instant::now() + cfg.global.rescan_interval;
    logger.log(
        LogLevel::Info,
        format_args!(
            "ev=start containers={} dry_run={}",
            states.len(),
            cfg.global.dry_run
        ),
    );

    let mut event_list: Vec<epoll::Event> = Vec::with_capacity(16);
    let mut signals: Vec<sys::Signal> = Vec::with_capacity(4);
    loop {
        event_list.clear();
        if let Err(e) = epoll::wait(
            &epoll,
            rustix::buffer::spare_capacity(&mut event_list),
            None,
        ) {
            if e == rustix::io::Errno::INTR {
                continue;
            }
            logger.log(LogLevel::Error, format_args!("ev=epoll_wait error=\"{e}\""));
            return ExitCode::FAILURE;
        }
        for event in event_list.drain(..) {
            let token = event.data.u64();
            if token == TIMER_TOKEN {
                drain_timerfd(&timer);
                let now = Instant::now();
                housekeeping_tick(&cfg, &mut states, &epoll, &mut logger);
                #[cfg(feature = "hook")]
                {
                    hooks.tick(now, cfg.global.hook_timeout, &mut logger);
                    for (&vmid, state) in states.iter_mut() {
                        respond::flush_hooks(&cfg, vmid, state, &mut hooks, &mut logger);
                    }
                }
                if now >= next_rescan {
                    registry::rescan(
                        &epoll,
                        &cfg,
                        &ct_root,
                        &mut states,
                        &mut failed_registrations,
                        &mut logger,
                    );
                    next_rescan = now + cfg.global.rescan_interval;
                }
                continue;
            }
            if token == SIGNAL_TOKEN {
                signals.clear();
                sys::read_signals(&sigfd, &mut signals);
                for sig in signals.drain(..) {
                    match sig {
                        sys::Signal::Hup => {
                            handle_reload(
                                cli,
                                &mut cfg,
                                &mut ct_root,
                                &mut logger,
                                &epoll,
                                &mut states,
                                &mut failed_registrations,
                            );
                            next_rescan = Instant::now() + cfg.global.rescan_interval;
                        }
                        sys::Signal::Usr1 => registry::dump_state(&cfg, &states, &mut logger),
                        sys::Signal::Term | sys::Signal::Int => {
                            logger.log(
                                LogLevel::Info,
                                format_args!(
                                    "ev=exit signal={}",
                                    if sig == sys::Signal::Term {
                                        "term"
                                    } else {
                                        "int"
                                    }
                                ),
                            );
                            return ExitCode::SUCCESS;
                        }
                        sys::Signal::Other(_) => {}
                    }
                }
                continue;
            }
            let (vmid, kind) = decode_token(token);
            let flags = event.flags; // `Event` is packed; copy out before testing bits
            if registry::drop_on_fd_error(flags, vmid, &mut states, &mut logger) {
                continue;
            }
            let Some(state) = states.get_mut(&vmid) else {
                continue;
            };
            match kind {
                TokenKind::Hard => pressure::handle_psi_event(
                    &cfg,
                    vmid,
                    TriggerLevel::Hard,
                    state,
                    &epoll,
                    &mut logger,
                ),
                TokenKind::Soft => pressure::handle_psi_event(
                    &cfg,
                    vmid,
                    TriggerLevel::Soft,
                    state,
                    &epoll,
                    &mut logger,
                ),
                TokenKind::PendingKill => {
                    let ct_cfg = cfg.effective_for(vmid);
                    respond::handle_victim_exit(vmid, ct_cfg, state, &epoll, &mut logger);
                }
            }
            #[cfg(feature = "hook")]
            respond::flush_hooks(&cfg, vmid, state, &mut hooks, &mut logger);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{LogTarget, LogTimestamp};

    use super::testutil::*;

    #[test]
    fn handle_reload_swaps_in_a_valid_config_and_keeps_the_old_one_on_error() {
        let dir = test_dir("reload");
        let config_path = dir.join("oommaster.conf");
        let log_path = dir.join("oommaster.log");

        std::fs::write(
            &config_path,
            format!(
                "[global]\ncgroup_root = /reload-test/new-root\nct_dir = lxc\nlog_level = debug\nlog_target = file:{}\n",
                log_path.display()
            ),
        )
        .unwrap();

        let cli = Cli {
            config_path: config_path.clone(),
            ..Cli::default()
        };
        let mut cfg = config::parse("").unwrap();
        let mut ct_root = PathBuf::from("/old-root/lxc");
        let mut logger =
            log::Logger::new(&LogTarget::Stderr, LogLevel::Info, LogTimestamp::None).unwrap();
        let epoll = epoll::create(epoll::CreateFlags::CLOEXEC).unwrap();
        let mut states: HashMap<VmId, ContainerState> = HashMap::new();
        let mut failed_registrations: HashMap<VmId, TriggerParams> = HashMap::new();

        handle_reload(
            &cli,
            &mut cfg,
            &mut ct_root,
            &mut logger,
            &epoll,
            &mut states,
            &mut failed_registrations,
        );
        assert_eq!(cfg.global.log_level, LogLevel::Debug);
        assert_eq!(ct_root, PathBuf::from("/reload-test/new-root/lxc"));

        // An invalid config must not disturb the config/root just adopted.
        std::fs::write(&config_path, "[global]\nrescan_interval = not-a-duration\n").unwrap();
        handle_reload(
            &cli,
            &mut cfg,
            &mut ct_root,
            &mut logger,
            &epoll,
            &mut states,
            &mut failed_registrations,
        );
        assert_eq!(cfg.global.log_level, LogLevel::Debug);
        assert_eq!(ct_root, PathBuf::from("/reload-test/new-root/lxc"));

        let _ = std::fs::remove_file(&config_path);
        let _ = std::fs::remove_file(&log_path);
        let _ = std::fs::remove_dir(&dir);
    }
}
