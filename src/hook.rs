//! `action.hook`: run an admin-supplied external program on kill-related
//! events, e.g. to alert an admin.
//!
//! Design constraints, and why:
//! - **Never block the event loop.** The daemon is single-threaded and runs
//!   while a container is thrashing; waiting on a slow alert script would
//!   delay the next kill. Children are spawned and left running; the 1 Hz
//!   housekeeping tick reaps them (`try_wait`) and SIGKILLs any that
//!   outlive `hook_timeout`. A finished hook may therefore linger as a
//!   zombie for up to ~1 s, which is harmless.
//! - **No shell, minimal environment.** argv comes straight from the
//!   config (`action.hook`, split on whitespace); the environment is
//!   cleared and only `PATH` plus the `OOMMASTER_*` variables are set, so
//!   nothing from the daemon's own environment leaks in and no value
//!   (process names/cmdlines come from inside the container, i.e. are
//!   untrusted) is ever interpreted by a shell on our side.
//! - **Own process group.** A hook script typically runs further programs
//!   (`curl`, `mail`); on timeout the whole group is killed, not just the
//!   script, so a hung `curl` can't outlive it.
//! - **Bounded.** At most `hook_max_running` hooks at once; further events
//!   are dropped with a warning rather than queued, so a burst (e.g.
//!   kernel OOM kills in many containers) can't fork-bomb the host.
//!
//! The hook runs as root with the daemon's uid; the daemon's startup
//! capability drop does *not* carry over, since a root `execve`
//! regains the bounding set. The program is permission-checked like the
//! config file ([`check_hook_executable`]) right before every spawn.
//!
//! Without the `hook` cargo feature only the event types stay
//! (`HookEventKind`, `HookEvent`), so the kill path's queuing code needs no
//! `cfg` of its own; `respond::queue_hook` never queues anything in such a
//! build (and the config rejects any `action.hook` but `none`), and
//! everything that spawns (`build_command`, `HookRunner`) is compiled out.
//!
//! `std::process::Command` (posix_spawn/fork+exec) is used rather than raw
//! syscalls: it resets the signal mask in the child (the daemon blocks
//! `SIGHUP`/`SIGTERM`/... for its signalfd, and a hook must not inherit
//! that), closes inherited fds via `O_CLOEXEC`, and needs no `unsafe`.

#![deny(unsafe_code)]

use crate::config::VmId;
#[cfg(feature = "hook")]
use crate::config::{LogLevel, check_hook_executable};
#[cfg(feature = "hook")]
use crate::log::Logger;
#[cfg(feature = "hook")]
use rustix::process::{Pid, Signal, kill_process_group};
#[cfg(feature = "hook")]
use std::os::unix::process::{CommandExt, ExitStatusExt};
#[cfg(feature = "hook")]
use std::process::{Child, Command, Stdio};
#[cfg(feature = "hook")]
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// `PATH` given to hook programs (the daemon's own environment is not
/// passed through).
#[cfg(feature = "hook")]
const HOOK_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Upper bound of `global.hook_max_running`; the running list is
/// preallocated to this so it never reallocates.
#[cfg(feature = "hook")]
const MAX_RUNNING_CAP: usize = 64;

/// Which daemon event fired the hook; passed as `OOMMASTER_EVENT`, named
/// after the matching `ev=` log line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookEventKind {
    /// A victim was signalled (or would have been, in dry-run).
    Kill,
    /// A signalled victim has exited.
    VictimExit,
    /// A signalled victim didn't exit within `action.kill_timeout`.
    KillStuck,
    /// `action.escalate = cgroup_kill` fired (or would have, in dry-run).
    Escalate,
    /// The kernel's own OOM killer killed something in the container.
    KernelOom,
}

#[cfg(feature = "hook")]
impl HookEventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            HookEventKind::Kill => "kill",
            HookEventKind::VictimExit => "victim_exit",
            HookEventKind::KillStuck => "kill_stuck",
            HookEventKind::Escalate => "escalate",
            HookEventKind::KernelOom => "kernel_oom",
        }
    }
}

/// One queued hook invocation. `vars` are event-specific `OOMMASTER_*`
/// variables; the common ones (`EVENT`, `CT`, `DRY_RUN`, `TIME`) are added
/// by [`build_command`].
#[derive(Debug, Clone, PartialEq)]
// Without the feature nothing reads the fields (nor constructs the struct:
// `respond::queue_hook` never pushes); kept so the queuing code needs no cfg.
#[cfg_attr(not(feature = "hook"), allow(dead_code))]
pub struct HookEvent {
    pub vmid: VmId,
    pub kind: HookEventKind,
    pub vars: Vec<(&'static str, String)>,
}

impl HookEvent {
    /// Value of variable `key` (full `OOMMASTER_*` name), if set.
    #[cfg(all(test, feature = "hook"))]
    pub fn var(&self, key: &str) -> Option<&str> {
        self.vars
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v.as_str())
    }
}

/// Builds (does not spawn) the command for `argv` and `ev`: cleared
/// environment, `/` as cwd, stdio on `/dev/null`, own process group.
#[cfg(feature = "hook")]
pub fn build_command(argv: &[String], ev: &HookEvent, dry_run: bool) -> Command {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let mut cmd = Command::new(&argv[0]);
    cmd.args(&argv[1..])
        .env_clear()
        .env("PATH", HOOK_PATH)
        .env("OOMMASTER_EVENT", ev.kind.as_str())
        .env("OOMMASTER_CT", ev.vmid.to_string())
        .env("OOMMASTER_DRY_RUN", if dry_run { "1" } else { "0" })
        .env(
            "OOMMASTER_TIME",
            format!("{}.{:06}", now.as_secs(), now.subsec_micros()),
        )
        .envs(ev.vars.iter().map(|(k, v)| (k, v)))
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0);
    cmd
}

#[cfg(feature = "hook")]
struct Running {
    child: Child,
    kind: HookEventKind,
    vmid: VmId,
    started: Instant,
    timed_out: bool,
}

/// Tracks spawned hook programs until they are reaped.
#[cfg(feature = "hook")]
pub struct HookRunner {
    running: Vec<Running>,
}

#[cfg(feature = "hook")]
impl HookRunner {
    pub fn new() -> HookRunner {
        HookRunner {
            running: Vec::with_capacity(MAX_RUNNING_CAP),
        }
    }

    /// Number of hook programs spawned and not yet reaped.
    #[cfg(test)]
    pub fn running(&self) -> usize {
        self.running.len()
    }

    /// Spawns `argv` for `ev` unless `max_running` hooks are already
    /// running (then the event is dropped and logged) or the program fails
    /// its permission check. Never waits for the child.
    pub fn spawn(
        &mut self,
        argv: &[String],
        ev: &HookEvent,
        dry_run: bool,
        max_running: u32,
        logger: &mut Logger,
    ) {
        self.reap(logger);
        let (kind, vmid) = (ev.kind.as_str(), ev.vmid);
        let max = (max_running as usize).min(MAX_RUNNING_CAP);
        if self.running.len() >= max {
            logger.log(
                LogLevel::Warn,
                format_args!(
                    "ev=hook hook={kind} ct={vmid} result=dropped reason=max_running running={}",
                    self.running.len()
                ),
            );
            return;
        }
        if let Err(msg) = check_hook_executable(&argv[0]) {
            logger.log(
                LogLevel::Error,
                format_args!(
                    "ev=hook hook={kind} ct={vmid} result=error error=\"{}: {msg}\"",
                    argv[0]
                ),
            );
            return;
        }
        match build_command(argv, ev, dry_run).spawn() {
            Ok(child) => {
                logger.log(
                    LogLevel::Info,
                    format_args!(
                        "ev=hook hook={kind} ct={vmid} result=started hook_pid={}",
                        child.id()
                    ),
                );
                self.running.push(Running {
                    child,
                    kind: ev.kind,
                    vmid,
                    started: Instant::now(),
                    timed_out: false,
                });
            }
            Err(e) => logger.log(
                LogLevel::Error,
                format_args!(
                    "ev=hook hook={kind} ct={vmid} result=error error=\"{}: {e}\"",
                    argv[0]
                ),
            ),
        }
    }

    /// Housekeeping (1 Hz): reaps finished hooks and SIGKILLs the process
    /// group of any that has run for `timeout` or longer (reaped on a
    /// later tick once it has actually died).
    pub fn tick(&mut self, now: Instant, timeout: Duration, logger: &mut Logger) {
        self.reap(logger);
        for r in self.running.iter_mut().filter(|r| !r.timed_out) {
            if now.saturating_duration_since(r.started) < timeout {
                continue;
            }
            r.timed_out = true;
            logger.log(
                LogLevel::Warn,
                format_args!(
                    "ev=hook hook={} ct={} result=timeout hook_pid={} timeout_ms={}",
                    r.kind.as_str(),
                    r.vmid,
                    r.child.id(),
                    timeout.as_millis()
                ),
            );
            // The group may already be gone (or the hook may have moved
            // itself into another one); the direct kill covers the hook
            // process itself either way. The child is unreaped, so its pid
            // can't have been reused.
            let _ = kill_process_group(Pid::from_child(&r.child), Signal::KILL);
            let _ = r.child.kill();
        }
    }

    fn reap(&mut self, logger: &mut Logger) {
        self.running.retain_mut(|r| {
            let status = match r.child.try_wait() {
                Ok(None) => return true,
                Ok(Some(s)) => s,
                Err(e) => {
                    logger.log(
                        LogLevel::Error,
                        format_args!(
                            "ev=hook hook={} ct={} result=error error=\"wait: {e}\"",
                            r.kind.as_str(),
                            r.vmid
                        ),
                    );
                    return false;
                }
            };
            let after_ms = r.started.elapsed().as_millis();
            let (lvl, what, val) = match (status.code(), status.signal()) {
                (Some(0), _) => (LogLevel::Info, "status", 0),
                (Some(c), _) => (LogLevel::Warn, "status", c),
                (None, Some(s)) => (LogLevel::Warn, "signal", s),
                (None, None) => (LogLevel::Warn, "status", -1),
            };
            logger.log(
                lvl,
                format_args!(
                    "ev=hook hook={} ct={} result=exit {what}={val} after_ms={after_ms}",
                    r.kind.as_str(),
                    r.vmid
                ),
            );
            false
        });
    }
}

#[cfg(all(test, feature = "hook"))]
mod tests {
    use super::*;
    use crate::config::{LogTarget, LogTimestamp};
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    fn test_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "oommaster-hookrun-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Writes a script and returns the argv to run it. Run via `/bin/sh`
    /// rather than exec'ing the file itself: with parallel test threads,
    /// another thread's `fork()` can briefly inherit our still-open write
    /// fd and make an `execve` of the script fail with `ETXTBSY` (a
    /// test-harness race; the daemon itself is single-threaded and never
    /// writes its hook).
    fn script(dir: &Path, body: &str) -> Vec<String> {
        let p = dir.join("hook.sh");
        std::fs::write(&p, format!("{body}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
        vec!["/bin/sh".to_string(), p.to_str().unwrap().to_string()]
    }

    fn file_logger(dir: &Path) -> (Logger, PathBuf) {
        let log = dir.join("log");
        let l = Logger::new(
            &LogTarget::File(log.clone()),
            LogLevel::Debug,
            LogTimestamp::None,
        )
        .unwrap();
        (l, log)
    }

    fn kill_event() -> HookEvent {
        HookEvent {
            vmid: 101,
            kind: HookEventKind::Kill,
            vars: vec![
                ("OOMMASTER_PID", "4242".to_string()),
                ("OOMMASTER_CMDLINE", "java -jar 'x y' $(id)".to_string()),
            ],
        }
    }

    /// Ticks until every hook is reaped (bounded, so a bug fails instead
    /// of hanging the test run).
    fn wait_all(r: &mut HookRunner, timeout: Duration, logger: &mut Logger) {
        for _ in 0..500 {
            r.tick(Instant::now(), timeout, logger);
            if r.running() == 0 {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("hooks still running");
    }

    #[test]
    fn hook_gets_args_and_exactly_the_minimal_environment() {
        let dir = test_dir("env");
        let out = dir.join("out");
        let prog = script(
            &dir,
            &format!("{{ echo \"args=$*\"; env | sort; }} > {}", out.display()),
        );
        let (mut logger, log) = file_logger(&dir);
        let mut r = HookRunner::new();
        let mut argv = prog;
        argv.extend(["--to".to_string(), "ops".to_string()]);
        r.spawn(&argv, &kill_event(), true, 4, &mut logger);
        wait_all(&mut r, Duration::from_secs(10), &mut logger);

        let got = std::fs::read_to_string(&out).unwrap();
        assert!(got.contains("args=--to ops\n"), "{got}");
        assert!(got.contains("OOMMASTER_EVENT=kill\n"), "{got}");
        assert!(got.contains("OOMMASTER_CT=101\n"), "{got}");
        assert!(got.contains("OOMMASTER_DRY_RUN=1\n"), "{got}");
        assert!(got.contains("OOMMASTER_PID=4242\n"), "{got}");
        assert!(
            got.contains("OOMMASTER_CMDLINE=java -jar 'x y' $(id)\n"),
            "untrusted value must arrive verbatim, uninterpreted: {got}"
        );
        assert!(got.contains("OOMMASTER_TIME="), "{got}");
        assert!(got.contains(&format!("PATH={HOOK_PATH}\n")), "{got}");
        // Nothing from the test runner's environment (HOME, USER, CARGO_*...).
        for line in got.lines().skip(1) {
            let key = line.split('=').next().unwrap();
            assert!(
                key == "PATH"
                    || key == "PWD"
                    || key == "SHLVL"
                    || key == "_"
                    || key.starts_with("OOMMASTER_"),
                "unexpected env var leaked into hook: {line}"
            );
        }
        let log = std::fs::read_to_string(log).unwrap();
        assert!(
            log.contains("ev=hook hook=kill ct=101 result=started"),
            "{log}"
        );
        assert!(
            log.contains("ev=hook hook=kill ct=101 result=exit status=0"),
            "{log}"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn hook_does_not_inherit_the_daemons_blocked_signal_mask() {
        let dir = test_dir("sigmask");
        let out = dir.join("out");
        let prog = script(
            &dir,
            &format!("grep SigBlk /proc/self/status > {}", out.display()),
        );
        let (mut logger, _) = file_logger(&dir);
        // Same blocking the daemon does for its signalfd, on this test thread.
        let _sigfd = crate::sys::signal_fd().unwrap();
        let mut r = HookRunner::new();
        r.spawn(&prog, &kill_event(), false, 4, &mut logger);
        wait_all(&mut r, Duration::from_secs(10), &mut logger);
        let got = std::fs::read_to_string(&out).unwrap();
        assert_eq!(got.trim(), "SigBlk:\t0000000000000000", "{got}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn nonzero_exit_is_logged_as_warning() {
        let dir = test_dir("fail");
        let prog = script(&dir, "exit 3");
        let (mut logger, log) = file_logger(&dir);
        let mut r = HookRunner::new();
        r.spawn(&prog, &kill_event(), false, 4, &mut logger);
        wait_all(&mut r, Duration::from_secs(10), &mut logger);
        let log = std::fs::read_to_string(log).unwrap();
        assert!(
            log.contains("lvl=warn ev=hook hook=kill ct=101 result=exit status=3"),
            "{log}"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn hanging_hook_and_its_children_are_killed_on_timeout() {
        let dir = test_dir("timeout");
        let pidfile = dir.join("grandchild");
        // A grandchild in the same process group, like a hung `curl`.
        let prog = script(
            &dir,
            &format!("sleep 60 & echo $! > {}; wait", pidfile.display()),
        );
        let (mut logger, log) = file_logger(&dir);
        let mut r = HookRunner::new();
        r.spawn(&prog, &kill_event(), false, 4, &mut logger);
        while !pidfile.exists() || std::fs::read_to_string(&pidfile).unwrap().trim().is_empty() {
            std::thread::sleep(Duration::from_millis(10));
        }
        let grandchild: i32 = std::fs::read_to_string(&pidfile)
            .unwrap()
            .trim()
            .parse()
            .unwrap();

        r.tick(Instant::now(), Duration::from_secs(60), &mut logger);
        assert_eq!(r.running(), 1, "must not be killed before its timeout");
        wait_all(&mut r, Duration::ZERO, &mut logger);

        let log = std::fs::read_to_string(log).unwrap();
        assert!(
            log.contains("ev=hook hook=kill ct=101 result=timeout"),
            "{log}"
        );
        assert!(log.contains("result=exit signal=9"), "{log}");
        // The grandchild got SIGKILL via the process group; it's reparented
        // (not our child), so poll its /proc entry until it's gone or a zombie.
        let stat = format!("/proc/{grandchild}/stat");
        let mut gone = false;
        for _ in 0..200 {
            match std::fs::read_to_string(&stat) {
                Err(_) => gone = true,
                Ok(s) if s.contains(") Z ") => gone = true,
                Ok(_) => {}
            }
            if gone {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(gone, "grandchild {grandchild} survived the timeout kill");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn events_beyond_max_running_are_dropped() {
        let dir = test_dir("max");
        let prog = script(&dir, "sleep 5");
        let (mut logger, log) = file_logger(&dir);
        let mut r = HookRunner::new();
        let argv = prog;
        r.spawn(&argv, &kill_event(), false, 2, &mut logger);
        r.spawn(&argv, &kill_event(), false, 2, &mut logger);
        r.spawn(&argv, &kill_event(), false, 2, &mut logger);
        assert_eq!(r.running(), 2);
        let content = std::fs::read_to_string(&log).unwrap();
        assert_eq!(content.matches("result=started").count(), 2, "{content}");
        assert!(
            content.contains("result=dropped reason=max_running running=2"),
            "{content}"
        );
        wait_all(&mut r, Duration::ZERO, &mut logger);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn insecure_or_missing_program_is_refused_at_spawn_time() {
        let dir = test_dir("insecure");
        // Exec'd directly (not via /bin/sh): the check is on argv[0].
        let prog = script(&dir, "exit 0").pop().unwrap();
        std::fs::set_permissions(&prog, std::fs::Permissions::from_mode(0o777)).unwrap();
        let (mut logger, log) = file_logger(&dir);
        let mut r = HookRunner::new();
        r.spawn(&[prog], &kill_event(), false, 4, &mut logger);
        let missing = dir.join("nope").to_str().unwrap().to_string();
        r.spawn(&[missing], &kill_event(), false, 4, &mut logger);
        assert_eq!(r.running(), 0);
        let content = std::fs::read_to_string(&log).unwrap();
        assert_eq!(content.matches("lvl=error ev=hook").count(), 2, "{content}");
        assert!(content.contains("group/world-writable"), "{content}");
        std::fs::remove_dir_all(&dir).ok();
    }
}
