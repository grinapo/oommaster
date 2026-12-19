//! Thin safe wrappers around the handful of libc calls that have no safe
//! `rustix` equivalent we use. All `unsafe` in this crate is confined to
//! this module; every other module carries
//! `#![deny(unsafe_code)]`.

use std::os::fd::{FromRawFd, OwnedFd};

/// A signal decoded off a [`signal_fd`] fd.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signal {
    Hup,
    Usr1,
    Term,
    Int,
    /// Reported but not one `signal_fd` was asked to deliver; shouldn't
    /// happen in practice since the mask only ever contains the four
    /// signals above, but decoding stays total rather than panicking on an
    /// unexpected `ssi_signo`.
    Other(i32),
}

/// Blocks `SIGHUP`/`SIGUSR1`/`SIGTERM`/`SIGINT` on the calling thread (so
/// their default disposition, terminating the process, no longer applies)
/// and returns a `signalfd` that reports them instead. Must
/// be called before `mlockall`/capability-drop like the rest of startup,
/// and only once: this daemon is single-threaded, so there is only one
/// thread whose mask needs changing.
pub fn signal_fd() -> std::io::Result<OwnedFd> {
    // SAFETY: `set` is a local `sigset_t` fully initialized by
    // `sigemptyset` before any `sigaddset` call touches it, and never read
    // except through `sigprocmask`/`signalfd`, both of which take it by
    // const pointer and copy out of it rather than retaining the pointer.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGHUP);
        libc::sigaddset(&mut set, libc::SIGUSR1);
        libc::sigaddset(&mut set, libc::SIGTERM);
        libc::sigaddset(&mut set, libc::SIGINT);
        if libc::sigprocmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let fd = libc::signalfd(-1, &set, libc::SFD_NONBLOCK | libc::SFD_CLOEXEC);
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // `signalfd` returned a valid, freshly-opened fd we exclusively own.
        Ok(OwnedFd::from_raw_fd(fd))
    }
}

/// Drains every pending `signalfd_siginfo` record on `fd`, decoding and
/// appending each to `out`. Best-effort like the daemon's timerfd drain: a
/// read that doesn't return a full record (either `EAGAIN`, meaning
/// nothing more is pending, or a short read, which `signalfd` never
/// actually produces) just stops the loop.
pub fn read_signals(fd: &OwnedFd, out: &mut Vec<Signal>) {
    loop {
        let mut info: libc::signalfd_siginfo = unsafe { std::mem::zeroed() };
        // SAFETY: `info` is a local, zeroed, fixed-size buffer; the slice
        // borrows it for exactly the duration of this `read` call and does
        // not outlive it.
        let buf = unsafe {
            std::slice::from_raw_parts_mut(
                (&mut info as *mut libc::signalfd_siginfo).cast::<u8>(),
                std::mem::size_of::<libc::signalfd_siginfo>(),
            )
        };
        let want = buf.len();
        match rustix::io::read(fd, buf) {
            Ok(n) if n == want => out.push(match info.ssi_signo as i32 {
                libc::SIGHUP => Signal::Hup,
                libc::SIGUSR1 => Signal::Usr1,
                libc::SIGTERM => Signal::Term,
                libc::SIGINT => Signal::Int,
                other => Signal::Other(other),
            }),
            _ => break,
        }
    }
}

/// Broken-down local civil time for `unix_secs` (seconds since the Unix
/// epoch), via `localtime_r(3)` so the process's configured timezone and
/// DST rules apply. Returns `(year, month, day, hour, min, sec)` with
/// `month` and `day` 1-based. Only with the `localtime` feature: without
/// it LTO drops musl's timezone parser and `/etc/localtime` is never read.
#[cfg(feature = "localtime")]
pub fn local_civil_time(unix_secs: i64) -> (i32, u32, u32, u32, u32, u32) {
    // `time_t` is deprecated on musl only as a heads-up that it will widen
    // to 64 bits in a future `libc` release to match musl itself; it
    // already is 64-bit today; either way an `as` cast from `i64` stays
    // correct once that happens, it just stops needing this `allow`.
    #[allow(deprecated)]
    let t = unix_secs as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: `tm` is a valid, zeroed `libc::tm` that only `localtime_r`
    // writes into for the duration of this call; it takes no ownership of
    // either pointer and retains nothing afterward. `localtime_r` (unlike
    // `localtime`) is reentrant, which matters if this is ever called from
    // more than the single main thread this daemon otherwise uses.
    unsafe {
        libc::localtime_r(&t, &mut tm);
    }
    (
        tm.tm_year + 1900,
        (tm.tm_mon + 1) as u32,
        tm.tm_mday as u32,
        tm.tm_hour as u32,
        tm.tm_min as u32,
        tm.tm_sec as u32,
    )
}

/// Sets the calling (single) thread's scheduling policy to `SCHED_FIFO` at
/// `priority` (1..99, the `rt_priority` setting). No safe `rustix`
/// wrapper exists for `sched_setscheduler` (unlike `nice`/`setpriority`,
/// which `rustix::process` already covers). Callers should treat failure
/// (e.g. `EPERM` because the host's RT group scheduling quota is
/// exhausted or absent) as non-fatal and log it: `rt_priority` is opt-in
/// and the daemon runs fine on `SCHED_OTHER`.
pub fn set_rt_fifo_priority(priority: i32) -> std::io::Result<()> {
    // musl's `sched_param` carries extra private `__reserved*` padding
    // fields (for the SCHED_SPORADIC fields glibc doesn't expose either),
    // so it can't be built as a plain struct literal on every target;
    // zero those out via `..zeroed()` and only set the field we use. A
    // no-op on glibc (single-field struct), hence the lint override.
    #[allow(clippy::needless_update)]
    let param = libc::sched_param {
        sched_priority: priority,
        ..unsafe { std::mem::zeroed() }
    };
    // SAFETY: `param` is `sched_param` with every field either set
    // (`sched_priority`) or zeroed (any target-specific padding), which
    // `sched_setscheduler` only reads from; `pid = 0` targets the calling
    // thread, which is the process's only thread (the daemon is
    // single-threaded).
    let rc = unsafe { libc::sched_setscheduler(0, libc::SCHED_FIFO, &param) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// `cap_user_header_t` for the `_LINUX_CAPABILITY_VERSION_3` (64-bit,
/// two-`cap_user_data_t`) ABI, which every kernel back to 2.6.26 supports
/// (oommaster requires >= 5.14), so there is no need to `capget` first to
/// probe the version the running kernel prefers.
#[repr(C)]
struct CapUserHeader {
    version: u32,
    pid: i32,
}

/// One half of the capability bitmask pair (bits 0..31 or 32..63).
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapUserData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;

// Capability bit numbers (`linux/capability.h`); libc exposes none of
// these, so they're spelled out here rather than pulling in a capability
// crate for four constants.
const CAP_KILL: u32 = 5;
const CAP_IPC_LOCK: u32 = 14;
const CAP_SYS_NICE: u32 = 23;
const CAP_SYS_RESOURCE: u32 = 24;

/// Drops every capability except `CAP_KILL` (signal victim processes),
/// `CAP_SYS_RESOURCE` (custom PSI trigger windows),
/// `CAP_IPC_LOCK` (keep the `mlockall` lock) and `CAP_SYS_NICE` (adjust
/// our own scheduling priority) from the effective and permitted sets.
/// Call once, late in startup, after `mlockall`/`nice`/`rt_priority` are
/// already applied: once dropped, re-acquiring any of the other
/// capabilities is impossible for the life of the process.
pub fn drop_capabilities_to_minimum() -> std::io::Result<()> {
    let mask: u32 =
        (1 << CAP_KILL) | (1 << CAP_IPC_LOCK) | (1 << CAP_SYS_NICE) | (1 << CAP_SYS_RESOURCE);
    let header = CapUserHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0, // calling process
    };
    let data = [
        CapUserData {
            effective: mask,
            permitted: mask,
            inheritable: 0,
        },
        CapUserData::default(), // bits 32..63: none of our four constants live here
    ];
    // SAFETY: `header` and `data` are valid, correctly sized local
    // buffers matching the `_LINUX_CAPABILITY_VERSION_3` ABI (one header,
    // two `cap_user_data_t` entries); `capset` only reads from both and
    // the pointers do not outlive this call.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_capset,
            &header as *const CapUserHeader,
            data.as_ptr(),
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(feature = "localtime")]
    fn epoch_is_1970_01_01_utc_or_later_local_equivalent() {
        // We can't assume a specific TZ in CI, but local civil time for
        // the epoch must still be a valid, sane broken-down time: a year
        // within a day of 1970 (a timezone offset can shift the date by
        // at most a day), and all fields in their valid ranges.
        let (y, mo, d, h, mi, s) = local_civil_time(0);
        assert!((1969..=1970).contains(&y));
        assert!((1..=12).contains(&mo));
        assert!((1..=31).contains(&d));
        assert!(h <= 23);
        assert!(mi <= 59);
        assert!(s <= 59);
    }

    #[test]
    fn signal_fd_reports_a_raised_signal_as_decoded() {
        let fd = signal_fd().expect("signal_fd");
        // SIGUSR1 is blocked on this thread as of the call above, so
        // raising it just leaves it pending for the signalfd to report,
        // instead of invoking the default "terminate" disposition.
        unsafe {
            libc::raise(libc::SIGUSR1);
        }
        let mut signals = Vec::new();
        read_signals(&fd, &mut signals);
        assert_eq!(signals, vec![Signal::Usr1]);
    }

    #[test]
    fn read_signals_returns_nothing_when_none_are_pending() {
        let fd = signal_fd().expect("signal_fd");
        let mut signals = Vec::new();
        read_signals(&fd, &mut signals);
        assert!(signals.is_empty());
    }

    #[test]
    #[cfg(feature = "localtime")]
    fn is_monotonic_with_the_unix_clock() {
        let a = local_civil_time(1_700_000_000);
        let b = local_civil_time(1_700_000_001);
        // One second later never produces an earlier broken-down time.
        assert!(b >= a);
    }

    /// `geteuid() == 0` isn't itself proof of `CAP_SYS_NICE`/`RLIMIT_RTPRIO`
    /// (capabilities can be dropped while still root, as this very module
    /// lets the daemon do to itself), but it's the best proxy available
    /// without parsing `/proc/self/status`'s `CapEff:` line just for a
    /// test, and in practice `cargo test` either runs as a real root with
    /// full capabilities or as an unprivileged user with none.
    fn running_privileged() -> bool {
        unsafe { libc::geteuid() == 0 }
    }

    #[test]
    fn set_rt_fifo_priority_succeeds_privileged_fails_cleanly_otherwise() {
        let result = set_rt_fifo_priority(1);
        if running_privileged() {
            assert!(result.is_ok(), "expected success as root: {result:?}");
            // `pid = 0` only touches this test's own thread (Linux
            // scheduling policy is per-thread), so restoring it here can't
            // affect any other test running concurrently in this binary.
            let other = libc::sched_param { sched_priority: 0 };
            unsafe {
                libc::sched_setscheduler(0, libc::SCHED_OTHER, &other);
            }
        } else {
            // No `CAP_SYS_NICE` and (checked separately, on the dev
            // machine this was written on) `RLIMIT_RTPRIO == 0`: the
            // kernel must refuse this, not silently do nothing or panic
            // on a malformed `sched_param`.
            let err = result.expect_err("expected EPERM without CAP_SYS_NICE/RLIMIT_RTPRIO");
            assert_eq!(err.raw_os_error(), Some(libc::EPERM));
        }
    }

    #[test]
    fn drop_capabilities_to_minimum_succeeds_privileged_fails_cleanly_otherwise() {
        let result = drop_capabilities_to_minimum();
        if running_privileged() {
            assert!(result.is_ok(), "expected success as root: {result:?}");
        } else {
            // An unprivileged thread's permitted set is empty, so asking
            // for *any* bit in the new permitted set (regardless of
            // which four capabilities they are) can only fail with
            // EPERM; a different errno (e.g. EINVAL from a malformed
            // `cap_user_header_t`/`cap_user_data_t`) would mean the ABI
            // struct layout above is wrong, not that this test is
            // environment-sensitive.
            let err =
                result.expect_err("expected EPERM: permitted set exceeds current permitted set");
            assert_eq!(err.raw_os_error(), Some(libc::EPERM));
        }
    }
}
