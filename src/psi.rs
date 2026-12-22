//! `memory.pressure` (PSI): running-average parsing (used by `--observe`
//! and the `avg10_pct` gate) and trigger registration (write a threshold
//! string, then the caller `epoll`s the same fd for `EPOLLPRI`; the actual
//! `epoll` loop lives in `daemon`, this module only arms the kernel-side
//! trigger). [`StallMeter`] makes the same decision from periodic reads,
//! for when a trigger can't be registered.

#![deny(unsafe_code)]

use crate::config::PsiKind;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(Debug)]
pub enum PsiError {
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    /// A syntax problem at a specific line (1-based) of the file's text.
    At { line: usize, msg: String },
}

impl fmt::Display for PsiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PsiError::Io { path, source } => write!(f, "{}: {source}", path.display()),
            PsiError::At { line, msg } => write!(f, "line {line}: {msg}"),
        }
    }
}

/// One `some`/`full` line's running averages and cumulative stall time
/// (microseconds, per `Documentation/accounting/psi.rst`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PsiAverages {
    pub avg10: f32,
    pub avg60: f32,
    pub avg300: f32,
    pub total_us: u64,
}

/// A full `memory.pressure` read. `full` is `None` if the file has no
/// `full` line: real kernels always report both for `memory`, but the
/// parser doesn't assume it (the PSI file format has varied across kernel
/// versions).
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct PressureSnapshot {
    pub some: Option<PsiAverages>,
    pub full: Option<PsiAverages>,
}

impl PressureSnapshot {
    /// The cumulative stall time of the `kind` line, if the file had one.
    pub fn total_us(&self, kind: PsiKind) -> Option<u64> {
        match kind {
            PsiKind::Some => self.some,
            PsiKind::Full => self.full,
        }
        .map(|a| a.total_us)
    }
}

fn parse_f32(line_no: usize, value: &str) -> Result<f32, PsiError> {
    value.trim().parse().map_err(|_| PsiError::At {
        line: line_no,
        msg: format!("invalid number '{value}'"),
    })
}

fn missing(line_no: usize, field: &str) -> PsiError {
    PsiError::At {
        line: line_no,
        msg: format!("missing '{field}'"),
    }
}

/// Parses the `key=value` fields after a line's leading `some`/`full` tag,
/// e.g. `avg10=0.00 avg60=0.00 avg300=0.00 total=0`.
fn parse_fields(line_no: usize, fields: &str) -> Result<PsiAverages, PsiError> {
    let mut avg10 = None;
    let mut avg60 = None;
    let mut avg300 = None;
    let mut total_us = None;
    for field in fields.split_whitespace() {
        let (key, value) = field.split_once('=').ok_or_else(|| PsiError::At {
            line: line_no,
            msg: format!("malformed field '{field}'"),
        })?;
        match key {
            "avg10" => avg10 = Some(parse_f32(line_no, value)?),
            "avg60" => avg60 = Some(parse_f32(line_no, value)?),
            "avg300" => avg300 = Some(parse_f32(line_no, value)?),
            "total" => {
                total_us = Some(value.trim().parse::<u64>().map_err(|_| PsiError::At {
                    line: line_no,
                    msg: format!("invalid total '{value}'"),
                })?)
            }
            _ => {} // tolerant of fields a newer kernel might add
        }
    }
    Ok(PsiAverages {
        avg10: avg10.ok_or_else(|| missing(line_no, "avg10"))?,
        avg60: avg60.ok_or_else(|| missing(line_no, "avg60"))?,
        avg300: avg300.ok_or_else(|| missing(line_no, "avg300"))?,
        total_us: total_us.ok_or_else(|| missing(line_no, "total"))?,
    })
}

/// Parses the full contents of a `memory.pressure` (or
/// `/proc/pressure/memory`) file. Pure function over text so it is
/// unit-testable without touching the filesystem; [`read_pressure`] wraps
/// it with file I/O.
pub fn parse_pressure(text: &str) -> Result<PressureSnapshot, PsiError> {
    let mut snapshot = PressureSnapshot::default();
    for (idx, line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let Some((tag, fields)) = line.split_once(' ') else {
            continue;
        };
        match tag {
            "some" => snapshot.some = Some(parse_fields(line_no, fields)?),
            "full" => snapshot.full = Some(parse_fields(line_no, fields)?),
            _ => {} // unknown tag: forward-compatible, ignore
        }
    }
    Ok(snapshot)
}

/// Reads and parses a container's `memory.pressure` file.
pub fn read_pressure(ct_path: &Path) -> Result<PressureSnapshot, PsiError> {
    let path = ct_path.join("memory.pressure");
    let text = std::fs::read_to_string(&path).map_err(|e| PsiError::Io {
        path: path.clone(),
        source: e,
    })?;
    parse_pressure(&text)
}

/// Checks that the kernel provides per-cgroup PSI by reading
/// `memory.pressure` of `ct_root`, the parent cgroup of all containers.
/// Without it neither triggers nor polling can see any pressure, so the
/// daemon would run without protecting anything.
pub fn check_available(ct_root: &Path) -> Result<(), PsiError> {
    read_pressure(ct_root).map(|_| ())
}

/// How much earlier than a full window a poll may come and still close
/// it. The 1 Hz tick jitters by some milliseconds; without this slack a
/// tick at 0.999 s would leave a 1 s window open for another second.
const POLL_SLACK: Duration = Duration::from_millis(100);

/// Userspace stand-in for a kernel PSI trigger: fed the cumulative
/// `total=` stall counter from time to time, it reports whether "`stall`
/// within `window`" was reached, at most once per window.
///
/// The counter is used rather than `avg10` so that `stall` and `window`
/// keep exactly the meaning they have for a trigger. Differences: windows
/// are consecutive, not sliding, and one shorter than the polling interval
/// is judged by the average stall over that interval.
#[derive(Debug)]
pub struct StallMeter {
    stall: Duration,
    window: Duration,
    /// When the current window began, and the counter's value then.
    start: Instant,
    start_total_us: u64,
}

impl StallMeter {
    pub fn new(stall: Duration, window: Duration, now: Instant, total_us: u64) -> StallMeter {
        StallMeter {
            stall,
            window,
            start: now,
            start_total_us: total_us,
        }
    }

    /// Feeds one sample. Returns `true` if it completes a window in which
    /// the stall threshold was reached.
    pub fn record(&mut self, now: Instant, total_us: u64) -> bool {
        let elapsed = now.saturating_duration_since(self.start);
        if elapsed + POLL_SLACK < self.window {
            return false;
        }
        // A counter that went backwards counts as no stall.
        let stalled_us = total_us.saturating_sub(self.start_total_us);
        self.start = now;
        self.start_total_us = total_us;
        // stalled / elapsed >= stall / window, without dividing.
        u128::from(stalled_us) * self.window.as_micros()
            >= self.stall.as_micros() * elapsed.as_micros()
    }
}

/// The threshold string documented in `Documentation/accounting/psi.rst`,
/// e.g. `"full 150000 1000000\0"`, with a trailing NUL, matching the kernel
/// doc's own example (`write(fd, trig, strlen(trig) + 1)`), though in
/// practice the kernel parser does not require one.
fn format_trigger(kind: PsiKind, stall: Duration, window: Duration) -> String {
    let kind_str = match kind {
        PsiKind::Some => "some",
        PsiKind::Full => "full",
    };
    format!("{kind_str} {} {}\0", stall.as_micros(), window.as_micros())
}

/// Registers a PSI trigger on a container's `memory.pressure`: opens the
/// file `O_RDWR|O_NONBLOCK` and writes the threshold string. The kernel
/// keeps the trigger armed for the lifetime of the returned `File`;
/// dropping (closing) it disarms the trigger. The caller is expected to
/// register this same fd with `epoll` for `EPOLLPRI`; that part is
/// `daemon`'s event loop, not this module.
///
/// A second trigger write on the same fd fails with `EBUSY` (the kernel
/// allows only one trigger per fd); a `window` outside the kernel's
/// 500ms-10s range, or a `stall` greater than `window`, fails with
/// `EINVAL`. Both surface as `PsiError::Io`.
pub fn register_trigger(
    ct_path: &Path,
    kind: PsiKind,
    stall: Duration,
    window: Duration,
) -> Result<File, PsiError> {
    let path = ct_path.join("memory.pressure");
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&path)
        .map_err(|e| PsiError::Io {
            path: path.clone(),
            source: e,
        })?;
    let trigger = format_trigger(kind, stall, window);
    file.write_all(trigger.as_bytes())
        .map_err(|e| PsiError::Io { path, source: e })?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOTH_LINES: &str = "\
some avg10=1.50 avg60=0.75 avg300=0.10 total=123456
full avg10=0.20 avg60=0.05 avg300=0.01 total=9000
";

    #[test]
    fn parses_both_lines() {
        let snap = parse_pressure(BOTH_LINES).unwrap();
        let some = snap.some.unwrap();
        assert_eq!(some.avg10, 1.50);
        assert_eq!(some.avg60, 0.75);
        assert_eq!(some.avg300, 0.10);
        assert_eq!(some.total_us, 123456);

        let full = snap.full.unwrap();
        assert_eq!(full.avg10, 0.20);
        assert_eq!(full.total_us, 9000);
    }

    #[test]
    fn some_only_leaves_full_none() {
        let snap = parse_pressure("some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n").unwrap();
        assert!(snap.some.is_some());
        assert!(snap.full.is_none());
    }

    #[test]
    fn empty_file_yields_both_none() {
        let snap = parse_pressure("").unwrap();
        assert_eq!(snap, PressureSnapshot::default());
    }

    #[test]
    fn unknown_tag_is_ignored() {
        let snap = parse_pressure("irq avg10=5.00 avg60=5.00 avg300=5.00 total=1\n").unwrap();
        assert_eq!(snap, PressureSnapshot::default());
    }

    #[test]
    fn extra_unknown_field_is_tolerated() {
        // A hypothetical future kernel field must not break parsing.
        let snap = parse_pressure("some avg10=0.00 avg60=0.00 avg300=0.00 total=0 avg3600=0.00\n")
            .unwrap();
        assert!(snap.some.is_some());
    }

    #[test]
    fn rejects_missing_field() {
        let err = parse_pressure("some avg10=0.00 avg60=0.00 total=0\n").unwrap_err();
        assert!(matches!(err, PsiError::At { .. }));
        assert!(err.to_string().contains("missing 'avg300'"));
    }

    #[test]
    fn rejects_malformed_field() {
        let err = parse_pressure("some avg10 avg60=0.00 avg300=0.00 total=0\n").unwrap_err();
        assert!(err.to_string().contains("malformed field"));
    }

    #[test]
    fn rejects_garbage_number() {
        let err =
            parse_pressure("some avg10=notanumber avg60=0.00 avg300=0.00 total=0\n").unwrap_err();
        assert!(err.to_string().contains("invalid number"));
    }

    #[test]
    fn rejects_garbage_total() {
        let err = parse_pressure("some avg10=0.00 avg60=0.00 avg300=0.00 total=notanumber\n")
            .unwrap_err();
        assert!(err.to_string().contains("invalid total"));
    }

    #[test]
    fn format_trigger_matches_kernel_doc_shape() {
        let s = format_trigger(
            PsiKind::Full,
            Duration::from_millis(150),
            Duration::from_secs(1),
        );
        assert_eq!(s, "full 150000 1000000\0");
    }

    #[test]
    fn format_trigger_uses_some_tag() {
        let s = format_trigger(
            PsiKind::Some,
            Duration::from_millis(300),
            Duration::from_secs(2),
        );
        assert_eq!(s, "some 300000 2000000\0");
    }

    #[test]
    fn register_trigger_errors_on_missing_container() {
        let dir = std::env::temp_dir().join(format!(
            "oommaster-psi-trigger-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let err = register_trigger(
            &dir,
            PsiKind::Full,
            Duration::from_millis(150),
            Duration::from_secs(1),
        )
        .unwrap_err();
        assert!(matches!(err, PsiError::Io { .. }));
    }

    #[test]
    fn read_pressure_errors_on_missing_file() {
        let dir = std::env::temp_dir().join(format!(
            "oommaster-psi-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let err = read_pressure(&dir).unwrap_err();
        assert!(matches!(err, PsiError::Io { .. }));
    }

    #[test]
    fn total_us_picks_the_requested_line() {
        let snap = parse_pressure(BOTH_LINES).unwrap();
        assert_eq!(snap.total_us(PsiKind::Some), Some(123456));
        assert_eq!(snap.total_us(PsiKind::Full), Some(9000));
        assert_eq!(
            PressureSnapshot::default().total_us(PsiKind::Full),
            None,
            "a missing line is not a zero counter"
        );
    }

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    /// 150 ms in 1 s, starting from a non-zero counter.
    fn meter() -> (StallMeter, Instant) {
        let t0 = Instant::now();
        (StallMeter::new(ms(150), ms(1000), t0, 5_000_000), t0)
    }

    #[test]
    fn stall_meter_fires_at_the_threshold_but_not_below() {
        let (mut m, t0) = meter();
        assert!(m.record(t0 + ms(1000), 5_150_000));
        let (mut m, t0) = meter();
        assert!(!m.record(t0 + ms(1000), 5_149_999));
    }

    #[test]
    fn stall_meter_ignores_stall_from_before_it_started() {
        let (mut m, t0) = meter();
        assert!(!m.record(t0 + ms(1000), 5_000_000));
    }

    #[test]
    fn stall_meter_measures_each_window_separately() {
        let (mut m, t0) = meter();
        assert!(m.record(t0 + ms(1000), 5_900_000));
        assert!(
            !m.record(t0 + ms(2000), 5_900_000),
            "stall already reported must not count again"
        );
        assert!(m.record(t0 + ms(3000), 6_100_000));
    }

    #[test]
    fn stall_meter_waits_for_a_window_longer_than_the_poll_interval() {
        let t0 = Instant::now();
        let mut m = StallMeter::new(ms(300), ms(2000), t0, 0);
        assert!(!m.record(t0 + ms(1000), 1_000_000), "window still open");
        assert!(m.record(t0 + ms(2000), 1_000_000));
    }

    #[test]
    fn stall_meter_tolerates_a_slightly_early_tick() {
        let (mut m, t0) = meter();
        assert!(m.record(t0 + ms(995), 5_500_000));
        let (mut m, t0) = meter();
        assert!(!m.record(t0 + ms(500), 5_500_000), "far too early");
    }

    #[test]
    fn stall_meter_scales_a_late_tick_and_a_short_window() {
        // 300 ms in 3 s is 10%, below 150 ms in 1 s.
        let (mut m, t0) = meter();
        assert!(!m.record(t0 + ms(3000), 5_300_000));
        // A 500 ms window polled once a second: 75 ms per 500 ms.
        let t0 = Instant::now();
        let mut m = StallMeter::new(ms(75), ms(500), t0, 0);
        assert!(m.record(t0 + ms(1000), 150_000));
        assert!(!m.record(t0 + ms(2000), 290_000));
    }

    #[test]
    fn stall_meter_treats_a_counter_going_backwards_as_no_stall() {
        let (mut m, t0) = meter();
        assert!(!m.record(t0 + ms(1000), 10));
        assert!(m.record(t0 + ms(2000), 200_010), "recovers afterwards");
    }

    #[test]
    fn check_available_needs_a_readable_pressure_file() {
        let dir = std::env::temp_dir().join(format!("oommaster-psi-avail-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(check_available(&dir).is_err());
        std::fs::write(dir.join("memory.pressure"), "garbage without fields\n").unwrap();
        assert!(check_available(&dir).is_ok(), "unknown lines are ignored");
        std::fs::write(dir.join("memory.pressure"), "full avg10=x\n").unwrap();
        assert!(check_available(&dir).is_err());
        std::fs::write(dir.join("memory.pressure"), BOTH_LINES).unwrap();
        assert!(check_available(&dir).is_ok());
        std::fs::remove_dir_all(&dir).ok();
    }
}
