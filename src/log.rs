//! Event-stream logging for the running daemon: fixed `key=value` lines to
//! stderr, syslog (`/dev/log`) or a file. Startup/CLI
//! errors (bad arguments, unreadable config) are reported directly via
//! `eprintln!` in `main.rs`/`report.rs` instead; this module is only for
//! the daemon's own event stream once it is running.
//!
//! No logging framework (keeps the binary small): this is a hand-rolled
//! writer with level filtering, three sinks and an optional timestamp
//! prefix. A reusable scratch buffer is kept on the `Logger` so that once
//! it has grown to fit the longest line seen so far, formatting a line no
//! longer allocates.

#![deny(unsafe_code)]

use crate::config::{LogLevel, LogTarget, LogTimestamp};
#[cfg(feature = "localtime")]
use crate::sys;
use std::fmt::{self, Write as _};
use std::fs::OpenOptions;
use std::io::{self, Write as _};
use std::os::unix::net::UnixDatagram;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// Failure constructing a [`Logger`] (its target can't be opened/connected).
#[derive(Debug)]
pub enum LogError {
    Io(io::Error),
}

impl fmt::Display for LogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LogError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl From<io::Error> for LogError {
    fn from(e: io::Error) -> Self {
        LogError::Io(e)
    }
}

enum Sink {
    Stderr,
    Syslog(UnixDatagram),
    File(std::fs::File),
    /// Discards lines; used only by unit tests that inspect `Logger::buf`
    /// directly and shouldn't also spam the test run's real stderr.
    #[cfg(test)]
    Null,
}

/// A configured log destination with level filtering and an optional
/// timestamp prefix. Not `Clone`/`Sync`: the daemon is single-threaded and
/// owns one `Logger`.
pub struct Logger {
    sink: Sink,
    level: LogLevel,
    timestamp: LogTimestamp,
    buf: String,
}

fn level_str(level: LogLevel) -> &'static str {
    match level {
        LogLevel::Error => "error",
        LogLevel::Warn => "warn",
        LogLevel::Info => "info",
        LogLevel::Debug => "debug",
    }
}

/// Verbosity order, least to most verbose; a line logs when its level's
/// position is `<=` the configured level's position.
fn level_rank(level: LogLevel) -> u8 {
    match level {
        LogLevel::Error => 0,
        LogLevel::Warn => 1,
        LogLevel::Info => 2,
        LogLevel::Debug => 3,
    }
}

/// `<facility*8+severity>` BSD syslog priority (RFC 3164), facility
/// `daemon` (3). Framing is kept minimal (no hostname/tag): syslog is a
/// secondary target here, and the `ev=... key=value` body stays greppable
/// on any target regardless.
fn syslog_priority(level: LogLevel) -> u8 {
    const FACILITY_DAEMON: u8 = 3;
    let severity = match level {
        LogLevel::Error => 3,
        LogLevel::Warn => 4,
        LogLevel::Info => 6,
        LogLevel::Debug => 7,
    };
    FACILITY_DAEMON * 8 + severity
}

/// Days since the Unix epoch -> proleptic Gregorian `(year, month, day)`,
/// `month`/`day` 1-based. Howard Hinnant's `civil_from_days` algorithm
/// (public domain), valid over the full `i64` range; used for
/// `log_timestamp = utc` so UTC formatting needs no libc/timezone call.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d)
}

fn utc_civil_time(unix_secs: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = unix_secs.div_euclid(86_400);
    let secs_of_day = unix_secs.rem_euclid(86_400);
    let (y, mo, d) = civil_from_days(days);
    (
        y,
        mo,
        d,
        (secs_of_day / 3600) as u32,
        (secs_of_day / 60 % 60) as u32,
        (secs_of_day % 60) as u32,
    )
}

/// Renders a `log_timestamp`-style prefix (`"ts=... "`, trailing space
/// included, or nothing for `LogTimestamp::None`) onto `buf`. Pulled out
/// of `Logger::write_timestamp` so `--observe` (`report.rs`) can
/// prefix its own output with the exact same format `ev=...` log lines
/// use, making the two correlatable by eye or grep, without `Logger`'s
/// own sink/level machinery and without allocating a fresh `String` per
/// call on `Logger`'s own hot path (it writes into the caller's reused
/// buffer).
pub fn write_timestamp_into(buf: &mut String, timestamp: LogTimestamp) {
    let secs_nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let unix_secs = secs_nanos.as_secs() as i64;
    let micros = secs_nanos.subsec_micros();
    match timestamp {
        LogTimestamp::None => {}
        #[cfg(feature = "localtime")]
        LogTimestamp::Local => {
            let (y, mo, d, h, mi, s) = sys::local_civil_time(unix_secs);
            let _ = write!(
                buf,
                "ts={y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02}.{micros:06} "
            );
        }
        // Without the `localtime` feature the config rejects `local`, so
        // `Local` can't get here; if it ever did, print UTC (with its `Z`,
        // so the line isn't mislabelled) rather than nothing.
        #[cfg(not(feature = "localtime"))]
        LogTimestamp::Local | LogTimestamp::Utc => {
            let (y, mo, d, h, mi, s) = utc_civil_time(unix_secs);
            let _ = write!(
                buf,
                "ts={y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02}.{micros:06}Z "
            );
        }
        #[cfg(feature = "localtime")]
        LogTimestamp::Utc => {
            let (y, mo, d, h, mi, s) = utc_civil_time(unix_secs);
            let _ = write!(
                buf,
                "ts={y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02}.{micros:06}Z "
            );
        }
    }
}

impl Logger {
    pub fn new(
        target: &LogTarget,
        level: LogLevel,
        timestamp: LogTimestamp,
    ) -> Result<Logger, LogError> {
        let sink = match target {
            LogTarget::Stderr => Sink::Stderr,
            LogTarget::Syslog => {
                let sock = UnixDatagram::unbound()?;
                sock.connect("/dev/log")?;
                Sink::Syslog(sock)
            }
            LogTarget::File(path) => Sink::File(open_log_file(path)?),
        };
        Ok(Logger {
            sink,
            level,
            timestamp,
            buf: String::with_capacity(128),
        })
    }

    /// For tests: a logger whose lines are discarded rather than written
    /// to the real stderr, so test assertions can inspect `buf` without
    /// also polluting the test run's own output.
    #[cfg(test)]
    fn for_test(level: LogLevel, timestamp: LogTimestamp) -> Logger {
        Logger {
            sink: Sink::Null,
            level,
            timestamp,
            buf: String::with_capacity(128),
        }
    }

    pub fn enabled(&self, level: LogLevel) -> bool {
        level_rank(level) <= level_rank(self.level)
    }

    /// Writes one event line: an optional `ts=...` prefix, `lvl=<level>`,
    /// then `body` verbatim (expected to be `ev=... key=value ...`
    /// fields). A no-op when `level` is below the
    /// configured threshold; `body` is a lazily-built `fmt::Arguments`,
    /// so callers can pass `format_args!(...)` without paying formatting
    /// cost on a filtered-out line.
    pub fn log(&mut self, level: LogLevel, body: fmt::Arguments<'_>) {
        if !self.enabled(level) {
            return;
        }
        self.buf.clear();
        self.write_timestamp();
        let _ = write!(self.buf, "lvl={} ", level_str(level));
        let _ = self.buf.write_fmt(body);
        self.flush_line(level);
    }

    fn write_timestamp(&mut self) {
        write_timestamp_into(&mut self.buf, self.timestamp);
    }

    fn flush_line(&mut self, level: LogLevel) {
        match &mut self.sink {
            Sink::Stderr => {
                let _ = writeln!(io::stderr(), "{}", self.buf);
            }
            Sink::File(f) => {
                let _ = writeln!(f, "{}", self.buf);
            }
            Sink::Syslog(sock) => {
                let framed = format!("<{}>oommaster: {}", syslog_priority(level), self.buf);
                let _ = sock.send(framed.as_bytes());
            }
            #[cfg(test)]
            Sink::Null => {}
        }
    }
}

fn open_log_file(path: &Path) -> io::Result<std::fs::File> {
    OpenOptions::new().create(true).append(true).open(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn level_filtering_follows_verbosity_order() {
        let logger = Logger::for_test(LogLevel::Warn, LogTimestamp::None);
        assert!(logger.enabled(LogLevel::Error));
        assert!(logger.enabled(LogLevel::Warn));
        assert!(!logger.enabled(LogLevel::Info));
        assert!(!logger.enabled(LogLevel::Debug));
    }

    #[test]
    fn debug_level_enables_everything() {
        let logger = Logger::for_test(LogLevel::Debug, LogTimestamp::None);
        assert!(logger.enabled(LogLevel::Error));
        assert!(logger.enabled(LogLevel::Debug));
    }

    #[test]
    fn body_is_appended_verbatim_after_the_level() {
        let mut logger = Logger::for_test(LogLevel::Info, LogTimestamp::None);
        logger.log(
            LogLevel::Info,
            format_args!("ev=pressure ct=101 level=hard events=3/10s"),
        );
        assert_eq!(
            logger.buf,
            "lvl=info ev=pressure ct=101 level=hard events=3/10s"
        );
    }

    #[test]
    fn filtered_out_level_does_not_touch_the_buffer() {
        let mut logger = Logger::for_test(LogLevel::Error, LogTimestamp::None);
        logger.buf.push_str("sentinel");
        logger.log(LogLevel::Debug, format_args!("ev=should_not_appear"));
        assert_eq!(logger.buf, "sentinel");
    }

    #[test]
    fn none_timestamp_omits_ts_field() {
        let mut logger = Logger::for_test(LogLevel::Info, LogTimestamp::None);
        logger.log(LogLevel::Info, format_args!("ev=x"));
        assert!(!logger.buf.contains("ts="));
    }

    #[test]
    fn utc_timestamp_has_expected_shape() {
        let mut logger = Logger::for_test(LogLevel::Info, LogTimestamp::Utc);
        logger.log(LogLevel::Info, format_args!("ev=x"));
        // ts=YYYY-MM-DD HH:MM:SS.NNNNNNZ lvl=info ev=x
        let ts_field = logger.buf.split(' ').next().unwrap();
        assert!(ts_field.starts_with("ts="));
        let value = &ts_field["ts=".len()..];
        assert_eq!(value.len(), "YYYY-MM-DD".len());
        assert!(logger.buf.contains("Z lvl=info ev=x"));
    }

    #[test]
    #[cfg(feature = "localtime")]
    fn local_timestamp_has_expected_shape_and_no_zone_suffix() {
        let mut logger = Logger::for_test(LogLevel::Info, LogTimestamp::Local);
        logger.log(LogLevel::Info, format_args!("ev=x"));
        assert!(logger.buf.contains(".") && logger.buf.contains(" lvl=info ev=x"));
        assert!(!logger.buf.contains("Z lvl=info"));
    }

    #[test]
    fn civil_from_days_matches_known_epoch_dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(-1), (1969, 12, 31));
        // 2024-01-01 is a known leap year boundary; catches off-by-one
        // errors in the leap-day arithmetic.
        assert_eq!(civil_from_days(19_723), (2024, 1, 1));
    }

    #[test]
    fn utc_civil_time_splits_seconds_of_day_correctly() {
        // 2024-01-01T00:00:00Z == 1704067200.
        assert_eq!(utc_civil_time(1_704_067_200), (2024, 1, 1, 0, 0, 0));
        // One second before midnight must still be 2023-12-31, not roll
        // into the next day (a negative modulo bug would do that).
        assert_eq!(utc_civil_time(1_704_067_199), (2023, 12, 31, 23, 59, 59));
    }

    #[test]
    fn file_sink_writes_lines_and_appends_across_opens() {
        let dir = std::env::temp_dir().join(format!("oommaster-log-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("log.txt");
        let _ = std::fs::remove_file(&path);

        {
            let mut logger = Logger::new(
                &LogTarget::File(path.clone()),
                LogLevel::Info,
                LogTimestamp::None,
            )
            .unwrap();
            logger.log(LogLevel::Info, format_args!("ev=one"));
        }
        {
            let mut logger = Logger::new(
                &LogTarget::File(path.clone()),
                LogLevel::Info,
                LogTimestamp::None,
            )
            .unwrap();
            logger.log(LogLevel::Info, format_args!("ev=two"));
        }
        let contents = std::fs::read_to_string(&path).unwrap();
        assert_eq!(contents, "lvl=info ev=one\nlvl=info ev=two\n");

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn file_sink_errors_on_unwritable_directory() {
        let bogus = Path::new("/nonexistent-oommaster-test-dir/log.txt");
        let err = Logger::new(
            &LogTarget::File(bogus.to_path_buf()),
            LogLevel::Info,
            LogTimestamp::None,
        );
        assert!(err.is_err());
    }
}
