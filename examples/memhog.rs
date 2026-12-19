//! Allocates and continuously touches memory in steps, to generate real
//! PSI "full" pressure near a cgroup's `memory.max` — for manually
//! exercising `oommaster`'s trigger -> gate -> kill path on a real host.
//!
//! Not part of the shipped daemon. Run this *inside* the container being
//! tested (e.g. `pct exec <vmid> -- /path/to/memhog ...` on a Proxmox
//! host) while `oommaster` watches that container from the host.
//!
//! Ramps up to `--size` in `--step` increments (touching every page as it
//! goes, so pages are actually committed, not just reserved), then enters
//! a steady state that keeps re-touching every allocated page in a loop —
//! real "full" PSI stalls need a task actively trying to use memory that
//! keeps getting reclaimed, not a pile of idle pages sitting untouched
//! near the limit. `--thrash-file` additionally re-reads a file in a loop
//! for page-cache churn. `--duration` is a safety net so this exits on
//! its own if `oommaster` doesn't kill it first; that's the point of the
//! test, not a bug if it does.
//!
//! Usage: memhog [--size BYTES] [--step BYTES] [--interval DURATION]
//!               [--thrash-file PATH] [--thrash-size BYTES]
//!               [--duration DURATION] [--ignore-term]
//! Sizes take a K/M/G suffix (e.g. `256M`); durations take ms/s/m (e.g.
//! `500ms`, `5m`). All default to a ramp to 256M over ~16s followed by a
//! steady state that lasts until a 300s total --duration elapses.
//!
//! `--ignore-term` installs `SIG_IGN` for `SIGTERM` (its *default*
//! disposition is actually "terminate", not "ignore" — a soft-level kill
//! would otherwise die on the first TERM and never reach the
//! grace/escalation step at all). Use it to test `soft.enabled` +
//! `soft.grace` escalation to the hard signal; omit it for everything
//! else.

use std::env;
use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::time::{Duration, Instant};

const PAGE: usize = 4096;

struct Args {
    size: usize,
    step: usize,
    interval: Duration,
    thrash_file: Option<PathBuf>,
    thrash_size: usize,
    duration: Duration,
    ignore_term: bool,
}

fn parse_size(s: &str) -> Result<usize, String> {
    let s = s.trim();
    let (num, mult) = match s.chars().last() {
        Some('K') | Some('k') => (&s[..s.len() - 1], 1024),
        Some('M') | Some('m') => (&s[..s.len() - 1], 1024 * 1024),
        Some('G') | Some('g') => (&s[..s.len() - 1], 1024 * 1024 * 1024),
        _ => (s, 1),
    };
    num.trim()
        .parse::<usize>()
        .map(|n| n * mult)
        .map_err(|_| format!("'{s}' is not a valid size"))
}

fn parse_duration(s: &str) -> Result<Duration, String> {
    let s = s.trim();
    let bad = || format!("'{s}' is not a valid duration");
    if let Some(ms) = s.strip_suffix("ms") {
        return ms.parse().map(Duration::from_millis).map_err(|_| bad());
    }
    if let Some(sec) = s.strip_suffix('s') {
        return sec.parse().map(Duration::from_secs).map_err(|_| bad());
    }
    if let Some(min) = s.strip_suffix('m') {
        return min
            .parse::<u64>()
            .map(|m| Duration::from_secs(m * 60))
            .map_err(|_| bad());
    }
    s.parse().map(Duration::from_secs).map_err(|_| bad())
}

fn print_usage() {
    eprintln!(
        "usage: memhog [--size BYTES] [--step BYTES] [--interval DURATION] \
         [--thrash-file PATH] [--thrash-size BYTES] [--duration DURATION] [--ignore-term]\n\
         sizes take a K/M/G suffix (e.g. 256M); durations take ms/s/m (e.g. 500ms, 5m)."
    );
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args {
        size: 256 * 1024 * 1024,
        step: 8 * 1024 * 1024,
        interval: Duration::from_millis(500),
        thrash_file: None,
        thrash_size: 64 * 1024 * 1024,
        duration: Duration::from_secs(300),
        ignore_term: false,
    };

    let raw: Vec<String> = env::args().skip(1).collect();
    let mut i = 0;
    while i < raw.len() {
        let need = |i: usize| {
            raw.get(i)
                .ok_or_else(|| format!("{} needs a value", raw[i - 1]))
        };
        match raw[i].as_str() {
            "--size" => {
                i += 1;
                args.size = parse_size(need(i)?)?;
            }
            "--step" => {
                i += 1;
                args.step = parse_size(need(i)?)?;
            }
            "--interval" => {
                i += 1;
                args.interval = parse_duration(need(i)?)?;
            }
            "--thrash-file" => {
                i += 1;
                args.thrash_file = Some(PathBuf::from(need(i)?));
            }
            "--thrash-size" => {
                i += 1;
                args.thrash_size = parse_size(need(i)?)?;
            }
            "--duration" => {
                i += 1;
                args.duration = parse_duration(need(i)?)?;
            }
            "--ignore-term" => args.ignore_term = true,
            "-h" | "--help" => {
                print_usage();
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument '{other}'")),
        }
        i += 1;
    }
    Ok(args)
}

/// Writes `tick` to the first byte of every page in `block`, forcing the
/// kernel to actually commit (and, on a re-touch, re-fault) each page
/// rather than leaving it an untouched/reclaimable mapping.
fn touch(block: &mut [u8], tick: u8) {
    let mut i = 0;
    while i < block.len() {
        block[i] = tick;
        i += PAGE;
    }
}

/// Our own resident set size, from `/proc/self/statm`'s `resident` field
/// (in pages) — printed alongside progress so it's easy to correlate with
/// `oommaster`'s own `ev=gates usage_pct=...` log lines.
fn read_self_rss_bytes() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/self/statm").ok()?;
    let pages: u64 = text.split_whitespace().nth(1)?.parse().ok()?;
    Some(pages * PAGE as u64)
}

/// One pass of the optional file-cache thrash mode:
/// creates `path` at `size` bytes if it doesn't exist yet, then re-reads
/// it sequentially, pulling pages through the page cache.
fn thrash_cache_once(path: &PathBuf, size: usize, buf: &mut [u8]) -> std::io::Result<()> {
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false) // keep an existing file's content; we only top it up if it's too short
        .open(path)?;
    if (f.metadata()?.len() as usize) < size {
        f.seek(SeekFrom::Start(0))?;
        let mut written = 0;
        while written < size {
            let n = buf.len().min(size - written);
            f.write_all(&buf[..n])?;
            written += n;
        }
    }
    f.seek(SeekFrom::Start(0))?;
    let mut remaining = size;
    while remaining > 0 {
        let n = buf.len().min(remaining);
        let read = f.read(&mut buf[..n])?;
        if read == 0 {
            break;
        }
        remaining -= read;
    }
    Ok(())
}

fn main() {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("memhog: {e}");
            print_usage();
            std::process::exit(2);
        }
    };

    if args.ignore_term {
        // SAFETY: SIG_IGN is the kernel's special "ignore this signal"
        // sentinel, not a real function pointer to call into — installing
        // it is the standard, well-defined way to make a process survive
        // SIGTERM. 
        unsafe {
            libc::signal(libc::SIGTERM, libc::SIG_IGN);
        }
        eprintln!("memhog: ignoring SIGTERM (--ignore-term)");
    }

    eprintln!(
        "memhog: pid={} target_size={} step={} interval={:?} duration={:?} thrash_file={:?}",
        std::process::id(),
        args.size,
        args.step,
        args.interval,
        args.duration,
        args.thrash_file,
    );

    let mut blocks: Vec<Vec<u8>> = Vec::new();
    let mut allocated = 0usize;
    let mut tick: u8 = 0;
    let start = Instant::now();
    let mut thrash_buf = vec![0u8; 1024 * 1024];

    while allocated < args.size && start.elapsed() < args.duration {
        let n = args.step.min(args.size - allocated);
        let mut block = vec![0u8; n];
        touch(&mut block, tick);
        allocated += n;
        blocks.push(block);
        tick = tick.wrapping_add(1);
        eprintln!(
            "memhog: ramping allocated={allocated} rss={} elapsed={:?}",
            read_self_rss_bytes().unwrap_or(0),
            start.elapsed(),
        );
        std::thread::sleep(args.interval);
    }

    eprintln!("memhog: steady state reached, continuously re-touching {allocated} bytes");
    let mut iterations: u64 = 0;
    while start.elapsed() < args.duration {
        for block in &mut blocks {
            touch(block, tick);
        }
        tick = tick.wrapping_add(1);
        iterations += 1;
        if let Some(path) = &args.thrash_file
            && let Err(e) = thrash_cache_once(path, args.thrash_size, &mut thrash_buf)
        {
            eprintln!("memhog: thrash-file error: {e}");
        }
        if iterations.is_multiple_of(10) {
            eprintln!(
                "memhog: steady-state iterations={iterations} rss={} elapsed={:?}",
                read_self_rss_bytes().unwrap_or(0),
                start.elapsed(),
            );
        }
        std::thread::sleep(args.interval);
    }

    eprintln!("memhog: --duration elapsed, exiting on its own (oommaster never killed it)");
}
