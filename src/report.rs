//! The read-only front ends that are not the daemon: `--check-config`
//! (`print_effective_config`), `--list` (`print_list`) and `--observe`
//! (`run_observe`). They only read config, cgroup files and
//! PSI averages and print to stdout/stderr: no triggers, no signals, no
//! `Logger`, and no shared state with `daemon`. `--observe` is compiled
//! only with the `observe` cargo feature.

use crate::config::Config;
#[cfg(any(feature = "config-dump", feature = "observe"))]
use crate::{cg, config::VmId};
#[cfg(feature = "observe")]
use crate::{gate, log, psi};
#[cfg(feature = "observe")]
use std::collections::HashMap;
#[cfg(feature = "observe")]
use std::fmt::Write as _;
#[cfg(feature = "observe")]
use std::path::Path;
#[cfg(feature = "observe")]
use std::process::ExitCode;
#[cfg(feature = "observe")]
use std::time::{Duration, Instant};

#[cfg(feature = "config-dump")]
fn fmt_opt_bytes(v: Option<u64>) -> String {
    match v {
        Some(n) => n.to_string(),
        None => "max".to_string(),
    }
}

/// Printed by `--check-config` on success in a build without the
/// `config-dump` feature: validation still ran in full (`config::load`),
/// only the dump is missing.
#[cfg(not(feature = "config-dump"))]
const CONFIG_OK_NO_DUMP: &str =
    "config OK (effective-config dump not compiled in: feature 'config-dump')";

/// `--check-config` success output. Only called after `config::load`
/// succeeded, so the config is already fully validated here.
#[cfg(not(feature = "config-dump"))]
pub fn print_effective_config(_cfg: &Config) {
    println!("{CONFIG_OK_NO_DUMP}");
}

#[cfg(feature = "config-dump")]
pub fn print_effective_config(cfg: &Config) {
    println!("# effective configuration (built-in < [defaults] < [ct.N])\n");
    println!("[global]\n{:#?}\n", cfg.global);
    println!("[defaults]\n{:#?}\n", cfg.defaults);

    let mut vmids: Vec<VmId> = cfg.containers.keys().copied().collect();
    vmids.sort_unstable();
    for vmid in vmids {
        println!(
            "[ct.{vmid}] (enabled={})\n{:#?}\n",
            cfg.is_enabled(vmid),
            cfg.effective_for(vmid)
        );
    }

    for rule in &cfg.rules {
        println!("[rule.{}]\n{:#?}\n", rule.name, rule);
    }
}

#[cfg(feature = "config-dump")]
pub fn print_list(cfg: &Config, ct_root: &std::path::Path, vmids: &[VmId]) {
    for &vmid in vmids {
        let enabled = cfg.is_enabled(vmid);
        match cg::load_container_info(ct_root, vmid) {
            Ok(info) => {
                let effective = cfg.effective_for(vmid);
                let limit =
                    cg::effective_limit(info.memory_max, info.memory_high, effective.limit_basis);
                println!(
                    "ct.{vmid} enabled={enabled} memory.max={} memory.high={} limit[{:?}]={}",
                    fmt_opt_bytes(info.memory_max),
                    fmt_opt_bytes(info.memory_high),
                    effective.limit_basis,
                    fmt_opt_bytes(limit),
                );
            }
            Err(e) => eprintln!("ct.{vmid}: {e}"),
        }
    }
}

/// Human-readable byte formatting (binary units) for `--observe`'s live
/// view; distinct from `fmt_opt_bytes` above, which prints the raw byte
/// count (or `max`) `--check-config`/`--list` use.
#[cfg(feature = "observe")]
fn fmt_bytes(n: u64) -> String {
    const UNITS: [(&str, f64); 3] = [
        ("G", 1024.0 * 1024.0 * 1024.0),
        ("M", 1024.0 * 1024.0),
        ("K", 1024.0),
    ];
    for (suffix, scale) in UNITS {
        if n as f64 >= scale {
            return format!("{:.1}{suffix}", n as f64 / scale);
        }
    }
    format!("{n}B")
}

#[cfg(feature = "observe")]
fn fmt_psi(avg: Option<psi::PsiAverages>) -> String {
    match avg {
        Some(a) => format!("avg10={:.2} avg60={:.2}", a.avg10, a.avg60),
        None => "n/a".to_string(),
    }
}

/// Builds one `--observe` line for a single container. `prev_refault`
/// carries each container's previous (timestamp, refault-page-count)
/// sample so a per-second rate can be computed; a container's first
/// sample has no rate yet.
#[cfg(feature = "observe")]
fn observe_one(
    cfg: &Config,
    ct_root: &Path,
    vmid: VmId,
    prev_refault: &mut HashMap<VmId, (Instant, u64)>,
    now: Instant,
) -> Result<String, String> {
    let path = ct_root.join(vmid.to_string());
    let dir = cg::ContainerDir::open(&path).map_err(|e| e.to_string())?;
    let effective = cfg.effective_for(vmid);
    let limit = cg::effective_limit(
        dir.read_memory_max().map_err(|e| e.to_string())?,
        dir.read_memory_high().map_err(|e| e.to_string())?,
        effective.limit_basis,
    );

    let current = dir.read_memory_current().map_err(|e| e.to_string())?;
    let stat = dir.read_memory_stat().map_err(|e| e.to_string())?;
    let swap = dir.read_swap_info().map_err(|e| e.to_string())?;
    let pressure = psi::read_pressure(&path).map_err(|e| e.to_string())?;

    let refault_total = stat.refault_total();
    let rate = match prev_refault.insert(vmid, (now, refault_total)) {
        Some((prev_now, prev_total)) => {
            let dt = now.duration_since(prev_now).as_secs_f64();
            (dt > 0.0).then(|| refault_total.saturating_sub(prev_total) as f64 / dt)
        }
        None => None,
    };

    let limit_str = match limit {
        Some(l) => {
            let pct = current.checked_mul(100).and_then(|v| v.checked_div(l));
            format!("{}({}%)", fmt_bytes(l), pct.unwrap_or(0))
        }
        None => "unlimited".to_string(),
    };
    let unreclaimable = stat.unreclaimable();
    let unreclaimable_str = match limit {
        Some(l) => format!(
            "{}({}%)",
            fmt_bytes(unreclaimable),
            gate::pct_of(unreclaimable, l)
        ),
        None => fmt_bytes(unreclaimable),
    };
    let rate_str = match rate {
        Some(r) => format!("{r:.1}/s"),
        None => "-".to_string(),
    };

    let mut line = String::new();
    log::write_timestamp_into(&mut line, cfg.global.log_timestamp);
    let _ = write!(
        line,
        "ct={vmid} enabled={} mem={} limit={limit_str} anon={} file={} shmem={} \
         unreclaimable={unreclaimable_str} swap={}/{} refault={rate_str} some({}) full({})",
        cfg.is_enabled(vmid),
        fmt_bytes(current),
        fmt_bytes(stat.anon),
        fmt_bytes(stat.file),
        fmt_bytes(stat.shmem),
        fmt_bytes(swap.current),
        swap.max
            .map(fmt_bytes)
            .unwrap_or_else(|| "unlimited".to_string()),
        fmt_psi(pressure.some),
        fmt_psi(pressure.full),
    );
    Ok(line)
}

/// `--observe [VMID]`: read-only ~1s live view of per-container metrics
/// to let the user tune gate thresholds before any kill
/// logic is enabled. `filter = None` watches every discovered container,
/// rescanning each tick so newly started ones appear. Runs until
/// interrupted (Ctrl-C); nothing here writes anything, so there is no
/// state to flush on exit.
#[cfg(feature = "observe")]
pub fn run_observe(cfg: &Config, ct_root: &Path, filter: Option<VmId>) -> ExitCode {
    let mut prev_refault: HashMap<VmId, (Instant, u64)> = HashMap::new();
    loop {
        let vmids = match filter {
            Some(v) => vec![v],
            None => match cg::discover(ct_root) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("oommaster: {e}");
                    return ExitCode::FAILURE;
                }
            },
        };
        if vmids.is_empty() {
            eprintln!("oommaster: no containers found under {}", ct_root.display());
        }
        let now = Instant::now();
        for vmid in &vmids {
            match observe_one(cfg, ct_root, *vmid, &mut prev_refault, now) {
                Ok(line) => println!("{line}"),
                Err(e) => eprintln!("ct={vmid}: {e}"),
            }
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

#[cfg(all(test, feature = "observe"))]
mod tests {
    use super::*;
    use crate::config::{self, LogTimestamp};

    /// `--observe` output must carry the same `ts=...` prefix
    /// format as the daemon's own `ev=...` log lines (`log_timestamp`
    /// respected, incl. `none`), so the two can be correlated. Read-only
    /// against the checked-in fixture: `observe_one` never registers a
    /// trigger, so unlike `daemon::registry`'s `rescan_*` tests it needs no
    /// disposable copy.
    #[test]
    fn observe_one_prefixes_output_with_configured_timestamp_format() {
        let mut cfg = config::parse("").unwrap();
        let ct_root = Path::new("test_proc/lxc");

        cfg.global.log_timestamp = LogTimestamp::Utc;
        let mut prev_refault = HashMap::new();
        let line = observe_one(&cfg, ct_root, 102, &mut prev_refault, Instant::now()).unwrap();
        assert!(line.starts_with("ts="), "line: {line}");
        assert!(line.contains("Z ct=102 "), "line: {line}");

        cfg.global.log_timestamp = LogTimestamp::None;
        let mut prev_refault = HashMap::new();
        let line = observe_one(&cfg, ct_root, 102, &mut prev_refault, Instant::now()).unwrap();
        assert!(line.starts_with("ct=102 "), "line: {line}");
    }

    /// The percentage must be the one the `unreclaimable_pct` gate compares:
    /// (anon + shmem + kernel) against the effective limit, here
    /// `memory.high`, without `file`.
    #[test]
    fn observe_one_shows_unreclaimable_with_percent_of_limit() {
        let cfg = config::parse("").unwrap();
        let ct_root = Path::new("test_proc/lxc");
        let line = observe_one(&cfg, ct_root, 102, &mut HashMap::new(), Instant::now()).unwrap();
        assert!(line.contains(" unreclaimable=3.1G(88%) "), "line: {line}");
    }

    /// Without a limit there is nothing to take a percentage of.
    #[test]
    fn observe_one_shows_no_unreclaimable_percent_when_unlimited() {
        let cfg = config::parse("").unwrap();
        let ct_root = Path::new("test_proc/lxc");
        let line = observe_one(&cfg, ct_root, 101, &mut HashMap::new(), Instant::now()).unwrap();
        let field = line
            .split(' ')
            .find(|f| f.starts_with("unreclaimable="))
            .unwrap_or_else(|| panic!("line: {line}"));
        assert!(line.contains(" limit=unlimited "), "line: {line}");
        assert!(!field.contains('%'), "line: {line}");
    }
}

#[cfg(all(test, not(feature = "config-dump")))]
mod no_dump_tests {
    use super::*;
    use crate::config;

    /// Without `config-dump`, `--check-config` must still reject a bad
    /// config (validation is not part of the feature) and its success line
    /// must say why no dump follows.
    #[test]
    fn check_config_without_the_dump_still_validates_and_says_ok() {
        assert!(config::parse("[defaults]\ngate.usage_pct = 900\n").is_err());
        assert!(config::parse("[defaults]\nno.such.key = 1\n").is_err());
        assert!(config::parse("").is_ok());
        assert!(CONFIG_OK_NO_DUMP.starts_with("config OK"));
        assert!(CONFIG_OK_NO_DUMP.contains("'config-dump'"));
    }
}
