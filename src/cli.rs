//! Command-line parsing and the CLI-derived overrides
//! (`--dry-run`, `-v`/`-q`) that are re-applied on top of every loaded
//! `Config`: at startup (`main`) and on each `SIGHUP` reload
//! (`daemon::handle_reload`). Depends only on `config`.

#[cfg(feature = "observe")]
use crate::config::VmId;
use crate::config::{Config, LogLevel};
use std::path::PathBuf;

const DEFAULT_CONFIG_PATH: &str = "/etc/oommaster/oommaster.conf";

pub struct Cli {
    pub config_path: PathBuf,
    pub check_config: bool,
    /// Absent without the `config-dump` feature, where `--list` is rejected.
    #[cfg(feature = "config-dump")]
    pub list: bool,
    /// `Some(None)` = `--observe` with no vmid (watch all); `Some(Some(v))`
    /// = `--observe v`; `None` = flag not given. Absent without the
    /// `observe` feature, where the flag is rejected.
    #[cfg(feature = "observe")]
    pub observe: Option<Option<VmId>>,
    pub dry_run: bool,
    /// Net verbosity delta: +1 per `-v`, -1 per `-q`.
    pub verbosity: i32,
    pub version: bool,
}

impl Default for Cli {
    fn default() -> Self {
        Cli {
            config_path: PathBuf::from(DEFAULT_CONFIG_PATH),
            check_config: false,
            #[cfg(feature = "config-dump")]
            list: false,
            #[cfg(feature = "observe")]
            observe: None,
            dry_run: false,
            verbosity: 0,
            version: false,
        }
    }
}

pub fn parse_args(args: &[String]) -> Result<Cli, String> {
    let mut cli = Cli::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-c" => {
                i += 1;
                let value = args.get(i).ok_or("-c requires a FILE argument")?;
                cli.config_path = PathBuf::from(value);
            }
            "--check-config" => cli.check_config = true,
            #[cfg(feature = "config-dump")]
            "--list" => cli.list = true,
            #[cfg(not(feature = "config-dump"))]
            "--list" => {
                return Err(
                    "--list: this oommaster was built without the 'config-dump' \
                            feature (rebuild with --features config-dump)"
                        .to_string(),
                );
            }
            #[cfg(not(feature = "observe"))]
            "--observe" => {
                return Err("--observe: this oommaster was built without the 'observe' \
                            feature (rebuild with --features observe)"
                    .to_string());
            }
            #[cfg(feature = "observe")]
            "--observe" => {
                let vmid = args.get(i + 1).and_then(|s| s.parse::<VmId>().ok());
                if vmid.is_some() {
                    i += 1;
                }
                cli.observe = Some(vmid);
            }
            "--dry-run" => cli.dry_run = true,
            "-v" => cli.verbosity += 1,
            "-q" => cli.verbosity -= 1,
            "--version" => cli.version = true,
            "-h" | "--help" => {
                print_usage();
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument '{other}'")),
        }
        i += 1;
    }
    Ok(cli)
}

/// Usage line; leaves out options whose feature is compiled out.
fn usage() -> String {
    let mut s = String::from("usage: oommaster [-c FILE] [--check-config]");
    if cfg!(feature = "config-dump") {
        s.push_str(" [--list]");
    }
    if cfg!(feature = "observe") {
        s.push_str(" [--observe [VMID]]");
    }
    s.push_str(" [--dry-run] [--version] [-v|-q]");
    s
}

pub fn print_usage() {
    eprintln!("{}", usage());
}

/// Applies `-v`/`-q` on top of the configured `log_level`, clamped at the
/// ends of the Error..Debug scale rather than wrapping.
fn adjust_log_level(level: LogLevel, delta: i32) -> LogLevel {
    const ORDER: [LogLevel; 4] = [
        LogLevel::Error,
        LogLevel::Warn,
        LogLevel::Info,
        LogLevel::Debug,
    ];
    let idx = ORDER.iter().position(|l| *l == level).unwrap_or(2) as i32;
    let clamped = (idx + delta).clamp(0, ORDER.len() as i32 - 1) as usize;
    ORDER[clamped]
}

/// Re-applies the CLI-derived overrides (`--dry-run`, `-v`/`-q`) on top of
/// a freshly loaded `Config`. Used both for the initial load in `main` and
/// for every `SIGHUP` reload, so a reload can't silently drop an override
/// the user started the daemon with.
pub fn apply_cli_overrides(cfg: &mut Config, cli: &Cli) {
    if cli.dry_run {
        cfg.global.dry_run = true;
    }
    cfg.global.log_level = adjust_log_level(cfg.global.log_level, cli.verbosity);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config;

    fn cli_with(dry_run: bool, verbosity: i32) -> Cli {
        Cli {
            dry_run,
            verbosity,
            ..Cli::default()
        }
    }

    fn args(s: &[&str]) -> Vec<String> {
        s.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parse_args_sets_version_flag() {
        let cli = parse_args(&args(&["--version"])).unwrap();
        assert!(cli.version);
    }

    #[test]
    fn parse_args_version_flag_is_off_by_default() {
        let cli = parse_args(&args(&[])).unwrap();
        assert!(!cli.version);
    }

    #[test]
    #[cfg(feature = "observe")]
    fn parse_args_observe_with_and_without_vmid() {
        assert_eq!(parse_args(&args(&[])).unwrap().observe, None);
        assert_eq!(
            parse_args(&args(&["--observe"])).unwrap().observe,
            Some(None)
        );
        let cli = parse_args(&args(&["--observe", "101", "--dry-run"])).unwrap();
        assert_eq!(cli.observe, Some(Some(101)));
        assert!(cli.dry_run);
        assert!(usage().contains("--observe"));
    }

    #[test]
    #[cfg(not(feature = "observe"))]
    fn parse_args_rejects_observe_without_the_feature() {
        for a in [&["--observe"][..], &["--observe", "101"][..]] {
            let e = parse_args(&args(a))
                .err()
                .expect("--observe must be rejected");
            assert!(e.contains("'observe' feature"), "{e}");
            assert!(e.contains("--features observe"), "{e}");
        }
        assert!(!usage().contains("--observe"));
    }

    #[test]
    #[cfg(feature = "config-dump")]
    fn parse_args_accepts_list() {
        assert!(!parse_args(&args(&[])).unwrap().list);
        assert!(parse_args(&args(&["--list"])).unwrap().list);
        assert!(usage().contains("[--list]"));
    }

    #[test]
    #[cfg(not(feature = "config-dump"))]
    fn parse_args_rejects_list_without_the_feature() {
        let e = parse_args(&args(&["--list"]))
            .err()
            .expect("--list must be rejected");
        assert!(e.contains("'config-dump' feature"), "{e}");
        assert!(e.contains("--features config-dump"), "{e}");
        assert!(!usage().contains("--list"));
    }

    #[test]
    fn parse_args_rejects_unknown_flag() {
        match parse_args(&args(&["--nonsense"])) {
            Err(e) => assert!(e.contains("unknown argument")),
            Ok(_) => panic!("expected an error for an unknown flag"),
        }
    }

    #[test]
    fn apply_cli_overrides_forces_dry_run_when_flag_set() {
        let mut cfg = config::parse("").unwrap();
        assert!(!cfg.global.dry_run);
        apply_cli_overrides(&mut cfg, &cli_with(true, 0));
        assert!(cfg.global.dry_run);
    }

    #[test]
    fn apply_cli_overrides_leaves_dry_run_alone_without_the_flag() {
        let mut cfg = config::parse("").unwrap();
        apply_cli_overrides(&mut cfg, &cli_with(false, 0));
        assert!(!cfg.global.dry_run);
    }

    #[test]
    fn apply_cli_overrides_clamps_verbosity_at_the_debug_end() {
        let mut cfg = config::parse("").unwrap(); // log_level defaults to Info
        apply_cli_overrides(&mut cfg, &cli_with(false, 10));
        assert_eq!(cfg.global.log_level, LogLevel::Debug);
    }
}
