//! Entry point: parses the command line, loads the config and dispatches
//! to one of the front ends. Kept thin; where things live:
//!
//! - `cli`: argument parsing, CLI overrides on top of the config
//! - `report`: `--check-config`, `--list`, `--observe` (read-only)
//! - `daemon`: the event loop and everything it drives (see its module doc
//!   for the internal dependency direction)
//! - building blocks used by `report`/`daemon`, which know nothing about
//!   either: `config`, `cg`, `psi`, `gate`, `victim`, `act`, `hook`, `log`,
//!   `sys`

mod act;
mod cg;
mod cli;
mod config;
mod daemon;
mod gate;
mod hook;
mod log;
mod psi;
mod report;
mod sys;
mod victim;

use cli::{apply_cli_overrides, parse_args, print_usage};
use report::print_effective_config;
use std::process::ExitCode;

/// Release version, printed by `--version`. Written here by hand (not
/// derived from `hg` at build time) and bumped together with `Cargo.toml`'s
/// `version` and `Changelog.md` for every tagged release; a test keeps it
/// in step with `Cargo.toml`.
const VERSION: &str = "0.63";

/// Mercurial `keyword`-extension marker, expanded on every commit that
/// touches this file.
const VCS_ID: &str = "$Id: main.rs,v 9ed6901fc695 2026/12/22 12:18:46 llm $";

/// Optional cargo features compiled into this binary (see `Cargo.toml`),
/// listed by `--version` so an admin can
/// tell a full build from a `--no-default-features` one.
const FEATURES: &[&str] = &[
    #[cfg(feature = "hook")]
    "hook",
    #[cfg(feature = "observe")]
    "observe",
    #[cfg(feature = "config-dump")]
    "config-dump",
    #[cfg(feature = "localtime")]
    "localtime",
];

/// `features=a,b` for `--version`; `features=none` for a minimal build.
fn features_field() -> String {
    if FEATURES.is_empty() {
        "features=none".to_string()
    } else {
        format!("features={}", FEATURES.join(","))
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cli = match parse_args(&args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("oommaster: {e}");
            print_usage();
            return ExitCode::from(2);
        }
    };

    if cli.version {
        println!("oommaster {VERSION} {VCS_ID} {}", features_field());
        return ExitCode::SUCCESS;
    }

    let mut cfg = match config::load(&cli.config_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("oommaster: {}: {e}", cli.config_path.display());
            return ExitCode::FAILURE;
        }
    };
    apply_cli_overrides(&mut cfg, &cli);

    if cli.check_config {
        print_effective_config(&cfg);
        return ExitCode::SUCCESS;
    }

    let ct_root = match cg::resolve_ct_root(&cfg.global) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("oommaster: {e}");
            return ExitCode::FAILURE;
        }
    };
    // Run even when only `--list` uses the result: it makes a missing or
    // unreadable container directory fail at startup, before the daemon.
    #[cfg_attr(not(feature = "config-dump"), allow(unused_variables))]
    let vmids = match cg::discover(&ct_root) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("oommaster: {e}");
            return ExitCode::FAILURE;
        }
    };

    #[cfg(feature = "config-dump")]
    if cli.list {
        report::print_list(&cfg, &ct_root, &vmids);
        return ExitCode::SUCCESS;
    }

    #[cfg(feature = "observe")]
    if let Some(filter) = cli.observe {
        return report::run_observe(&cfg, &ct_root, filter);
    }

    daemon::run_daemon(&cli, cfg, ct_root)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `VERSION` ("0.63") must match `Cargo.toml`'s semver ("0.63.0"), so
    /// a release bump can't update one and forget the other.
    #[test]
    fn version_matches_cargo_toml() {
        assert_eq!(format!("{VERSION}.0"), env!("CARGO_PKG_VERSION"));
        assert_ne!(format!("{VERSION}.1"), env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn version_lists_exactly_the_compiled_in_features() {
        let f = features_field();
        assert_eq!(f.contains("hook"), cfg!(feature = "hook"), "{f}");
        assert_eq!(f.contains("observe"), cfg!(feature = "observe"), "{f}");
        assert_eq!(
            f.contains("config-dump"),
            cfg!(feature = "config-dump"),
            "{f}"
        );
        assert_eq!(f.contains("localtime"), cfg!(feature = "localtime"), "{f}");
        assert!(f.starts_with("features="), "{f}");
        assert!(!f.ends_with('=') && !f.contains(",,"), "{f}");
    }
}
