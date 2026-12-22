//! Test-only fixtures shared by the `daemon` submodules' tests: isolated
//! temp dirs, a disposable copy of the `test_proc/lxc` fixture tree, and a
//! `ContainerState` built around a real throwaway child process.

use super::registry::{ContainerState, Level, StallSource, SustainRing, TriggerParams};
use crate::config::{self, Config, LogLevel, LogTarget, LogTimestamp};
use crate::{act, cg, log, victim};
use std::fs::File;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Isolated temp dir for a test (config/log files), auto-named by test
/// binary pid + an extra tag so parallel tests in this module don't
/// collide. Mirrors `log.rs`'s own temp-dir test pattern.
pub(super) fn test_dir(tag: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("oommaster-main-test-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Recursively copies a directory tree. No equivalent exists in `std`;
/// used only to give each fixture-tree test its own disposable copy
/// (see `copy_fixture_tree`) rather than mutating the checked-in
/// original.
fn copy_dir_recursive(src: &Path, dst: &Path) {
    std::fs::create_dir_all(dst).unwrap();
    for entry in std::fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let dst_path = dst.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir_recursive(&entry.path(), &dst_path);
        } else {
            std::fs::copy(entry.path(), &dst_path).unwrap();
        }
    }
}

/// `test_proc/lxc` is the checked-in synthetic cgroup-fixture tree (also
/// used by `contrib/footprint_check.sh`): realistic `memory.*` content,
/// but a plain regular file for `memory.pressure` per container. Regular
/// files are not pollable, so `epoll_ctl` rejects it with `EPERM`: trigger
/// registration fails deterministically without needing a real kernel PSI
/// file, which is what the registration-failure log-once dedup tests
/// need to exercise.
///
/// `register_trigger` opens each `memory.pressure` `O_RDWR` and writes
/// the trigger threshold string into it *before* the `epoll_ctl` that
/// actually fails. Against a real kernfs PSI file that's harmless
/// (the kernel doesn't expose trigger state through a `read()` of the
/// same file), but against this plain-file fixture it visibly
/// overwrites the first bytes of whatever was there. Operating on a
/// fresh `copy_fixture_tree` copy instead of `test_proc/lxc` directly
/// keeps `hg status` clean after a routine `cargo test` run.
pub(super) fn copy_fixture_tree(tag: &str) -> PathBuf {
    let dst = test_dir(&format!("fixture-{tag}"));
    copy_dir_recursive(Path::new("test_proc/lxc"), &dst);
    dst
}

/// A level that looks armed but whose trigger never fires.
pub(super) fn fixture_level() -> Level {
    Level {
        source: StallSource::Trigger {
            _fd: File::open("/dev/null").unwrap(),
        },
        sustain: SustainRing::new(3, Duration::from_secs(10)),
    }
}

pub(super) fn fixture_ct_state(dir: &Path, pid: u32) -> ContainerState {
    std::fs::write(dir.join("cgroup.procs"), format!("{pid}\n")).unwrap();
    ContainerState {
        path: dir.to_path_buf(),
        dir: cg::ContainerDir::open(dir).unwrap(),
        trigger_params: TriggerParams::from_cfg(&config::parse("").unwrap().defaults),
        ino: 1,
        hard: fixture_level(),
        soft: None,
        prev_refault: None,
        logged_unlimited: false,
        action: act::ActionState::default(),
        id_map: Some(victim::IdMap {
            privileged: true,
            idmap_base: 0,
        }),
        prev_oom_kill: None,
        hook_queue: Vec::new(),
    }
}

pub(super) fn low_min_rss_cfg() -> Config {
    let mut cfg = config::parse("").unwrap();
    cfg.defaults.victim_min_rss = 0; // `sleep`'s RSS is a handful of KB, well under the 32M default
    cfg
}

pub(super) fn null_logger(dir: &Path) -> log::Logger {
    log::Logger::new(
        &LogTarget::File(dir.join("log")),
        LogLevel::Debug,
        LogTimestamp::None,
    )
    .unwrap()
}
