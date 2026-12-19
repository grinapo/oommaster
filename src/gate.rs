//! Gate metrics and evaluation. A PSI trigger firing only
//! means a container is *stalled*, not that killing something would help
//! (page-cache churn with plenty of headroom also stalls briefly). The
//! gates confirm there is actually a memory shortage before the event
//! loop proceeds to victim selection.
//!
//! Pure computation, no I/O: `daemon::pressure` reads the snapshot via
//! `cg`/`psi` and calls [`evaluate`]. This keeps gate logic unit-testable
//! against synthetic and `test_proc/`-derived fixtures without a real
//! cgroup tree.

#![deny(unsafe_code)]

use crate::cg::{MemoryStat, SwapInfo};
use crate::config::{ContainerConfig, GateMode};

/// Outcome of a single gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateOutcome {
    /// Disabled (threshold `0`) or not applicable this round: `swap_pct`
    /// with unlimited swap, or `refault_rate`/`avg10_pct`/`avg60_pct` on a
    /// container's first sample (no previous data point, or no `full`
    /// pressure line, to compare against).
    NotApplicable,
    Pass,
    Fail,
}

impl GateOutcome {
    fn from_threshold(
        enabled: bool,
        applicable: bool,
        value_pct: u64,
        threshold_pct: u32,
    ) -> GateOutcome {
        if !enabled || !applicable {
            GateOutcome::NotApplicable
        } else if value_pct >= threshold_pct as u64 {
            GateOutcome::Pass
        } else {
            GateOutcome::Fail
        }
    }
}

/// Snapshot of everything a gate might need for one container, for one
/// evaluation round. Built by the caller from `cg`/`psi` reads.
pub struct Snapshot {
    pub current: u64,
    pub stat: MemoryStat,
    pub swap: SwapInfo,
    /// `memory.pressure`'s `full avg10`, as a percentage (0-100). `None`
    /// if the container's `memory.pressure` had no `full` line.
    pub pressure_full_avg10_pct: Option<f64>,
    /// `memory.pressure`'s `full avg60`, same shape/caveats as
    /// `pressure_full_avg10_pct`.
    pub pressure_full_avg60_pct: Option<f64>,
    /// Refault pages/sec since the previous sample, already computed by
    /// the caller (the ring/timing state for this lives in the
    /// per-container runtime state the event loop owns, not here).
    /// `None` on a container's first sample.
    pub refault_rate: Option<f64>,
}

/// Per-gate pass/fail/not-applicable outcomes for one evaluation round.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GateResults {
    pub usage_pct: GateOutcome,
    pub unreclaimable_pct: GateOutcome,
    pub swap_pct: GateOutcome,
    pub refault_rate: GateOutcome,
    pub avg10_pct: GateOutcome,
    pub avg60_pct: GateOutcome,
}

impl GateResults {
    fn outcomes(&self) -> [GateOutcome; 6] {
        [
            self.usage_pct,
            self.unreclaimable_pct,
            self.swap_pct,
            self.refault_rate,
            self.avg10_pct,
            self.avg60_pct,
        ]
    }

    /// The `gate.mode = all|any` decision over the *applicable* gates
    /// (a gate ruled `NotApplicable` this round, because it is disabled or
    /// e.g. swap is unlimited, is excluded from the set, not counted as a pass or
    /// a fail).
    ///
    /// If every gate is disabled or inapplicable there is nothing
    /// configured to check, for either mode: this passes rather than
    /// using `all`'s/`any`'s empty-set default (`true`/`false`), so
    /// setting every threshold to `0` means "trust the PSI trigger
    /// alone" regardless of `gate.mode`.
    pub fn passed(&self, mode: GateMode) -> bool {
        let applicable: Vec<bool> = self
            .outcomes()
            .into_iter()
            .filter(|o| *o != GateOutcome::NotApplicable)
            .map(|o| o == GateOutcome::Pass)
            .collect();
        if applicable.is_empty() {
            return true;
        }
        match mode {
            GateMode::All => applicable.into_iter().all(|p| p),
            GateMode::Any => applicable.into_iter().any(|p| p),
        }
    }
}

/// The raw computed metrics behind each gate, for logging (the
/// `ev=gates usage_pct=97 unreclaimable_pct=81 ...` line needs the actual
/// numbers, not just pass/fail).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GateMetrics {
    pub usage_pct: u64,
    pub unreclaimable_pct: u64,
    pub swap_pct: u64,
    pub refault_rate: Option<f64>,
    pub avg10_pct: Option<f64>,
    pub avg60_pct: Option<f64>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Evaluation {
    pub metrics: GateMetrics,
    pub results: GateResults,
}

impl Evaluation {
    pub fn passed(&self, mode: GateMode) -> bool {
        self.results.passed(mode)
    }
}

fn pct_of(part: u64, whole: u64) -> u64 {
    if whole == 0 {
        return 0;
    }
    part.saturating_mul(100) / whole
}

/// Evaluates all six gates for one container. `limit` must already be
/// resolved (non-`None`): callers handle the unlimited case via
/// `unlimited_policy` before this is reached, since there is no
/// percentage to compute against `max`.
pub fn evaluate(limit: u64, cfg: &ContainerConfig, snap: &Snapshot) -> Evaluation {
    let usage_pct = pct_of(snap.current, limit);

    let kernel_star = snap
        .stat
        .kernel
        .unwrap_or(snap.stat.slab_unreclaimable + snap.stat.kernel_stack + snap.stat.pagetables);
    let unreclaimable = snap.stat.anon + snap.stat.shmem + kernel_star;
    let unreclaimable_pct = pct_of(unreclaimable, limit);

    let swap_applicable = cfg.gate_swap_pct > 0 && snap.swap.max.is_some();
    let swap_pct = snap
        .swap
        .max
        .map(|max| pct_of(snap.swap.current, max))
        .unwrap_or(0);

    let metrics = GateMetrics {
        usage_pct,
        unreclaimable_pct,
        swap_pct,
        refault_rate: snap.refault_rate,
        avg10_pct: snap.pressure_full_avg10_pct,
        avg60_pct: snap.pressure_full_avg60_pct,
    };

    let results = GateResults {
        usage_pct: GateOutcome::from_threshold(
            cfg.gate_usage_pct > 0,
            true,
            usage_pct,
            cfg.gate_usage_pct,
        ),
        unreclaimable_pct: GateOutcome::from_threshold(
            cfg.gate_unreclaimable_pct > 0,
            true,
            unreclaimable_pct,
            cfg.gate_unreclaimable_pct,
        ),
        swap_pct: GateOutcome::from_threshold(
            cfg.gate_swap_pct > 0,
            swap_applicable,
            swap_pct,
            cfg.gate_swap_pct,
        ),
        refault_rate: GateOutcome::from_threshold(
            cfg.gate_refault_rate > 0,
            snap.refault_rate.is_some(),
            snap.refault_rate.unwrap_or(0.0).max(0.0) as u64,
            cfg.gate_refault_rate,
        ),
        avg10_pct: GateOutcome::from_threshold(
            cfg.gate_avg10_pct > 0,
            snap.pressure_full_avg10_pct.is_some(),
            snap.pressure_full_avg10_pct.unwrap_or(0.0).max(0.0) as u64,
            cfg.gate_avg10_pct,
        ),
        avg60_pct: GateOutcome::from_threshold(
            cfg.gate_avg60_pct > 0,
            snap.pressure_full_avg60_pct.is_some(),
            snap.pressure_full_avg60_pct.unwrap_or(0.0).max(0.0) as u64,
            cfg.gate_avg60_pct,
        ),
    };

    Evaluation { metrics, results }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cg::SwapInfo;

    fn stat(anon: u64, file: u64, shmem: u64) -> MemoryStat {
        MemoryStat {
            anon,
            file,
            shmem,
            ..MemoryStat::default()
        }
    }

    fn snap(current: u64, stat: MemoryStat) -> Snapshot {
        Snapshot {
            current,
            stat,
            swap: SwapInfo {
                current: 0,
                max: None,
            },
            pressure_full_avg10_pct: None,
            pressure_full_avg60_pct: None,
            refault_rate: None,
        }
    }

    #[test]
    fn usage_pct_passes_at_or_above_threshold() {
        let cfg = ContainerConfig {
            gate_usage_pct: 90,
            ..ContainerConfig::default()
        };
        let eval = evaluate(100, &cfg, &snap(90, stat(0, 0, 0)));
        assert_eq!(eval.results.usage_pct, GateOutcome::Pass);
        assert_eq!(eval.metrics.usage_pct, 90);
        let eval = evaluate(100, &cfg, &snap(89, stat(0, 0, 0)));
        assert_eq!(eval.results.usage_pct, GateOutcome::Fail);
    }

    #[test]
    fn zero_threshold_disables_a_gate() {
        let cfg = ContainerConfig {
            gate_usage_pct: 0,
            ..ContainerConfig::default()
        };
        let eval = evaluate(100, &cfg, &snap(100, stat(0, 0, 0)));
        assert_eq!(eval.results.usage_pct, GateOutcome::NotApplicable);
    }

    #[test]
    fn all_gates_disabled_passes_regardless_of_mode() {
        let cfg = ContainerConfig {
            gate_usage_pct: 0,
            gate_unreclaimable_pct: 0,
            gate_swap_pct: 0,
            gate_refault_rate: 0,
            gate_avg10_pct: 0,
            gate_avg60_pct: 0,
            ..ContainerConfig::default()
        };
        let eval = evaluate(100, &cfg, &snap(100, stat(100, 0, 0)));
        assert!(eval.passed(GateMode::All));
        assert!(eval.passed(GateMode::Any));
    }

    #[test]
    fn mode_all_requires_every_applicable_gate() {
        let cfg = ContainerConfig {
            gate_usage_pct: 90,
            gate_unreclaimable_pct: 50,
            ..ContainerConfig::default()
        };
        // usage passes (95%), unreclaimable fails (10%).
        let eval = evaluate(100, &cfg, &snap(95, stat(10, 0, 0)));
        assert_eq!(eval.results.usage_pct, GateOutcome::Pass);
        assert_eq!(eval.results.unreclaimable_pct, GateOutcome::Fail);
        assert!(!eval.passed(GateMode::All));
        assert!(eval.passed(GateMode::Any));
    }

    #[test]
    fn unreclaimable_falls_back_to_component_sum_when_kernel_key_absent() {
        let cfg = ContainerConfig {
            gate_usage_pct: 0,
            gate_unreclaimable_pct: 50,
            ..ContainerConfig::default()
        };
        let mut s = stat(10, 0, 0);
        s.slab_unreclaimable = 20;
        s.kernel_stack = 10;
        s.pagetables = 10;
        // anon(10) + shmem(0) + kernel*(20+10+10=40) = 50 -> 50% of 100.
        let eval = evaluate(100, &cfg, &snap(0, s));
        assert_eq!(eval.results.unreclaimable_pct, GateOutcome::Pass);
    }

    #[test]
    fn unreclaimable_prefers_direct_kernel_key_over_component_sum() {
        let cfg = ContainerConfig {
            gate_usage_pct: 0,
            gate_unreclaimable_pct: 50,
            ..ContainerConfig::default()
        };
        let mut s = stat(0, 0, 0);
        s.kernel = Some(5); // direct key present but small
        s.slab_unreclaimable = 100; // component sum would be large
        // anon(0)+shmem(0)+kernel*(5) = 5% of 100, below 50 -> Fail, not
        // Pass (which would happen if the component sum were used).
        let eval = evaluate(100, &cfg, &snap(0, s));
        assert_eq!(eval.results.unreclaimable_pct, GateOutcome::Fail);
    }

    #[test]
    fn swap_gate_not_applicable_when_swap_unlimited() {
        let cfg = ContainerConfig {
            gate_usage_pct: 0,
            gate_swap_pct: 10,
            ..ContainerConfig::default()
        };
        let mut s = snap(0, stat(0, 0, 0));
        s.swap = SwapInfo {
            current: 1000,
            max: None,
        };
        let eval = evaluate(100, &cfg, &s);
        assert_eq!(eval.results.swap_pct, GateOutcome::NotApplicable);
    }

    #[test]
    fn swap_gate_applies_when_swap_bounded() {
        let cfg = ContainerConfig {
            gate_usage_pct: 0,
            gate_swap_pct: 10,
            ..ContainerConfig::default()
        };
        let mut s = snap(0, stat(0, 0, 0));
        s.swap = SwapInfo {
            current: 50,
            max: Some(100),
        };
        let eval = evaluate(100, &cfg, &s);
        assert_eq!(eval.results.swap_pct, GateOutcome::Pass);
    }

    #[test]
    fn refault_gate_not_applicable_without_a_previous_sample() {
        let cfg = ContainerConfig {
            gate_usage_pct: 0,
            gate_refault_rate: 100,
            ..ContainerConfig::default()
        };
        let s = snap(0, stat(0, 0, 0));
        let eval = evaluate(100, &cfg, &s);
        assert_eq!(eval.results.refault_rate, GateOutcome::NotApplicable);
    }

    #[test]
    fn refault_gate_compares_rate_against_threshold() {
        let cfg = ContainerConfig {
            gate_usage_pct: 0,
            gate_refault_rate: 100,
            ..ContainerConfig::default()
        };
        let mut s = snap(0, stat(0, 0, 0));
        s.refault_rate = Some(150.0);
        let eval = evaluate(100, &cfg, &s);
        assert_eq!(eval.results.refault_rate, GateOutcome::Pass);
    }

    #[test]
    fn avg10_gate_not_applicable_without_full_pressure_line() {
        let cfg = ContainerConfig {
            gate_usage_pct: 0,
            gate_avg10_pct: 10,
            ..ContainerConfig::default()
        };
        let s = snap(0, stat(0, 0, 0));
        let eval = evaluate(100, &cfg, &s);
        assert_eq!(eval.results.avg10_pct, GateOutcome::NotApplicable);
    }

    #[test]
    fn avg10_gate_compares_against_threshold() {
        let cfg = ContainerConfig {
            gate_usage_pct: 0,
            gate_avg10_pct: 50,
            ..ContainerConfig::default()
        };
        let mut s = snap(0, stat(0, 0, 0));
        s.pressure_full_avg10_pct = Some(80.0);
        let eval = evaluate(100, &cfg, &s);
        assert_eq!(eval.results.avg10_pct, GateOutcome::Pass);
    }

    #[test]
    fn avg60_gate_not_applicable_without_full_pressure_line() {
        let cfg = ContainerConfig {
            gate_usage_pct: 0,
            gate_avg60_pct: 10,
            ..ContainerConfig::default()
        };
        let s = snap(0, stat(0, 0, 0));
        let eval = evaluate(100, &cfg, &s);
        assert_eq!(eval.results.avg60_pct, GateOutcome::NotApplicable);
    }

    #[test]
    fn avg60_gate_compares_against_threshold() {
        let cfg = ContainerConfig {
            gate_usage_pct: 0,
            gate_avg60_pct: 50,
            ..ContainerConfig::default()
        };
        let mut s = snap(0, stat(0, 0, 0));
        s.pressure_full_avg60_pct = Some(80.0);
        let eval = evaluate(100, &cfg, &s);
        assert_eq!(eval.results.avg60_pct, GateOutcome::Pass);
    }

    #[test]
    fn pct_of_handles_zero_limit_without_dividing_by_zero() {
        assert_eq!(pct_of(50, 0), 0);
    }
}
