//! Environment-twin differential runner (`loki/env-twin-drift`) and Metamorphic Coverage
//! (`MC`, ISSTA 2026) symmetric-difference gate (`loki/metamorphic-zero-cov`).
//!
//! Runs a command under paired declared-irrelevant environment twins (`PYTHONHASHSEED`,
//! `TZ`, `LC_ALL`) and compares outputs/exit codes to expose latent nondeterminism. Also
//! computes bitwise branch-bitmap XOR `|cov(A) ^ cov(B)|` to flag rubber-stamp tests.

use std::collections::BTreeSet;
use std::path::Path;

use crate::proc;

/// One paired environment perturbation that pure/deterministic code must be invariant to.
#[derive(Debug, Clone, Copy)]
pub struct EnvTwin {
    pub name: &'static str,
    pub var: &'static str,
    pub left: &'static str,
    pub right: &'static str,
}

/// Default declared-irrelevant environment twin suite.
pub const DEFAULT_TWINS: [EnvTwin; 3] = [
    EnvTwin {
        name: "hash-seed",
        var: "PYTHONHASHSEED",
        left: "1",
        right: "2",
    },
    EnvTwin {
        name: "timezone",
        var: "TZ",
        left: "UTC",
        right: "Pacific/Kiritimati",
    },
    EnvTwin {
        name: "locale",
        var: "LC_ALL",
        left: "C",
        right: "C.UTF-8",
    },
];

/// Runs `cmd` under each [`EnvTwin`] and returns `loki/env-twin-drift` witnesses on divergence.
pub fn check_env_twins(
    cwd: &Path,
    cmd: &[String],
    twins: &[EnvTwin],
    timeout_secs: f64,
) -> Vec<String> {
    let mut findings = Vec::new();
    for twin in twins {
        let env_left = [(twin.var, twin.left)];
        let env_right = [(twin.var, twin.right)];
        let Ok(out_a) = proc::run(cmd, cwd, None, &env_left, timeout_secs) else {
            continue;
        };
        let Ok(out_b) = proc::run(cmd, cwd, None, &env_right, timeout_secs) else {
            continue;
        };

        if out_a.code != out_b.code || out_a.stdout != out_b.stdout {
            findings.push(format!(
                concat!(
                    "env-twin:1: loki/env-twin-drift: `{}` diverged under {}={} vs {}={} ",
                    "(exit {} vs {}, stdout {} B vs {} B)",
                ),
                cmd.join(" "),
                twin.var,
                twin.left,
                twin.var,
                twin.right,
                out_a.code,
                out_b.code,
                out_a.stdout.len(),
                out_b.stdout.len(),
            ));
        }
    }
    findings
}

/// Computes Metamorphic Coverage (ISSTA 2026): symmetric difference `|cov_a ^ cov_b|`.
pub fn metamorphic_coverage_delta(cov_a: &BTreeSet<u64>, cov_b: &BTreeSet<u64>) -> usize {
    cov_a.symmetric_difference(cov_b).count()
}

/// Flags paired distinct-input test runs that exercise identical branch bitmaps (`MC == 0`).
pub fn check_metamorphic_coverage(
    test_name: &str,
    cov_a: &BTreeSet<u64>,
    cov_b: &BTreeSet<u64>,
) -> Option<String> {
    if cov_a.is_empty() && cov_b.is_empty() {
        return None;
    }
    let delta = metamorphic_coverage_delta(cov_a, cov_b);
    (delta == 0).then(|| {
        format!(
            concat!(
                "{}:1: loki/metamorphic-zero-cov: paired distinct inputs traversed identical ",
                "branches (MC = 0 across {} branches) | Fix: assert divergent control paths.",
            ),
            test_name,
            cov_a.len(),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_hashseed_drift() {
        let dir = tempfile::tempdir().expect("tempdir");
        let nondet = vec![
            "python3".to_string(),
            "-c".to_string(),
            "print(list({'alpha', 'beta', 'gamma', 'delta'}))".to_string(),
        ];
        let hits = check_env_twins(dir.path(), &nondet, &DEFAULT_TWINS[..1], 2.0);
        assert_eq!(hits.len(), 1, "expected PYTHONHASHSEED drift: {hits:?}");

        let det = vec![
            "python3".to_string(),
            "-c".to_string(),
            "print(sorted({'alpha', 'beta', 'gamma', 'delta'}))".to_string(),
        ];
        let clean = check_env_twins(dir.path(), &det, &DEFAULT_TWINS[..1], 2.0);
        assert!(
            clean.is_empty(),
            "sorted output must be invariant: {clean:?}"
        );
    }

    #[test]
    fn metamorphic_xor_catches_zero_delta() {
        let a = BTreeSet::from([1u64, 2, 3]);
        let b = BTreeSet::from([1u64, 2, 3]);
        let c = BTreeSet::from([1u64, 2, 4]);
        assert!(check_metamorphic_coverage("test_same", &a, &b).is_some());
        assert!(check_metamorphic_coverage("test_diff", &a, &c).is_none());
    }
}
