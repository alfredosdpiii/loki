//! Self-evolving guardrail lifecycle & deterministic rule backtesting:
//! - Wilson 90% credible intervals for bidirectional `shadow -> warn -> block` / `block -> warn`.
//! - `loki mine-candidates`: mines `git revert` / `fix:` commits into `(before, after)` pairs.
//! - `loki rule-backtest`: validates a candidate regex rule against target pairs + `HEAD` (~0% FPR).

use crate::git::git_output;
use crate::proc::Deadline;
use regex::Regex;
use serde_json::{Value, json};
use std::path::Path;

const Z_90: f64 = 1.644_853_626_951_472_2;
const MAX_HEAD_SCAN_FILES: usize = 300;

/// Current enforcement tier of a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleTier {
    Shadow,
    Warn,
    Block,
}

/// Recommended bidirectional lifecycle action from credible-interval telemetry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleAction {
    PromoteToBlock,
    DemoteToWarn,
    Keep,
}

/// One mined `Revert` or `fix:` commit hunk candidate for rule synthesis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevertFixCandidate {
    pub commit: String,
    pub subject: String,
    pub files: Vec<String>,
}

/// Result of backtesting a candidate regex rule against `(before, after)` pairs and `HEAD`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BacktestReport {
    pub pattern: String,
    pub targets_tested: usize,
    pub targets_separated: usize,
    pub head_files_scanned: usize,
    pub head_hits: Vec<String>,
    pub verdict: &'static str,
}

/// Computes the 90% Wilson score confidence interval `(lower, upper)` for `successes / total`.
pub fn wilson_interval_90(successes: usize, total: usize) -> (f64, f64) {
    if total == 0 {
        return (0.0, 1.0);
    }
    let n = total as f64;
    let p = successes as f64 / n;
    let z2 = Z_90 * Z_90;
    let denom = 1.0 + z2 / n;
    let center = (p + z2 / (2.0 * n)) / denom;
    let margin = (Z_90 * ((p * (1.0 - p) + z2 / (4.0 * n)) / n).sqrt()) / denom;
    (
        (center - margin).clamp(0.0, 1.0),
        (center + margin).clamp(0.0, 1.0),
    )
}

/// Recommends `PromoteToBlock`, `DemoteToWarn`, or `Keep` using 90% credible intervals.
pub fn recommend_lifecycle_action(
    tier: RuleTier,
    observations: usize,
    conversions: usize,
    thrash_or_bypass: usize,
) -> LifecycleAction {
    let (conv_lo, conv_hi) = wilson_interval_90(conversions, observations);
    let (noise_lo, noise_hi) = wilson_interval_90(thrash_or_bypass, observations);

    match tier {
        RuleTier::Shadow | RuleTier::Warn => {
            if observations >= 15 && conv_lo >= 0.85 && noise_hi <= 0.08 {
                LifecycleAction::PromoteToBlock
            } else {
                LifecycleAction::Keep
            }
        }
        RuleTier::Block => {
            if observations >= 10 && (noise_lo >= 0.20 || conv_hi <= 0.50) {
                LifecycleAction::DemoteToWarn
            } else {
                LifecycleAction::Keep
            }
        }
    }
}

/// Mines recent `Revert` and `fix:` commits from git history for offline rule synthesis.
pub fn mine_revert_and_fix_candidates(root: &Path, max_commits: usize) -> Vec<RevertFixCandidate> {
    let deadline = Deadline::after(5.0);
    let limit = format!("-n{max_commits}");
    let Ok(raw) = git_output(
        root,
        &[
            "log",
            "--no-merges",
            "--grep=^Revert\\|^fix[:(]",
            "--name-only",
            "--pretty=format:---REC---%h|%s",
            &limit,
        ],
        deadline,
        None,
    ) else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&raw);
    let mut out = Vec::new();
    let mut current: Option<RevertFixCandidate> = None;

    for line in text.lines() {
        if let Some(header) = line.strip_prefix("---REC---") {
            if let Some(item) = current.take() {
                out.push(item);
            }
            let (sha, subj) = header.split_once('|').unwrap_or((header, ""));
            current = Some(RevertFixCandidate {
                commit: sha.trim().to_string(),
                subject: subj.trim().to_string(),
                files: Vec::new(),
            });
            continue;
        }
        let trimmed = line.trim();
        if !trimmed.is_empty()
            && let Some(ref mut item) = current
        {
            item.files.push(trimmed.to_string());
        }
    }
    if let Some(item) = current {
        out.push(item);
    }
    out
}

/// Backtests a candidate regex `pattern` against `(buggy, fixed)` pairs and tracked `HEAD` files.
pub fn backtest_regex_rule(
    root: &Path,
    pattern: &str,
    target_pairs: &[(&str, &str)],
) -> Result<BacktestReport, String> {
    let re = Regex::new(pattern).map_err(|e| format!("invalid regex `{pattern}`: {e}"))?;
    let targets_separated = target_pairs
        .iter()
        .filter(|&&(buggy, fixed)| re.is_match(buggy) && !re.is_match(fixed))
        .count();

    let sources = crate::conventions::load_tracked_sources(root);
    let mut head_hits = Vec::new();
    for (rel, content) in sources.iter().take(MAX_HEAD_SCAN_FILES) {
        if re.is_match(content) && head_hits.len() < 25 {
            head_hits.push(rel.clone());
        }
    }

    let verdict = if !target_pairs.is_empty() && targets_separated < target_pairs.len() {
        "FAILED_TARGET_SEPARATION"
    } else if head_hits.is_empty() {
        "PASS_ZERO_FPR"
    } else {
        "NEEDS_TRIAGE"
    };

    Ok(BacktestReport {
        pattern: pattern.to_string(),
        targets_tested: target_pairs.len(),
        targets_separated,
        head_files_scanned: sources.len().min(MAX_HEAD_SCAN_FILES),
        head_hits,
        verdict,
    })
}

/// Serializes mined candidates into JSON for agent rule-synthesis pipelines.
pub fn candidates_to_json(candidates: &[RevertFixCandidate]) -> Value {
    let items: Vec<Value> = candidates
        .iter()
        .map(|c| {
            json!({
                "commit": c.commit,
                "subject": c.subject,
                "files": c.files,
            })
        })
        .collect();
    json!({ "count": items.len(), "candidates": items })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credible_intervals_promote_high_precision_and_demote_noisy_rules() {
        assert_eq!(
            recommend_lifecycle_action(RuleTier::Shadow, 50, 49, 0),
            LifecycleAction::PromoteToBlock
        );
        assert_eq!(
            recommend_lifecycle_action(RuleTier::Shadow, 5, 5, 0),
            LifecycleAction::Keep
        );
        assert_eq!(
            recommend_lifecycle_action(RuleTier::Block, 30, 8, 12),
            LifecycleAction::DemoteToWarn
        );
        assert_eq!(
            recommend_lifecycle_action(RuleTier::Block, 30, 27, 1),
            LifecycleAction::Keep
        );
    }

    #[test]
    fn backtests_candidate_regex_for_zero_fpr() {
        let dir = tempfile::tempdir().expect("tempdir");
        let rep = backtest_regex_rule(
            dir.path(),
            r"allow_nan=True",
            &[(
                "json.dumps(x, allow_nan=True)",
                "json.dumps(x, allow_nan=False)",
            )],
        )
        .expect("backtest");
        assert_eq!(rep.targets_separated, 1);
        assert_eq!(rep.verdict, "PASS_ZERO_FPR");
    }
}
