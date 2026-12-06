//! Finding settlement: deduplicate contested sites, preserve Tier-0/witness blockers,
//! drop safe self-healing codes (`I001`), and cap heuristic blocking batches.
//!
//! Tier-0 security/immutable rules and executed witnesses (`loki/witness`) are never
//! truncated by [`ROUND_BUDGET`], never demoted by [`MAX_ROUNDS`], and never overwritten
//! by lower-rank findings on the same line. Contested-site losers are moved to `advisory`
//! rather than deleted.

use std::collections::BTreeMap;

use crate::config;
use crate::witness_probe::WITNESS_RULE;

/// Maximum non-Tier-0 blocking findings surfaced in a single settlement round.
pub const ROUND_BUDGET: usize = 8;

/// Settlement rounds after which only Tier-0 rules and executed witnesses continue to block.
pub const MAX_ROUNDS: u32 = 2;

/// Side-effect-free Ruff codes Loki repairs automatically with `ruff --fix`.
pub const SELF_HEALING: [&str; 1] = ["I001"];

/// Result of netting a raw list of findings for one settlement round.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Settlement {
    pub blocking: Vec<String>,
    pub advisory: Vec<String>,
    pub healed: Vec<String>,
}

/// Parses `path:LINE: rule: msg` or `path: CODE: msg` into `(file, line, rule)`.
pub fn parse_site(note: &str) -> Option<(&str, Option<usize>, &str)> {
    let mut parts = note.splitn(3, ": ");
    let (head, rule) = (parts.next()?, parts.next()?);
    let (file, line) = match head.rsplit_once(':') {
        Some((file, number)) => match number.parse::<usize>() {
            Ok(line_no) => (file, Some(line_no)),
            Err(_) => (head, None),
        },
        None => (head, None),
    };
    Some((file, line, rule))
}

fn is_tier0_rule(rule: &str) -> bool {
    config::is_immutable_rule(rule)
        || matches!(
            rule,
            "loki/arch-boundary"
                | "loki/banned-package"
                | "loki/secret"
                | "loki/tls-verification"
                | "loki/command-injection"
                | "loki/sql-injection"
                | "loki/path-traversal"
        )
}

/// Higher rank wins a contested site: Tier-0 security > executed witness > linter > heuristic.
fn rule_rank(rule: &str) -> u8 {
    if is_tier0_rule(rule) {
        return 4;
    }
    match rule {
        WITNESS_RULE => 3,
        r if !r.starts_with("loki/") => 2,
        _ => 1,
    }
}

/// Nets findings into one deduplicated, ranked, budget-capped settlement batch.
pub fn net(notes: &[String], round: u32) -> Settlement {
    let mut settlement = Settlement::default();
    let mut mandatory: Vec<&String> = Vec::new();
    let mut sites: BTreeMap<(String, usize, String), &String> = BTreeMap::new();

    for note in notes {
        let Some((file, line, rule)) = parse_site(note) else {
            settlement.blocking.push(note.clone());
            continue;
        };
        if SELF_HEALING.contains(&rule) {
            settlement.healed.push(note.clone());
            continue;
        }
        if is_tier0_rule(rule) || rule == WITNESS_RULE {
            mandatory.push(note);
            continue;
        }
        let key = match line {
            Some(line_no) => (file.to_string(), line_no, String::new()),
            None => (file.to_string(), usize::MAX, rule.to_string()),
        };
        if let Some(existing) = sites.get_mut(&key) {
            let existing_rank = parse_site(existing).map_or(0, |(_, _, r)| rule_rank(r));
            if rule_rank(rule) > existing_rank {
                settlement.advisory.push((*existing).clone());
                *existing = note;
            } else {
                settlement.advisory.push(note.clone());
            }
        } else {
            sites.insert(key, note);
        }
    }

    for note in mandatory {
        settlement.blocking.push(note.clone());
    }

    let mut ordered: Vec<&String> = sites.into_values().collect();
    ordered.sort_by_key(|note| {
        std::cmp::Reverse(parse_site(note).map_or(0, |(_, _, r)| rule_rank(r)))
    });

    let mut non_mandatory_blocking = 0usize;
    for note in ordered {
        let blocks = round < MAX_ROUNDS && non_mandatory_blocking < ROUND_BUDGET;
        if blocks {
            settlement.blocking.push(note.clone());
            non_mandatory_blocking += 1;
        } else {
            settlement.advisory.push(note.clone());
        }
    }
    settlement
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_strings(raw: &[&str]) -> Vec<String> {
        raw.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn contested_site_and_self_healing() {
        let batch = net(
            &to_strings(&[
                "cache.py:144: loki/py-lambda-dispatch-table: dict of 6 lambdas",
                "cache.py:144: loki/rebuilt-dispatch-table: hoist to module level",
                "runner.py: I001: Import block is un-sorted",
                "interp.py: F821: Undefined name `compare`",
            ]),
            0,
        );
        assert_eq!(batch.healed.len(), 1, "I001 should be healed: {batch:?}");
        assert_eq!(
            batch.blocking.len(),
            2,
            "two sites, two verdicts: {batch:?}"
        );
        assert_eq!(
            batch.advisory.len(),
            1,
            "contested loser must move to advisory, not vanish: {batch:?}"
        );
        assert!(
            batch.blocking[0].contains("F821"),
            "linter errors outrank heuristics: {batch:?}"
        );
    }

    #[test]
    fn preserves_tier0_and_witness() {
        let mut raw = vec![
            "app.py:5: loki/secret: hardcoded API token",
            "app.py:5: F821: Undefined name `tok`",
            "a.py:3: loki/witness: `has_traversal('/tmp/other')` returned False",
        ];
        for idx in 10..20 {
            raw.push(Box::leak(
                format!("lint.py:{idx}: E501: line too long").into_boxed_str(),
            ));
        }
        let batch = net(&to_strings(&raw), MAX_ROUNDS);
        assert!(
            batch.blocking.iter().any(|b| b.contains("loki/secret")),
            "Tier-0 secret must never be truncated or demoted: {batch:?}"
        );
        assert!(
            batch.blocking.iter().any(|b| b.contains("loki/witness")),
            "executed witness must never be demoted: {batch:?}"
        );
        assert!(
            batch.advisory.iter().any(|a| a.contains("E501")),
            "E501 beyond MAX_ROUNDS goes to advisory: {batch:?}"
        );
    }
}
