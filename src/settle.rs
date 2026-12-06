//! Finding settlement: deduplicate contested sites, drop self-healing codes, and cap blocking batches.
//!
//! Each `(file, line)` site keeps a single highest-rank verdict (`loki/witness` > external linter >
//! `loki/*` heuristic), preventing contradictory repair instructions on the same line. Codes in
//! [`SELF_HEALING`] (`I001`, `F401`, `RUF100`) are auto-fixed via `ruff --fix` rather than bounced
//! back to the agent, and after [`MAX_ROUNDS`] only executed witnesses continue to block.

use std::collections::BTreeMap;

use crate::witness_probe::WITNESS_RULE;

/// Maximum blocking findings surfaced in a single settlement round.
pub const ROUND_BUDGET: usize = 8;

/// Settlement rounds after which only executed witnesses continue to block.
pub const MAX_ROUNDS: u32 = 2;

/// Ruff codes Loki repairs automatically with `ruff --fix` instead of bouncing writes.
pub const SELF_HEALING: [&str; 3] = ["I001", "F401", "RUF100"];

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

/// Higher rank wins a contested site: executed witness > linter/type error > heuristic rule.
fn rule_rank(rule: &str) -> u8 {
    match rule {
        WITNESS_RULE => 3,
        r if !r.starts_with("loki/") => 2,
        _ => 1,
    }
}

/// Nets findings into one deduplicated, ranked, budget-capped settlement batch.
pub fn net(notes: &[String], round: u32) -> Settlement {
    let mut settlement = Settlement::default();
    let mut sites: BTreeMap<(String, String), &String> = BTreeMap::new();

    for note in notes {
        let Some((file, line, rule)) = parse_site(note) else {
            settlement.blocking.push(note.clone());
            continue;
        };
        if SELF_HEALING.contains(&rule) {
            settlement.healed.push(note.clone());
            continue;
        }
        let key = line.map_or_else(|| rule.to_string(), |n| n.to_string());
        let slot = sites.entry((file.to_string(), key)).or_insert(note);
        let existing_rank = parse_site(slot).map_or(0, |(_, _, r)| rule_rank(r));
        if rule_rank(rule) > existing_rank {
            *slot = note;
        }
    }

    let mut ordered: Vec<&String> = sites.into_values().collect();
    ordered.sort_by_key(|note| {
        std::cmp::Reverse(parse_site(note).map_or(0, |(_, _, r)| rule_rank(r)))
    });

    for note in ordered {
        let is_witness = parse_site(note).is_some_and(|(_, _, r)| r == WITNESS_RULE);
        let blocks = is_witness || (round < MAX_ROUNDS && settlement.blocking.len() < ROUND_BUDGET);
        if blocks {
            settlement.blocking.push(note.clone());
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
        assert!(
            batch.blocking[0].contains("F821"),
            "linter errors outrank heuristics: {batch:?}"
        );
    }

    #[test]
    fn after_max_rounds_only_witnesses_block() {
        let batch = net(
            &to_strings(&[
                "a.py:3: loki/witness: `has_traversal('/tmp/other')` returned False",
                "a.py:9: loki/nits-deep-nesting: nesting depth 5",
            ]),
            MAX_ROUNDS,
        );
        assert_eq!(batch.blocking.len(), 1, "{batch:?}");
        assert_eq!(batch.advisory.len(), 1, "{batch:?}");
    }
}
