//! Per-rule precision telemetry: logs fired and bypassed rules to `<git-dir>/loki-telemetry.jsonl`
//! and summarizes rule precision/bypass rates for `loki stats`.

use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Aggregated statistics for a single rule ID.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuleStats {
    pub fired: usize,
    pub bypassed: usize,
}

impl RuleStats {
    pub fn precision_pct(&self) -> f64 {
        let total = self.fired.max(self.bypassed);
        if total == 0 {
            return 100.0;
        }
        let fixed = total.saturating_sub(self.bypassed);
        (fixed as f64 / total as f64) * 100.0
    }
}

fn telemetry_path(git_dir: &Path) -> PathBuf {
    git_dir.join("loki-telemetry.jsonl")
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Extracts `loki/<rule>` from a formatted Loki note or violation line.
pub fn extract_rule_id(note: &str) -> Option<&str> {
    let idx = note.find("loki/")?;
    let rest = &note[idx..];
    let end = rest
        .find(|c: char| c == ':' || c.is_whitespace())
        .unwrap_or(rest.len());
    Some(&rest[..end])
}

/// Appends telemetry events for a list of formatted notes (`outcome` is `"fired"` or `"bypassed"`).
pub fn record_notes(git_dir: &Path, notes: &[String], outcome: &str) {
    if notes.is_empty() {
        return;
    }
    let Ok(mut file) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(telemetry_path(git_dir))
    else {
        return;
    };
    let ts = now_secs();
    for note in notes {
        let Some(rule) = extract_rule_id(note) else {
            continue;
        };
        let line = json!({ "ts": ts, "rule": rule, "outcome": outcome }).to_string();
        let _ = writeln!(file, "{line}");
    }
}

/// Loads aggregated per-rule statistics from `<git-dir>/loki-telemetry.jsonl`.
pub fn load_stats(git_dir: &Path) -> BTreeMap<String, RuleStats> {
    let Ok(raw) = std::fs::read_to_string(telemetry_path(git_dir)) else {
        return BTreeMap::new();
    };
    aggregate_jsonl(&raw)
}

/// Aggregates JSONL telemetry text into per-rule counts.
pub fn aggregate_jsonl(raw: &str) -> BTreeMap<String, RuleStats> {
    let mut map: BTreeMap<String, RuleStats> = BTreeMap::new();
    for line in raw.lines() {
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let Some(rule) = v.get("rule").and_then(Value::as_str) else {
            continue;
        };
        let outcome = v.get("outcome").and_then(Value::as_str).unwrap_or("fired");
        let entry = map.entry(rule.to_string()).or_default();
        if outcome == "bypassed" {
            entry.bypassed += 1;
        } else {
            entry.fired += 1;
        }
    }
    map
}

/// Formats `stats` as human-readable text or JSON.
pub fn format_stats(stats: &BTreeMap<String, RuleStats>, as_json: bool) -> String {
    if as_json {
        let rows: Vec<Value> = stats
            .iter()
            .map(|(rule, s)| {
                json!({
                    "rule": rule,
                    "fired": s.fired,
                    "bypassed": s.bypassed,
                    "precision_pct": (s.precision_pct() * 10.0).round() / 10.0,
                })
            })
            .collect();
        return serde_json::to_string_pretty(&json!({ "rules": rows })).unwrap_or_default();
    }
    if stats.is_empty() {
        return "No Loki telemetry recorded yet in this repository.".into();
    }
    let mut out = String::from("Rule                                      Fired  Bypassed  Est.Precision\n");
    for (rule, s) in stats {
        out.push_str(&format!(
            "{rule:<40}  {:>5}  {:>8}  {:>12.1}%\n",
            s.fired,
            s.bypassed,
            s.precision_pct()
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aggregates_rule_precision_stats() {
        let data = "\
{\"ts\":1,\"rule\":\"loki/prod-unwrap\",\"outcome\":\"fired\"}
{\"ts\":2,\"rule\":\"loki/prod-unwrap\",\"outcome\":\"fired\"}
{\"ts\":3,\"rule\":\"loki/prod-unwrap\",\"outcome\":\"bypassed\"}
{\"ts\":4,\"rule\":\"loki/secret\",\"outcome\":\"fired\"}
";
        let stats = aggregate_jsonl(data);
        assert_eq!(stats["loki/prod-unwrap"].fired, 2);
        assert_eq!(stats["loki/prod-unwrap"].bypassed, 1);
        assert!((stats["loki/prod-unwrap"].precision_pct() - 50.0).abs() < 0.1);
        assert!((stats["loki/secret"].precision_pct() - 100.0).abs() < 0.1);
    }
}
