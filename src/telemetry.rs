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

/// Appends a per-analyzer wall-clock duration sample (`ms`) to `<git-dir>/loki-telemetry.jsonl`.
pub fn record_latency(git_dir: &Path, analyzer: &str, elapsed_ms: u64) {
    let Ok(mut file) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(telemetry_path(git_dir))
    else {
        return;
    };
    let line = json!({
        "ts": now_secs(),
        "analyzer": analyzer,
        "ms": elapsed_ms,
    })
    .to_string();
    let _ = writeln!(file, "{line}");
}

/// Loads per-analyzer duration samples (`ms`) from `<git-dir>/loki-telemetry.jsonl`.
pub fn load_latency(git_dir: &Path) -> BTreeMap<String, Vec<u64>> {
    let Ok(raw) = std::fs::read_to_string(telemetry_path(git_dir)) else {
        return BTreeMap::new();
    };
    aggregate_latency_jsonl(&raw)
}

/// Parses analyzer latency samples from JSONL telemetry text.
pub fn aggregate_latency_jsonl(raw: &str) -> BTreeMap<String, Vec<u64>> {
    let mut map: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    for line in raw.lines() {
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if let (Some(analyzer), Some(ms)) = (
            v.get("analyzer").and_then(Value::as_str),
            v.get("ms").and_then(Value::as_u64),
        ) {
            map.entry(analyzer.to_string()).or_default().push(ms);
        }
    }
    map
}

/// Returns true when the analyzer's recent samples exceed `budget_ms` and it should be
/// deferred from per-edit `PostToolUse` hooks to `loki verify` (`Stop`).
pub fn should_defer_analyzer(git_dir: &Path, analyzer: &str, budget_ms: u64) -> bool {
    let samples = load_latency(git_dir);
    let Some(list) = samples.get(analyzer) else {
        return false;
    };
    let recent: Vec<u64> = list.iter().rev().take(3).copied().collect();
    if recent.len() < 2 {
        return false;
    }
    let avg = recent.iter().sum::<u64>() / recent.len() as u64;
    avg > budget_ms
}

fn percentile(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = ((sorted.len() - 1) * pct) / 100;
    sorted[idx]
}

fn rule_json_row(rule: &str, stats: &RuleStats) -> Value {
    let pct = (stats.precision_pct() * 10.0).round() / 10.0;
    json!({
        "rule": rule,
        "fired": stats.fired,
        "bypassed": stats.bypassed,
        "precision_pct": pct,
    })
}

fn analyzer_json_row(name: &str, samples: &[u64], budget_ms: u64) -> Value {
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let avg = sorted.iter().sum::<u64>() / sorted.len().max(1) as u64;
    let p95 = percentile(&sorted, 95);
    json!({
        "analyzer": name,
        "runs": sorted.len(),
        "avg_ms": avg,
        "p95_ms": p95,
        "deferred": avg > budget_ms && sorted.len() >= 2,
    })
}

/// Formats both rule precision and analyzer latency telemetry.
pub fn format_stats_with_latency(
    stats: &BTreeMap<String, RuleStats>,
    latency: &BTreeMap<String, Vec<u64>>,
    budget_ms: u64,
    as_json: bool,
) -> String {
    if as_json {
        let rules: Vec<Value> = stats.iter().map(|(r, s)| rule_json_row(r, s)).collect();
        let analyzers: Vec<Value> = latency
            .iter()
            .map(|(n, s)| analyzer_json_row(n, s, budget_ms))
            .collect();
        return serde_json::to_string_pretty(&json!({
            "rules": rules,
            "analyzers": analyzers,
            "latency_budget_ms": budget_ms,
        }))
        .unwrap_or_default();
    }

    let mut out = format_stats(stats, false);
    if !latency.is_empty() {
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str("\nAnalyzer                    Runs   Avg(ms)   P95(ms)  Status\n");
        for (name, samples) in latency {
            let mut sorted = samples.clone();
            sorted.sort_unstable();
            let avg = sorted.iter().sum::<u64>() / sorted.len().max(1) as u64;
            let p95 = percentile(&sorted, 95);
            let status = if avg > budget_ms && sorted.len() >= 2 {
                "deferred->verify"
            } else {
                "per-edit"
            };
            out.push_str(&format!(
                "{name:<26}  {:>4}  {:>8}  {:>8}  {status}\n",
                sorted.len(),
                avg,
                p95
            ));
        }
    }
    out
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
        let rows: Vec<Value> = stats.iter().map(|(r, s)| rule_json_row(r, s)).collect();
        return serde_json::to_string_pretty(&json!({ "rules": rows })).unwrap_or_default();
    }
    if stats.is_empty() {
        return "No Loki telemetry recorded yet in this repository.".into();
    }
    let mut out =
        String::from("Rule                                      Fired  Bypassed  Est.Precision\n");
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

    #[test]
    fn defers_slow_analyzer() {
        let dir = tempfile::tempdir().unwrap();
        record_latency(dir.path(), "tsc", 4200);
        assert!(!should_defer_analyzer(dir.path(), "tsc", 3000));
        record_latency(dir.path(), "tsc", 3800);
        assert!(should_defer_analyzer(dir.path(), "tsc", 3000));
        assert!(!should_defer_analyzer(dir.path(), "tsc", 5000));
    }
}
