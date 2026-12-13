//! Per-rule precision telemetry: logs fired and bypassed rules to `<git-dir>/loki-telemetry.jsonl`
//! and summarizes rule precision/bypass rates for `loki stats`.

use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashMap};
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

/// Extracts the relative file path prefix from a formatted Loki note (`path:line: loki/...`).
pub fn extract_note_path(note: &str) -> Option<&str> {
    let (head, _) = note.split_once(": loki/")?;
    let path = head.rsplit_once(':').map_or(head, |(p, _)| p).trim();
    (!path.is_empty()).then_some(path)
}

/// Extracts the backtick-quoted symbol name from a formatted Loki note, or `""` if absent.
pub fn extract_note_symbol(note: &str) -> &str {
    let Some((_, rest)) = note.split_once(": loki/") else {
        return "";
    };
    let rule_end = rest
        .find(|c: char| c == ':' || c.is_whitespace())
        .unwrap_or(rest.len());
    let body = rest[rule_end..].split(" | ").next().unwrap_or("");
    body.split_once('`')
        .and_then(|(_, tail)| tail.split_once('`').map(|(sym, _)| sym.trim()))
        .unwrap_or("")
}

/// Maps a Loki rule ID to its oscillation strike family.
/// Couples `loki/slop-complexity` and `loki/cc-gauge` under `"complexity"` so they never decouple.
pub fn rule_family(rule: &str) -> &str {
    match rule {
        "loki/slop-complexity" | "loki/cc-gauge" => "complexity",
        other => other,
    }
}

/// Returns the `(path, symbol, rule_family)` oscillation strike key for a formatted Loki note.
pub fn strike_key(note: &str) -> Option<(String, String, String)> {
    let path = extract_note_path(note)?;
    let rule = extract_rule_id(note)?;
    let symbol = extract_note_symbol(note);
    Some((
        path.to_string(),
        symbol.to_string(),
        rule_family(rule).to_string(),
    ))
}

/// Appends telemetry events for a list of formatted notes (`outcome` is `"fired"` or `"bypassed"`).
pub fn record_notes(git_dir: &Path, notes: &[String], outcome: &str) {
    record_notes_with_stage(git_dir, notes, "protect", outcome);
}

/// Appends telemetry events with `stage` (`protect|hook|verify`), `path`, and `outcome`
/// (`blocked|warned|bypassed|clean|fired`) to `<git-dir>/loki-telemetry.jsonl`.
pub fn record_notes_with_stage(git_dir: &Path, notes: &[String], stage: &str, outcome: &str) {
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
        let path = extract_note_path(note).unwrap_or("");
        let symbol = extract_note_symbol(note);
        let mut obj = Map::new();
        obj.insert("ts".into(), json!(ts));
        obj.insert("rule".into(), json!(rule));
        obj.insert("stage".into(), json!(stage));
        if !path.is_empty() {
            obj.insert("path".into(), json!(path));
        }
        if !symbol.is_empty() {
            obj.insert("symbol".into(), json!(symbol));
        }
        obj.insert("outcome".into(), json!(outcome));
        let line = Value::Object(obj).to_string();
        if writeln!(file, "{line}").is_err() {
            break;
        }
    }
}

/// Appends `"clean"` pass events for `paths` at `stage` (`protect|hook|verify`).
pub fn record_clean(git_dir: &Path, stage: &str, paths: &[String]) {
    if paths.is_empty() {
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
    for path in paths {
        let line = json!({
            "ts": ts,
            "stage": stage,
            "path": path,
            "outcome": "clean",
        })
        .to_string();
        if writeln!(file, "{line}").is_err() {
            break;
        }
    }
}

/// Counts per-path edits recorded in `<git-dir>/loki-edit-history.jsonl` within `window_secs`.
pub fn recent_edit_counts(git_dir: &Path, window_secs: u64) -> HashMap<String, usize> {
    let Ok(raw) = std::fs::read_to_string(git_dir.join("loki-edit-history.jsonl")) else {
        return HashMap::new();
    };
    let now = now_secs();
    parse_edit_timestamps(&raw)
        .into_iter()
        .filter_map(|(path, times)| {
            let n = times
                .into_iter()
                .filter(|&ts| now.saturating_sub(ts) <= window_secs)
                .count();
            (n > 0).then_some((path, n))
        })
        .collect()
}

/// Counts recent edits for a single `relative` path in `<git-dir>/loki-edit-history.jsonl`.
pub fn recent_edit_count(git_dir: &Path, relative: &str, window_secs: u64) -> usize {
    recent_edit_counts(git_dir, window_secs)
        .get(relative)
        .copied()
        .unwrap_or(0)
}

/// Counts recent consecutive `"blocked"` strikes per `(path, symbol, rule_family)` within
/// `window_secs`, resetting strikes for a path whenever a `"clean"` pass is recorded.
pub fn recent_blocked_strikes(
    git_dir: &Path,
    window_secs: u64,
) -> HashMap<(String, String, String), usize> {
    let Ok(raw) = std::fs::read_to_string(telemetry_path(git_dir)) else {
        return HashMap::new();
    };
    count_recent_blocked_strikes(&raw, now_secs(), window_secs)
}

pub(crate) fn count_recent_blocked_strikes(
    raw: &str,
    now: u64,
    window_secs: u64,
) -> HashMap<(String, String, String), usize> {
    let mut counts: HashMap<(String, String, String), usize> = HashMap::new();
    for line in raw.lines() {
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let Some(ts) = v.get("ts").and_then(Value::as_u64) else {
            continue;
        };
        if now.saturating_sub(ts) > window_secs {
            continue;
        }
        let Some(outcome) = v.get("outcome").and_then(Value::as_str) else {
            continue;
        };
        let Some(path) = v
            .get("path")
            .and_then(Value::as_str)
            .filter(|p| !p.is_empty())
        else {
            continue;
        };
        if outcome == "clean" {
            counts.retain(|(p, _, _), _| p != path);
            continue;
        }
        if outcome != "blocked" {
            continue;
        }
        let Some(rule) = v.get("rule").and_then(Value::as_str) else {
            continue;
        };
        let symbol = v.get("symbol").and_then(Value::as_str).unwrap_or("");
        let family = rule_family(rule);
        *counts
            .entry((path.to_string(), symbol.to_string(), family.to_string()))
            .or_insert(0) += 1;
    }
    counts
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
    drop(writeln!(file, "{line}"));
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
        match outcome {
            "bypassed" => entry.bypassed += 1,
            "fired" | "blocked" => entry.fired += 1,
            _ => {}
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

/// Per-rule audit metrics computed by `loki audit-rules`.
#[derive(Debug, Clone, PartialEq)]
pub struct RuleAuditRow {
    pub rule: String,
    pub blocks: u64,
    pub warns: u64,
    pub bypasses: u64,
    pub conversions: u64,
    pub retries: u64,
    pub thrashes: u64,
    pub conversion_rate: f64,
    pub retry_rate: f64,
    pub thrash_rate: f64,
    pub bypass_rate: f64,
    pub immutable: bool,
    pub recommend_warn: bool,
}

#[derive(Debug, Clone)]
struct TelemetryEvent {
    ts: u64,
    rule: Option<String>,
    path: String,
    outcome: String,
}

fn parse_telemetry_events(raw: &str) -> Vec<TelemetryEvent> {
    raw.lines()
        .filter_map(|line| {
            let v: Value = serde_json::from_str(line).ok()?;
            let ts = v.get("ts").and_then(Value::as_u64)?;
            let outcome = v
                .get("outcome")
                .and_then(Value::as_str)
                .unwrap_or("fired")
                .to_string();
            let rule = v.get("rule").and_then(Value::as_str).map(String::from);
            let path = v
                .get("path")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if rule.is_none() && outcome != "clean" {
                return None;
            }
            Some(TelemetryEvent {
                ts,
                rule,
                path,
                outcome,
            })
        })
        .collect()
}

fn parse_edit_timestamps(raw: &str) -> HashMap<String, Vec<u64>> {
    let mut map: HashMap<String, Vec<u64>> = HashMap::new();
    for line in raw.lines() {
        let Ok(v) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        if let (Some(ts), Some(path)) = (
            v.get("ts").and_then(Value::as_u64),
            v.get("path").and_then(Value::as_str),
        ) {
            map.entry(path.to_string()).or_default().push(ts);
        }
    }
    map
}

fn parse_git_commit_log(raw: &str) -> HashMap<String, Vec<u64>> {
    let mut map: HashMap<String, Vec<u64>> = HashMap::new();
    let mut cur_ts: Option<u64> = None;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(ts) = trimmed.parse::<u64>() {
            cur_ts = Some(ts);
        } else if let Some(ts) = cur_ts {
            map.entry(trimmed.to_string()).or_default().push(ts);
        }
    }
    map
}

fn event_has_followup_retry(
    events: &[TelemetryEvent],
    idx: usize,
    rule: &str,
    path: &str,
    ts: u64,
) -> bool {
    const RETRY_WINDOW_SECS: u64 = 1800;
    events[idx + 1..].iter().any(|ev| {
        ev.ts >= ts
            && ev.ts.saturating_sub(ts) <= RETRY_WINDOW_SECS
            && ev.path == path
            && ev.rule.as_deref() == Some(rule)
            && matches!(ev.outcome.as_str(), "blocked" | "fired")
    })
}

fn event_has_conversion(
    events: &[TelemetryEvent],
    idx: usize,
    rule: &str,
    path: &str,
    ts: u64,
    git_commits: &HashMap<String, Vec<u64>>,
) -> bool {
    const CLEAN_WINDOW_SECS: u64 = 1800;
    const COMMIT_WINDOW_SECS: u64 = 7200;
    if path.is_empty() {
        return false;
    }
    for ev in &events[idx + 1..] {
        if ev.path != path || ev.ts < ts || ev.ts.saturating_sub(ts) > CLEAN_WINDOW_SECS {
            continue;
        }
        if ev.rule.as_deref() == Some(rule)
            && matches!(ev.outcome.as_str(), "bypassed" | "blocked" | "fired")
        {
            return false;
        }
        if ev.outcome == "clean" {
            return true;
        }
    }
    git_commits.get(path).is_some_and(|commits| {
        commits
            .iter()
            .any(|&cts| cts >= ts && cts.saturating_sub(ts) <= COMMIT_WINDOW_SECS)
    })
}

fn event_has_thrash(edits: &HashMap<String, Vec<u64>>, path: &str, ts: u64) -> bool {
    const THRASH_WINDOW_SECS: u64 = 600;
    if path.is_empty() {
        return false;
    }
    let Some(times) = edits.get(path) else {
        return false;
    };
    let after = times
        .iter()
        .filter(|&&t| t >= ts && t.saturating_sub(ts) <= THRASH_WINDOW_SECS)
        .count();
    let around = times
        .iter()
        .filter(|&&t| t.abs_diff(ts) <= THRASH_WINDOW_SECS)
        .count();
    after >= 2 || around >= 3
}

/// Computes per-rule audit metrics by joining telemetry, edit-thrash history, and git commit times.
pub fn audit_rules_from_data(
    telemetry_raw: &str,
    edit_history_raw: &str,
    git_commits: &HashMap<String, Vec<u64>>,
) -> Vec<RuleAuditRow> {
    let mut events = parse_telemetry_events(telemetry_raw);
    events.sort_by_key(|ev| ev.ts);
    let edits = parse_edit_timestamps(edit_history_raw);

    let mut acc: BTreeMap<String, (u64, u64, u64, u64, u64, u64)> = BTreeMap::new();
    for (idx, ev) in events.iter().enumerate() {
        let Some(ref rule) = ev.rule else {
            continue;
        };
        let entry = acc.entry(rule.clone()).or_insert((0, 0, 0, 0, 0, 0));
        match ev.outcome.as_str() {
            "blocked" | "fired" => {
                entry.0 += 1;
                if event_has_conversion(&events, idx, rule, &ev.path, ev.ts, git_commits) {
                    entry.3 += 1;
                }
                if event_has_followup_retry(&events, idx, rule, &ev.path, ev.ts) {
                    entry.4 += 1;
                }
                if event_has_thrash(&edits, &ev.path, ev.ts) {
                    entry.5 += 1;
                }
            }
            "warned" => entry.1 += 1,
            "bypassed" => entry.2 += 1,
            _ => {}
        }
    }

    acc.into_iter()
        .map(
            |(rule, (blocks, warns, bypasses, conversions, retries, thrashes))| {
                let denom = blocks.max(1) as f64;
                let conversion_rate = if blocks > 0 {
                    conversions as f64 / denom
                } else {
                    0.0
                };
                let retry_rate = if blocks > 0 {
                    retries as f64 / denom
                } else {
                    0.0
                };
                let thrash_rate = if blocks > 0 {
                    thrashes as f64 / denom
                } else {
                    0.0
                };
                let bypass_rate = if blocks > 0 {
                    (bypasses as f64 / denom).min(1.0)
                } else {
                    0.0
                };
                let immutable = crate::config::is_immutable_rule(&rule);
                let wilson_demote = crate::rule_lifecycle::recommend_lifecycle_action(
                    crate::rule_lifecycle::RuleTier::Block,
                    usize::try_from(blocks).unwrap_or(usize::MAX),
                    usize::try_from(conversions).unwrap_or(usize::MAX),
                    usize::try_from(thrashes + bypasses).unwrap_or(usize::MAX),
                ) == crate::rule_lifecycle::LifecycleAction::DemoteToWarn;
                let recommend_warn = !immutable
                    && (wilson_demote
                        || (blocks >= 10
                            && (thrash_rate >= 0.25
                                || (conversion_rate < 0.50 && retry_rate + bypass_rate >= 0.40))));
                RuleAuditRow {
                    rule,
                    blocks,
                    warns,
                    bypasses,
                    conversions,
                    retries,
                    thrashes,
                    conversion_rate,
                    retry_rate,
                    thrash_rate,
                    bypass_rate,
                    immutable,
                    recommend_warn,
                }
            },
        )
        .collect()
}

/// Runs `audit_rules_from_data` against `<git-dir>/loki-telemetry.jsonl`,
/// `<git-dir>/loki-edit-history.jsonl`, and `git log --format=%ct --name-only`.
pub fn audit_rules(root: &Path, git_dir: &Path) -> Vec<RuleAuditRow> {
    let telemetry_raw = std::fs::read_to_string(telemetry_path(git_dir)).unwrap_or_default();
    let edit_raw =
        std::fs::read_to_string(git_dir.join("loki-edit-history.jsonl")).unwrap_or_default();
    let deadline = crate::proc::Deadline::after(5.0);
    let git_log_raw = crate::git::git_output(
        root,
        &["log", "--format=%ct", "--name-only", "-n", "200"],
        deadline,
        None,
    )
    .map(|raw| String::from_utf8_lossy(&raw).into_owned())
    .unwrap_or_default();
    let commits = parse_git_commit_log(&git_log_raw);
    audit_rules_from_data(&telemetry_raw, &edit_raw, &commits)
}

/// Writes flagged non-immutable rules from `rows` into `<root>/.loki/loki.json` under `rules.warn`.
/// Returns the newly added rule IDs.
pub fn apply_audit_recommendations(
    root: &Path,
    rows: &[RuleAuditRow],
) -> Result<Vec<String>, String> {
    let flagged: Vec<String> = rows
        .iter()
        .filter(|r| r.recommend_warn && !crate::config::is_immutable_rule(&r.rule))
        .map(|r| r.rule.clone())
        .collect();
    if flagged.is_empty() {
        return Ok(Vec::new());
    }
    let loki_dir = root.join(".loki");
    let cfg_path = loki_dir.join("loki.json");
    let mut cfg: Map<String, Value> = if cfg_path.is_file() {
        let raw = std::fs::read_to_string(&cfg_path)
            .map_err(|e| format!("failed to read {}: {e}", cfg_path.display()))?;
        serde_json::from_str(&raw)
            .map_err(|e| format!("invalid JSON in {}: {e}", cfg_path.display()))?
    } else {
        Map::new()
    };
    let mut warn_list: Vec<String> = crate::config::rules_warn(&cfg)?;
    let mut added = Vec::new();
    for rule in flagged {
        if !warn_list.contains(&rule) {
            warn_list.push(rule.clone());
            added.push(rule);
        }
    }
    warn_list.sort();
    let mut rules_obj = cfg
        .get("rules")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    rules_obj.insert(
        "warn".to_string(),
        Value::Array(warn_list.into_iter().map(Value::String).collect()),
    );
    cfg.insert("rules".to_string(), Value::Object(rules_obj));
    crate::config::validate_config(&Value::Object(cfg.clone()))?;
    std::fs::create_dir_all(&loki_dir)
        .map_err(|e| format!("failed to create {}: {e}", loki_dir.display()))?;
    let serialized = serde_json::to_string_pretty(&Value::Object(cfg))
        .map_err(|e| format!("failed to serialize loki.json: {e}"))?;
    std::fs::write(
        &cfg_path,
        format!(
            "{serialized}
"
        ),
    )
    .map_err(|e| format!("failed to write {}: {e}", cfg_path.display()))?;
    Ok(added)
}

/// Formats `audit_rules` output as human-readable table or JSON.
pub fn format_audit_report(rows: &[RuleAuditRow], as_json: bool) -> String {
    if as_json {
        let items: Vec<Value> = rows
            .iter()
            .map(|r| {
                json!({
                    "rule": r.rule,
                    "blocks": r.blocks,
                    "warns": r.warns,
                    "bypasses": r.bypasses,
                    "conversion_rate": (r.conversion_rate * 1000.0).round() / 1000.0,
                    "retry_rate": (r.retry_rate * 1000.0).round() / 1000.0,
                    "thrash_rate": (r.thrash_rate * 1000.0).round() / 1000.0,
                    "bypass_rate": (r.bypass_rate * 1000.0).round() / 1000.0,
                    "immutable": r.immutable,
                    "recommend_warn": r.recommend_warn,
                })
            })
            .collect();
        return serde_json::to_string_pretty(&json!({ "rules": items })).unwrap_or_default();
    }
    if rows.is_empty() {
        return "No Loki telemetry recorded yet in this repository.
"
        .into();
    }
    let mut out = String::from(
        "Rule                                      Blocks   Conv%  Retry%  Thrash%  Bypass%  Action
",
    );
    for r in rows {
        let action = if r.immutable {
            "tier-0"
        } else if r.recommend_warn {
            "demote->warn"
        } else {
            "keep"
        };
        out.push_str(&format!(
            "{:<40}  {:>6}  {:>5.1}%  {:>5.1}%  {:>6.1}%  {:>6.1}%  {action}
",
            r.rule,
            r.blocks,
            r.conversion_rate * 100.0,
            r.retry_rate * 100.0,
            r.thrash_rate * 100.0,
            r.bypass_rate * 100.0,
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

    #[test]
    fn counts_consecutive_blocked_strikes_with_complexity_family_and_clean_reset() {
        let now = 10_000u64;
        let data = r#"{"ts":9950,"rule":"loki/slop-complexity","stage":"hook","path":"a.py","symbol":"dispatch","outcome":"blocked"}
{"ts":9960,"rule":"loki/cc-gauge","stage":"hook","path":"a.py","symbol":"dispatch","outcome":"blocked"}
{"ts":9970,"rule":"loki/cognitive-load","stage":"hook","path":"a.py","symbol":"other","outcome":"blocked"}
{"ts":9980,"rule":"loki/micro-helper-sprawl","stage":"hook","path":"b.py","outcome":"blocked"}
{"ts":9990,"stage":"hook","path":"b.py","outcome":"clean"}
{"ts":9995,"rule":"loki/micro-helper-sprawl","stage":"hook","path":"b.py","outcome":"blocked"}
{"ts":9000,"rule":"loki/cc-gauge","stage":"hook","path":"a.py","symbol":"dispatch","outcome":"blocked"}
"#;
        let strikes = count_recent_blocked_strikes(data, now, 600);
        assert_eq!(
            strikes.get(&("a.py".into(), "dispatch".into(), "complexity".into())),
            Some(&2),
            "slop-complexity and cc-gauge must share complexity family and ignore expired strikes"
        );
        assert_eq!(
            strikes.get(&("a.py".into(), "other".into(), "loki/cognitive-load".into())),
            Some(&1),
        );
        assert_eq!(
            strikes.get(&("b.py".into(), "".into(), "loki/micro-helper-sprawl".into())),
            Some(&1),
            "clean event must reset prior strikes on the same file"
        );
        assert_eq!(
            strike_key("a.py:10: loki/slop-complexity: CC=14 on `dispatch` | Fix: simplify `x`"),
            Some(("a.py".into(), "dispatch".into(), "complexity".into()))
        );
        assert_eq!(
            strike_key("a.py:10: loki/micro-helper-sprawl: added 3 helpers | Fix: inline `x`"),
            Some(("a.py".into(), "".into(), "loki/micro-helper-sprawl".into()))
        );
    }
}
