//! Minimal-edit fidelity and monotone best-so-far retry tracking.
//!
//! Constrains retry edits on flagged files to local spans (`loki/edit-blast-radius`) and tracks
//! lexicographic best-so-far `(errors, high_cc, max_shape_energy_x100)` in `.git/loki-best.json`
//! to immediately flag diverging retry spirals (`loki/monotone-regression`).

use crate::py;
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const MIN_FILE_LINES_FOR_FIDELITY: usize = 40;
const MAX_DELETE_PERCENT: usize = 35;
const FLAGGED_SPAN_PADDING: usize = 15;
const MAX_OUTSIDE_CHANGED_LINES: usize = 30;
const BEST_STATE_TTL_SECS: u64 = 15 * 60;

/// Lexicographic quality score for a single file across retries. Lower is strictly better.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct FileScore {
    pub errors: usize,
    pub high_cc: usize,
    pub max_shape_energy_x100: u32,
}

impl FileScore {
    pub const ZERO: Self = Self {
        errors: 0,
        high_cc: 0,
        max_shape_energy_x100: 0,
    };

    pub fn is_clean(self) -> bool {
        self == Self::ZERO
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn in_flagged_window(line_1based: usize, flagged_lines: &[usize]) -> bool {
    flagged_lines.iter().any(|&flagged| {
        let lo = flagged.saturating_sub(FLAGGED_SPAN_PADDING);
        let hi = flagged.saturating_add(FLAGGED_SPAN_PADDING);
        line_1based >= lo && line_1based <= hi
    })
}

fn count_outside_span(i1: usize, i2: usize, new_span: usize, flagged_lines: &[usize]) -> usize {
    if i2 > i1 {
        return (i1..i2)
            .filter(|&idx| !in_flagged_window(idx + 1, flagged_lines))
            .count();
    }
    let anchor = i1.saturating_add(1);
    if in_flagged_window(anchor, flagged_lines) {
        0
    } else {
        new_span
    }
}

/// Checks whether a retry edit on a flagged file (`>= 40` lines) deleted >35% of the file
/// or modified `>= 30` lines strictly outside the flagged span(s) (`±15` lines).
pub fn check_edit_fidelity(
    rel_path: &str,
    before: &str,
    after: &str,
    flagged_lines: &[usize],
) -> Vec<String> {
    if flagged_lines.is_empty() {
        return Vec::new();
    }
    let old_lines = py::splitlines(before, false);
    if old_lines.len() < MIN_FILE_LINES_FOR_FIDELITY {
        return Vec::new();
    }
    let new_lines = py::splitlines(after, false);

    let mut deleted_lines = 0usize;
    let mut outside_changed = 0usize;

    for (tag, i1, i2, j1, j2) in py::opcodes(&old_lines, &new_lines) {
        if tag == "equal" {
            continue;
        }
        let old_span = i2.saturating_sub(i1);
        let new_span = j2.saturating_sub(j1);
        if tag == "delete" {
            deleted_lines += old_span;
        } else if tag == "replace" {
            deleted_lines += old_span.saturating_sub(new_span);
        }
        outside_changed += count_outside_span(i1, i2, new_span, flagged_lines);
    }

    let mut findings = Vec::new();
    if deleted_lines.saturating_mul(100) > old_lines.len().saturating_mul(MAX_DELETE_PERCENT) {
        let total = old_lines.len();
        let pct = (deleted_lines * 100) / total.max(1);
        let msg = format!(
            concat!(
                "{}:1: loki/edit-blast-radius: retry deleted ",
                "{}/{} lines ({}%) — do not delete ",
                "unrelated code to dodge a rule; fix only the flagged span"
            ),
            rel_path, deleted_lines, total, pct
        );
        findings.push(msg);
    }

    if outside_changed >= MAX_OUTSIDE_CHANGED_LINES {
        let msg = format!(
            concat!(
                "{}:1: loki/edit-blast-radius: retry modified ",
                "{} lines outside the flagged span(s) ",
                "(±{} lines) — keep retry edits minimal and local"
            ),
            rel_path, outside_changed, FLAGGED_SPAN_PADDING
        );
        findings.push(msg);
    }
    findings
}

fn best_state_path(git_dir: &Path) -> std::path::PathBuf {
    git_dir.join("loki-best.json")
}

fn load_state_map(path: &Path, now: u64) -> Map<String, Value> {
    let mut map = std::fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();
    map.retain(|_, entry| {
        let updated = entry.get("updated_at").and_then(Value::as_u64).unwrap_or(0);
        now.saturating_sub(updated) <= BEST_STATE_TTL_SECS
    });
    map
}

fn persist_state_map(path: &Path, map: &Map<String, Value>) {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(encoded) = serde_json::to_string_pretty(&Value::Object(map.clone())) {
        let tmp = path.with_extension("json.tmp");
        if std::fs::write(&tmp, encoded).is_ok() {
            let _ = std::fs::rename(&tmp, path);
        }
    }
}

fn parse_entry_score(entry: &Value) -> Option<FileScore> {
    Some(FileScore {
        errors: entry.get("errors")?.as_u64()? as usize,
        high_cc: entry.get("high_cc")?.as_u64()? as usize,
        max_shape_energy_x100: entry.get("max_shape_energy_x100")?.as_u64()? as u32,
    })
}

/// Loads active flagged line numbers for `rel_path` from `.git/loki-best.json`.
pub fn load_flagged_lines(git_dir: &Path, rel_path: &str) -> Vec<usize> {
    let path = best_state_path(git_dir);
    let map = load_state_map(&path, now_unix_secs());
    map.get(rel_path)
        .and_then(|entry| entry.get("flagged_lines"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_u64)
                .map(|n| n as usize)
                .collect()
        })
        .unwrap_or_default()
}

/// Records `score` in `.git/loki-best.json` and emits `loki/monotone-regression` if a retry
/// made the file strictly worse than the best-so-far attempt within the 15-minute TTL.
pub fn record_and_check_monotone(
    git_dir: &Path,
    rel_path: &str,
    score: FileScore,
    flagged_lines: &[usize],
) -> Option<String> {
    let path = best_state_path(git_dir);
    let now = now_unix_secs();
    let mut map = load_state_map(&path, now);

    if score.is_clean() {
        if map.remove(rel_path).is_some() {
            persist_state_map(&path, &map);
        }
        return None;
    }

    let dedup_lines: Vec<usize> = flagged_lines
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let prev = map.get(rel_path).and_then(parse_entry_score);
    let prev_regressions = map
        .get(rel_path)
        .and_then(|e| e.get("consecutive_regressions"))
        .and_then(Value::as_u64)
        .unwrap_or(0);

    let (best, regressions, regression_msg) = match prev {
        None => (score, 0, None),
        Some(best_prev) if score < best_prev => (score, 0, None),
        Some(best_prev) if score == best_prev => (best_prev, prev_regressions, None),
        Some(best_prev) => {
            let count = prev_regressions + 1;
            let prev_desc = format_score_summary(best_prev);
            let curr_desc = format_score_summary(score);
            let msg = format!(
                concat!(
                    "{}:1: loki/monotone-regression: retry worsened ",
                    "score from ({}) to ({}) ",
                    "[regression #{}] — revert unrelated edits and apply a minimal local fix"
                ),
                rel_path, prev_desc, curr_desc, count
            );
            (best_prev, count, Some(msg))
        }
    };

    map.insert(
        rel_path.to_string(),
        json!({
            "updated_at": now,
            "errors": best.errors,
            "high_cc": best.high_cc,
            "max_shape_energy_x100": best.max_shape_energy_x100,
            "consecutive_regressions": regressions,
            "flagged_lines": dedup_lines,
        }),
    );
    persist_state_map(&path, &map);
    regression_msg
}

fn format_score_summary(score: FileScore) -> String {
    let shape = f64::from(score.max_shape_energy_x100) / 100.0;
    format!(
        "errors={}, high_cc={}, shape={shape:.2}",
        score.errors, score.high_cc
    )
}

fn note_matches_file(note: &str, rel_path: &str) -> Option<usize> {
    let rest = note.strip_prefix(rel_path)?.strip_prefix(':')?;
    let line = rest
        .split(':')
        .next()
        .and_then(|n| n.trim().parse::<usize>().ok())
        .unwrap_or(1);
    Some(line)
}

fn extract_shape_energy_x100(note: &str) -> Option<u32> {
    let (_, rest) = note.split_once("loki/shape-anomaly: System-1 code-shape energy ")?;
    let val = rest.split_whitespace().next()?.parse::<f64>().ok()?;
    Some((val * 100.0).round().clamp(0.0, 100_000.0) as u32)
}

/// Computes `(FileScore, flagged_lines)` for `rel_path` from blocking and warning notes.
pub fn score_from_findings(
    rel_path: &str,
    blocking: &[String],
    warnings: &[String],
) -> (FileScore, Vec<usize>) {
    let mut errors = 0usize;
    let mut high_cc = 0usize;
    let mut max_shape_x100 = 0u32;
    let mut lines = BTreeSet::new();

    for note in blocking {
        if note.contains("loki/monotone-regression:") || note.contains("loki/edit-blast-radius:") {
            continue;
        }
        if let Some(line) = note_matches_file(note, rel_path) {
            errors += 1;
            lines.insert(line);
            if note.contains("loki/slop-complexity") || note.contains("cyclomatic") {
                high_cc += 1;
            }
            if let Some(e) = extract_shape_energy_x100(note) {
                max_shape_x100 = max_shape_x100.max(e);
            }
        }
    }

    for note in warnings {
        if let Some(line) = note_matches_file(note, rel_path) {
            if note.contains("loki/slop-complexity") || note.contains("cyclomatic") {
                high_cc += 1;
                lines.insert(line);
            }
            if let Some(e) = extract_shape_energy_x100(note) {
                max_shape_x100 = max_shape_x100.max(e);
                lines.insert(line);
            }
        }
    }

    (
        FileScore {
            errors,
            high_cc,
            max_shape_energy_x100: max_shape_x100,
        },
        lines.into_iter().collect(),
    )
}
