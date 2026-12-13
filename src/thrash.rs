//! Edit-oscillation detector: tracks recent per-file content hashes in
//! `<git-dir>/loki-edit-history.jsonl` to catch `A -> B -> A` revert cycles.

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_HISTORY: usize = 80;
const THRASH_WINDOW_SECS: u64 = 600;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditEvent {
    pub ts: u64,
    pub path: String,
    pub hash: String,
    pub line: usize,
}

impl EditEvent {
    fn to_json_line(&self) -> String {
        json!({
            "ts": self.ts,
            "path": self.path,
            "hash": self.hash,
            "line": self.line,
        })
        .to_string()
    }

    fn from_json_line(line: &str) -> Option<Self> {
        let v: Value = serde_json::from_str(line).ok()?;
        Some(Self {
            ts: v.get("ts").and_then(Value::as_u64)?,
            path: v.get("path").and_then(Value::as_str)?.to_string(),
            hash: v.get("hash").and_then(Value::as_str)?.to_string(),
            line: v.get("line").and_then(Value::as_u64)? as usize,
        })
    }
}

/// Hex SHA-256 of `text`, the content identity recorded per edit.
pub fn content_hash(text: &str) -> String {
    format!("{:x}", Sha256::digest(text.as_bytes()))
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn history_path(git_dir: &Path) -> PathBuf {
    git_dir.join("loki-edit-history.jsonl")
}

fn load_history(path: &Path) -> Vec<EditEvent> {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    raw.lines().filter_map(EditEvent::from_json_line).collect()
}

fn save_history(path: &Path, events: &[EditEvent]) {
    let start = events.len().saturating_sub(MAX_HISTORY);
    let mut out = String::new();
    for ev in &events[start..] {
        out.push_str(&ev.to_json_line());
        out.push('\n');
    }
    let _ = std::fs::write(path, out);
}

/// Evaluates `event` against prior `history` without side effects: flags a return to an
/// earlier content hash for the same path within the window, unless it equals the latest.
pub fn detect_in_history(history: &[EditEvent], event: &EditEvent) -> Option<String> {
    let mut recent = history
        .iter()
        .filter(|e| e.path == event.path && event.ts.saturating_sub(e.ts) <= THRASH_WINDOW_SECS);
    let last = recent.next_back()?;
    (last.hash != event.hash && recent.any(|e| e.hash == event.hash)).then(|| {
        format!(
            "{}:{}: loki/edit-oscillation: file reverted to a previous state from this session (A -> B -> A cycle); pause and inspect the root cause instead of oscillating",
            event.path, event.line
        )
    })
}

/// Records `after` as the content of `relative` (first changed line `line`) in `git_dir` and
/// returns an advisory note on `A -> B -> A` oscillation. Content identical to the latest
/// recorded state for `relative` is neither recorded nor flagged, so repeated checks are idempotent.
pub fn record_and_check(
    git_dir: &Path,
    relative: &str,
    after: &str,
    line: usize,
) -> Option<String> {
    let store = history_path(git_dir);
    let mut history = load_history(&store);
    let hash = content_hash(after);
    if history
        .iter()
        .rev()
        .find(|e| e.path == relative)
        .is_some_and(|e| e.hash == hash)
    {
        return None;
    }
    let event = EditEvent {
        ts: now_secs(),
        path: relative.to_string(),
        hash,
        line: line.max(1),
    };
    let note = detect_in_history(&history, &event);
    history.push(event);
    save_history(&store, &history);
    note
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(ts: u64, content: &str) -> EditEvent {
        EditEvent {
            ts,
            path: "src/a.rs".into(),
            hash: content_hash(content),
            line: 10,
        }
    }

    #[test]
    fn flags_only_true_oscillation() {
        let mut hist = vec![event(100, "v1"), event(120, "v2")];
        let msg = detect_in_history(&hist, &event(140, "v1")).expect("oscillation");
        assert!(msg.contains("loki/edit-oscillation"), "{msg}");

        hist.push(event(150, "v3"));
        assert_eq!(detect_in_history(&hist, &event(170, "v4")), None);
        assert_eq!(
            detect_in_history(&hist, &event(900, "v1")),
            None,
            "outside the window"
        );
    }
}
