//! Edit-thrash and oscillation detector: tracks recent per-file edit hashes and changed line
//! ranges in `<git-dir>/loki-edit-history.jsonl` to catch `A -> B -> A` revert cycles and
//! repeated patching of the same hunk.

use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_HISTORY: usize = 80;
const THRASH_WINDOW_SECS: u64 = 600;
const THRASH_THRESHOLD: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EditEvent {
    pub ts: u64,
    pub path: String,
    pub hash: u64,
    pub start_line: usize,
    pub end_line: usize,
}

impl EditEvent {
    fn to_json_line(&self) -> String {
        json!({
            "ts": self.ts,
            "path": self.path,
            "hash": self.hash,
            "start_line": self.start_line,
            "end_line": self.end_line,
        })
        .to_string()
    }

    fn from_json_line(line: &str) -> Option<Self> {
        let v: Value = serde_json::from_str(line).ok()?;
        let num = |k: &str| v.get(k).and_then(Value::as_u64);
        Some(Self {
            ts: num("ts")?,
            path: v.get("path").and_then(Value::as_str)?.to_string(),
            hash: num("hash")?,
            start_line: num("start_line")? as usize,
            end_line: num("end_line")? as usize,
        })
    }
}

fn fnv1a64(text: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in text.as_bytes() {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn ranges_overlap(a_start: usize, a_end: usize, b_start: usize, b_end: usize) -> bool {
    a_start <= b_end.saturating_add(5) && b_start <= a_end.saturating_add(5)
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

/// Evaluates `event` against prior `history` without side effects.
pub fn detect_in_history(history: &[EditEvent], event: &EditEvent) -> Option<String> {
    let recent: Vec<&EditEvent> = history
        .iter()
        .filter(|e| e.path == event.path && event.ts.saturating_sub(e.ts) <= THRASH_WINDOW_SECS)
        .collect();
    if recent.is_empty() {
        return None;
    }
    if let Some(last) = recent.last()
        && last.hash != event.hash
        && recent.iter().rev().skip(1).any(|e| e.hash == event.hash)
    {
        return Some(format!(
            "{}:{}: loki/edit-oscillation: file reverted to a previous state from this session (A -> B -> A cycle); pause and inspect the root cause instead of oscillating",
            event.path, event.start_line
        ));
    }
    let overlapping = recent
        .iter()
        .filter(|e| ranges_overlap(e.start_line, e.end_line, event.start_line, event.end_line))
        .count();
    if overlapping + 1 >= THRASH_THRESHOLD {
        return Some(format!(
            "{}:{}: loki/edit-thrash: lines {}-{} edited {} times in the last 10m; stop patching symptoms and re-read the failing test or design",
            event.path,
            event.start_line,
            event.start_line,
            event.end_line,
            overlapping + 1
        ));
    }
    None
}

/// Records an edit to `relative` covering `start_line..=end_line` in `git_dir` and returns an
/// advisory note if oscillation or repeated thrashing is detected.
pub fn record_and_check(
    git_dir: &Path,
    relative: &str,
    after: &str,
    start_line: usize,
    end_line: usize,
) -> Option<String> {
    let store = history_path(git_dir);
    let mut history = load_history(&store);
    let event = EditEvent {
        ts: now_secs(),
        path: relative.to_string(),
        hash: fnv1a64(after),
        start_line: start_line.max(1),
        end_line: end_line.max(start_line.max(1)),
    };
    let note = detect_in_history(&history, &event);
    history.push(event);
    save_history(&store, &history);
    note
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_oscillation_and_thrash() {
        let mut hist = vec![
            EditEvent {
                ts: 100,
                path: "src/a.rs".into(),
                hash: fnv1a64("v1"),
                start_line: 10,
                end_line: 20,
            },
            EditEvent {
                ts: 120,
                path: "src/a.rs".into(),
                hash: fnv1a64("v2"),
                start_line: 12,
                end_line: 22,
            },
        ];
        let osc = EditEvent {
            ts: 140,
            path: "src/a.rs".into(),
            hash: fnv1a64("v1"),
            start_line: 10,
            end_line: 20,
        };
        let msg = detect_in_history(&hist, &osc).expect("oscillation");
        assert!(msg.contains("loki/edit-oscillation"), "{msg}");

        hist.push(EditEvent {
            ts: 150,
            path: "src/a.rs".into(),
            hash: fnv1a64("v3"),
            start_line: 14,
            end_line: 24,
        });
        let thrash = EditEvent {
            ts: 170,
            path: "src/a.rs".into(),
            hash: fnv1a64("v4"),
            start_line: 15,
            end_line: 25,
        };
        let msg2 = detect_in_history(&hist, &thrash).expect("thrash");
        assert!(msg2.contains("loki/edit-thrash"), "{msg2}");
    }
}
