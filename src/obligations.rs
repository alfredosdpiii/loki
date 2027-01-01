//! SQL `DEFERRABLE INITIALLY DEFERRED` obligation ledger (`.git/loki-obligations.jsonl`).
//!
//! Write-time denials on mid-refactor findings (`F821`, `F401`, `RUF100`, `TS2304`, `TS6133`,
//! `unused_imports`, `dead_code`, `unused_variables`) discard ~27% of written characters verbatim
//! even though 15 of 16 `F821` symbols are defined within the next few writes. This ledger admits
//! those findings during active edits and ages any unresolved one back to immediate denial after
//! [`MAX_DEFER_EDITS`] writes to the same file.
//!
//! Tier-2 structural rules ([`DEFERRED_STRUCTURAL_RULES`]) need multi-file restructuring, so they
//! never block a write and never age out; each write of a file replaces its open obligations, so
//! they clear once the file stops triggering them. Every open obligation blocks at Stop / pre-PR.
//!
//! Tier-0 security rules, executed witnesses, protected paths, and syntax errors are never
//! deferred.

use std::collections::BTreeMap;
use std::path::Path;

use crate::settle::parse_site;

/// Maximum writes to the same file an obligation may survive before reverting to immediate denial.
pub const MAX_DEFER_EDITS: u32 = 3;

const LEDGER_FILENAME: &str = "loki-obligations.jsonl";
const DEFERRABLE_RULES: [&str; 9] = [
    "F821",
    "F401",
    "RUF100",
    "loki/unwired-function",
    "TS2304",
    "TS6133",
    "unused_imports",
    "dead_code",
    "unused_variables",
];

/// One open obligation recorded against a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Obligation {
    pub file: String,
    pub rule: String,
    pub message: String,
    pub opened_edit: u32,
    pub structural: bool,
}

/// Persistent obligation ledger keyed by `(file, rule, message)`.
#[derive(Debug, Default, Clone)]
pub struct ObligationLedger {
    pub file_edits: BTreeMap<String, u32>,
    pub open: Vec<Obligation>,
}

/// Result of admitting findings for a write under the obligation ledger.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct AdmitVerdict {
    pub deny: Vec<String>,
    pub deferred: Vec<Obligation>,
}

/// Tier-2 structural rules deferred from write time to the Stop / pre-PR boundary.
pub const DEFERRED_STRUCTURAL_RULES: [&str; 16] = [
    "loki/cc-gauge",
    "loki/slop-complexity",
    "loki/cognitive-load",
    "loki/bumpy-road",
    "loki/data-clump",
    "loki/file-fragmentation",
    "loki/unwired-function",
    "loki/trivial-wrapper",
    "loki/micro-helper-sprawl",
    "loki/package-cycle",
    "loki/shallow-module",
    "loki/module-conductance",
    "loki/file-grab-bag",
    "loki/temporal-state",
    "loki/sibling-deviation",
    "loki/unexercised-surface",
];

/// True only for mid-refactor rules safe to defer until commit/Stop.
pub fn is_deferrable_rule(rule: &str) -> bool {
    DEFERRABLE_RULES.contains(&rule)
}

/// True when `note`'s rule is a Tier-2 structural rule deferred to Stop without aging.
pub fn is_deferred_structural_note(note: &str) -> bool {
    crate::telemetry::extract_rule_id(note)
        .is_some_and(|rule| DEFERRED_STRUCTURAL_RULES.contains(&rule))
}

impl ObligationLedger {
    /// Loads the ledger from `<git_dir>/loki-obligations.jsonl` (empty if absent).
    pub fn load(git_dir: &Path) -> Self {
        let Ok(raw) = std::fs::read_to_string(git_dir.join(LEDGER_FILENAME)) else {
            return Self::default();
        };
        let mut ledger = Self::default();
        for line in raw.lines() {
            let Ok(val) = serde_json::from_str::<serde_json::Value>(line) else {
                continue;
            };
            if let (Some(file), Some(edits)) = (
                val.get("edit_file").and_then(|v| v.as_str()),
                val.get("edits").and_then(|v| v.as_u64()),
            ) {
                ledger.file_edits.insert(file.to_string(), edits as u32);
                continue;
            }
            if let (Some(file), Some(rule), Some(message), Some(opened)) = (
                val.get("file").and_then(|v| v.as_str()),
                val.get("rule").and_then(|v| v.as_str()),
                val.get("message").and_then(|v| v.as_str()),
                val.get("opened_edit").and_then(|v| v.as_u64()),
            ) {
                ledger.open.push(Obligation {
                    file: file.to_string(),
                    rule: rule.to_string(),
                    message: message.to_string(),
                    opened_edit: opened as u32,
                    structural: val.get("structural").and_then(|v| v.as_bool()) == Some(true),
                });
            }
        }
        ledger
    }

    /// Saves the ledger to `<git_dir>/loki-obligations.jsonl`.
    pub fn save(&self, git_dir: &Path) -> std::io::Result<()> {
        let mut out = String::new();
        for (file, edits) in &self.file_edits {
            let row = serde_json::json!({"edit_file": file, "edits": edits});
            out.push_str(&row.to_string());
            out.push('\n');
        }
        for ob in &self.open {
            let row = serde_json::json!({
                "file": ob.file,
                "rule": ob.rule,
                "message": ob.message,
                "opened_edit": ob.opened_edit,
                "structural": ob.structural,
            });
            out.push_str(&row.to_string());
            out.push('\n');
        }
        std::fs::write(git_dir.join(LEDGER_FILENAME), out)
    }

    /// Records a write to `file` and partitions `findings` into immediate denials vs. deferred obligations.
    pub fn admit(&mut self, file: &str, findings: &[String]) -> AdmitVerdict {
        let edit_num = {
            let entry = self.file_edits.entry(file.to_string()).or_insert(0);
            *entry += 1;
            *entry
        };

        let mut verdict = AdmitVerdict::default();
        let mut still_open = Vec::new();

        for note in findings {
            let Some((note_file, _, rule)) = parse_site(note) else {
                verdict.deny.push(note.clone());
                continue;
            };
            if !is_deferrable_rule(rule) {
                verdict.deny.push(note.clone());
                continue;
            }
            let existing_opened = self
                .open
                .iter()
                .find(|ob| ob.file == note_file && ob.rule == rule && ob.message == *note)
                .map(|ob| ob.opened_edit);

            let opened_edit = existing_opened.unwrap_or(edit_num);
            if edit_num.saturating_sub(opened_edit) >= MAX_DEFER_EDITS {
                verdict.deny.push(format!(
                    "{note} | obligation aged out after {MAX_DEFER_EDITS} edits"
                ));
                continue;
            }
            let ob = Obligation {
                file: note_file.to_string(),
                rule: rule.to_string(),
                message: note.clone(),
                opened_edit,
                structural: false,
            };
            verdict.deferred.push(ob.clone());
            still_open.push(ob);
        }

        self.open.retain(|ob| ob.file != file || ob.structural);
        self.open.extend(still_open);
        verdict
    }

    /// Replaces `file`'s open structural obligations with `notes`, deduplicated.
    pub fn defer_structural(&mut self, file: &str, notes: &[String]) {
        self.open.retain(|ob| ob.file != file || !ob.structural);
        let edit_num = self.file_edits.get(file).copied().unwrap_or(0);
        for note in notes {
            if self
                .open
                .iter()
                .any(|ob| ob.structural && ob.file == file && ob.message == *note)
            {
                continue;
            }
            let rule = crate::telemetry::extract_rule_id(note).unwrap_or_default();
            self.open.push(Obligation {
                file: file.to_string(),
                rule: rule.to_string(),
                message: note.clone(),
                opened_edit: edit_num,
                structural: true,
            });
        }
    }

    /// Drops obligations on files outside `changed` (committed, reverted or deleted since).
    pub fn retain_files(&mut self, changed: &[String]) -> bool {
        let before = self.open.len();
        self.open.retain(|ob| changed.contains(&ob.file));
        self.open.len() < before
    }

    /// Drops open `loki/duplicate-symbol` obligations whose symbol no longer exists in both files.
    pub fn prune_resolved_duplicate_symbols(&mut self, root: &Path) -> bool {
        let before = self.open.len();
        self.open.retain(|ob| {
            if ob.rule != "loki/duplicate-symbol" {
                return true;
            }
            let Some((symbol, other_file)) = parse_duplicate_symbol_target(&ob.message) else {
                return true;
            };
            crate::symbols::file_defines_symbol(root, &ob.file, symbol)
                && crate::symbols::file_defines_symbol(root, other_file, symbol)
        });
        self.open.len() < before
    }

    /// Deterministic subtask-breakpoint check: when an edit moves into a different top-level
    /// directory than files that still hold open structural obligations, surfaces a concise
    /// advisory reminder so the agent cleans up the settled subtask before moving on.
    pub fn breakpoint_advisories(&self, current_file: &str) -> Vec<String> {
        let cur_dir = current_file
            .trim_start_matches("./")
            .split_once('/')
            .map_or(".", |(d, _)| d);
        let mut by_other_file: BTreeMap<&str, usize> = BTreeMap::new();
        for ob in &self.open {
            if !ob.structural || ob.file == current_file {
                continue;
            }
            let ob_dir = ob
                .file
                .trim_start_matches("./")
                .split_once('/')
                .map_or(".", |(d, _)| d);
            if ob_dir != cur_dir {
                *by_other_file.entry(ob.file.as_str()).or_insert(0) += 1;
            }
        }
        if by_other_file.is_empty() {
            return Vec::new();
        }
        let summary: Vec<String> = by_other_file
            .into_iter()
            .take(4)
            .map(|(f, n)| format!("{f} ({n})"))
            .collect();
        vec![format!(
            "loki[breakpoint]: open structural obligations remain in previous module(s): {} \
             | consider settling them before expanding into `{cur_dir}/`.",
            summary.join(", ")
        )]
    }

    /// Commit / Stop-gate check: returns all open obligations as blocking diagnostics, deduplicated.
    pub fn commit_blockers(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .open
            .iter()
            .map(|ob| format!("{} | unresolved deferred obligation", ob.message))
            .collect();
        out.sort();
        out.dedup();
        out
    }
}

fn parse_duplicate_symbol_target(message: &str) -> Option<(&str, &str)> {
    let sym_prefix = "redefines `";
    let sym_start = message.find(sym_prefix)? + sym_prefix.len();
    let sym_rest = &message[sym_start..];
    let symbol = &sym_rest[..sym_rest.find('`')?];

    let other_prefix = "already at `";
    let other_start = message.find(other_prefix)? + other_prefix.len();
    let other_rest = &message[other_start..];
    let other_file = &other_rest[..other_rest.find(':')?];

    if symbol.is_empty() || other_file.is_empty() {
        return None;
    }
    Some((symbol, other_file))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defers_f821_until_aging() {
        let mut ledger = ObligationLedger::default();
        let findings = vec![
            "interp.py: F821: Undefined name `compare`".to_string(),
            "cfg.py:4: loki/secret: hardcoded API token".to_string(),
        ];

        let first = ledger.admit("interp.py", &findings);
        assert_eq!(first.deferred.len(), 1, "F821 should defer on edit 1");
        assert_eq!(first.deny.len(), 1, "secret must deny immediately");
        assert_eq!(ledger.commit_blockers().len(), 1);

        let f821_only = vec!["interp.py: F821: Undefined name `compare`".to_string()];
        let _ = ledger.admit("interp.py", &f821_only);
        let _ = ledger.admit("interp.py", &f821_only);
        let fourth = ledger.admit("interp.py", &f821_only);
        assert_eq!(
            fourth.deny.len(),
            1,
            "unresolved F821 must age back to deny after MAX_DEFER_EDITS"
        );

        let discharged = ledger.admit("interp.py", &[]);
        assert!(discharged.deny.is_empty());
        assert!(ledger.commit_blockers().is_empty());
    }

    #[test]
    fn persists_ledger_roundtrip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut ledger = ObligationLedger::default();
        let _ = ledger.admit("a.py", &["a.py: F821: Undefined name `x`".to_string()]);
        ledger.save(dir.path()).expect("save ledger");

        let loaded = ObligationLedger::load(dir.path());
        assert_eq!(loaded.open.len(), 1);
        assert_eq!(loaded.file_edits.get("a.py"), Some(&1));
    }

    #[test]
    fn defers_ts_and_rust_unused_rules() {
        let mut ledger = ObligationLedger::default();
        let ts_findings = vec![
            "app.ts:4: TS2304: Cannot find name 'helper'.".to_string(),
            "app.ts:8: TS6133: 'tmp' is declared but its value is never read.".to_string(),
        ];
        let ts_verdict = ledger.admit("app.ts", &ts_findings);
        assert_eq!(
            ts_verdict.deferred.len(),
            2,
            "TS2304 and TS6133 should defer"
        );
        assert!(ts_verdict.deny.is_empty());

        let rs_findings = vec![
            "src/a.rs:1: unused_imports: unused import: `std::fmt`".to_string(),
            "src/a.rs:3: dead_code: function `helper` is never used".to_string(),
            "src/a.rs:5: unused_variables: unused variable: `x`".to_string(),
        ];
        let rs_verdict = ledger.admit("src/a.rs", &rs_findings);
        assert_eq!(
            rs_verdict.deferred.len(),
            3,
            "Rust unused_imports/dead_code/unused_variables should defer"
        );
        assert!(rs_verdict.deny.is_empty());
        assert_eq!(ledger.commit_blockers().len(), 5);
    }

    #[test]
    fn structural_obligations_never_age_and_clear_when_resolved() {
        let mut ledger = ObligationLedger::default();
        let note = "complex.py:1: loki/slop-complexity: CC=16 on `dispatch`".to_string();
        for _ in 0..=MAX_DEFER_EDITS + 2 {
            let verdict = ledger.admit("complex.py", &[]);
            assert!(verdict.deny.is_empty(), "{verdict:?}");
            ledger.defer_structural("complex.py", &[note.clone(), note.clone()]);
        }
        assert_eq!(
            ledger.commit_blockers().len(),
            1,
            "duplicate notes must dedupe"
        );
        assert!(ledger.commit_blockers()[0].contains("loki/slop-complexity"));

        let dir = tempfile::tempdir().expect("tempdir");
        ledger.save(dir.path()).expect("save ledger");
        assert!(ObligationLedger::load(dir.path()).open[0].structural);

        ledger.defer_structural("complex.py", &[]);
        assert!(ledger.commit_blockers().is_empty());
    }

    #[test]
    fn prunes_resolved_duplicate_symbol_and_retains_live_duplicate() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        std::fs::write(
            root.join("strategies.py"),
            "class Strategy:\n    pass\n\ndef retry_with_backoff():\n    pass\n",
        )
        .expect("write strategies.py");
        std::fs::write(
            root.join("backup_scheduler.py"),
            "from strategies import Strategy\n\ndef retry_with_backoff():\n    pass\n",
        )
        .expect("write backup_scheduler.py");

        let mut ledger = ObligationLedger::default();
        let moved_note = "strategies.py:1: loki/duplicate-symbol: redefines `Strategy` (already at `backup_scheduler.py:123`); import and reuse `backup_scheduler.py`".to_string();
        let live_note = "strategies.py:4: loki/duplicate-symbol: redefines `retry_with_backoff` (already at `backup_scheduler.py:3`); import and reuse `backup_scheduler.py`".to_string();
        ledger.defer_structural("strategies.py", &[moved_note, live_note.clone()]);
        assert_eq!(ledger.open.len(), 2);

        assert!(
            ledger.prune_resolved_duplicate_symbols(root),
            "should prune resolved Strategy duplicate-symbol obligation"
        );
        assert_eq!(
            ledger.open.len(),
            1,
            "live duplicate symbol must be retained: {:?}",
            ledger.open
        );
        assert_eq!(ledger.open[0].message, live_note);
        assert!(
            !ledger.prune_resolved_duplicate_symbols(root),
            "second prune should be a no-op"
        );
    }
}
