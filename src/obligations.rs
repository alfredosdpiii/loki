//! SQL `DEFERRABLE INITIALLY DEFERRED` obligation ledger (`.git/loki-obligations.jsonl`).
//!
//! Write-time denials on mid-refactor findings (`F821`, `F401`, `RUF100`, `TS2304`, `TS6133`,
//! `unused_imports`, `dead_code`, `unused_variables`, `loki/unwired-function`)
//! discard ~27% of written characters verbatim even though 15 of 16 `F821` symbols are
//! defined within the next few writes. This ledger admits deferrable findings during active
//! edits, ages any unresolved obligation back to immediate denial after [`MAX_DEFER_EDITS`]
//! writes to the same file, and blocks at the Stop / pre-PR commit boundary if open.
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

/// True only for mid-refactor rules safe to defer until commit/Stop.
pub fn is_deferrable_rule(rule: &str) -> bool {
    DEFERRABLE_RULES.contains(&rule)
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
            };
            verdict.deferred.push(ob.clone());
            still_open.push(ob);
        }

        self.open.retain(|ob| ob.file != file);
        self.open.extend(still_open);
        verdict
    }

    /// Records externally-deferred findings (such as strike-demoted Tier 2 structural rules)
    /// as open obligations so they surface at the Stop / pre-PR boundary.
    pub fn record_deferred(&mut self, file: &str, findings: &[String]) {
        let edit_num = self.file_edits.get(file).copied().unwrap_or(1);
        for note in findings {
            let (note_file, rule) = parse_site(note)
                .map(|(f, _, r)| (f, r))
                .unwrap_or((file, "loki/deferred"));
            let already_open = self
                .open
                .iter()
                .any(|ob| ob.file == note_file && ob.rule == rule && ob.message == *note);
            if !already_open {
                self.open.push(Obligation {
                    file: note_file.to_string(),
                    rule: rule.to_string(),
                    message: note.clone(),
                    opened_edit: edit_num,
                });
            }
        }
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

    /// Commit / Stop-gate check: returns all open obligations as blocking diagnostics.
    pub fn commit_blockers(&self) -> Vec<String> {
        self.open
            .iter()
            .map(|ob| format!("{} | unresolved deferred obligation", ob.message))
            .collect()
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
    fn records_strike_demoted_obligations_for_stop_and_pre_pr() {
        let mut ledger = ObligationLedger::default();
        let note = "complex.py:1: loki/slop-complexity: CC=16 on `dispatch`".to_string();
        ledger.record_deferred("complex.py", std::slice::from_ref(&note));
        ledger.record_deferred("complex.py", std::slice::from_ref(&note));
        assert_eq!(ledger.open.len(), 1, "duplicate deferred note must dedupe");
        assert_eq!(ledger.open[0].rule, "loki/slop-complexity");
        assert_eq!(ledger.commit_blockers().len(), 1);
        assert!(ledger.commit_blockers()[0].contains("loki/slop-complexity"));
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
        ledger.record_deferred("strategies.py", &[moved_note, live_note.clone()]);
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
