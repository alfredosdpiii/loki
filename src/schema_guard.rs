//! Lightweight pure-Rust Schema Graph & vacuous-truth authz checks (`<50 ms`).
//!
//! Directly targets the ~26.5% DB/schema/PII/authz slice from our 598-PR audit:
//! - `loki/unique-empty-string`: setting a `UNIQUE`-indexed column to `''` without a partial predicate.
//! - `loki/incomplete-pii-scrub`: modifying a scrub/anonymize `UPDATE` while omitting PII columns.
//! - `loki/vacuous-authz-all`: `.all()` / `.every()` / `all(...)` in authz functions without a non-empty guard.

use crate::py;
use crate::testgate;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::LazyLock;

const PII_COLUMN_TOKENS: [&str; 11] = [
    "email",
    "phone",
    "ssn",
    "dob",
    "id_number",
    "id_read_name",
    "id_read_dob",
    "full_name",
    "passport",
    "address",
    "byte_hash",
];

const AUTHZ_FN_TOKENS: [&str; 7] = [
    "auth",
    "rbac",
    "allow",
    "permit",
    "can_",
    "check_role",
    "verify_access",
];

const EMPTY_GUARD_TOKENS: [&str; 6] = [
    "is_empty()",
    ".length === 0",
    ".length == 0",
    "len(",
    "if not ",
    "!items.length",
];

static UNIQUE_INDEX_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?i)CREATE\s+UNIQUE\s+INDEX\s+(?:IF\s+NOT\s+EXISTS\s+)?\w+\s+ON\s+(\w+)\s*\(([^)]+)\)(.*)",
    )
    .ok()
});
static SQL_SET_EMPTY_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)\bSET\b[^;]*\b([a-z_][a-z0-9_]*)\s*=\s*''").ok());
static SQL_UPDATE_TABLE_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)\bUPDATE\s+(\w+)\s+SET\s+([^;]+)").ok());
static CREATE_TABLE_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?is)CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(\w+)\s*\(([^;]+?)\)").ok()
});
static COL_DEF_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^\s*([a-z_][a-z0-9_]*)\s+[A-Za-z]").ok());
static VACUOUS_ALL_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?:\.all\s*\(|\.every\s*\(|\ball\s*\()").ok());

/// In-memory schema summary extracted from repo migrations / SQL files.
#[derive(Debug, Clone, Default)]
pub struct SchemaGraph {
    pub unique_cols_without_empty_guard: BTreeSet<String>,
    pub pii_columns_by_table: BTreeMap<String, BTreeSet<String>>,
}

impl SchemaGraph {
    /// Builds a [`SchemaGraph`] from raw SQL / migration text blobs.
    pub fn from_sql_texts(texts: &[&str]) -> Self {
        let mut graph = Self::default();
        for text in texts {
            graph.ingest_unique_indexes(text);
            graph.ingest_table_pii_columns(text);
        }
        graph
    }

    fn ingest_unique_indexes(&mut self, text: &str) {
        let Some(re) = UNIQUE_INDEX_RE.as_ref() else {
            return;
        };
        for cap in re.captures_iter(text) {
            let cols_raw = cap.get(2).map_or("", |m| m.as_str());
            let tail = cap.get(3).map_or("", |m| m.as_str());
            if tail.contains("<> ''") || tail.contains("!= ''") {
                continue;
            }
            for col in cols_raw.split(',') {
                let clean = col
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .trim_matches('"')
                    .to_ascii_lowercase();
                if !clean.is_empty() {
                    self.unique_cols_without_empty_guard.insert(clean);
                }
            }
        }
    }

    fn ingest_table_pii_columns(&mut self, text: &str) {
        let Some(re) = CREATE_TABLE_RE.as_ref() else {
            return;
        };
        for cap in re.captures_iter(text) {
            let table = cap.get(1).map_or("", |m| m.as_str()).to_ascii_lowercase();
            let body = cap.get(2).map_or("", |m| m.as_str());
            for part in body.split(',') {
                let Some(col) = COL_DEF_RE
                    .as_ref()
                    .and_then(|r| r.captures(part.trim()))
                    .and_then(|cc| cc.get(1))
                    .map(|m| m.as_str().to_ascii_lowercase())
                else {
                    continue;
                };
                if PII_COLUMN_TOKENS.iter().any(|tok| col.contains(tok)) {
                    self.pii_columns_by_table
                        .entry(table.clone())
                        .or_default()
                        .insert(col);
                }
            }
        }
    }

    /// Loads SQL/migration texts from common repo directories (`migrations/`, `db/`, `backend/app/db.py`).
    pub fn load_from_repo(root: &Path) -> Self {
        let mut texts = Vec::new();
        for rel in ["backend/app/db.py", "db/schema.sql", "schema.sql"] {
            if let Ok(raw) = std::fs::read_to_string(root.join(rel)) {
                texts.push(raw);
            }
        }
        for dir_name in ["migrations", "db/migrations", "sql"] {
            let Ok(entries) = std::fs::read_dir(root.join(dir_name)) else {
                continue;
            };
            for entry in entries.flatten().take(40) {
                if let Ok(raw) = std::fs::read_to_string(entry.path()) {
                    texts.push(raw);
                }
            }
        }
        let refs: Vec<&str> = texts.iter().map(String::as_str).collect();
        Self::from_sql_texts(&refs)
    }
}

fn added_lines<'a>(before: Option<&'a str>, after: &'a str) -> Vec<(usize, &'a str)> {
    let after_lines: Vec<&str> = after.lines().collect();
    let Some(old) = before else {
        return after_lines
            .into_iter()
            .enumerate()
            .map(|(i, l)| (i + 1, l))
            .collect();
    };
    let before_lines: Vec<&str> = old.lines().collect();
    let mut added = Vec::new();
    for (tag, _, _, j1, j2) in py::opcodes(&before_lines, &after_lines) {
        if tag == "equal" {
            continue;
        }
        for (offset, line) in after_lines[j1..j2].iter().enumerate() {
            added.push((j1 + offset + 1, *line));
        }
    }
    added
}

fn check_pii_scrub_line(
    graph: &SchemaGraph,
    path: &str,
    line_no: usize,
    line: &str,
    after_lower: &str,
) -> Option<String> {
    let is_scrub_context =
        line.to_ascii_lowercase().contains("null") || after_lower.contains("scrub");
    if !is_scrub_context {
        return None;
    }
    let cap = SQL_UPDATE_TABLE_RE.as_ref()?.captures(line)?;
    let table = cap.get(1)?.as_str().to_ascii_lowercase();
    let set_clause = cap.get(2)?.as_str().to_ascii_lowercase();
    let pii_cols = graph.pii_columns_by_table.get(&table)?;
    let missing: Vec<&str> = pii_cols
        .iter()
        .filter(|col| !set_clause.contains(col.as_str()))
        .map(String::as_str)
        .collect();
    if missing.is_empty() || missing.len() == pii_cols.len() {
        return None;
    }
    Some(format!(
        "{path}:{line_no}: loki/incomplete-pii-scrub: scrub UPDATE on `{table}` omits PII column(s): {} \
         | Fix: null/scrub all PII columns on `{table}`.",
        missing.join(", ")
    ))
}

fn sql_statement_window(all_lines: &[&str], line_no: usize) -> String {
    let start = line_no.saturating_sub(1);
    let end = (start + 8).min(all_lines.len());
    let mut joined = String::new();
    for line in &all_lines[start..end] {
        joined.push_str(line.trim());
        joined.push(' ');
        if line.contains(';') {
            break;
        }
    }
    joined
}

/// Checks SQL/code diffs (single-line and multiline) against [`SchemaGraph`] for
/// `''`-vs-UNIQUE collisions & incomplete PII scrubs.
pub fn check_schema_rules(
    graph: &SchemaGraph,
    path: &str,
    before: Option<&str>,
    after: &str,
) -> Vec<String> {
    if testgate::is_test_path(path) {
        return Vec::new();
    }
    let after_lower = after.to_ascii_lowercase();
    let all_lines: Vec<&str> = after.lines().collect();
    let mut findings = Vec::new();
    let mut seen_empty: BTreeSet<String> = BTreeSet::new();

    for (line_no, line) in added_lines(before, after) {
        let low = line.to_ascii_lowercase();
        let stmt = if low.contains("update ") || low.contains("set ") || low.ends_with("set") {
            sql_statement_window(&all_lines, line_no)
        } else {
            line.to_string()
        };
        if let Some(cap) = SQL_SET_EMPTY_RE.as_ref().and_then(|re| re.captures(&stmt))
            && let Some(m) = cap.get(1)
        {
            let col = m.as_str().to_ascii_lowercase();
            if graph.unique_cols_without_empty_guard.contains(&col)
                && seen_empty.insert(col.clone())
            {
                findings.push(format!(
                    "{path}:{line_no}: loki/unique-empty-string: sets UNIQUE-indexed column `{col}` to `''` \
                     (multiple rows will collide) | Fix: set `{col} = NULL` or guard the unique index with `WHERE {col} <> ''`."
                ));
            }
        }
        if low.contains("update ")
            && let Some(hit) = check_pii_scrub_line(graph, path, line_no, &stmt, &after_lower)
        {
            findings.push(hit);
        }
    }
    findings
}

/// Flags `.all()` / `.every()` / `all(...)` inside authz-named functions with no non-empty guard.
pub fn check_vacuous_authz(path: &str, before: Option<&str>, after: &str) -> Vec<String> {
    if testgate::is_test_path(path) {
        return Vec::new();
    }
    let all_lines: Vec<&str> = after.lines().collect();
    let mut findings = Vec::new();

    for (line_no, line) in added_lines(before, after) {
        if !VACUOUS_ALL_RE.as_ref().is_some_and(|re| re.is_match(line)) {
            continue;
        }
        let lo = line_no.saturating_sub(15);
        let window = &all_lines[lo..line_no];
        let in_authz_fn = window.iter().any(|l| {
            let low = l.to_ascii_lowercase();
            (low.contains("def ") || low.contains("fn ") || low.contains("function "))
                && AUTHZ_FN_TOKENS.iter().any(|tok| low.contains(tok))
        });
        if !in_authz_fn {
            continue;
        }
        let has_empty_guard = window
            .iter()
            .any(|l| EMPTY_GUARD_TOKENS.iter().any(|tok| l.contains(tok)));
        if !has_empty_guard {
            findings.push(format!(
                "{path}:{line_no}: loki/vacuous-authz-all: `.all()`/`.every()`/`all()` in authz function \
                 evaluates to `true` on an empty collection | Fix: explicitly reject empty inputs first."
            ));
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_unique_empty_string_and_incomplete_pii_scrub() {
        let ddl = "\
CREATE TABLE documents (
    id INT PRIMARY KEY,
    batch_id INT,
    gcs_uri TEXT,
    id_number_key TEXT,
    id_read_name TEXT,
    id_read_dob TEXT
);
CREATE UNIQUE INDEX document_batch_uri_idx ON documents (batch_id, gcs_uri);
";
        let graph = SchemaGraph::from_sql_texts(&[ddl]);
        let code = "\
def scrub_batch():
    sql = \"UPDATE documents SET gcs_uri = '', id_read_name = NULL WHERE batch_id = 1\"
";
        let hits = check_schema_rules(&graph, "backend/app/main.py", Some(""), code);
        assert!(hits.iter().any(|h| h.contains("loki/unique-empty-string")));
        assert!(
            hits.iter()
                .any(|h| h.contains("loki/incomplete-pii-scrub") && h.contains("id_number_key"))
        );
    }

    #[test]
    fn flags_vacuous_truth_in_authz_function() {
        let bad = "\
def can_access_all(user, teacher_ids):
    return all(check_perm(user, tid) for tid in teacher_ids)
";
        let hits = check_vacuous_authz("src/auth.py", Some(""), bad);
        assert_eq!(hits.len(), 1);
        assert!(hits[0].contains("loki/vacuous-authz-all"));

        let good = "\
def can_access_all(user, teacher_ids):
    if not teacher_ids:
        return False
    return all(check_perm(user, tid) for tid in teacher_ids)
";
        assert!(check_vacuous_authz("src/auth.py", Some(""), good).is_empty());
    }
}
