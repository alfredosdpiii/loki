//! Native Rust changed-line & changed-branch diff coverage (`lcov.info` + Cobertura XML)
//! and zero-execution diff-to-test pairing.

use crate::testgate;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

pub const DEFAULT_MIN_DIFF_LINE_PCT: f64 = 80.0;
pub const DEFAULT_MIN_DIFF_BRANCH_PCT: f64 = 75.0;

const EXEMPT_PATH_MARKERS: [&str; 9] = [
    "migrations/",
    ".generated.",
    ".pb.",
    ".d.ts",
    "/types.ts",
    "__snapshots__/",
    "fixtures/",
    "testdata/",
    "vendor/",
];

const SOURCE_EXTS: [&str; 10] = [
    ".py", ".rs", ".ts", ".tsx", ".js", ".jsx", ".go", ".ex", ".exs", ".java",
];

const SIGNIFICANT_ADD_MARKERS: [&str; 10] = [
    "def ",
    "async def ",
    "pub fn ",
    "export function ",
    "export async function ",
    "@app.",
    "@router.",
    "except ",
    "Err(",
    "HTTPException(",
];

static HUNK_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@").ok());
static XML_CLASS_FILE_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"filename="([^"]+)""#).ok());
static XML_LINE_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"<line\b[^>]*number="(\d+)"[^>]*hits="(\d+)"([^>]*)/?>"#).ok());
static XML_COND_COV_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"condition-coverage="[^"]*\((\d+)/(\d+)\)""#).ok());

/// Line and branch execution counts keyed by normalized relative path.
#[derive(Debug, Clone, Default)]
pub struct CoverageData {
    pub lines: BTreeMap<String, BTreeMap<usize, u64>>,
    pub branches: BTreeMap<String, BTreeMap<usize, (usize, usize)>>,
}

/// Result of intersecting `git diff -U0` with line & branch coverage data.
#[derive(Debug, Clone, PartialEq)]
pub struct DiffCoverageReport {
    pub covered_lines: usize,
    pub total_lines: usize,
    pub covered_branches: usize,
    pub total_branches: usize,
    pub uncovered_locations: Vec<String>,
}

impl DiffCoverageReport {
    pub fn line_pct(&self) -> f64 {
        if self.total_lines == 0 {
            100.0
        } else {
            (self.covered_lines as f64 / self.total_lines as f64) * 100.0
        }
    }

    pub fn branch_pct(&self) -> f64 {
        if self.total_branches == 0 {
            100.0
        } else {
            (self.covered_branches as f64 / self.total_branches as f64) * 100.0
        }
    }
}

fn normalize_cov_path(raw: &str) -> String {
    raw.trim()
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_string()
}

/// Returns true when a file is exempt from diff-coverage enforcement.
pub fn is_exempt_from_diff_coverage(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    testgate::is_test_path(path)
        || EXEMPT_PATH_MARKERS.iter().any(|m| lower.contains(m))
        || !SOURCE_EXTS.iter().any(|ext| lower.ends_with(ext))
}

/// Parses `git diff -U0 <base>` into `file -> set of 1-based added/modified line numbers`.
pub fn parse_diff_added_lines(diff_u0: &str) -> BTreeMap<String, BTreeSet<usize>> {
    let mut added: BTreeMap<String, BTreeSet<usize>> = BTreeMap::new();
    let mut current_file: Option<String> = None;

    for line in diff_u0.lines() {
        if let Some(rest) = line.strip_prefix("+++ b/") {
            current_file = Some(normalize_cov_path(rest));
            continue;
        }
        if line.starts_with("+++ /dev/null") {
            current_file = None;
            continue;
        }
        let Some(ref file) = current_file else {
            continue;
        };
        let Some(cap) = HUNK_RE.as_ref().and_then(|re| re.captures(line)) else {
            continue;
        };
        let start = cap
            .get(1)
            .and_then(|m| m.as_str().parse::<usize>().ok())
            .unwrap_or(0);
        let count = cap
            .get(2)
            .and_then(|m| m.as_str().parse::<usize>().ok())
            .unwrap_or(1);
        if start > 0 && count > 0 {
            let entry = added.entry(file.clone()).or_default();
            for line_no in start..(start + count) {
                entry.insert(line_no);
            }
        }
    }
    added
}

fn parse_lcov_da(file: &str, rest: &str, data: &mut CoverageData) {
    let mut parts = rest.split(',');
    if let (Some(ln), Some(hits)) = (
        parts.next().and_then(|s| s.parse::<usize>().ok()),
        parts.next().and_then(|s| s.parse::<u64>().ok()),
    ) {
        data.lines
            .entry(file.to_string())
            .or_default()
            .insert(ln, hits);
    }
}

fn parse_lcov_brda(file: &str, rest: &str, data: &mut CoverageData) {
    let parts: Vec<&str> = rest.split(',').collect();
    if parts.len() < 4 {
        return;
    }
    let Ok(ln) = parts[0].parse::<usize>() else {
        return;
    };
    let taken = parts[3].parse::<u64>().unwrap_or(0) > 0;
    let entry = data
        .branches
        .entry(file.to_string())
        .or_default()
        .entry(ln)
        .or_insert((0, 0));
    if taken {
        entry.0 += 1;
    }
    entry.1 += 1;
}

/// Parses an `lcov.info` file (`SF:`, `DA:`, `BRDA:`) into [`CoverageData`].
pub fn parse_lcov(raw: &str) -> CoverageData {
    let mut data = CoverageData::default();
    let mut current: Option<String> = None;

    for line in raw.lines() {
        if let Some(path) = line.strip_prefix("SF:") {
            current = Some(normalize_cov_path(path));
        } else if line == "end_of_record" {
            current = None;
        } else if let Some(ref file) = current {
            if let Some(rest) = line.strip_prefix("DA:") {
                parse_lcov_da(file, rest, &mut data);
            } else if let Some(rest) = line.strip_prefix("BRDA:") {
                parse_lcov_brda(file, rest, &mut data);
            }
        }
    }
    data
}

/// Parses a Cobertura XML file (`pytest --cov --cov-branch --cov-report=xml`) into [`CoverageData`].
pub fn parse_cobertura_xml(raw: &str) -> CoverageData {
    let mut data = CoverageData::default();
    let mut current: Option<String> = None;

    for line in raw.lines() {
        if line.contains("<class ")
            && let Some(cap) = XML_CLASS_FILE_RE.as_ref().and_then(|re| re.captures(line))
            && let Some(m) = cap.get(1)
        {
            current = Some(normalize_cov_path(m.as_str()));
        }
        let Some(ref file) = current else {
            continue;
        };
        if let Some(cap) = XML_LINE_RE.as_ref().and_then(|re| re.captures(line)) {
            let ln = cap
                .get(1)
                .and_then(|m| m.as_str().parse::<usize>().ok())
                .unwrap_or(0);
            let hits = cap
                .get(2)
                .and_then(|m| m.as_str().parse::<u64>().ok())
                .unwrap_or(0);
            if ln > 0 {
                data.lines.entry(file.clone()).or_default().insert(ln, hits);
            }
            if let Some(attrs) = cap.get(3).map(|m| m.as_str())
                && let Some(bc) = XML_COND_COV_RE.as_ref().and_then(|re| re.captures(attrs))
                && let (Some(cov), Some(tot)) = (
                    bc.get(1).and_then(|m| m.as_str().parse::<usize>().ok()),
                    bc.get(2).and_then(|m| m.as_str().parse::<usize>().ok()),
                )
            {
                data.branches
                    .entry(file.clone())
                    .or_default()
                    .insert(ln, (cov, tot));
            }
        }
    }
    data
}

fn find_matching_file<'a, T>(map: &'a BTreeMap<String, T>, diff_path: &str) -> Option<&'a T> {
    if let Some(exact) = map.get(diff_path) {
        return Some(exact);
    }
    map.iter()
        .find(|(cov_path, _)| {
            diff_path.ends_with(cov_path.as_str()) || cov_path.ends_with(diff_path)
        })
        .map(|(_, val)| val)
}

fn accumulate_file_lines(
    path: &str,
    lines: &BTreeSet<usize>,
    file_lines: &BTreeMap<usize, u64>,
    report: &mut DiffCoverageReport,
) {
    for &ln in lines {
        let Some(&hits) = file_lines.get(&ln) else {
            continue;
        };
        report.total_lines += 1;
        if hits > 0 {
            report.covered_lines += 1;
        } else if report.uncovered_locations.len() < 12 {
            report.uncovered_locations.push(format!("{path}:{ln}"));
        }
    }
}

fn accumulate_file_branches(
    path: &str,
    lines: &BTreeSet<usize>,
    file_branches: &BTreeMap<usize, (usize, usize)>,
    report: &mut DiffCoverageReport,
) {
    for &ln in lines {
        let Some(&(cov, tot)) = file_branches.get(&ln) else {
            continue;
        };
        report.covered_branches += cov;
        report.total_branches += tot;
        if cov < tot && report.uncovered_locations.len() < 12 {
            report
                .uncovered_locations
                .push(format!("{path}:{ln} (branch {cov}/{tot})"));
        }
    }
}

/// Evaluates changed-line and changed-branch coverage over `added` diff lines.
pub fn evaluate_diff_coverage(
    added: &BTreeMap<String, BTreeSet<usize>>,
    coverage: &CoverageData,
) -> DiffCoverageReport {
    let mut report = DiffCoverageReport {
        covered_lines: 0,
        total_lines: 0,
        covered_branches: 0,
        total_branches: 0,
        uncovered_locations: Vec::new(),
    };
    for (path, lines) in added {
        if is_exempt_from_diff_coverage(path) {
            continue;
        }
        if let Some(file_lines) = find_matching_file(&coverage.lines, path) {
            accumulate_file_lines(path, lines, file_lines, &mut report);
        }
        if let Some(file_branches) = find_matching_file(&coverage.branches, path) {
            accumulate_file_branches(path, lines, file_branches, &mut report);
        }
    }
    report
}

/// Formats blocking findings when diff-line or diff-branch coverage falls below thresholds.
pub fn diff_coverage_violations(
    report: &DiffCoverageReport,
    min_line_pct: f64,
    min_branch_pct: f64,
) -> Vec<String> {
    let mut violations = Vec::new();
    let sample = report.uncovered_locations.join(", ");
    if report.total_lines > 0 && report.line_pct() < min_line_pct {
        violations.push(format!(
            "loki/diff-line-coverage: changed-line coverage {:.1}% ({}/{}) < {:.0}% [uncovered: {sample}] \
             | Fix: add tests exercising the newly added/modified lines.",
            report.line_pct(),
            report.covered_lines,
            report.total_lines,
            min_line_pct
        ));
    }
    if report.total_branches > 0 && report.branch_pct() < min_branch_pct {
        violations.push(format!(
            "loki/diff-branch-coverage: changed-branch coverage {:.1}% ({}/{}) < {:.0}% [uncovered: {sample}] \
             | Fix: add negative/error-path tests for uncovered branches.",
            report.branch_pct(),
            report.covered_branches,
            report.total_branches,
            min_branch_pct
        ));
    }
    violations
}

/// Zero-execution diff-to-test pairing: flags production diffs adding functions/routes/error
/// branches when zero test files were modified in the same diff.
pub fn check_diff_to_test_pairing(changed_files: &[String], diff_u0: &str) -> Vec<String> {
    let has_test_diff = changed_files.iter().any(|p| testgate::is_test_path(p));
    if has_test_diff {
        return Vec::new();
    }
    let prod_files: Vec<&String> = changed_files
        .iter()
        .filter(|p| !is_exempt_from_diff_coverage(p))
        .collect();
    if prod_files.is_empty() {
        return Vec::new();
    }

    let mut has_significant_add = false;
    for line in diff_u0.lines() {
        if let Some(added) = line.strip_prefix('+')
            && !line.starts_with("+++")
            && SIGNIFICANT_ADD_MARKERS.iter().any(|m| added.contains(m))
        {
            has_significant_add = true;
            break;
        }
    }
    if !has_significant_add {
        return Vec::new();
    }
    let list = prod_files
        .iter()
        .take(4)
        .map(|s| s.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    vec![format!(
        "loki/missing-test-diff: modified production logic ({list}) with new functions/routes/error branches \
         but zero test files changed | Fix: add or update unit tests covering the new behavior and error paths."
    )]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_diff_and_cobertura_branch_coverage() {
        let diff = "\
+++ b/backend/app/main.py
@@ -10,0 +11,3 @@
+if status in (401, 403):
+    return _dead(row)
+return ok()
";
        let xml = r#"
<coverage>
  <class filename="app/main.py">
    <lines>
      <line number="11" hits="1" branch="true" condition-coverage="50% (1/2)"/>
      <line number="12" hits="0"/>
      <line number="13" hits="1"/>
    </lines>
  </class>
</coverage>
"#;
        let added = parse_diff_added_lines(diff);
        let cov = parse_cobertura_xml(xml);
        let report = evaluate_diff_coverage(&added, &cov);
        assert_eq!(report.covered_lines, 2);
        assert_eq!(report.total_lines, 3);
        assert_eq!(report.covered_branches, 1);
        assert_eq!(report.total_branches, 2);
        let violations = diff_coverage_violations(&report, 80.0, 75.0);
        assert!(
            violations
                .iter()
                .any(|v| v.contains("loki/diff-line-coverage"))
        );
        assert!(
            violations
                .iter()
                .any(|v| v.contains("loki/diff-branch-coverage"))
        );
    }

    #[test]
    fn parses_lcov_and_flags_missing_test_diff() {
        let lcov =
            "SF:src/billing.rs\nDA:10,1\nDA:11,0\nBRDA:10,0,0,1\nBRDA:10,0,1,0\nend_of_record\n";
        let cov = parse_lcov(lcov);
        let mut added = BTreeMap::new();
        added.insert("src/billing.rs".into(), BTreeSet::from([10, 11]));
        let rep = evaluate_diff_coverage(&added, &cov);
        assert_eq!(rep.covered_lines, 1);
        assert_eq!(rep.total_branches, 2);

        let diff =
            "+++ b/backend/app/main.py\n+def handle_webhook():\n+    raise HTTPException(403)\n";
        let hits = check_diff_to_test_pairing(&["backend/app/main.py".into()], diff);
        assert_eq!(hits.len(), 1);
        assert!(hits[0].contains("loki/missing-test-diff"));
    }
}
