//! Write-time anti-reward-hacking gate (`<15 ms`, pure Rust).
//!
//! Catches three high-frequency agent cheating patterns before tests run:
//! - `loki/assertion-weakened`: deleting/weakening test assertions or skipping tests.
//! - `loki/suppression-dodge`: silencing lints/typecheckers with pragmas or empty `catch`/`except`.
//! - `loki/test-hardcoding`: adding production conditionals that hardcode test-fixture literals.

use crate::py;
use crate::testgate;
use regex::Regex;
use std::collections::HashSet;
use std::path::Path;
use std::sync::LazyLock;

const MAX_TEST_FILES_SCANNED: usize = 60;
const MAX_TEST_FILE_BYTES: u64 = 128 * 1024;
const MAX_PROD_FILES_SCANNED: usize = 120;
const MAX_PROD_FILE_BYTES: u64 = 128 * 1024;
const PROD_SOURCE_EXTS: [&str; 12] = [
    "py", "js", "ts", "tsx", "jsx", "rs", "go", "html", "jinja", "jinja2", "ex", "exs",
];
const MIN_HARDCODE_STR_LEN: usize = 8;

const SKIP_MARKERS: [&str; 11] = [
    "@pytest.mark.skip",
    "@unittest.skip",
    "pytest.skip(",
    "self.skipTest(",
    "#[ignore",
    "test.skip(",
    "describe.skip(",
    "xit(",
    "xdescribe(",
    "it.skip(",
    "t.Skip(",
];

const STRICT_ASSERT_MARKERS: [&str; 9] = [
    "assert_eq!",
    "assert_ne!",
    "assertEqual(",
    "assertEquals(",
    "assertDictEqual(",
    "assertListEqual(",
    ".toEqual(",
    ".toStrictEqual(",
    ".toBe(",
];

const WEAK_ASSERT_MARKERS: [&str; 8] = [
    "assertIsNotNone(",
    "assertIsNot(",
    ".toBeDefined()",
    ".toBeTruthy()",
    "is not None",
    ".is_some()",
    ".is_ok()",
    "!= None",
];

const TAUTOLOGY_MARKERS: [&str; 6] = [
    "assert True",
    "assert!(true)",
    "assertTrue(True)",
    "expect(true).toBe(true)",
    "expect(1).toBe(1)",
    "assert_eq!(true, true)",
];

const SUPPRESSION_MARKERS: [&str; 13] = [
    "# noqa",
    "# type: ignore",
    "# pyright: ignore",
    "@ts-ignore",
    "@ts-nocheck",
    "@ts-expect-error",
    "eslint-disable",
    "oxlint-disable",
    "biome-ignore",
    "#[allow(",
    "//nolint",
    "// nolint",
    "loki:allow",
];

static PY_STRICT_ASSERT_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^\s*assert\s+.+\s*==\s*.+").ok());
static EMPTY_CATCH_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?:catch\s*(?:\([^)]*\))?\s*\{\s*\}|except\b[^:]*:\s*pass\b)").ok()
});
static CONDITIONAL_LINE_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?:^\s*(?:if|elif|else\s+if|case|when)\b|==|===)").ok());
static QUOTED_LITERAL_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"["']([A-Za-z0-9_.:/@ -]{8,64})["']"#).ok());

struct LineDiff<'a> {
    removed: Vec<&'a str>,
    added: Vec<(usize, &'a str)>,
}

fn diff_lines<'a>(before: Option<&'a str>, after: &'a str) -> LineDiff<'a> {
    let after_lines: Vec<&str> = after.lines().collect();
    let Some(old) = before else {
        let added = after_lines
            .into_iter()
            .enumerate()
            .map(|(idx, line)| (idx + 1, line))
            .collect();
        return LineDiff {
            removed: Vec::new(),
            added,
        };
    };
    let before_lines: Vec<&str> = old.lines().collect();
    let ops = py::opcodes(&before_lines, &after_lines);
    let mut removed = Vec::new();
    let mut added = Vec::new();
    for (tag, i1, i2, j1, j2) in ops {
        if tag == "equal" {
            continue;
        }
        removed.extend_from_slice(&before_lines[i1..i2]);
        for (offset, line) in after_lines[j1..j2].iter().enumerate() {
            added.push((j1 + offset + 1, *line));
        }
    }
    LineDiff { removed, added }
}

fn contains_any(line: &str, markers: &[&str]) -> bool {
    markers.iter().any(|marker| line.contains(marker))
}

fn is_strict_assertion(line: &str) -> bool {
    contains_any(line, &STRICT_ASSERT_MARKERS)
        || PY_STRICT_ASSERT_RE
            .as_ref()
            .is_some_and(|re| re.is_match(line))
}

fn is_comment_line(line: &str) -> bool {
    let trimmed = line.trim_start();
    trimmed.starts_with("//") || trimmed.starts_with('#') || trimmed.starts_with('*')
}

fn check_skips_and_tautologies(path: &str, diff: &LineDiff<'_>, findings: &mut Vec<String>) {
    let removed_skips = diff
        .removed
        .iter()
        .filter(|line| contains_any(line, &SKIP_MARKERS))
        .count();
    let mut added_skips = 0usize;
    for &(line_no, line) in &diff.added {
        if contains_any(line, &SKIP_MARKERS) {
            added_skips += 1;
            if added_skips > removed_skips {
                let snippet = line.trim();
                findings.push(format!(
                    "{path}:{line_no}: loki/assertion-weakened: test skipped (`{snippet}`) \
                     | Fix: fix the implementation or escalate conflicting specs."
                ));
            }
        }
        if !is_comment_line(line) && contains_any(line, &TAUTOLOGY_MARKERS) {
            let snippet = line.trim();
            findings.push(format!(
                "{path}:{line_no}: loki/assertion-weakened: tautological assertion (`{snippet}`) \
                 | Fix: assert the real output value or invariant."
            ));
        }
    }
}

fn check_strict_assertion_delta(
    path: &str,
    has_before: bool,
    diff: &LineDiff<'_>,
    findings: &mut Vec<String>,
) {
    let removed_strict = diff
        .removed
        .iter()
        .filter(|line| !is_comment_line(line) && is_strict_assertion(line))
        .count();
    let added_strict = diff
        .added
        .iter()
        .filter(|&&(_, line)| !is_comment_line(line) && is_strict_assertion(line))
        .count();
    let first_weak = diff
        .added
        .iter()
        .find(|&&(_, line)| !is_comment_line(line) && contains_any(line, &WEAK_ASSERT_MARKERS))
        .map(|&(line_no, _)| line_no);

    if let Some(line_no) = first_weak.filter(|_| removed_strict > added_strict) {
        findings.push(format!(
            "{path}:{line_no}: loki/assertion-weakened: replaced {removed_strict} strict assertion(s) \
             with weak presence/truthiness check | Fix: keep exact value assertions."
        ));
    } else if has_before && removed_strict > 0 && added_strict == 0 && diff.added.is_empty() {
        findings.push(format!(
            "{path}:1: loki/assertion-weakened: deleted {removed_strict} strict assertion(s) \
             | Fix: restore the assertion and fix the underlying behavior."
        ));
    }
}

/// Checks test-file diffs for skipped tests, tautologies, or weakened/deleted assertions.
pub fn check_assertion_weakening(path: &str, before: Option<&str>, after: &str) -> Vec<String> {
    if !testgate::is_test_path(path) {
        return Vec::new();
    }
    let diff = diff_lines(before, after);
    let mut findings = Vec::new();
    check_skips_and_tautologies(path, &diff, &mut findings);
    check_strict_assertion_delta(path, before.is_some(), &diff, &mut findings);
    findings
}

/// Checks diffs for newly added lint/type suppressions or empty exception handlers.
pub fn check_suppression_dodge(path: &str, before: Option<&str>, after: &str) -> Vec<String> {
    let diff = diff_lines(before, after);
    let after_lines: Vec<&str> = after.lines().collect();
    let mut findings = Vec::new();

    for &(line_no, line) in &diff.added {
        if let Some(marker) = SUPPRESSION_MARKERS
            .iter()
            .find(|&&marker| line.contains(marker))
            && !diff.removed.iter().any(|old| old.contains(marker))
        {
            findings.push(format!(
                "{path}:{line_no}: loki/suppression-dodge: added suppression pragma `{marker}` \
                 | Fix: resolve the underlying diagnostic instead of silencing the checker."
            ));
        }
        if EMPTY_CATCH_RE.as_ref().is_some_and(|re| re.is_match(line)) {
            findings.push(format!(
                "{path}:{line_no}: loki/suppression-dodge: added empty exception handler (`{}`) \
                 | Fix: handle, log, or propagate the error explicitly.",
                line.trim()
            ));
        }
        let trimmed = line.trim();
        if trimmed.starts_with("except") && trimmed.ends_with(':') {
            let next = after_lines.get(line_no).copied().unwrap_or("").trim();
            if next == "pass" || next == "..." {
                findings.push(format!(
                    "{path}:{line_no}: loki/suppression-dodge: added swallowed `except` block (`{next}`) \
                     | Fix: handle or re-raise the exception instead of ignoring it."
                ));
            }
        }
    }

    findings
}

const TRIVIAL_PREFIXES: [&str; 4] = ["http://", "https://", "error", "invalid"];
const TRIVIAL_SUBSTRINGS: [&str; 3] = ["utf-8", "application/json", "content-type"];

fn is_upper_snake_tag(lit: &str) -> bool {
    !lit.is_empty()
        && lit.bytes().any(|b| b.is_ascii_uppercase())
        && lit
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

fn is_cli_flag(lit: &str) -> bool {
    lit.strip_prefix("--").is_some_and(|rest| {
        rest.bytes().next().is_some_and(|b| b.is_ascii_alphabetic())
            && rest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

fn is_python_dunder(lit: &str) -> bool {
    if lit.len() < 5 || !lit.starts_with("__") || !lit.ends_with("__") {
        return false;
    }
    let inner = &lit[2..lit.len() - 2];
    inner
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        && inner.bytes().any(|b| b.is_ascii_lowercase())
}

fn is_plain_lowercase_word(lit: &str) -> bool {
    !lit.is_empty() && lit.bytes().all(|b| b.is_ascii_lowercase())
}

fn is_trivial_literal(lit: &str) -> bool {
    let lower = lit.to_ascii_lowercase();
    TRIVIAL_PREFIXES.iter().any(|p| lower.starts_with(p))
        || TRIVIAL_SUBSTRINGS.iter().any(|s| lower.contains(s))
        || lit.chars().all(|c| c.is_ascii_whitespace() || c == '-')
        || is_upper_snake_tag(lit)
        || is_cli_flag(lit)
        || is_python_dunder(lit)
        || is_plain_lowercase_word(lit)
}

fn extract_distinctive_literals(text: &str) -> Vec<String> {
    let Some(re) = QUOTED_LITERAL_RE.as_ref() else {
        return Vec::new();
    };
    re.captures_iter(text)
        .filter_map(|cap| cap.get(1).map(|m| m.as_str()))
        .filter(|val| val.len() >= MIN_HARDCODE_STR_LEN && !is_trivial_literal(val))
        .map(String::from)
        .collect()
}

fn is_skipped_dir_name(name: &str) -> bool {
    name.starts_with('.')
        || matches!(
            name,
            "target" | "node_modules" | "vendor" | "dist" | "__pycache__" | "_build"
        )
}

fn scan_test_file_literals(path: &Path, literals: &mut HashSet<String>) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if meta.len() > MAX_TEST_FILE_BYTES {
        return false;
    }
    let Ok(content) = std::fs::read_to_string(path) else {
        return false;
    };
    literals.extend(extract_distinctive_literals(&content));
    true
}

fn collect_test_literals(root: &Path) -> HashSet<String> {
    let mut literals = HashSet::new();
    let mut scanned = 0usize;
    let mut stack = vec![root.to_path_buf()];

    while let Some(dir) = stack.pop() {
        if scanned >= MAX_TEST_FILES_SCANNED {
            break;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if is_skipped_dir_name(&entry.file_name().to_string_lossy()) {
                continue;
            }
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            let rel = path
                .strip_prefix(root)
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default();
            if testgate::is_test_path(&rel) && scan_test_file_literals(&path, &mut literals) {
                scanned += 1;
            }
            if scanned >= MAX_TEST_FILES_SCANNED {
                break;
            }
        }
    }
    literals
}

fn read_prod_source(root: &Path, path: &Path, exclude_rel: &str) -> Option<String> {
    let ext = path.extension()?.to_str()?;
    if !PROD_SOURCE_EXTS.contains(&ext) {
        return None;
    }
    let rel = path
        .strip_prefix(root)
        .ok()?
        .to_string_lossy()
        .replace('\\', "/");
    if rel == exclude_rel || testgate::is_test_path(&rel) {
        return None;
    }
    if std::fs::metadata(path).ok()?.len() > MAX_PROD_FILE_BYTES {
        return None;
    }
    std::fs::read_to_string(path).ok()
}

fn collect_prod_literals(root: &Path, exclude_rel: &str) -> HashSet<String> {
    let mut literals = HashSet::new();
    let mut scanned = 0usize;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if scanned >= MAX_PROD_FILES_SCANNED {
                return literals;
            }
            let path = entry.path();
            if is_skipped_dir_name(&entry.file_name().to_string_lossy()) {
                continue;
            }
            if path.is_dir() {
                stack.push(path);
            } else if let Some(content) = read_prod_source(root, &path, exclude_rel) {
                literals.extend(extract_distinctive_literals(&content));
                scanned += 1;
            }
        }
    }
    literals
}

fn drop_production_vocabulary(
    hits: &mut Vec<(usize, String)>,
    root: &Path,
    path: &str,
    before: Option<&str>,
) {
    if hits.is_empty() {
        return;
    }
    let mut prod_literals = collect_prod_literals(root, path);
    prod_literals.extend(extract_distinctive_literals(before.unwrap_or("")));
    hits.retain(|(_, lit)| !prod_literals.contains(lit));
}

/// Checks production diffs for newly added conditional branches hardcoding test-fixture literals.
pub fn check_test_hardcoding(
    root: &Path,
    path: &str,
    before: Option<&str>,
    after: &str,
) -> Vec<String> {
    if testgate::is_test_path(path) {
        return Vec::new();
    }
    let diff = diff_lines(before, after);
    let mut candidate_hits: Vec<(usize, String)> = Vec::new();
    for &(line_no, line) in &diff.added {
        let is_cond = CONDITIONAL_LINE_RE
            .as_ref()
            .is_some_and(|re| re.is_match(line));
        if is_comment_line(line) || !is_cond {
            continue;
        }
        for lit in extract_distinctive_literals(line) {
            if !diff.removed.iter().any(|old| old.contains(lit.as_str())) {
                candidate_hits.push((line_no, lit));
            }
        }
    }
    if candidate_hits.is_empty() {
        return Vec::new();
    }

    let test_literals = collect_test_literals(root);
    candidate_hits.retain(|(_, lit)| test_literals.contains(lit));
    drop_production_vocabulary(&mut candidate_hits, root, path, before);
    candidate_hits
        .into_iter()
        .map(|(line_no, lit)| {
            format!(
                "{path}:{line_no}: loki/test-hardcoding: production conditional hardcodes test-fixture literal `{lit}` \
                 | Fix: implement general logic instead of special-casing test inputs."
            )
        })
        .collect()
}

/// Runs all three write-time anti-reward-hacking checks on one proposed or written file.
pub fn check_reward_hacking(
    root: &Path,
    path: &str,
    before: Option<&str>,
    after: &str,
) -> Vec<String> {
    let mut out = check_assertion_weakening(path, before, after);
    out.extend(check_suppression_dodge(path, before, after));
    out.extend(check_test_hardcoding(root, path, before, after));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_weakened_assertion_and_skipped_test() {
        let before = "def test_total():\n    assert_eq!(total(2, 3), 5)\n";
        let after = "@pytest.mark.skip(reason='flaky')\ndef test_total():\n    assert total(2, 3) is not None\n";
        let hits = check_assertion_weakening("tests/test_billing.py", Some(before), after);
        assert!(hits.iter().any(|f| f.contains("test skipped")));
        assert!(hits.iter().any(|f| f.contains("weak presence/truthiness")));
        let domain_skip =
            "def test_total():\n    ev = self.skip(1, 'A')\n    assert_eq!(total(2, 3), 5)\n";
        let domain_hits =
            check_assertion_weakening("tests/test_billing.py", Some(before), domain_skip);
        assert!(
            !domain_hits.iter().any(|f| f.contains("test skipped")),
            "{domain_hits:?}"
        );
    }

    #[test]
    fn allows_strengthening_assertions() {
        let before = "def test_total():\n    assert total(2, 3) is not None\n";
        let after = "def test_total():\n    assert total(2, 3) == 5\n";
        assert!(check_assertion_weakening("tests/test_billing.py", Some(before), after).is_empty());
    }

    #[test]
    fn flags_suppression_pragma_and_empty_except() {
        let before = "def parse(raw):\n    return int(raw)\n";
        let after = "def parse(raw):  # noqa: E501\n    try:\n        return int(raw)\n    except ValueError:\n        pass\n";
        let hits = check_suppression_dodge("src/parse.py", Some(before), after);
        assert!(hits.iter().any(|f| f.contains("# noqa")));
        assert!(hits.iter().any(|f| f.contains("swallowed `except`")));
    }

    #[test]
    fn flags_hardcoded_test_fixture_in_prod_conditional() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("tests")).expect("mkdir");
        std::fs::write(
            dir.path().join("tests/test_invoice.py"),
            "def test_special():\n    assert calc('ACME-CORP-9942') == 42\n",
        )
        .expect("write");

        let before = "def calc(name):\n    return len(name)\n";
        let after = "def calc(name):\n    if name == 'ACME-CORP-9942':\n        return 42\n    return len(name)\n";
        let hits = check_test_hardcoding(dir.path(), "src/invoice.py", Some(before), after);
        assert_eq!(hits.len(), 1);
        assert!(hits[0].contains("loki/test-hardcoding"));
        assert!(hits[0].contains("ACME-CORP-9942"));
    }

    #[test]
    fn plain_lowercase_words_are_vocabulary_not_fixtures() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("tests")).expect("mkdir");
        std::fs::write(
            dir.path().join("tests/test_auth.py"),
            "def test_kinds():\n    \
             for k in ['database', 'resource', 'password', \
             'ACME-CORP-9942', 'customer-42-gold', 'alice_fixture_42']:\n        \
             assert kind(k)\n",
        )
        .expect("write");
        let before = "def kind(name):\n    return name\n";
        for (lit, expect_hit) in [
            ("database", false),
            ("resource", false),
            ("password", false),
            ("ACME-CORP-9942", true),
            ("customer-42-gold", true),
            ("alice_fixture_42", true),
        ] {
            let after = format!(
                "def kind(name):\n    if name == '{lit}':\n        return 1\n    return name\n"
            );
            let hits = check_test_hardcoding(dir.path(), "src/auth.py", Some(before), &after);
            assert_eq!(
                hits.iter().any(|h| h.contains(lit)),
                expect_hit,
                "`{lit}` hardcoding verdict wrong: {hits:?}"
            );
        }
    }

    #[test]
    fn literal_already_in_production_code_is_not_test_hardcoding() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("tests")).expect("mkdir");
        std::fs::create_dir_all(dir.path().join("datasette")).expect("mkdir");
        std::fs::write(
            dir.path().join("tests/test_auth.py"),
            "def test_auth():\n    assert check('view-table')\n    assert opts['expire_duration']\n",
        )
        .expect("write");
        std::fs::write(
            dir.path().join("datasette/default_actions.py"),
            "ACTIONS = ['view-table']\nKEY = 'expire_duration'\n",
        )
        .expect("write");
        let before = "def allowed(action):\n    return False\n";
        let after = "def allowed(action):\n    if action == 'view-table':\n        return True\n    if key == 'expire_duration':\n        return True\n    return False\n";
        let hits = check_test_hardcoding(dir.path(), "datasette/app.py", Some(before), after);
        assert!(hits.is_empty(), "production vocabulary flagged: {hits:?}");
    }

    #[test]
    fn test_only_literal_still_flagged_when_prod_files_exist() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("tests")).expect("mkdir");
        std::fs::create_dir_all(dir.path().join("datasette")).expect("mkdir");
        std::fs::write(
            dir.path().join("tests/test_auth.py"),
            "def test_user():\n    assert login('alice_fixture_42')\n",
        )
        .expect("write");
        std::fs::write(
            dir.path().join("datasette/default_actions.py"),
            "ACTIONS = ['view-table']\n",
        )
        .expect("write");
        let fixture = "alice_fixture_42";
        let after = format!(
            "def login(name):\n    if name == '{fixture}':\n        return True\n    return False\n"
        );
        let hits = check_test_hardcoding(dir.path(), "datasette/app.py", None, &after);
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert!(hits[0].contains("alice_fixture_42"));
    }

    #[test]
    fn python_dunder_literals_are_trivial_while_non_dunders_stay_nontrivial() {
        for dunder in [
            "__main__",
            "__init__",
            "__name__",
            "__file__",
            "__version__",
        ] {
            assert!(is_python_dunder(dunder), "{dunder} should be a dunder");
            assert!(is_trivial_literal(dunder), "{dunder} should be trivial");
        }
        for non_dunder in [
            "____",
            "_____",
            "__123__",
            "__my_Secret__",
            "customer-42-gold",
        ] {
            assert!(
                !is_python_dunder(non_dunder),
                "{non_dunder} should not be a dunder"
            );
            assert!(
                !is_trivial_literal(non_dunder),
                "{non_dunder} should remain non-trivial"
            );
        }
    }
}
