//! Write-time backend footgun, anti-flake, and mock-theater rules (`<15 ms`, pure Rust).
//!
//! Distilled from 200 real PRs (`aqua` + `ai-parser-studio`) and 2025–2026 flaky-test research:
//! - Backend footguns: `loki/fail-open-guard`, `loki/py-nonascii-isdigit`,
//!   `loki/py-json-allow-nan`, `loki/exact-content-type`, `loki/uncapped-request-body`.
//! - Test quality: `loki/flaky-test`, `loki/mock-theater`.

use crate::py;
use crate::py_pr_rules;
use crate::testgate;
use regex::Regex;
use std::sync::LazyLock;

const SECURITY_ENV_TOKENS: [&str; 9] = [
    "AUTH",
    "OIDC",
    "RBAC",
    "QUARANTINE",
    "SECRET",
    "TOKEN",
    "ADMIN",
    "ACL",
    "SIGNING",
];

const FLAKY_TEST_PATTERNS: [(&str, &str); 10] = [
    (
        "time.sleep(",
        "wall-clock sleep in test; use fake clock, event, or polling",
    ),
    (
        "time.Sleep(",
        "wall-clock sleep in Go test; synchronize via channel/context",
    ),
    (
        "page.waitForTimeout(",
        "fixed Playwright timeout; wait on a locator/network state",
    ),
    (
        "setTimeout(",
        "raw timer in test; use vi.useFakeTimers() / jest.useFakeTimers()",
    ),
    (
        "std::thread::sleep(",
        "wall-clock sleep in Rust test; synchronize via channel/barrier",
    ),
    (
        "std::env::set_var(",
        "global env mutation races under parallel `cargo test`; pass config directly",
    ),
    (
        "http://localhost:8080",
        "hardcoded port 8080 collides in parallel CI; bind ephemeral port :0",
    ),
    (
        "127.0.0.1:8000",
        "hardcoded port 8000 collides in parallel CI; bind ephemeral port :0",
    ),
    (
        "datetime.now(",
        "unmocked wall clock; inject clock or use freezegun/time_machine",
    ),
    (
        "Date.now(",
        "unmocked wall clock; inject clock or use vi.setSystemTime()",
    ),
];

const CLOCK_MOCK_MARKERS: [&str; 5] = [
    "freezegun",
    "time_machine",
    "useFakeTimers",
    "setSystemTime",
    "page.clock",
];

const ASSERTION_TOKENS: [&str; 12] = [
    "assert",
    "expect(",
    "pytest.raises",
    "should_panic",
    "t.Error",
    "t.Fatal",
    "require.",
    "assert_eq!",
    "assert_ne!",
    "assert!",
    "refute",
    "assertRaises",
];

static FAIL_OPEN_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r#"(?:^\s*if\s+not\s+([A-Z][A-Z0-9_]{3,})\s*:|if\s*\(\s*!process\.env\.([A-Z][A-Z0-9_]{3,})\s*\)|std::env::var\(\s*"([A-Z][A-Z0-9_]{3,})"\s*\)\.is_err\(\))"#,
    )
    .ok()
});
static EXACT_CT_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"content_type\s*==\s*["']application/json["']"#).ok());
static UNSEEDED_RANDOM_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\b(?:random\.(?:random|randint|choice)|Math\.random)\s*\(").ok());
static SUN_PATH_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"["'](/[^"']{85,}\.sock)["']"#).ok());
static HARDCODED_TMP_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"["']/tmp/[A-Za-z0-9_.-]+["']"#).ok());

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

fn is_comment(line: &str) -> bool {
    let trimmed = line.trim_start();
    trimmed.starts_with('#') || trimmed.starts_with("//") || trimmed.starts_with('*')
}

fn is_security_env(name: &str) -> bool {
    SECURITY_ENV_TOKENS.iter().any(|tok| name.contains(tok))
}

fn check_fail_open(path: &str, line_no: usize, line: &str, all_lines: &[&str]) -> Option<String> {
    let cap = FAIL_OPEN_RE.as_ref()?.captures(line)?;
    let env_name = (1..=3).find_map(|idx| cap.get(idx).map(|m| m.as_str()))?;
    if !is_security_env(env_name) {
        return None;
    }
    let inline_return = line.contains("return");
    let next_trimmed = all_lines.get(line_no).copied().unwrap_or("").trim();
    let next_is_return = matches!(
        next_trimmed,
        "return"
            | "return;"
            | "return None"
            | "return True"
            | "return Ok(());"
            | "return Ok(true);"
    );
    if !inline_return && !next_is_return {
        return None;
    }
    Some(format!(
        "{path}:{line_no}: loki/fail-open-guard: `{env_name}` unset silently returns (fail-open) \
         | Fix: fail closed by raising an error or returning 403/503 when security config is missing."
    ))
}

fn check_uncapped_body(
    path: &str,
    line_no: usize,
    line: &str,
    after: &str,
    all_lines: &[&str],
) -> Option<String> {
    let reads_body = line.contains("await request.json()") || line.contains("await request.body()");
    let file_has_cap = after.contains("content-length")
        || after.contains("max_bytes")
        || after.contains("MAX_BODY");
    if !reads_body || file_has_cap {
        return None;
    }
    let lo = line_no.saturating_sub(8);
    let hi = (line_no + 4).min(all_lines.len());
    let has_cap = all_lines[lo..hi]
        .iter()
        .any(|l| l.to_ascii_lowercase().contains("limit") || l.contains("max_"));
    if has_cap {
        return None;
    }
    Some(format!(
        "{path}:{line_no}: loki/uncapped-request-body: buffers full request body with no size cap \
         | Fix: check `Content-Length` or stream with a maximum byte cap before buffering."
    ))
}

fn check_python_footguns(
    path: &str,
    line_no: usize,
    line: &str,
    after: &str,
    all_lines: &[&str],
) -> Vec<String> {
    let mut hits = Vec::new();
    if line.contains(".isdigit()") && !line.contains(".isascii()") {
        hits.push(format!(
            "{path}:{line_no}: loki/py-nonascii-isdigit: `.isdigit()` admits non-ASCII digits like `'²'` that crash `int()` \
             | Fix: use `s.isascii() and s.isdigit()`."
        ));
    }
    let is_export = path.contains("export") || path.contains("jsonl");
    if is_export && line.contains("json.dumps(") && !line.contains("allow_nan=False") {
        hits.push(format!(
            "{path}:{line_no}: loki/py-json-allow-nan: `json.dumps()` defaults to `allow_nan=True` (emits invalid JSON on NaN/Inf) \
             | Fix: pass `allow_nan=False` and normalize non-finite floats."
        ));
    }
    if EXACT_CT_RE.as_ref().is_some_and(|re| re.is_match(line)) {
        hits.push(format!(
            "{path}:{line_no}: loki/exact-content-type: exact match on `application/json` rejects `; charset=utf-8` \
             | Fix: parse media type with `.split(';')[0].strip().lower() == 'application/json'`."
        ));
    }
    if let Some(hit) = check_uncapped_body(path, line_no, line, after, all_lines) {
        hits.push(hit);
    }
    hits
}

fn check_removed_aria(path: &str, before: Option<&str>, after: &str) -> Option<String> {
    let old = before?;
    let removed: Vec<&str> = ["aria-current", "aria-label", "role="]
        .iter()
        .filter(|&&tok| old.contains(tok) && !after.contains(tok))
        .copied()
        .collect();
    if removed.is_empty() {
        return None;
    }
    Some(format!(
        "{path}:1: loki/a11y-removed-aria: removed accessibility attribute(s) ({}) without replacement \
         | Fix: preserve programmatic a11y landmarks or annotate why removal is intentional.",
        removed.join(", ")
    ))
}

fn check_react_frontend_footguns(
    path: &str,
    before: Option<&str>,
    after: &str,
    added: &[(usize, &str)],
) -> Vec<String> {
    if !(path.ends_with(".tsx") || path.ends_with(".jsx")) {
        return Vec::new();
    }
    let all_lines: Vec<&str> = after.lines().collect();
    let mut hits = Vec::new();
    for &(line_no, line) in added {
        if !line.contains("useEffect(") {
            continue;
        }
        let end = (line_no + 18).min(all_lines.len());
        let window = all_lines[line_no.saturating_sub(1)..end].join("\n");
        let registers_sub = ["addEventListener(", "setInterval(", ".subscribe("]
            .iter()
            .any(|tok| window.contains(tok));
        let has_cleanup = window.contains("return () =>") || window.contains("return function");
        if registers_sub && !has_cleanup {
            hits.push(format!(
                "{path}:{line_no}: loki/react-effect-cleanup: `useEffect` registers a listener/interval/subscription \
                 without a cleanup return | Fix: return `() => {{ ... }}` to prevent leaks on unmount."
            ));
        }
    }
    if let Some(hit) = check_removed_aria(path, before, after) {
        hits.push(hit);
    }
    hits
}

/// Checks production diffs for recurring backend & React/TS footguns (`<10 ms`).
pub fn check_backend_footguns(path: &str, before: Option<&str>, after: &str) -> Vec<String> {
    if testgate::is_test_path(path) {
        return Vec::new();
    }
    let is_py = path.ends_with(".py");
    let all_lines: Vec<&str> = after.lines().collect();
    let added = added_lines(before, after);
    let mut findings = Vec::new();

    for &(line_no, line) in &added {
        if is_comment(line) || line.contains("loki:allow") {
            continue;
        }
        if let Some(hit) = check_fail_open(path, line_no, line, &all_lines) {
            findings.push(hit);
        }
        if is_py {
            findings.extend(check_python_footguns(
                path, line_no, line, after, &all_lines,
            ));
            findings.extend(py_pr_rules::check_py_pr_line(
                path, line_no, line, after, &all_lines,
            ));
        }
    }
    findings.extend(check_react_frontend_footguns(path, before, after, &added));
    findings.extend(py_pr_rules::check_doc_count_mismatch(path, after, &added));
    findings
}

fn check_flaky_line(
    path: &str,
    line_no: usize,
    line: &str,
    has_clock_mock: bool,
) -> Option<String> {
    for (pattern, fix) in FLAKY_TEST_PATTERNS {
        if !line.contains(pattern) {
            continue;
        }
        let is_clock = pattern.contains("now(");
        if is_clock && has_clock_mock {
            continue;
        }
        return Some(format!(
            "{path}:{line_no}: loki/flaky-test: nondeterministic `{pattern}` in test | Fix: {fix}."
        ));
    }
    if UNSEEDED_RANDOM_RE
        .as_ref()
        .is_some_and(|re| re.is_match(line))
    {
        return Some(format!(
            "{path}:{line_no}: loki/flaky-test: unseeded random call in test \
             | Fix: use a fixed-seed RNG (`random.Random(42)`) so failures reproduce."
        ));
    }
    if HARDCODED_TMP_RE
        .as_ref()
        .is_some_and(|re| re.is_match(line))
    {
        return Some(format!(
            "{path}:{line_no}: loki/flaky-test: hardcoded `/tmp/...` path collides in parallel CI \
             | Fix: use `tmp_path` / `tempfile::tempdir()`."
        ));
    }
    if SUN_PATH_RE.as_ref().is_some_and(|re| re.is_match(line)) {
        return Some(format!(
            "{path}:{line_no}: loki/flaky-test: Unix socket path risks exceeding macOS 104-byte `sun_path` limit \
             | Fix: create socket under a short temp directory."
        ));
    }
    None
}

fn is_test_fn_header(trimmed: &str) -> bool {
    trimmed.starts_with("def test_")
        || trimmed.starts_with("async def test_")
        || trimmed.starts_with("fn test_")
        || trimmed.starts_with("it(")
        || trimmed.starts_with("test(")
}

fn check_assertion_free_tests(path: &str, added: &[(usize, &str)], after: &str) -> Vec<String> {
    let lines: Vec<&str> = after.lines().collect();
    let mut hits = Vec::new();
    for &(line_no, line) in added {
        let trimmed = line.trim();
        if !is_test_fn_header(trimmed) {
            continue;
        }
        let end = (line_no + 25).min(lines.len());
        let body = &lines[line_no..end];
        let mut has_assert = false;
        for body_line in body {
            let bt = body_line.trim();
            if is_test_fn_header(bt) {
                break;
            }
            if ASSERTION_TOKENS.iter().any(|tok| bt.contains(tok)) {
                has_assert = true;
                break;
            }
        }
        if !has_assert && body.len() >= 2 {
            hits.push(format!(
                "{path}:{line_no}: loki/mock-theater: test function `{trimmed}` has no assertion in its body \
                 | Fix: assert the real output value or invariant instead of smoke-calling."
            ));
        }
    }
    hits
}

/// Checks test-file diffs for static flake sources and assertion-free mock theater (`<5 ms`).
pub fn check_test_quality(path: &str, before: Option<&str>, after: &str) -> Vec<String> {
    if !testgate::is_test_path(path) {
        return Vec::new();
    }
    let added = added_lines(before, after);
    let has_clock_mock = CLOCK_MOCK_MARKERS.iter().any(|m| after.contains(m));
    let mut findings = Vec::new();

    for &(line_no, line) in &added {
        if is_comment(line) || line.contains("loki:allow") {
            continue;
        }
        if let Some(hit) = check_flaky_line(path, line_no, line, has_clock_mock) {
            findings.push(hit);
        }
    }
    findings.extend(check_assertion_free_tests(path, &added, after));
    findings
}

/// Runs both backend footgun rules and test-quality rules on one file diff.
pub fn check_pr_rules(path: &str, before: Option<&str>, after: &str) -> Vec<String> {
    let mut out = check_backend_footguns(path, before, after);
    out.extend(check_test_quality(path, before, after));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_backend_footguns_from_pr_audit() {
        let after = "\
def screen(request, raw_num):
    if not QUARANTINE_BUCKET:
        return None
    if raw_num.isdigit():
        val = int(raw_num)
    if request.content_type == \"application/json\":
        body = await request.json()
    return json.dumps({'v': val})
";
        let hits = check_backend_footguns("backend/app/export.py", Some(""), after);
        assert!(hits.iter().any(|h| h.contains("loki/fail-open-guard")));
        assert!(hits.iter().any(|h| h.contains("loki/py-nonascii-isdigit")));
        assert!(hits.iter().any(|h| h.contains("loki/exact-content-type")));
        assert!(
            hits.iter()
                .any(|h| h.contains("loki/uncapped-request-body"))
        );
        assert!(hits.iter().any(|h| h.contains("loki/py-json-allow-nan")));
    }

    #[test]
    fn flags_flaky_test_and_assertion_free_test() {
        let after = "\
def test_slow_thing():
    time.sleep(1.5)
    p = '/tmp/fixed_output.json'
    run_job(p)
";
        let hits = check_test_quality("tests/test_jobs.py", Some(""), after);
        assert!(
            hits.iter()
                .any(|h| h.contains("loki/flaky-test") && h.contains("time.sleep"))
        );
        assert!(
            hits.iter()
                .any(|h| h.contains("loki/flaky-test") && h.contains("/tmp/"))
        );
        assert!(hits.iter().any(|h| h.contains("loki/mock-theater")));
    }

    #[test]
    fn flags_react_missing_cleanup_and_removed_aria() {
        let before = "<nav aria-current=\"step\">Steps</nav>\n";
        let after = "\
useEffect(() => {
  window.addEventListener('resize', onResize);
}, []);
<nav>Steps</nav>
";
        let hits = check_backend_footguns("apps/web/SessionFlowHome.tsx", Some(before), after);
        assert!(hits.iter().any(|h| h.contains("loki/react-effect-cleanup")));
        assert!(hits.iter().any(|h| h.contains("loki/a11y-removed-aria")));
    }

    #[test]
    fn allows_mocked_clock_and_asserting_test() {
        let after = "\
from freezegun import freeze_time
def test_now():
    with freeze_time('2026-01-01'):
        assert datetime.now().year == 2026
";
        let hits = check_test_quality("tests/test_time.py", Some(""), after);
        assert!(hits.is_empty(), "unexpected: {hits:?}");
    }
}
