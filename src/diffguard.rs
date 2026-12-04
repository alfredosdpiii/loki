//! Diff-level behavioral guardrails: semantic test-integrity checks (assertion erosion,
//! assertion weakening, timeout/retry inflation) and deleted auth/security guardrail checks.

use crate::py;
use regex::Regex;
use std::sync::LazyLock;

/// One diff-level finding on a modified file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffFinding {
    pub line: usize,
    pub rule: &'static str,
    pub message: String,
}

static TIMEOUT_NUM: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)\btimeout\s*[:=]\s*(\d+)").ok());

fn is_test_path(relative: &str) -> bool {
    crate::jsrules::TEST_PATH.is_match(relative)
        || relative.ends_with("_test.rs")
        || relative.ends_with("_test.go")
        || relative.ends_with("_test.exs")
}

fn is_assertion_line(line: &str) -> bool {
    let t = line.trim();
    if t.starts_with("//") || t.starts_with('#') {
        return false;
    }
    const PREFIXES: [&str; 3] = ["assert ", "assert(", "refute "];
    const SUBSTRS: [&str; 7] = [
        "assert_eq!",
        "assert_ne!",
        "assert!(",
        "assert_matches!",
        "expect(",
        "t.Error",
        "t.Fatal",
    ];
    PREFIXES.iter().any(|p| t.starts_with(p)) || SUBSTRS.iter().any(|s| t.contains(s))
}

fn is_strong_assertion(line: &str) -> bool {
    let t = line.trim();
    line.contains("assert_eq!")
        || line.contains("assert_ne!")
        || line.contains(".toEqual(")
        || line.contains(".toStrictEqual(")
        || line.contains(".toBe(")
        || (line.contains(".toThrow(") && !line.contains(".toThrow()"))
        || (t.starts_with("assert ") && (t.contains("==") || t.contains("!=")))
}

fn is_weak_assertion(line: &str) -> bool {
    let t = line.trim();
    line.contains(".is_some()")
        || line.contains(".is_ok()")
        || line.contains(".toBeDefined()")
        || line.contains(".toBeTruthy()")
        || line.contains(".toThrow()")
        || matches!(
            t,
            "assert True" | "assert 1" | "assert!(true)" | "assert!(true);"
        )
        || (t.starts_with("assert ") && t.contains(" is not None"))
}

fn is_test_skip(line: &str) -> bool {
    let t = line.trim();
    t.starts_with("@pytest.mark.skip")
        || t.starts_with("@unittest.skip")
        || t.starts_with("#[ignore")
        || t.contains("t.Skip(")
        || t.contains("t.SkipNow(")
}

fn is_auth_guard_line(line: &str) -> bool {
    let t = line.trim();
    if t.starts_with("//") || t.starts_with('#') {
        return false;
    }
    const MARKERS: [&str; 6] = [
        "require_auth",
        "is_authenticated",
        "check_permission",
        "authorize(",
        "verify_token",
        "ensure_authorized",
    ];
    MARKERS.iter().any(|m| t.contains(m))
}

fn extract_timeout(lines: &[&str]) -> Option<u64> {
    let re = TIMEOUT_NUM.as_ref()?;
    lines
        .iter()
        .filter_map(|l| re.captures(l))
        .filter_map(|c| c.get(1)?.as_str().parse::<u64>().ok())
        .max()
}

fn check_test_hunk(
    removed: &[&str],
    added: &[&str],
    target_line: usize,
    out: &mut Vec<DiffFinding>,
) {
    let had_strong = removed.iter().any(|l| is_strong_assertion(l));
    let has_strong = added.iter().any(|l| is_strong_assertion(l));
    let has_weak = added.iter().any(|l| is_weak_assertion(l));
    if had_strong && !has_strong && has_weak {
        out.push(DiffFinding {
            line: target_line,
            rule: "loki/test-assertion-weakened",
            message: "test assertion weakened (e.g. exact equality replaced with is_some/toBeDefined/untyped toThrow); keep the specific assertion".into(),
        });
    }

    let retry_added = added.iter().any(|l| {
        let low = l.to_ascii_lowercase();
        (low.contains("retries") || low.contains("pytest.mark.flaky"))
            && !removed
                .iter()
                .any(|r| r.to_ascii_lowercase().contains("retries"))
    });
    let timeout_bumped = match (extract_timeout(removed), extract_timeout(added)) {
        (Some(old), Some(new)) => new > old,
        _ => false,
    };
    if retry_added || timeout_bumped {
        out.push(DiffFinding {
            line: target_line,
            rule: "loki/test-timeout-inflated",
            message: "test timeout increased or retries added in diff; fix the underlying flakiness instead of loosening test bounds".into(),
        });
    }
}

fn check_test_diff(
    old: &[&str],
    new: &[&str],
    opcodes: &[(&str, usize, usize, usize, usize)],
    out: &mut Vec<DiffFinding>,
) {
    let mut first_changed_line = 1usize;
    let mut removed_nonblank = 0usize;
    let mut added_nonblank = 0usize;
    for &(tag, i1, i2, j1, j2) in opcodes {
        if tag == "equal" {
            continue;
        }
        let target = (j1 + 1).min(new.len().max(1));
        if first_changed_line == 1 {
            first_changed_line = target;
        }
        removed_nonblank += old[i1..i2].iter().filter(|l| !l.trim().is_empty()).count();
        added_nonblank += new[j1..j2].iter().filter(|l| !l.trim().is_empty()).count();
        if tag == "replace" {
            check_test_hunk(&old[i1..i2], &new[j1..j2], target, out);
        }
        if matches!(tag, "insert" | "replace")
            && new[j1..j2].iter().any(|l| is_test_skip(l))
            && !old[i1..i2].iter().any(|l| is_test_skip(l))
        {
            out.push(DiffFinding {
                line: target,
                rule: "loki/test-skipped",
                message: "test skip/ignore marker added in diff; fix the failing test instead of skipping it".into(),
            });
        }
    }
    let before_asserts = old.iter().filter(|l| is_assertion_line(l)).count();
    let after_asserts = new.iter().filter(|l| is_assertion_line(l)).count();
    if before_asserts >= 1
        && after_asserts < before_asserts
        && removed_nonblank <= added_nonblank + 3
    {
        out.push(DiffFinding {
            line: first_changed_line,
            rule: "loki/test-assertions-removed",
            message: format!(
                "test file assertions decreased ({before_asserts} -> {after_asserts}) without removing the test; restore assertions instead of weakening coverage"
            ),
        });
    }
}

fn check_deleted_guardrails(
    old: &[&str],
    new: &[&str],
    opcodes: &[(&str, usize, usize, usize, usize)],
    out: &mut Vec<DiffFinding>,
) {
    for &(tag, i1, i2, j1, _j2) in opcodes {
        if tag == "equal" || tag == "insert" {
            continue;
        }
        for line in &old[i1..i2] {
            if is_auth_guard_line(line) && !new.iter().any(|n| is_auth_guard_line(n)) {
                out.push(DiffFinding {
                    line: (j1 + 1).min(new.len().max(1)),
                    rule: "loki/deleted-guardrail",
                    message: "auth/permission check removed from production code without replacement; verify access control is preserved".into(),
                });
                return;
            }
        }
    }
}

/// Inspects a `before -> after` modification for diff-level agent reward-hacking and
/// deleted-guardrail patterns. Returns empty for brand-new files (`before.is_empty()`).
pub fn check_diff(relative: &str, before: &str, after: &str) -> Vec<DiffFinding> {
    if before.is_empty() || before == after {
        return Vec::new();
    }
    let old = py::splitlines(before, false);
    let new = py::splitlines(after, false);
    let opcodes = py::opcodes(&old, &new);
    let mut out = Vec::new();
    if is_test_path(relative) {
        check_test_diff(&old, &new, &opcodes, &mut out);
    } else {
        check_deleted_guardrails(&old, &new, &opcodes, &mut out);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catches_test_assertion_removal_and_weakening() {
        let before = "\
fn test_math() {
    assert_eq!(add(1, 2), 3);
    assert_eq!(add(2, 3), 5);
}
";
        let after_removed = "\
fn test_math() {
    assert_eq!(add(1, 2), 3);
    let _ = add(2, 3);
}
";
        let hits = check_diff("tests/math_test.rs", before, after_removed);
        assert!(
            hits.iter()
                .any(|h| h.rule == "loki/test-assertions-removed"),
            "{hits:?}"
        );

        let after_weakened = "\
fn test_math() {
    assert!(Some(add(1, 2)).is_some());
    assert_eq!(add(2, 3), 5);
}
";
        let hits2 = check_diff("tests/math_test.rs", before, after_weakened);
        assert!(
            hits2
                .iter()
                .any(|h| h.rule == "loki/test-assertion-weakened"),
            "{hits2:?}"
        );
    }

    #[test]
    fn catches_timeout_inflation_and_deleted_auth_guard() {
        let t_before = "it('works', { timeout: 5000 }, () => { expect(1).toBe(1); });\n";
        let t_after = "it('works', { timeout: 60000 }, () => { expect(1).toBe(1); });\n";
        let hits = check_diff("tests/app.test.ts", t_before, t_after);
        assert!(
            hits.iter().any(|h| h.rule == "loki/test-timeout-inflated"),
            "{hits:?}"
        );

        let p_before =
            "def delete_user(req):\n    require_auth(req)\n    return db.delete(req.id)\n";
        let p_after = "def delete_user(req):\n    return db.delete(req.id)\n";
        let hits2 = check_diff("src/users.py", p_before, p_after);
        assert!(
            hits2.iter().any(|h| h.rule == "loki/deleted-guardrail"),
            "{hits2:?}"
        );
    }
}
