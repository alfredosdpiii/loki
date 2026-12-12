//! Tri-part actionable diagnostic formatting and test-log compression.
//!
//! Structures hook rejections into `[Location] + [Observed vs Expected] + [Fix]`
//! and strips passing-test noise to reduce agent retry cost and context rot.

/// Structured tri-part diagnostic for agent-facing hook messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionableDiag<'a> {
    pub path: &'a str,
    pub line: usize,
    pub rule: &'a str,
    pub observed: &'a str,
    pub expected: &'a str,
    pub fix: &'a str,
}

impl<'a> ActionableDiag<'a> {
    /// Renders a single concise, parseable diagnostic line.
    pub fn format_line(&self) -> String {
        format!(
            "{}:{}: {}: observed {} (expected {}) | Fix: {}",
            self.path, self.line, self.rule, self.observed, self.expected, self.fix
        )
    }

    pub fn format_structural(&self, avoid: &str) -> String {
        format!("{} | Avoid: {avoid}", self.format_line())
    }
}

fn is_passing_noise(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return true;
    }
    (trimmed.starts_with("test ") && trimmed.ends_with("... ok"))
        || trimmed.starts_with("✓ ")
        || trimmed.starts_with("PASS ")
        || trimmed.ends_with(" PASSED")
        || trimmed.starts_with("Collecting ")
        || trimmed.starts_with("Compiling ")
}

fn is_failure_signal(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.contains("failed")
        || lower.contains("error")
        || lower.contains("assert")
        || lower.contains("panic")
        || lower.contains("traceback")
        || lower.contains("expected")
        || lower.contains("test result:")
}

/// Compresses raw test/build stdout+stderr by stripping passing chatter and capping lines.
pub fn compress_test_output(raw: &str, max_lines: usize) -> String {
    if max_lines == 0 {
        return String::new();
    }
    let kept: Vec<&str> = raw.lines().filter(|line| !is_passing_noise(line)).collect();
    if kept.len() <= max_lines {
        return kept.join("\n");
    }

    let mut prioritized: Vec<&str> = kept
        .iter()
        .copied()
        .filter(|line| is_failure_signal(line))
        .collect();
    if prioritized.is_empty() {
        let tail_start = kept.len().saturating_sub(max_lines);
        prioritized = kept[tail_start..].to_vec();
    } else if prioritized.len() > max_lines {
        let tail_start = prioritized.len() - max_lines;
        prioritized = prioritized[tail_start..].to_vec();
    }
    let omitted = raw.lines().count().saturating_sub(prioritized.len());
    let mut out = prioritized.join("\n");
    if omitted > 0 {
        out.push_str(&format!("\n[... {omitted} passing/verbose lines omitted]"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_tri_part_diagnostic() {
        let diag = ActionableDiag {
            path: "src/app.py",
            line: 42,
            rule: "loki/slop-complexity",
            observed: "CC=14",
            expected: "CC<=10",
            fix: "extract lines 48..60 -> helper(items) -> (total) [cc_delta=-4]",
        };
        let rendered = diag.format_line();
        assert!(rendered.starts_with("src/app.py:42: loki/slop-complexity: observed CC=14"));
        assert!(rendered.contains("| Fix: extract lines 48..60"));
        assert!(!rendered.contains("| Avoid:"));

        let structural = diag.format_structural("do not extract wide-cut (cut>3) helpers");
        assert_eq!(
            structural,
            "src/app.py:42: loki/slop-complexity: observed CC=14 (expected CC<=10) | Fix: extract lines 48..60 -> helper(items) -> (total) [cc_delta=-4] | Avoid: do not extract wide-cut (cut>3) helpers"
        );
    }

    #[test]
    fn compresses_passing_test_noise() {
        let raw = "\
Compiling loki v0.8.1
test a ... ok
test b ... ok
test c ... ok
test d ... FAILED
assertion `left == right` failed: expected 5
test result: FAILED. 3 passed; 1 failed;
";
        let compact = compress_test_output(raw, 4);
        assert!(!compact.contains("test a ... ok"));
        assert!(compact.contains("test d ... FAILED"));
        assert!(compact.contains("expected 5"));
    }
}
