//! Detects newly added unwired/orphaned internal functions and trivial 1-line pass-through
//! wrappers ("helper-itis" when agents split functions just to dodge complexity limits).

use crate::py;
use std::collections::HashSet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeadCodeFinding {
    pub line: usize,
    pub rule: &'static str,
    pub message: String,
}

#[derive(Debug)]
struct InternalFn {
    name: String,
    line: usize,
    end_line: usize,
    body_lines: Vec<String>,
}

fn is_test_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.contains("/test")
        || lower.starts_with("test_")
        || lower.contains("_test.")
        || lower.contains(".test.")
        || lower.contains(".spec.")
}

fn strip_internal_prefix(trimmed: &str) -> Option<&str> {
    if let Some(r) = trimmed
        .strip_prefix("async def ")
        .or_else(|| trimmed.strip_prefix("def "))
    {
        return (r.starts_with('_') && !r.starts_with("__")).then_some(r);
    }
    if let Some(r) = trimmed
        .strip_prefix("async fn ")
        .or_else(|| trimmed.strip_prefix("fn "))
    {
        return Some(r);
    }
    if let Some(r) = trimmed.strip_prefix("func ") {
        let lower = r.chars().next().is_some_and(|c| c.is_ascii_lowercase());
        return (!r.starts_with('(') && lower).then_some(r);
    }
    trimmed
        .strip_prefix("async function ")
        .or_else(|| trimmed.strip_prefix("function "))
}

fn parse_internal_header(trimmed: &str, prev_trimmed: &str) -> Option<String> {
    if prev_trimmed.starts_with('@') || prev_trimmed.starts_with("#[test") {
        return None;
    }
    let rest = strip_internal_prefix(trimmed)?;
    let name = rest.split(['(', '<', ' ']).next()?.trim();
    if name.is_empty()
        || matches!(name, "main" | "init" | "new" | "default")
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return None;
    }
    Some(name.to_string())
}

fn extract_internal_fns(text: &str) -> Vec<InternalFn> {
    let lines = py::splitlines(text, false);
    let mut headers: Vec<(usize, String)> = Vec::new();
    let mut stop = lines.len();
    for (i, raw) in lines.iter().enumerate() {
        let trimmed = raw.trim();
        if trimmed == "#[cfg(test)]" {
            stop = i;
            break;
        }
        // Only top-level / unindented functions so class methods aren't misflagged as unwired.
        if raw.starts_with(' ') || raw.starts_with('\t') {
            continue;
        }
        let prev = i.checked_sub(1).map_or("", |p| lines[p].trim());
        if let Some(name) = parse_internal_header(trimmed, prev) {
            headers.push((i, name));
        }
    }
    let mut out = Vec::new();
    for (idx, (start, name)) in headers.iter().enumerate() {
        let limit = headers
            .get(idx + 1)
            .map_or(stop, |(next, _)| *next)
            .min(stop);
        let mut body_lines = Vec::new();
        let mut end_idx = limit;
        for (offset, raw) in lines[*start + 1..limit].iter().enumerate() {
            let t = raw.trim();
            if t.is_empty() || t.starts_with("//") || t.starts_with('#') {
                continue;
            }
            if !raw.starts_with(' ') && !raw.starts_with('\t') {
                end_idx = *start + 1 + offset + usize::from(t == "}");
                break;
            }
            if t == "{" || t == "}" {
                continue;
            }
            body_lines.push(t.to_string());
        }
        out.push(InternalFn {
            name: name.clone(),
            line: start + 1,
            end_line: end_idx,
            body_lines,
        });
    }
    out
}

fn count_external_code_refs(
    lines: &[&str],
    word: &str,
    own_start_1: usize,
    own_end_1: usize,
) -> (usize, usize) {
    let mut total = 0usize;
    let mut direct_calls = 0usize;
    for (idx, raw) in lines.iter().enumerate() {
        let ln = idx + 1;
        if ln >= own_start_1 && ln <= own_end_1 {
            continue;
        }
        let code_part = raw.split("//").next().unwrap_or(raw);
        let code_part = code_part.split('#').next().unwrap_or(code_part);
        let (refs, calls) = count_word_occurrences(code_part, word);
        total += refs;
        direct_calls += calls;
    }
    (total, direct_calls)
}

fn count_word_occurrences(text: &str, word: &str) -> (usize, usize) {
    let bytes = text.as_bytes();
    let wlen = word.len();
    let mut count = 0usize;
    let mut calls = 0usize;
    let mut pos = 0usize;
    while let Some(rel) = text[pos..].find(word) {
        let start = pos + rel;
        let end = start + wlen;
        let left_ok =
            start == 0 || !(bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
        let right_ok =
            end == bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
        if left_ok && right_ok {
            count += 1;
            if bytes[end..].iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'(') {
                calls += 1;
            }
        }
        pos = end;
    }
    (count, calls)
}

fn is_trivial_passthrough(body: &[String]) -> bool {
    if body.len() != 1 {
        return false;
    }
    let stmt = body[0]
        .strip_prefix("return ")
        .unwrap_or(&body[0])
        .trim()
        .trim_end_matches(';');
    let Some((callee, rest)) = stmt.split_once('(') else {
        return false;
    };
    let Some(args) = rest.strip_suffix(')') else {
        return false;
    };
    if callee.is_empty()
        || !callee
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b':')
    {
        return false;
    }
    args.split(',').all(|a| {
        let t = a.trim().trim_start_matches('&').trim_start_matches('*');
        t.is_empty() || t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    })
}

/// Checks a `before -> after` diff for newly added unwired internal functions and trivial
/// single-use pass-through wrappers.
pub fn check_dead_and_wrappers(relative: &str, before: &str, after: &str) -> Vec<DeadCodeFinding> {
    if is_test_path(relative) {
        return Vec::new();
    }
    let old_names: HashSet<String> = extract_internal_fns(before)
        .into_iter()
        .map(|f| f.name)
        .collect();
    let after_lines = py::splitlines(after, false);
    let mut out = Vec::new();
    let mut micro_helpers: Vec<(usize, String)> = Vec::new();
    for f in extract_internal_fns(after) {
        if !old_names.contains(&f.name) {
            classify_new_fn(relative, &after_lines, f, &mut out, &mut micro_helpers);
        }
    }
    if micro_helpers.len() >= 3 {
        let names = micro_helpers
            .iter()
            .map(|(_, n)| format!("`{n}`"))
            .collect::<Vec<_>>()
            .join(", ");
        out.push(DeadCodeFinding {
            line: micro_helpers[0].0,
            rule: "loki/micro-helper-sprawl",
            message: format!(
                "added {} single-use <=3-line internal helpers ({names}); inline trivial fragments instead of slicing functions to dodge complexity limits",
                micro_helpers.len()
            ),
        });
    }
    out
}

fn classify_new_fn(
    relative: &str,
    after_lines: &[&str],
    f: InternalFn,
    out: &mut Vec<DeadCodeFinding>,
    micro_helpers: &mut Vec<(usize, String)>,
) {
    let (external_refs, direct_calls) =
        count_external_code_refs(after_lines, &f.name, f.line, f.end_line);
    if external_refs == 0 {
        out.push(DeadCodeFinding {
            line: f.line,
            rule: "loki/unwired-function",
            message: format!(
                "newly added internal function `{}` is never called in {relative}; wire it up or delete dead code",
                f.name
            ),
        });
    } else if external_refs == 1 && is_trivial_passthrough(&f.body_lines) {
        out.push(DeadCodeFinding {
            line: f.line,
            rule: "loki/trivial-wrapper",
            message: format!(
                "internal function `{}` is a single-use 1-line pass-through wrapper; inline it instead of adding indirection",
                f.name
            ),
        });
    } else if external_refs == 1 && direct_calls == 1 && f.body_lines.len() <= 3 {
        micro_helpers.push((f.line, f.name));
    }
}

#[cfg(test)]
mod tests {
    use super::check_dead_and_wrappers;

    #[test]
    fn catches_unwired_helper_and_trivial_wrapper_but_allows_real_helpers() {
        let before = "def run(x):\n    return x + 1\n";
        let after = "\
def _orphan_helper(x):
    return x * 2

def _wrap_compute(x):
    return compute(x)

def _real_helper(x):
    step = x + 1
    return step * 2

def run(x):
    a = _wrap_compute(x)
    return _real_helper(a)
";
        let findings = check_dead_and_wrappers("app.py", before, after);
        assert!(
            findings
                .iter()
                .any(|f| f.rule == "loki/unwired-function" && f.message.contains("_orphan_helper")),
            "{findings:?}"
        );
        assert!(
            findings
                .iter()
                .any(|f| f.rule == "loki/trivial-wrapper" && f.message.contains("_wrap_compute")),
            "{findings:?}"
        );
        assert!(
            !findings.iter().any(|f| f.message.contains("_real_helper")),
            "{findings:?}"
        );
    }

    #[test]
    fn flags_micro_helper_sprawl_but_allows_dispatch_tables() {
        let sprawl = "\
def _step_a(x):
    y = x + 1
    return y * 2

def _step_b(x):
    y = x - 1
    return y * 3

def _step_c(x):
    y = x + 5
    return y // 2

def run(x):
    return _step_a(x) + _step_b(x) + _step_c(x)
";
        let findings = check_dead_and_wrappers("app.py", "", sprawl);
        assert!(
            findings
                .iter()
                .any(|f| f.rule == "loki/micro-helper-sprawl"),
            "{findings:?}"
        );

        let dispatch = "\
def _h1(x):
    return x + 1

def _h2(x):
    return x + 2

def _h3(x):
    return x + 3

HANDLERS = {\"a\": _h1, \"b\": _h2, \"c\": _h3}
";
        let dispatch_findings = check_dead_and_wrappers("app.py", "", dispatch);
        assert!(
            !dispatch_findings
                .iter()
                .any(|f| f.rule == "loki/micro-helper-sprawl"),
            "{dispatch_findings:?}"
        );
    }
}
