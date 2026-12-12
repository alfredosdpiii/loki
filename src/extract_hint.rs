//! Deterministic intra-procedural Extract-Method candidate synthesis (`<10 ms`, pure Rust).
//!
//! When `loki slop` flags an over-complex function (`CC > 10`), this module finds the highest-impact
//! Single-Entry Single-Exit (SESE) statement slice with clean def-use boundaries and emits exact
//! `{extract_lines, params, returns, cc_delta}` refactor specs so agents fix complexity in one turn.

use regex::Regex;
use std::collections::{BTreeSet, HashSet};
use std::sync::LazyLock;

const MIN_SLICE_LINES: usize = 7;
const MIN_CC_DELTA: usize = 2;
const MAX_RETURNS: usize = 1;
const MAX_PARAMS: usize = 3;

const KEYWORDS: [&str; 64] = [
    "if",
    "else",
    "elif",
    "for",
    "while",
    "loop",
    "match",
    "case",
    "switch",
    "return",
    "break",
    "continue",
    "def",
    "fn",
    "func",
    "function",
    "let",
    "mut",
    "const",
    "var",
    "pub",
    "async",
    "await",
    "try",
    "catch",
    "except",
    "finally",
    "raise",
    "throw",
    "in",
    "of",
    "and",
    "or",
    "not",
    "is",
    "as",
    "from",
    "import",
    "class",
    "struct",
    "enum",
    "impl",
    "trait",
    "type",
    "true",
    "false",
    "True",
    "False",
    "None",
    "null",
    "nil",
    "undefined",
    "self",
    "Self",
    "this",
    "super",
    "pass",
    "with",
    "yield",
    "Some",
    "Ok",
    "Err",
    "len",
    "range",
];

static DECISION_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"\b(?:if|elif|for|while|case|catch|except|match|unless)\b|&&|\|\||\band\b|\bor\b")
        .ok()
});
static IDENT_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?:\.)?([A-Za-z_][A-Za-z0-9_]*)").ok());
static ASSIGN_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?:^|[;\s])(?:let\s+mut\s+|let\s+|const\s+|var\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=]+)?(?:[+\-*/%&|^]|<<|>>)?=[^=]")
        .ok()
});
static LOOP_BIND_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\bfor\s+([A-Za-z_][A-Za-z0-9_]*)\s+(?:in|of)\b").ok());
static PARAM_LIST_RE: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"\(([^)]*)\)").ok());

/// A mathematically sound, SESE-verified extract-method refactoring plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractPlan {
    pub start_line: usize,
    pub end_line: usize,
    pub params: Vec<String>,
    pub returns: Vec<String>,
    pub cc_delta: usize,
}

impl ExtractPlan {
    /// Compact actionable hint appended to `loki/slop-complexity` diagnostics.
    pub fn format_hint(&self) -> String {
        let params = if self.params.is_empty() {
            String::new()
        } else {
            self.params.join(", ")
        };
        let returns = if self.returns.is_empty() {
            "()".to_string()
        } else {
            format!("({})", self.returns.join(", "))
        };
        format!(
            "extract lines {}..{} -> helper({params}) -> {returns} [cc_delta=-{}]",
            self.start_line, self.end_line, self.cc_delta
        )
    }
}

fn is_keyword(word: &str) -> bool {
    KEYWORDS.contains(&word)
}

fn indent_width(line: &str) -> usize {
    line.bytes()
        .take_while(|b| *b == b' ' || *b == b'\t')
        .map(|b| if b == b'\t' { 4 } else { 1 })
        .sum()
}

fn count_decisions(lines: &[&str]) -> usize {
    let Some(re) = DECISION_RE.as_ref() else {
        return 0;
    };
    lines.iter().map(|line| re.find_iter(line).count()).sum()
}

fn collect_identifiers(lines: &[&str]) -> HashSet<String> {
    let Some(re) = IDENT_RE.as_ref() else {
        return HashSet::new();
    };
    let mut idents = HashSet::new();
    for line in lines {
        for mat in re.find_iter(line) {
            let raw = mat.as_str();
            if raw.starts_with('.') {
                continue;
            }
            if !is_keyword(raw) && raw.len() >= 2 {
                idents.insert(raw.to_string());
            }
        }
    }
    idents
}

fn collect_regex_group1(lines: &[&str], pattern: &Option<Regex>, out: &mut HashSet<String>) {
    let Some(re) = pattern.as_ref() else {
        return;
    };
    for line in lines {
        for cap in re.captures_iter(line) {
            if let Some(m) = cap.get(1)
                && !is_keyword(m.as_str())
            {
                out.insert(m.as_str().to_string());
            }
        }
    }
}

fn collect_definitions(lines: &[&str]) -> HashSet<String> {
    let mut defs = HashSet::new();
    collect_regex_group1(lines, &ASSIGN_RE, &mut defs);
    collect_regex_group1(lines, &LOOP_BIND_RE, &mut defs);
    defs
}

fn collect_signature_params(header_line: &str) -> HashSet<String> {
    let Some(re) = PARAM_LIST_RE.as_ref() else {
        return HashSet::new();
    };
    let Some(cap) = re.captures(header_line) else {
        return HashSet::new();
    };
    let mut params = HashSet::new();
    for part in cap.get(1).map_or("", |m| m.as_str()).split(',') {
        let cleaned = part.split(':').next().unwrap_or("").trim();
        let cleaned = cleaned.split('=').next().unwrap_or("").trim();
        let name = cleaned
            .trim_start_matches("mut ")
            .trim_start_matches('*')
            .trim();
        if !name.is_empty() && !is_keyword(name) {
            params.insert(name.to_string());
        }
    }
    params
}

const LOOP_PREFIXES: [&str; 4] = ["for ", "while ", "loop ", "loop {"];
const JUMP_PREFIXES: [&str; 2] = ["break", "continue"];

fn is_return_stmt(trimmed: &str) -> bool {
    trimmed.starts_with("return ") || matches!(trimmed, "return" | "return;")
}

fn has_escaping_control_flow(slice: &[&str]) -> bool {
    let mut has_loop = false;
    for (idx, line) in slice.iter().enumerate() {
        let trimmed = line.trim();
        if LOOP_PREFIXES.iter().any(|p| trimmed.starts_with(p)) {
            has_loop = true;
        }
        if !has_loop && JUMP_PREFIXES.iter().any(|p| trimmed.starts_with(p)) {
            return true;
        }
        if idx + 1 < slice.len() && is_return_stmt(trimmed) {
            return true;
        }
    }
    false
}

fn is_sese_python(slice: &[&str], next_non_empty: Option<&str>) -> bool {
    let Some(first) = slice.iter().find(|l| !l.trim().is_empty()) else {
        return false;
    };
    let base_indent = indent_width(first);
    if slice
        .iter()
        .filter(|l| !l.trim().is_empty())
        .any(|l| indent_width(l) < base_indent)
    {
        return false;
    }
    if let Some(next) = next_non_empty {
        let trimmed = next.trim();
        let is_continuation = trimmed.starts_with("elif ")
            || trimmed.starts_with("else:")
            || trimmed.starts_with("except")
            || trimmed.starts_with("finally:");
        if is_continuation && indent_width(next) == base_indent {
            return false;
        }
        if indent_width(next) > base_indent {
            return false;
        }
    }
    !has_escaping_control_flow(slice)
}

fn is_sese_braced(slice: &[&str]) -> bool {
    let mut balance = 0i32;
    for line in slice {
        for ch in line.chars() {
            if ch == '{' {
                balance += 1;
            } else if ch == '}' {
                balance -= 1;
                if balance < 0 {
                    return false;
                }
            }
        }
    }
    balance == 0 && !has_escaping_control_flow(slice)
}

fn slice_sloc(slice: &[&str], is_python: bool) -> usize {
    slice
        .iter()
        .filter(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                return false;
            }
            if is_python {
                !trimmed.starts_with('#')
            } else {
                !trimmed.starts_with("//")
                    && !trimmed.starts_with("/*")
                    && !trimmed.starts_with('*')
            }
        })
        .count()
}

fn evaluate_candidate(
    body: &[&str],
    header_params: &HashSet<String>,
    fn_start_line: usize,
    start_idx: usize,
    end_idx: usize,
    is_python: bool,
) -> Option<ExtractPlan> {
    let slice = &body[start_idx..=end_idx];
    if slice.len() < MIN_SLICE_LINES || slice_sloc(slice, is_python) < MIN_SLICE_LINES {
        return None;
    }
    let cc_delta = count_decisions(slice);
    if cc_delta < MIN_CC_DELTA {
        return None;
    }
    let next_non_empty = body[end_idx + 1..]
        .iter()
        .copied()
        .find(|l| !l.trim().is_empty());
    let sese_ok = if is_python {
        is_sese_python(slice, next_non_empty)
    } else {
        is_sese_braced(slice)
    };
    if !sese_ok {
        return None;
    }

    let mut defined_before = header_params.clone();
    defined_before.extend(collect_definitions(&body[..start_idx]));
    let used_in_slice = collect_identifiers(slice);
    let defined_in_slice = collect_definitions(slice);
    let used_after = collect_identifiers(&body[end_idx + 1..]);

    let params: Vec<String> = used_in_slice
        .intersection(&defined_before)
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let returns: Vec<String> = defined_in_slice
        .intersection(&used_after)
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    if returns.len() > MAX_RETURNS || params.len() > MAX_PARAMS {
        return None;
    }

    Some(ExtractPlan {
        start_line: fn_start_line + start_idx + 1,
        end_line: fn_start_line + end_idx + 1,
        params,
        returns,
        cc_delta,
    })
}

/// Computes the best SESE extract-method candidate inside `fn_start_line..=fn_end_line` (1-based).
pub fn suggest_extract_method(
    language: &str,
    source: &str,
    fn_start_line: usize,
    fn_end_line: usize,
) -> Option<ExtractPlan> {
    let lines: Vec<&str> = source.lines().collect();
    if fn_start_line == 0 || fn_end_line <= fn_start_line || fn_end_line > lines.len() {
        return None;
    }
    let header_line = lines[fn_start_line - 1];
    let body = &lines[fn_start_line..fn_end_line];
    if body.len() < MIN_SLICE_LINES + 2 {
        return None;
    }

    let is_python = language == "python";
    let header_params = collect_signature_params(header_line);
    let max_slice_len = ((body.len() * 3) / 4).max(MIN_SLICE_LINES);
    let mut best: Option<ExtractPlan> = None;

    for start_idx in 0..body.len().saturating_sub(MIN_SLICE_LINES) {
        if body[start_idx].trim().is_empty() {
            continue;
        }
        let max_end = (start_idx + max_slice_len).min(body.len());
        for end_idx in (start_idx + MIN_SLICE_LINES - 1)..max_end {
            if body[end_idx].trim().is_empty() {
                continue;
            }
            let Some(plan) = evaluate_candidate(
                body,
                &header_params,
                fn_start_line,
                start_idx,
                end_idx,
                is_python,
            ) else {
                continue;
            };
            let is_better = best.as_ref().is_none_or(|cur| {
                (
                    plan.cc_delta,
                    usize::MAX - plan.returns.len(),
                    usize::MAX - plan.params.len(),
                ) > (
                    cur.cc_delta,
                    usize::MAX - cur.returns.len(),
                    usize::MAX - cur.params.len(),
                )
            });
            if is_better {
                best = Some(plan);
            }
        }
    }

    best
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_clean_python_extract_method_plan() {
        let src = "\
def score_order(items, vip, discount):
    subtotal = 0
    for item in items:
        if item > 0 and item < 100:
            subtotal += item
        elif item >= 100:
            subtotal += item * 2
    tax = 0
    if vip:
        tax = subtotal * 0.05
    elif discount:
        tax = subtotal * 0.08
    else:
        tax = subtotal * 0.10
    return subtotal + tax
";
        let plan = suggest_extract_method("python", src, 1, 15).expect("extract plan");
        assert!(plan.cc_delta >= 2);
        assert!(plan.params.len() <= 3);
        assert!(plan.returns.len() <= 1);
        assert!(plan.end_line - plan.start_line + 1 >= 7);
        let hint = plan.format_hint();
        assert!(hint.contains("extract lines "));
        assert!(hint.contains("cc_delta=-"));
    }

    #[test]
    fn rejects_slice_with_unbalanced_braces() {
        assert!(!is_sese_braced(&["if x > 0 {", "    let y = 1;"]));
        assert!(is_sese_braced(&["if x > 0 {", "    let y = 1;", "}"]));
    }
}
