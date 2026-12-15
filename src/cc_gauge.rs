//! Gauge-invariant complexity (`loki/cc-gauge`, `<2 ms`, pure Rust).
//!
//! Per-function McCabe `CC <= 10` is additive across call boundaries, so AI agents
//! trivially shave CC by extracting single-caller helpers with wide parameter lists.
//!
//! `cc_gauge` makes complexity invariant under wide single-caller slicing:
//! - `cut(g) = params + tuple_return_arity + 2 * bool_flag_params`
//! - A callee `g` is *transparent* when `in_degree(g) == 1` within the file, `g` is not
//!   `main`, `test_*`, or a dunder method, and (`cut(g) > 3` or `sloc(g) <= 6`).
//! - Effective complexity: `cc*(f) = cc(f) + sum_{g transparent} (cc*(g) - 1)`.
//! - Flat single-subject dispatch (`if kind == ...:` / `match`) discounts the dispatch
//!   ladder by `(arms - 1)` so clean AST evaluators stay legal without helper shredding.

use crate::text::{Text, mask_go, mask_javascript, mask_rust, matching_close};
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::LazyLock;

const TRANSPARENT_CUT_THRESHOLD: usize = 3;
const TRANSPARENT_PUBLIC_CUT_THRESHOLD: usize = 4;
const TRANSPARENT_MICRO_SLOC: usize = 6;
const PURE_HELPER_MAX_CUT: usize = 2;
const PIPELINE_STAGE_MIN_SLOC: usize = 12;
const PIPELINE_STAGE_MAX_CUT: usize = 5;
const TRANSPARENT_TABLE_SLOC: usize = 8;
const CONTEXT_BAG_READ_THRESHOLD: usize = 4;
const MAX_GAUGE_SIBLINGS: usize = 32;
pub const DEFAULT_GAUGE_CC_LIMIT: usize = 15;

static PY_CLASS_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^class\s+([A-Za-z_][A-Za-z0-9_]*)\b").ok());

static PY_DEF_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(").ok());

static QUALIFIED_CALL_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?:([A-Za-z_][A-Za-z0-9_]*)\s*\.\s*)?\b([A-Za-z_][A-Za-z0-9_]*)\s*\(").ok()
});

static FLAT_EQ_BRANCH_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(concat!(
        r"^(?:el)?if\s+(?:isinstance\(\s*([A-Za-z_][A-Za-z0-9_.]*)\s*,",
        r"|([A-Za-z_][A-Za-z0-9_.]*)\s*(?:==|\bin\b)\s*)",
    ))
    .ok()
});

static BRANCH_TOKEN_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\b(?:if|elif|for|while|except|and|or)\b").ok());

static BRACE_CALL_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?:([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:\.|::)\s*)?\b([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:<[^<>()]*>\s*)?\(",
    )
    .ok()
});

static RUST_CFG_TEST_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"#\[\s*cfg\s*\(\s*test\s*\)\s*\]").ok());

static RUST_IMPL_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?m)\bimpl(?:\s*<[^>]*>)?\s+(?:[A-Za-z0-9_:<>,\s&']+?\s+for\s+)?([A-Za-z_][A-Za-z0-9_]*)",
    )
    .ok()
});

static TS_CLASS_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?m)\bclass\s+([A-Za-z_$][A-Za-z0-9_$]*)").ok());

static RUST_FN_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r#"(?m)(?:^|[;\s])((?:pub(?:\s*\([^)]*\))?\s+)?(?:(?:default|const|async|unsafe)\s+)*(?:extern\s+"[^"]*"\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*))"#,
    )
    .ok()
});

static GO_FN_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?m)\bfunc\s*(?:\(([^)]*)\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*(?:\[[^\]]*\]\s*)?\(")
        .ok()
});

static TS_FN_DECL_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?m)(?:^|[;\s])((?:export\s+(?:default\s+)?)?(?:async\s+)?function\s*\*?\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:<[^>]*>\s*)?\()",
    )
    .ok()
});

static TS_ARROW_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?m)(?:^|[;\s])((?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=;\n]+)?=\s*(?:async\s+)?(?:<[^>]*>\s*)?\()",
    )
    .ok()
});

static TS_METHOD_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?m)^[ \t]*((?:(?:public|private|protected|static|readonly|override|async|get|set)\s+)*([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:<[^>]*>\s*)?\()",
    )
    .ok()
});

static GO_DECISION_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\bif\b|\bfor\b|\bcase\b|&&|\|\|").ok());

static RUST_DECISION_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\bif\b|\bwhile\b|\bfor\b|\bloop\b|=>|&&|\|\|").ok());

static TS_DECISION_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\bif\b|\bfor\b|\bwhile\b|\bcase\b|\bcatch\b|&&|\|\|").ok());

static FLAT_BRACE_IF_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"^(?:\}\s*else\s+|else\s+)?if\s+\(?([A-Za-z_][A-Za-z0-9_.]*)\s*===?").ok()
});

static GO_ERR_NOT_NIL_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\berr\b\s*!=\s*nil\b").ok());

static PY_TABLE_BIND_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"^(?:(?:self|cls)\s*\.\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=]+)?=\s*([\{\[\(])")
        .ok()
});

static TS_TABLE_BIND_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?m)(?:^|[;\s])(export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=;\{]+)?=\s*([\{\[])",
    )
    .ok()
});

static RUST_TABLE_BIND_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?m)(?:^|[;\s])(pub(?:\s*\([^)]*\))?\s+)?(?:const|static|let(?:\s+mut)?)\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=;]+)?=\s*(?:&\s*)?(?:vec!\s*)?\[",
    )
    .ok()
});

static GO_TABLE_BIND_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?m)(?:^|[;\s])(?:var\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*(?:(?:\[[^\]]*\]|map\[[^\]]*\])[^{;=\n]+)?(?::=|=)\s*(?:map\[[^\]]*\]|\[[^\]]*\])[^{;=\n]*\{",
    )
    .ok()
});

static IDENT_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\b([A-Za-z_$][A-Za-z0-9_$]*)\b").ok());

#[derive(Clone, Copy, PartialEq, Eq)]
enum GaugeLang {
    Python,
    TypeScript,
    Rust,
    Go,
}

impl GaugeLang {
    fn from_path(path: &str) -> Option<Self> {
        let ext = Path::new(path).extension()?.to_str()?.to_ascii_lowercase();
        match ext.as_str() {
            "py" => Some(Self::Python),
            "rs" => Some(Self::Rust),
            "go" => Some(Self::Go),
            "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" => Some(Self::TypeScript),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct GaugeFn {
    pub name: String,
    pub line: usize,
    pub sloc: usize,
    pub raw_cc: usize,
    pub dispatch_adjusted_cc: usize,
    pub cut: usize,
    pub in_degree: usize,
    pub transparent: bool,
    pub effective_cc: usize,
    pub folded_callees: Vec<String>,
    pub dummy_table_params: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BumpyRoadReport {
    pub name: String,
    pub line: usize,
    pub bumps: usize,
    pub max_depth: usize,
    pub bumpy_road_count: usize,
}

impl BumpyRoadReport {
    /// Returns true when the function crosses the Bumpy Road threshold:
    /// `(bumps >= 2 && max_depth >= 3) || (bumps >= 3 && max_depth >= 2)`.
    pub fn is_bumpy(&self) -> bool {
        (self.bumps >= 2 && self.max_depth >= 3) || (self.bumps >= 3 && self.max_depth >= 2)
    }
}

struct ParsedFn {
    name: String,
    owner_class: Option<String>,
    receiver_name: Option<String>,
    is_public: bool,
    file_id: usize,
    line: usize,
    sloc: usize,
    raw_cc: usize,
    dispatch_adjusted_cc: usize,
    cut: usize,
    context_bag_penalty: usize,
    raw_calls: Vec<(Option<String>, String)>,
    callees: BTreeSet<String>,
    unused_params: Vec<String>,
    table_bound: bool,
    has_external_table_ref: bool,
    body_text: String,
    bumps: usize,
    max_depth: usize,
}

struct BraceBounds {
    open_paren: usize,
    close_paren: usize,
    open_brace: usize,
    close_brace: usize,
}

struct BraceFnSpan {
    name: String,
    owner_class: Option<String>,
    receiver_name: Option<String>,
    is_public: bool,
    header_start: usize,
    bounds: BraceBounds,
}

enum ScopeKind {
    Class(String),
    Function,
}

fn indent_width(line: &str) -> usize {
    line.bytes()
        .take_while(|b| *b == b' ' || *b == b'\t')
        .count()
}

fn skip_quoted_literal(bytes: &[u8], start: usize, quote: u8) -> usize {
    let mut idx = start;
    while idx < bytes.len() {
        if bytes[idx] == b'\\' {
            idx += 2;
            continue;
        }
        if bytes[idx] == quote {
            return idx + 1;
        }
        idx += 1;
    }
    bytes.len()
}

fn is_triple_quote(bytes: &[u8], idx: usize, quote: u8) -> bool {
    idx + 2 < bytes.len()
        && bytes[idx] == quote
        && bytes[idx + 1] == quote
        && bytes[idx + 2] == quote
}

fn strip_line_strings(raw: &str, triple_quote: &mut Option<u8>) -> String {
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    let mut idx = 0usize;

    while idx < bytes.len() {
        if let Some(quote) = *triple_quote {
            let matched = is_triple_quote(bytes, idx, quote);
            if matched {
                *triple_quote = None;
            }
            idx += if matched { 3 } else { 1 };
            continue;
        }

        let byte = bytes[idx];
        if byte == b'#' {
            break;
        }
        if (byte == b'\'' || byte == b'"') && is_triple_quote(bytes, idx, byte) {
            *triple_quote = Some(byte);
            idx += 3;
            continue;
        }
        if byte == b'\'' || byte == b'"' {
            idx = skip_quoted_literal(bytes, idx + 1, byte);
            out.push(' ');
            continue;
        }

        out.push(byte as char);
        idx += 1;
    }
    out
}

/// Replaces Python string literals (including multi-line docstrings) and `#` comments with spaces.
fn strip_strings_and_comments(lines: &[&str]) -> Vec<String> {
    let mut cleaned = Vec::with_capacity(lines.len());
    let mut triple_quote: Option<u8> = None;

    for raw in lines {
        cleaned.push(strip_line_strings(raw, &mut triple_quote));
    }
    cleaned
}

fn classify_param_segment(seg: &str) -> (usize, usize, Option<String>) {
    let trimmed = seg.trim();
    if trimmed.is_empty() || trimmed == "/" || trimmed == "*" {
        return (0, 0, None);
    }
    let head = trimmed.split('=').next().unwrap_or(trimmed);
    let base = head.split(':').next().unwrap_or(head);
    let ident = base.trim().trim_start_matches('*').trim();

    if ident.is_empty() || ident == "self" || ident == "cls" {
        return (0, 0, None);
    }
    let is_flag = trimmed.contains(": bool")
        || trimmed.contains("= True")
        || trimmed.contains("= False")
        || trimmed.contains("=True")
        || trimmed.contains("=False");
    (1, usize::from(is_flag), Some(ident.to_string()))
}

fn count_tuple_return_arity(ret_part: &str) -> usize {
    let Some(pos) = ret_part.find("tuple[").or_else(|| ret_part.find("Tuple[")) else {
        return 0;
    };
    let mut depth = 0usize;
    let mut commas = 0usize;
    for ch in ret_part[pos + 6..].bytes() {
        match ch {
            b'[' => depth += 1,
            b']' if depth == 0 => break,
            b']' => depth -= 1,
            b',' if depth == 0 => commas += 1,
            _ => {}
        }
    }
    if commas > 0 { commas + 1 } else { 0 }
}

fn split_top_level_params(raw_params: &str, track_angles: bool) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (pos, ch) in raw_params.char_indices() {
        match ch {
            '[' | '(' | '{' => depth += 1,
            ']' | ')' | '}' => depth = depth.saturating_sub(1),
            '<' if track_angles => depth += 1,
            '>' if track_angles => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(&raw_params[start..pos]);
                start = pos + 1;
            }
            _ => {}
        }
    }
    parts.push(&raw_params[start..]);
    parts
}

fn count_cut_and_params(header: &str) -> (usize, BTreeSet<String>) {
    let (Some(open), Some(close)) = (header.find('('), header.rfind(')')) else {
        return (0, BTreeSet::new());
    };
    if close <= open {
        return (0, BTreeSet::new());
    }
    let mut cut = count_tuple_return_arity(&header[close + 1..]);
    let mut names = BTreeSet::new();
    for seg in split_top_level_params(&header[open + 1..close], false) {
        let (p, f, name) = classify_param_segment(seg);
        cut += p + 2 * f;
        if let Some(ident) = name {
            names.insert(ident);
        }
    }
    (cut, names)
}

fn is_ident_start(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == b'_'
}

fn skip_spaces(bytes: &[u8], mut idx: usize) -> usize {
    while idx < bytes.len() && matches!(bytes[idx], b' ' | b'\t') {
        idx += 1;
    }
    idx
}

fn read_ident(line: &str, start: usize) -> (&str, usize) {
    let bytes = line.as_bytes();
    let mut end = start;
    while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
        end += 1;
    }
    (&line[start..end], end)
}

fn read_quoted_key(line: &str, quote_pos: usize) -> Option<(&str, usize)> {
    let bytes = line.as_bytes();
    let quote = *bytes.get(quote_pos)?;
    if quote != b'"' && quote != b'\'' {
        return None;
    }
    let mut idx = quote_pos + 1;
    while idx < bytes.len() {
        if bytes[idx] == b'\\' {
            idx += 2;
            continue;
        }
        if bytes[idx] == quote {
            return Some((&line[quote_pos + 1..idx], idx + 1));
        }
        idx += 1;
    }
    None
}

fn read_dot_access(line: &str, dot_pos: usize) -> Option<String> {
    let bytes = line.as_bytes();
    let start = skip_spaces(bytes, dot_pos + 1);
    if !bytes.get(start).is_some_and(|b| is_ident_start(*b)) {
        return None;
    }
    let (attr, after_attr) = read_ident(line, start);
    let next = skip_spaces(bytes, after_attr);
    if bytes.get(next) == Some(&b'(') {
        if attr != "get" {
            return None;
        }
        let arg_pos = skip_spaces(bytes, next + 1);
        let (key, _) = read_quoted_key(line, arg_pos)?;
        return Some(format!("key:{key}"));
    }
    Some(format!("attr:{attr}"))
}

fn read_subscript_access(line: &str, open_pos: usize) -> Option<String> {
    let bytes = line.as_bytes();
    let inner = skip_spaces(bytes, open_pos + 1);
    let first = *bytes.get(inner)?;
    if first == b'"' || first == b'\'' {
        let (key, after_q) = read_quoted_key(line, inner)?;
        return (bytes.get(skip_spaces(bytes, after_q)) == Some(&b']'))
            .then(|| format!("key:{key}"));
    }
    if first.is_ascii_digit() {
        let mut end = inner;
        while end < bytes.len() && bytes[end].is_ascii_digit() {
            end += 1;
        }
        return (bytes.get(skip_spaces(bytes, end)) == Some(&b']'))
            .then(|| format!("idx:{}", &line[inner..end]));
    }
    if is_ident_start(first) {
        let (var, end) = read_ident(line, inner);
        return (bytes.get(skip_spaces(bytes, end)) == Some(&b']')).then(|| format!("var:{var}"));
    }
    None
}

fn read_param_access(line: &str, after_param: usize) -> Option<String> {
    let bytes = line.as_bytes();
    let pos = skip_spaces(bytes, after_param);
    match bytes.get(pos) {
        Some(&b'.') => read_dot_access(line, pos),
        Some(&b'[') => read_subscript_access(line, pos),
        _ => None,
    }
}

fn preceded_by_dot(bytes: &[u8], start: usize) -> bool {
    let mut pos = start;
    while pos > 0 && matches!(bytes[pos - 1], b' ' | b'\t') {
        pos -= 1;
    }
    pos > 0 && bytes[pos - 1] == b'.'
}

fn skip_quote_or_triple(bytes: &[u8], idx: usize, triple_quote: &mut Option<u8>) -> Option<usize> {
    if let Some(quote) = *triple_quote {
        if is_triple_quote(bytes, idx, quote) {
            *triple_quote = None;
            return Some(idx + 3);
        }
        return Some(idx + 1);
    }
    let byte = bytes[idx];
    if !matches!(byte, b'\'' | b'"') {
        return None;
    }
    if is_triple_quote(bytes, idx, byte) {
        *triple_quote = Some(byte);
        return Some(idx + 3);
    }
    Some(skip_quoted_literal(bytes, idx + 1, byte))
}

fn scan_line_param_reads(
    line: &str,
    triple_quote: &mut Option<u8>,
    params: &BTreeSet<String>,
    reads: &mut BTreeMap<String, BTreeSet<String>>,
) {
    let bytes = line.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() {
        if let Some(next) = skip_quote_or_triple(bytes, idx, triple_quote) {
            idx = next;
            continue;
        }
        if bytes[idx] == b'#' {
            break;
        }
        if !is_ident_start(bytes[idx]) {
            idx += 1;
            continue;
        }
        let (ident, end) = read_ident(line, idx);
        if !preceded_by_dot(bytes, idx)
            && params.contains(ident)
            && let Some(field) = read_param_access(line, end)
        {
            reads.entry(ident.to_string()).or_default().insert(field);
        }
        idx = end;
    }
}

fn context_bag_cut_penalty(raw_body: &[&str], params: &BTreeSet<String>) -> usize {
    if params.is_empty() {
        return 0;
    }
    let mut triple_quote: Option<u8> = None;
    let mut reads: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for line in raw_body {
        scan_line_param_reads(line, &mut triple_quote, params, &mut reads);
    }
    reads
        .values()
        .filter(|fields| fields.len() >= CONTEXT_BAG_READ_THRESHOLD)
        .map(|fields| fields.len() - 1)
        .sum()
}

fn measure_body_cc(cleaned_lines: &[String]) -> (usize, usize) {
    let mut raw_cc = 1usize;
    let mut subject_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut case_arms = 0usize;

    for code in cleaned_lines {
        let trimmed = code.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(re) = BRANCH_TOKEN_RE.as_ref() {
            raw_cc += re.find_iter(trimmed).count();
        }
        if trimmed.starts_with("case ") && trimmed.ends_with(':') {
            let pattern = trimmed
                .trim_start_matches("case ")
                .trim_end_matches(':')
                .trim();
            if pattern != "_" {
                raw_cc += 1;
                case_arms += 1;
            }
        }
        let subj = FLAT_EQ_BRANCH_RE
            .as_ref()
            .and_then(|re| re.captures(trimmed))
            .and_then(|cap| cap.get(1).or_else(|| cap.get(2)));
        if let Some(m) = subj {
            *subject_counts.entry(m.as_str().to_string()).or_insert(0) += 1;
        }
    }

    let flat_if_discount: usize = subject_counts
        .values()
        .filter(|&&arms| arms >= 2)
        .map(|&arms| arms - 1)
        .sum();
    let case_discount = case_arms.saturating_sub(1);
    let discount = flat_if_discount + case_discount;
    let adjusted = raw_cc.saturating_sub(discount).max(1);
    (raw_cc, adjusted)
}

fn body_contains_ident(body: &str, ident: &str) -> bool {
    if ident.is_empty() || ident == "_" {
        return false;
    }
    let bytes = body.as_bytes();
    let needle = ident.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = body.get(pos..).and_then(|s| s.find(ident)) {
        let idx = pos + rel;
        if is_word_boundary(bytes, idx, needle) && !preceded_by_dot(bytes, idx) {
            return true;
        }
        pos = idx + 1;
    }
    false
}

fn find_unused_params(body: &str, params: &BTreeSet<String>) -> Vec<String> {
    params
        .iter()
        .filter(|param| !body_contains_ident(body, param))
        .cloned()
        .collect()
}

enum PyLineRole {
    NestedScope,
    Continuation,
    MatchCase,
    CfStarter,
    Other,
}

fn classify_py_line(trimmed: &str) -> PyLineRole {
    const NESTED: &[&str] = &["def ", "async def ", "class "];
    const CONT: &[&str] = &[
        "elif ", "else:", "else ", "except:", "except ", "finally:", "finally ",
    ];
    const STARTER: &[&str] = &[
        "if ",
        "for ",
        "async for ",
        "while ",
        "try:",
        "try ",
        "with ",
        "async with ",
        "match ",
    ];
    if NESTED.iter().any(|p| trimmed.starts_with(p)) {
        PyLineRole::NestedScope
    } else if CONT.iter().any(|p| trimmed.starts_with(p)) {
        PyLineRole::Continuation
    } else if trimmed.starts_with("case ") && trimmed.ends_with(':') {
        PyLineRole::MatchCase
    } else if STARTER.iter().any(|p| trimmed.starts_with(p)) {
        PyLineRole::CfStarter
    } else {
        PyLineRole::Other
    }
}

fn measure_py_bumpy_road(body: &[&str], cleaned: &[String]) -> (usize, usize) {
    let mut cf_stack: Vec<usize> = Vec::new();
    let mut skip_indent: Option<usize> = None;
    let mut bumps = 0usize;
    let mut max_depth = 0usize;

    for (raw_line, cleaned_line) in body.iter().zip(cleaned.iter()) {
        let trimmed = cleaned_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = indent_width(raw_line);
        if skip_indent.is_some_and(|lim| indent > lim) {
            continue;
        }
        skip_indent = None;
        match classify_py_line(trimmed) {
            PyLineRole::NestedScope => skip_indent = Some(indent),
            PyLineRole::Continuation => cf_stack.retain(|&top| top <= indent),
            PyLineRole::MatchCase => {}
            PyLineRole::CfStarter => {
                cf_stack.retain(|&top| top < indent);
                cf_stack.push(indent);
                max_depth = max_depth.max(cf_stack.len());
                bumps += usize::from(cf_stack.len() == 2);
            }
            PyLineRole::Other => cf_stack.retain(|&top| top < indent),
        }
    }
    (bumps, max_depth)
}

fn collect_raw_calls(cleaned_lines: &[String]) -> Vec<(Option<String>, String)> {
    let mut calls = Vec::new();
    let Some(call_re) = QUALIFIED_CALL_RE.as_ref() else {
        return calls;
    };
    for code in cleaned_lines {
        for cap in call_re.captures_iter(code) {
            let receiver = cap.get(1).map(|m| m.as_str().to_string());
            let callee = cap[2].to_string();
            calls.push((receiver, callee));
        }
    }
    calls
}

fn header_completes_on_line(code_line: &str, open_parens: i32) -> bool {
    if open_parens > 0 {
        return false;
    }
    let trimmed = code_line.trim();
    if trimmed.ends_with(':') {
        return true;
    }
    if let Some(close_pos) = trimmed.rfind(')') {
        return trimmed[close_pos + 1..].contains(':');
    }
    false
}

fn paren_delta(code_only: &str) -> i32 {
    code_only.bytes().fold(0i32, |acc, ch| match ch {
        b'(' => acc + 1,
        b')' => acc - 1,
        _ => acc,
    })
}

fn pop_closed_scopes(scope_stack: &mut Vec<(usize, ScopeKind)>, indent: usize) {
    while scope_stack
        .last()
        .is_some_and(|(scope_indent, _)| indent <= *scope_indent)
    {
        scope_stack.pop();
    }
}

fn current_owner_class(scope_stack: &[(usize, ScopeKind)]) -> Option<String> {
    scope_stack.iter().rev().find_map(|(_, kind)| match kind {
        ScopeKind::Class(name) => Some(name.clone()),
        ScopeKind::Function => None,
    })
}

fn direct_enclosing_class(scope_stack: &[(usize, ScopeKind)]) -> Option<&str> {
    match scope_stack.last() {
        Some((_, ScopeKind::Class(name))) => Some(name.as_str()),
        _ => None,
    }
}

fn collect_def_header(lines: &[&str], idx: usize) -> (String, usize) {
    let mut header = String::new();
    let mut body_start = idx + 1;
    let mut paren_depth = 0i32;
    let header_end = (idx + 8).min(lines.len());
    for (pos, line) in lines.iter().enumerate().take(header_end).skip(idx) {
        let code_only = line.split('#').next().unwrap_or(line).trim();
        paren_depth += paren_delta(code_only);
        header.push_str(code_only);
        header.push(' ');
        body_start = pos + 1;
        if header_completes_on_line(code_only, paren_depth) {
            break;
        }
    }
    (header, body_start)
}

fn find_block_end(lines: &[&str], body_start: usize, def_indent: usize) -> usize {
    let mut end_idx = body_start;
    while end_idx < lines.len() {
        let line = lines[end_idx];
        let lt = line.trim();
        if !lt.is_empty() && !lt.starts_with('#') && indent_width(line) <= def_indent {
            break;
        }
        end_idx += 1;
    }
    end_idx
}

fn count_body_sloc(body: &[&str]) -> usize {
    body.iter()
        .filter(|line| {
            let trimmed = line.trim();
            !trimmed.is_empty() && !trimmed.starts_with('#')
        })
        .count()
}

fn build_parsed_fn(
    lines: &[&str],
    idx: usize,
    name: String,
    owner_class: Option<String>,
    def_indent: usize,
) -> ParsedFn {
    let (header, body_start) = collect_def_header(lines, idx);
    let body = &lines[body_start..find_block_end(lines, body_start, def_indent)];
    let cleaned = strip_strings_and_comments(body);
    let (raw_cc, dispatch_adjusted_cc) = measure_body_cc(&cleaned);
    let (base_cut, param_names) = count_cut_and_params(&header);
    let body_text = cleaned.join("\n");
    let (bumps, max_depth) = measure_py_bumpy_road(body, &cleaned);
    let context_bag_penalty = context_bag_cut_penalty(body, &param_names);

    ParsedFn {
        is_public: !short_fn_name(&name).starts_with('_'),
        file_id: 0,
        name,
        owner_class,
        receiver_name: None,
        line: idx + 1,
        sloc: count_body_sloc(body),
        raw_cc,
        dispatch_adjusted_cc,
        cut: base_cut + context_bag_penalty,
        context_bag_penalty,
        raw_calls: collect_raw_calls(&cleaned),
        callees: BTreeSet::new(),
        unused_params: find_unused_params(&body_text, &param_names),
        table_bound: false,
        has_external_table_ref: false,
        body_text,
        bumps,
        max_depth,
    }
}

fn parse_py_functions(source: &str) -> Vec<ParsedFn> {
    let Some(def_re) = PY_DEF_RE.as_ref() else {
        return Vec::new();
    };
    let lines: Vec<&str> = source.lines().collect();
    let file_cleaned = strip_strings_and_comments(&lines);
    let mut scope_stack: Vec<(usize, ScopeKind)> = Vec::new();
    let mut out = Vec::new();

    for (idx, cleaned_line) in file_cleaned.iter().enumerate() {
        let trimmed = cleaned_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = indent_width(lines[idx]);
        pop_closed_scopes(&mut scope_stack, indent);

        if let Some(cap) = PY_CLASS_RE.as_ref().and_then(|re| re.captures(trimmed)) {
            let cls_name = match direct_enclosing_class(&scope_stack) {
                Some(outer) => format!("{outer}::{}", &cap[1]),
                None => cap[1].to_string(),
            };
            scope_stack.push((indent, ScopeKind::Class(cls_name)));
            continue;
        }

        let Some(cap) = def_re.captures(trimmed) else {
            continue;
        };
        let owner_class = current_owner_class(&scope_stack);
        let name = match direct_enclosing_class(&scope_stack) {
            Some(cls) => format!("{cls}::{}", &cap[1]),
            None => cap[1].to_string(),
        };
        scope_stack.push((indent, ScopeKind::Function));
        out.push(build_parsed_fn(&lines, idx, name, owner_class, indent));
    }
    out
}

fn short_fn_name(name: &str) -> &str {
    name.rsplit("::").next().unwrap_or(name)
}

fn mask_brace_source(raw: &Text, lang: GaugeLang) -> Text {
    match lang {
        GaugeLang::TypeScript => mask_javascript(raw),
        GaugeLang::Rust => mask_rust(raw),
        GaugeLang::Go => mask_go(raw),
        GaugeLang::Python => Text::new(""),
    }
}

fn find_rust_cfg_test_spans(masked: &Text) -> Vec<(usize, usize)> {
    let Some(re) = RUST_CFG_TEST_RE.as_ref() else {
        return Vec::new();
    };
    re.find_iter(&masked.s)
        .filter_map(|m| {
            let after = masked.index(m.end());
            let open = masked.find("{", after)?;
            if masked.sl(after, open).contains(';') {
                return None;
            }
            Some((masked.index(m.start()), matching_close(&masked.c, open)))
        })
        .collect()
}

fn find_containers(masked: &Text, lang: GaugeLang) -> Vec<(usize, usize, String)> {
    let re = match lang {
        GaugeLang::Rust => RUST_IMPL_RE.as_ref(),
        GaugeLang::TypeScript => TS_CLASS_RE.as_ref(),
        GaugeLang::Go | GaugeLang::Python => None,
    };
    let Some(re) = re else {
        return Vec::new();
    };
    re.captures_iter(&masked.s)
        .filter_map(|cap| {
            let after = masked.index(cap.get(0)?.end());
            let open = masked.find("{", after)?;
            if masked.sl(after, open).contains(';') {
                return None;
            }
            Some((open, matching_close(&masked.c, open), cap[1].to_string()))
        })
        .collect()
}

fn enclosing_container(containers: &[(usize, usize, String)], pos: usize) -> Option<String> {
    containers
        .iter()
        .filter(|(start, end, _)| pos > *start && pos < *end)
        .min_by_key(|(start, end, _)| end.saturating_sub(*start))
        .map(|(_, _, name)| name.clone())
}

fn skip_ws_chars(chars: &[char], mut idx: usize) -> usize {
    while idx < chars.len() && chars[idx].is_whitespace() {
        idx += 1;
    }
    idx
}

fn find_rust_open_paren(chars: &[char], after_name: usize) -> Option<usize> {
    let mut idx = skip_ws_chars(chars, after_name);
    if chars.get(idx) == Some(&'<') {
        let mut depth = 0usize;
        while idx < chars.len() {
            match chars[idx] {
                '<' => depth += 1,
                '>' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        idx += 1;
                        break;
                    }
                }
                _ => {}
            }
            idx += 1;
        }
        idx = skip_ws_chars(chars, idx);
    }
    (chars.get(idx) == Some(&'(')).then_some(idx)
}

fn find_simple_open_brace(
    chars: &[char],
    after_paren: usize,
    stop_at_newline: bool,
) -> Option<usize> {
    let mut depth = 0usize;
    for (idx, &ch) in chars.iter().enumerate().skip(after_paren) {
        match ch {
            '(' | '[' => depth += 1,
            ')' | ']' => depth = depth.saturating_sub(1),
            '{' if depth == 0 => return Some(idx),
            ';' if depth == 0 => return None,
            '\n' if stop_at_newline && depth == 0 => return None,
            _ => {}
        }
    }
    None
}

fn find_arrow_open_brace(chars: &[char], after_paren: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut idx = after_paren;
    while idx < chars.len() {
        match chars[idx] {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = depth.saturating_sub(1),
            ';' if depth == 0 => return None,
            '=' if depth == 0 && chars.get(idx + 1) == Some(&'>') => {
                let next = skip_ws_chars(chars, idx + 2);
                return (chars.get(next) == Some(&'{')).then_some(next);
            }
            _ => {}
        }
        idx += 1;
    }
    None
}

fn find_ts_body_open_brace(chars: &[char], after_paren: usize) -> Option<usize> {
    let mut depth = 0usize;
    let mut idx = after_paren;
    while idx < chars.len() {
        match chars[idx] {
            '(' | '[' | '<' => depth += 1,
            ')' | ']' | '>' => depth = depth.saturating_sub(1),
            ';' if depth == 0 => return None,
            '{' if depth == 0 => {
                let after = skip_ws_chars(chars, matching_close(chars, idx));
                if matches!(chars.get(after), Some('{' | '|' | '&')) {
                    idx = after;
                    continue;
                }
                return Some(idx);
            }
            _ => {}
        }
        idx += 1;
    }
    None
}

fn qualify_fn_name(owner: Option<&str>, bare: &str) -> String {
    match owner {
        Some(cls) => format!("{cls}::{bare}"),
        None => bare.to_string(),
    }
}

fn brace_depth_in_range(chars: &[char], start: usize, end: usize) -> usize {
    let mut depth = 0usize;
    for &ch in &chars[start..end.min(chars.len())] {
        if ch == '{' {
            depth += 1;
        } else if ch == '}' {
            depth = depth.saturating_sub(1);
        }
    }
    depth
}

fn build_bounds(chars: &[char], open_paren: usize, open_brace: usize) -> BraceBounds {
    BraceBounds {
        open_paren,
        close_paren: matching_close(chars, open_paren),
        open_brace,
        close_brace: matching_close(chars, open_brace),
    }
}

fn extract_rust_spans(masked: &Text, containers: &[(usize, usize, String)]) -> Vec<BraceFnSpan> {
    let Some(re) = RUST_FN_RE.as_ref() else {
        return Vec::new();
    };
    let excluded = find_rust_cfg_test_spans(masked);
    re.captures_iter(&masked.s)
        .filter_map(|cap| {
            let header = cap.get(1)?;
            let header_start = masked.index(header.start());
            if excluded
                .iter()
                .any(|&(s, e)| header_start >= s && header_start < e)
            {
                return None;
            }
            let open_paren = find_rust_open_paren(&masked.c, masked.index(cap.get(2)?.end()))?;
            let open_brace =
                find_simple_open_brace(&masked.c, matching_close(&masked.c, open_paren), false)?;
            let owner_class = enclosing_container(containers, header_start);
            Some(BraceFnSpan {
                name: qualify_fn_name(owner_class.as_deref(), &cap[2]),
                owner_class,
                receiver_name: None,
                is_public: header.as_str().starts_with("pub ")
                    || header.as_str().starts_with("pub\t")
                    || header.as_str().starts_with("pub\n"),
                header_start,
                bounds: build_bounds(&masked.c, open_paren, open_brace),
            })
        })
        .collect()
}

fn parse_go_receiver(raw_recv: &str) -> (Option<String>, Option<String>) {
    let tokens: Vec<&str> = raw_recv.split_whitespace().collect();
    let (recv_name, type_tok) = match tokens.as_slice() {
        [only] => (None, *only),
        [first, second, ..] => (Some((*first).to_string()), *second),
        [] => return (None, None),
    };
    let cls = type_tok
        .trim_start_matches('*')
        .split('[')
        .next()
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    (recv_name, cls)
}

fn extract_go_spans(masked: &Text) -> Vec<BraceFnSpan> {
    let Some(re) = GO_FN_RE.as_ref() else {
        return Vec::new();
    };
    re.captures_iter(&masked.s)
        .filter_map(|cap| {
            let whole = cap.get(0)?;
            let open_paren = masked.index(whole.end()).saturating_sub(1);
            let open_brace =
                find_simple_open_brace(&masked.c, matching_close(&masked.c, open_paren), true)?;
            let (receiver_name, owner_class) = cap
                .get(1)
                .map_or((None, None), |m| parse_go_receiver(m.as_str()));
            Some(BraceFnSpan {
                name: qualify_fn_name(owner_class.as_deref(), &cap[2]),
                owner_class,
                receiver_name,
                is_public: cap[2]
                    .bytes()
                    .next()
                    .is_some_and(|b| b.is_ascii_uppercase()),
                header_start: masked.index(whole.start()),
                bounds: build_bounds(&masked.c, open_paren, open_brace),
            })
        })
        .collect()
}

fn is_ts_control_keyword(name: &str) -> bool {
    matches!(
        name,
        "if" | "for"
            | "while"
            | "switch"
            | "catch"
            | "function"
            | "return"
            | "throw"
            | "new"
            | "typeof"
            | "delete"
            | "void"
            | "await"
            | "super"
            | "else"
            | "do"
            | "try"
            | "finally"
    )
}

fn extract_ts_top_spans(
    masked: &Text,
    re: Option<&Regex>,
    is_arrow: bool,
    out: &mut Vec<BraceFnSpan>,
) {
    let Some(re) = re else {
        return;
    };
    for cap in re.captures_iter(&masked.s) {
        let (Some(header), Some(bare_m)) = (cap.get(1), cap.get(2)) else {
            continue;
        };
        let open_paren = masked.index(header.end()).saturating_sub(1);
        let close_paren = matching_close(&masked.c, open_paren);
        let open_brace = if is_arrow {
            find_arrow_open_brace(&masked.c, close_paren)
        } else {
            find_ts_body_open_brace(&masked.c, close_paren)
        };
        let Some(open_brace) = open_brace else {
            continue;
        };
        out.push(BraceFnSpan {
            name: bare_m.as_str().to_string(),
            owner_class: None,
            receiver_name: None,
            is_public: header.as_str().starts_with("export"),
            header_start: masked.index(header.start()),
            bounds: BraceBounds {
                open_paren,
                close_paren,
                open_brace,
                close_brace: matching_close(&masked.c, open_brace),
            },
        });
    }
}

fn match_ts_class_method(
    masked: &Text,
    cls: &(usize, usize, String),
    cap: &regex::Captures<'_>,
) -> Option<BraceFnSpan> {
    let header = cap.get(1)?;
    if is_ts_control_keyword(&cap[2]) {
        return None;
    }
    let base_byte = masked.byte(cls.0 + 1);
    let header_start = masked.index(base_byte + header.start());
    if brace_depth_in_range(&masked.c, cls.0 + 1, header_start) != 0 {
        return None;
    }
    let open_paren = masked.index(base_byte + header.end()).saturating_sub(1);
    let open_brace = find_ts_body_open_brace(&masked.c, matching_close(&masked.c, open_paren))?;
    Some(BraceFnSpan {
        name: qualify_fn_name(Some(&cls.2), &cap[2]),
        owner_class: Some(cls.2.clone()),
        receiver_name: None,
        is_public: !header.as_str().contains("private ") && !header.as_str().contains("protected "),
        header_start,
        bounds: build_bounds(&masked.c, open_paren, open_brace),
    })
}

fn collect_ts_spans(masked: &Text, containers: &[(usize, usize, String)]) -> Vec<BraceFnSpan> {
    let mut ts = Vec::new();
    extract_ts_top_spans(masked, TS_FN_DECL_RE.as_ref(), false, &mut ts);
    extract_ts_top_spans(masked, TS_ARROW_RE.as_ref(), true, &mut ts);
    let Some(re) = TS_METHOD_RE.as_ref() else {
        return ts;
    };
    for cls in containers {
        if cls.1.saturating_sub(1) <= cls.0 + 1 {
            continue;
        }
        for cap in re.captures_iter(masked.sl(cls.0 + 1, cls.1.saturating_sub(1))) {
            if let Some(span) = match_ts_class_method(masked, cls, &cap) {
                ts.push(span);
            }
        }
    }
    ts
}

fn collect_brace_spans(masked: &Text, lang: GaugeLang) -> Vec<BraceFnSpan> {
    let containers = find_containers(masked, lang);
    let mut spans = match lang {
        GaugeLang::Rust => extract_rust_spans(masked, &containers),
        GaugeLang::Go => extract_go_spans(masked),
        GaugeLang::TypeScript => collect_ts_spans(masked, &containers),
        GaugeLang::Python => Vec::new(),
    };
    spans.sort_by_key(|s| s.header_start);
    let mut kept: Vec<BraceFnSpan> = Vec::with_capacity(spans.len());
    for span in spans {
        let nested = kept.iter().any(|outer| {
            span.header_start > outer.bounds.open_brace
                && span.header_start < outer.bounds.close_brace
        });
        if !nested {
            kept.push(span);
        }
    }
    kept
}

fn parse_ts_destructured_param(head: &str, names: &mut BTreeSet<String>) -> usize {
    let inner = head.trim_start_matches('{').trim_end_matches('}');
    let mut count = 0usize;
    for field in split_top_level_params(inner, true) {
        let seg = field.trim().trim_start_matches("...");
        if seg.is_empty() {
            continue;
        }
        let binding = seg
            .split('=')
            .next()
            .unwrap_or(seg)
            .rsplit(':')
            .next()
            .unwrap_or(seg)
            .trim();
        count += 1;
        if !binding.is_empty() {
            names.insert(binding.to_string());
        }
    }
    count
}

fn parse_ts_params(params_raw: &str) -> (usize, BTreeSet<String>) {
    let mut cut = 0usize;
    let mut names = BTreeSet::new();
    for seg in split_top_level_params(params_raw, true) {
        let trimmed = seg.trim();
        if trimmed.is_empty() {
            continue;
        }
        let head = trimmed.split('=').next().unwrap_or(trimmed).trim();
        let pattern = head.split(':').next().unwrap_or(head).trim();
        if pattern.starts_with('{') && pattern.ends_with('}') {
            cut += parse_ts_destructured_param(pattern, &mut names);
            continue;
        }
        let ident = pattern
            .trim_start_matches("...")
            .split_whitespace()
            .last()
            .unwrap_or("")
            .trim_end_matches('?');
        if ident.is_empty() || ident == "this" {
            continue;
        }
        let is_flag = trimmed.contains(": boolean")
            || trimmed.contains(":boolean")
            || trimmed.contains("= true")
            || trimmed.contains("= false")
            || trimmed.contains("=true")
            || trimmed.contains("=false");
        cut += 1 + 2 * usize::from(is_flag);
        names.insert(ident.to_string());
    }
    (cut, names)
}

fn parse_rust_params(params_raw: &str) -> (usize, BTreeSet<String>) {
    let mut cut = 0usize;
    let mut names = BTreeSet::new();
    for seg in split_top_level_params(params_raw, true) {
        let trimmed = seg.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (pat, ty) = trimmed.split_once(':').unwrap_or((trimmed, ""));
        let ident = pat
            .trim()
            .trim_start_matches('&')
            .trim()
            .trim_start_matches("mut ")
            .trim()
            .trim_start_matches("ref ")
            .trim();
        if ident.is_empty() || ident == "self" {
            continue;
        }
        cut += 1 + 2 * usize::from(ty.trim() == "bool");
        if ident
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            names.insert(ident.to_string());
        }
    }
    (cut, names)
}

fn parse_go_params(params_raw: &str) -> (usize, BTreeSet<String>) {
    let mut cut = 0usize;
    let mut names = BTreeSet::new();
    let mut inherited_bool = false;
    for seg in split_top_level_params(params_raw, true).into_iter().rev() {
        let trimmed = seg.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut iter = trimmed.split_whitespace();
        let first = iter.next().unwrap_or("");
        let rest: String = iter.collect::<Vec<_>>().join(" ");
        if !rest.is_empty() {
            inherited_bool = rest == "bool";
        } else if first == "bool" {
            inherited_bool = true;
        }
        cut += 1 + 2 * usize::from(inherited_bool);
        if !first.is_empty()
            && first
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            names.insert(first.to_string());
        }
    }
    (cut, names)
}

fn unwrap_generic_first<'a>(ty: &'a str, wrapper: &str) -> &'a str {
    let Some(rest) = ty.strip_prefix(wrapper) else {
        return ty;
    };
    let Some(inner) = rest.strip_prefix('<').and_then(|s| s.strip_suffix('>')) else {
        return ty;
    };
    split_top_level_params(inner, true)
        .first()
        .map_or(ty, |first| first.trim())
}

fn count_delimited_tuple(ty: &str, open: char, close: char) -> usize {
    let Some(inner) = ty.strip_prefix(open).and_then(|s| s.strip_suffix(close)) else {
        return 0;
    };
    let count = split_top_level_params(inner, true)
        .into_iter()
        .filter(|s| !s.trim().is_empty())
        .count();
    if count >= 2 { count } else { 0 }
}

fn count_brace_return_arity(ret_masked: &str, lang: GaugeLang) -> usize {
    match lang {
        GaugeLang::Rust => ret_masked.split_once("->").map_or(0, |(_, after)| {
            let ty = after.split(" where").next().unwrap_or(after).trim();
            let inner = unwrap_generic_first(unwrap_generic_first(ty, "Result"), "Option");
            count_delimited_tuple(inner, '(', ')')
        }),
        GaugeLang::TypeScript => {
            let head = ret_masked.split("=>").next().unwrap_or(ret_masked).trim();
            head.strip_prefix(':').map_or(0, |after| {
                count_delimited_tuple(unwrap_generic_first(after.trim(), "Promise"), '[', ']')
            })
        }
        GaugeLang::Go => {
            let trimmed = ret_masked.trim();
            if !trimmed.starts_with('(') {
                return 0;
            }
            let chars: Vec<char> = trimmed.chars().collect();
            let close = matching_close(&chars, 0);
            let tuple_slice: String = chars[..close].iter().collect();
            count_delimited_tuple(&tuple_slice, '(', ')')
        }
        GaugeLang::Python => 0,
    }
}

fn is_brace_ident_start(ch: char) -> bool {
    ch.is_ascii_alphabetic() || ch == '_' || ch == '$'
}

fn read_char_ident(chars: &[char], start: usize, limit: usize) -> (String, usize) {
    let mut end = start;
    while end < limit
        && (chars[end].is_ascii_alphanumeric() || chars[end] == '_' || chars[end] == '$')
    {
        end += 1;
    }
    (chars[start..end].iter().collect(), end)
}

fn preceded_by_member_op(chars: &[char], start: usize) -> bool {
    let mut pos = start;
    while pos > 0 && matches!(chars[pos - 1], ' ' | '\t') {
        pos -= 1;
    }
    pos > 0
        && (chars[pos - 1] == '.' || (pos >= 2 && chars[pos - 2] == ':' && chars[pos - 1] == ':'))
}

fn read_raw_quoted_chars(
    chars: &[char],
    quote_pos: usize,
    limit: usize,
) -> Option<(String, usize)> {
    let quote = *chars.get(quote_pos)?;
    if !matches!(quote, '"' | '\'' | '`') {
        return None;
    }
    let mut idx = quote_pos + 1;
    while idx < limit {
        if chars[idx] == '\\' && quote != '`' {
            idx += 2;
            continue;
        }
        if chars[idx] == quote {
            let key: String = chars[quote_pos + 1..idx].iter().collect();
            return Some((key, idx + 1));
        }
        idx += 1;
    }
    None
}

fn skip_inline_spaces(chars: &[char], mut idx: usize, limit: usize) -> usize {
    while idx < limit && matches!(chars[idx], ' ' | '\t') {
        idx += 1;
    }
    idx
}

fn read_brace_dot_access(
    raw: &Text,
    masked: &Text,
    dot_after: usize,
    limit: usize,
) -> Option<String> {
    let start = skip_inline_spaces(&masked.c, dot_after, limit);
    if start >= limit || !is_brace_ident_start(masked.c[start]) {
        return None;
    }
    let (attr, after_attr) = read_char_ident(&masked.c, start, limit);
    let next = skip_inline_spaces(&masked.c, after_attr, limit);
    if masked.c.get(next) == Some(&'(') {
        if attr != "get" {
            return None;
        }
        let arg_pos = skip_inline_spaces(&raw.c, next + 1, limit);
        let (key, _) = read_raw_quoted_chars(&raw.c, arg_pos, limit)?;
        return Some(format!("key:{key}"));
    }
    Some(format!("attr:{attr}"))
}

fn read_brace_subscript_access(raw: &Text, open_pos: usize, limit: usize) -> Option<String> {
    let inner = skip_inline_spaces(&raw.c, open_pos + 1, limit);
    let first = *raw.c.get(inner)?;
    if matches!(first, '"' | '\'' | '`') {
        let (key, after_q) = read_raw_quoted_chars(&raw.c, inner, limit)?;
        let close = skip_inline_spaces(&raw.c, after_q, limit);
        return (raw.c.get(close) == Some(&']')).then(|| format!("key:{key}"));
    }
    if first.is_ascii_digit() {
        let mut end = inner;
        while end < limit && raw.c[end].is_ascii_digit() {
            end += 1;
        }
        let close = skip_inline_spaces(&raw.c, end, limit);
        let digits: String = raw.c[inner..end].iter().collect();
        return (raw.c.get(close) == Some(&']')).then(|| format!("idx:{digits}"));
    }
    if is_brace_ident_start(first) {
        let (var, end) = read_char_ident(&raw.c, inner, limit);
        let close = skip_inline_spaces(&raw.c, end, limit);
        return (raw.c.get(close) == Some(&']')).then(|| format!("var:{var}"));
    }
    None
}

fn read_brace_param_access(
    raw: &Text,
    masked: &Text,
    after_param: usize,
    limit: usize,
) -> Option<String> {
    let pos = skip_inline_spaces(&masked.c, after_param, limit);
    if pos >= limit {
        return None;
    }
    match masked.c[pos] {
        '.' => read_brace_dot_access(raw, masked, pos + 1, limit),
        '?' if masked.c.get(pos + 1) == Some(&'.') => {
            read_brace_dot_access(raw, masked, pos + 2, limit)
        }
        '[' => read_brace_subscript_access(raw, pos, limit),
        _ => None,
    }
}

fn context_bag_cut_penalty_brace(
    raw: &Text,
    masked: &Text,
    body_start: usize,
    body_end: usize,
    params: &BTreeSet<String>,
) -> usize {
    if params.is_empty() {
        return 0;
    }
    let limit = body_end.min(masked.c.len());
    let mut reads: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut idx = body_start;
    while idx < limit {
        if !is_brace_ident_start(masked.c[idx]) {
            idx += 1;
            continue;
        }
        let (ident, end) = read_char_ident(&masked.c, idx, limit);
        if !preceded_by_member_op(&masked.c, idx)
            && params.contains(&ident)
            && let Some(field) = read_brace_param_access(raw, masked, end, limit)
        {
            reads.entry(ident).or_default().insert(field);
        }
        idx = end;
    }
    reads
        .values()
        .filter(|fields| fields.len() >= CONTEXT_BAG_READ_THRESHOLD)
        .map(|fields| fields.len() - 1)
        .sum()
}

fn count_ts_ternaries(body_masked: &str) -> usize {
    let bytes = body_masked.as_bytes();
    bytes
        .iter()
        .enumerate()
        .filter(|&(idx, &byte)| {
            byte == b'?'
                && idx.checked_sub(1).and_then(|p| bytes.get(p)) != Some(&b'?')
                && !matches!(bytes.get(idx + 1), Some(b'.' | b'?' | b':'))
        })
        .count()
}

fn is_word_boundary(bytes: &[u8], idx: usize, kw: &[u8]) -> bool {
    let end = idx + kw.len();
    if end > bytes.len() || &bytes[idx..end] != kw {
        return false;
    }
    let before = idx == 0 || !(bytes[idx - 1].is_ascii_alphanumeric() || bytes[idx - 1] == b'_');
    let after = end == bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');
    before && after
}

fn find_brace_after_kw(bytes: &[u8], start: usize) -> Option<usize> {
    let mut paren = 0usize;
    for (offset, &byte) in bytes[start..].iter().enumerate() {
        match byte {
            b'(' | b'[' => paren += 1,
            b')' | b']' => paren = paren.saturating_sub(1),
            b'{' if paren == 0 => return Some(start + offset),
            b';' | b'}' if paren == 0 => return None,
            _ => {}
        }
    }
    None
}

fn count_arms_inside_brace(bytes: &[u8], open: usize, is_rust: bool) -> usize {
    let mut depth = 1usize;
    let mut arms = 0usize;
    let mut idx = open + 1;
    while idx < bytes.len() && depth > 0 {
        match bytes[idx] {
            b'{' => depth += 1,
            b'}' => depth = depth.saturating_sub(1),
            b'=' if depth == 1 && is_rust && bytes.get(idx + 1) == Some(&b'>') => {
                arms += 1;
                idx += 2;
                continue;
            }
            b'c' if depth == 1 && !is_rust && is_word_boundary(bytes, idx, b"case") => {
                arms += 1;
            }
            _ => {}
        }
        idx += 1;
    }
    arms
}

fn switch_discount_at_pos(bytes: &[u8], idx: usize, is_rust: bool) -> usize {
    let kw: &[u8] = if is_rust { b"match" } else { b"switch" };
    if !is_word_boundary(bytes, idx, kw) {
        return 0;
    }
    let Some(open) = find_brace_after_kw(bytes, idx + kw.len()) else {
        return 0;
    };
    let arms = count_arms_inside_brace(bytes, open, is_rust);
    arms.saturating_sub(1)
}

fn count_shallow_switch_arms(body_masked: &str, is_rust: bool) -> usize {
    let bytes = body_masked.as_bytes();
    let mut depth = 0usize;
    let mut discount = 0usize;
    for (idx, &byte) in bytes.iter().enumerate() {
        if byte == b'{' {
            depth += 1;
        } else if byte == b'}' {
            depth = depth.saturating_sub(1);
        } else if depth <= 1 {
            discount += switch_discount_at_pos(bytes, idx, is_rust);
        }
    }
    discount
}

fn count_shallow_flat_if_discount(body_masked: &str) -> usize {
    let Some(re) = FLAT_BRACE_IF_RE.as_ref() else {
        return 0;
    };
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut depth = 0usize;
    for line in body_masked.lines() {
        let trimmed = line.trim();
        let line_depth = depth.saturating_sub(usize::from(trimmed.starts_with('}')));
        if line_depth == 0
            && !trimmed.contains("&&")
            && !trimmed.contains("||")
            && let Some(cap) = re.captures(trimmed)
        {
            *counts.entry(cap[1].to_string()).or_insert(0) += 1;
        }
        let opens = trimmed.bytes().filter(|&b| b == b'{').count();
        let closes = trimmed.bytes().filter(|&b| b == b'}').count();
        depth = depth.saturating_add(opens).saturating_sub(closes);
    }
    counts
        .into_values()
        .filter(|&arms| arms >= 2)
        .map(|arms| arms - 1)
        .sum()
}

fn find_matching_byte_brace(bytes: &[u8], open: usize) -> Option<usize> {
    let mut depth = 1usize;
    for (offset, &byte) in bytes.get(open + 1..)?.iter().enumerate() {
        if byte == b'{' {
            depth += 1;
        } else if byte == b'}' {
            depth -= 1;
            if depth == 0 {
                return Some(open + 1 + offset);
            }
        }
    }
    None
}

fn is_single_return_block(inner: &str) -> bool {
    let mut lines = inner.lines().map(str::trim).filter(|l| !l.is_empty());
    let Some(only) = lines.next() else {
        return false;
    };
    if lines.next().is_some() || only.contains(';') || only.contains('{') {
        return false;
    }
    only == "return" || only.starts_with("return ") || only.starts_with("return\t")
}

fn find_go_if_brace(bytes: &[u8], start: usize) -> Option<usize> {
    let mut paren = 0usize;
    let mut semis = 0usize;
    for (offset, &byte) in bytes[start..].iter().enumerate() {
        match byte {
            b'(' | b'[' => paren += 1,
            b')' | b']' => paren = paren.saturating_sub(1),
            b'{' if paren == 0 => return Some(start + offset),
            b';' if paren == 0 => {
                semis += 1;
                if semis > 1 {
                    return None;
                }
            }
            b'}' if paren == 0 => return None,
            _ => {}
        }
    }
    None
}

fn go_err_guard_open_brace(body_masked: &str, if_pos: usize) -> Option<usize> {
    let bytes = body_masked.as_bytes();
    if !is_word_boundary(bytes, if_pos, b"if") {
        return None;
    }
    let open = find_go_if_brace(bytes, if_pos + 2)?;
    let cond = body_masked.get(if_pos + 2..open)?;
    if cond.contains("&&") || cond.contains("||") {
        return None;
    }
    if !GO_ERR_NOT_NIL_RE
        .as_ref()
        .is_some_and(|re| re.is_match(cond))
    {
        return None;
    }
    let close = find_matching_byte_brace(bytes, open)?;
    let after = body_masked.get(close + 1..)?.trim_start();
    if after.starts_with("else")
        && after
            .as_bytes()
            .get(4)
            .is_none_or(|b| !(b.is_ascii_alphanumeric() || *b == b'_'))
    {
        return None;
    }
    is_single_return_block(body_masked.get(open + 1..close)?).then_some(open)
}

fn collect_go_err_guard_braces(body_masked: &str) -> BTreeSet<usize> {
    let mut braces = BTreeSet::new();
    let mut pos = 0usize;
    while let Some(rel) = body_masked.get(pos..).and_then(|s| s.find("if")) {
        let idx = pos + rel;
        if let Some(open) = go_err_guard_open_brace(body_masked, idx) {
            braces.insert(open);
        }
        pos = idx + 2;
    }
    braces
}

fn measure_brace_body_cc(body_masked: &str, lang: GaugeLang) -> (usize, usize) {
    let re = match lang {
        GaugeLang::Go => GO_DECISION_RE.as_ref(),
        GaugeLang::Rust => RUST_DECISION_RE.as_ref(),
        GaugeLang::TypeScript => TS_DECISION_RE.as_ref(),
        GaugeLang::Python => None,
    };
    let mut raw_cc = 1 + re.map_or(0, |pat| pat.find_iter(body_masked).count());
    if lang == GaugeLang::TypeScript {
        raw_cc += count_ts_ternaries(body_masked);
    }
    let err_discount = if lang == GaugeLang::Go {
        collect_go_err_guard_braces(body_masked).len()
    } else {
        0
    };
    let discount = count_shallow_switch_arms(body_masked, lang == GaugeLang::Rust)
        + count_shallow_flat_if_discount(body_masked)
        + err_discount;
    (raw_cc, raw_cc.saturating_sub(discount).max(1))
}

#[derive(Clone, Copy)]
enum BraceBlockKind {
    Starter,
    Continuation,
    Other,
}

fn leading_ident(s: &str) -> &str {
    let trimmed = s.trim_start();
    let end = trimmed
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
        .count();
    &trimmed[..end]
}

fn ends_with_line_continuation(before: &str, lang: GaugeLang) -> bool {
    if before.ends_with("++") || before.ends_with("--") {
        return false;
    }
    if before.ends_with("&&") || before.ends_with("||") || before.ends_with("->") {
        return true;
    }
    if lang == GaugeLang::Go && before.ends_with(';') {
        return true;
    }
    matches!(
        before.as_bytes().last(),
        Some(b',' | b'.' | b'+' | b'-' | b'*' | b'/' | b'%' | b'&' | b'|' | b'^' | b'=' | b'<')
    )
}

fn starts_with_line_continuation(after: &str) -> bool {
    const PREFIXES: &[&str] = &["&&", "||", "==", "!=", "<=", ">=", ".", "?"];
    PREFIXES.iter().any(|p| after.starts_with(p))
}

fn should_split_header_boundary(
    header: &str,
    stmt_start: usize,
    idx: usize,
    lang: GaugeLang,
) -> bool {
    if header.as_bytes()[idx] == b';' {
        let is_go_init = lang == GaugeLang::Go
            && matches!(
                leading_ident(&header[stmt_start..idx]),
                "if" | "for" | "switch" | "else"
            );
        return !is_go_init;
    }
    let before = header[stmt_start..idx].trim_end();
    let after = header[idx + 1..].trim_start();
    !before.is_empty()
        && !after.is_empty()
        && !ends_with_line_continuation(before, lang)
        && !starts_with_line_continuation(after)
}

fn extract_active_header(header: &str, lang: GaugeLang) -> &str {
    let mut stmt_start = 0usize;
    let mut paren_depth = 0usize;
    for (idx, byte) in header.bytes().enumerate() {
        match byte {
            b'(' | b'[' => paren_depth += 1,
            b')' | b']' => paren_depth = paren_depth.saturating_sub(1),
            b';' | b'\n'
                if paren_depth == 0
                    && should_split_header_boundary(header, stmt_start, idx, lang) =>
            {
                stmt_start = idx + 1;
            }
            _ => {}
        }
    }
    header[stmt_start..].trim()
}

fn strip_case_prefix(trimmed: &str) -> &str {
    let mut paren = 0usize;
    let bytes = trimmed.as_bytes();
    for (idx, &byte) in bytes.iter().enumerate() {
        match byte {
            b'(' | b'[' => paren += 1,
            b')' | b']' => paren = paren.saturating_sub(1),
            b':' if paren == 0 && !matches!(bytes.get(idx + 1), Some(b':' | b'=')) => {
                return trimmed[idx + 1..].trim_start();
            }
            _ => {}
        }
    }
    trimmed
}

fn strip_label_or_case(stmt: &str) -> &str {
    let trimmed = stmt.trim_start();
    let first = leading_ident(trimmed);
    if matches!(first, "case" | "default") {
        return strip_case_prefix(trimmed);
    }
    if let Some(rest) = trimmed.strip_prefix('\'') {
        let end = leading_ident(rest).len();
        return rest[end..]
            .trim_start()
            .strip_prefix(':')
            .map_or(trimmed, str::trim_start);
    }
    if first.is_empty() {
        return trimmed;
    }
    let after = trimmed[first.len()..].trim_start();
    if after.starts_with(':') && !after.starts_with("::") && !after.starts_with(":=") {
        return after[1..].trim_start();
    }
    trimmed
}

fn is_rust_expr_kw(tok: &str) -> bool {
    matches!(tok, "if" | "match" | "loop")
}

fn rust_return_or_break_starter(stmt: &str) -> bool {
    let first = leading_ident(stmt);
    if !matches!(first, "return" | "break") {
        return false;
    }
    let mut rest = stmt[first.len()..].trim_start();
    if first == "break"
        && let Some(label) = rest.strip_prefix('\'')
    {
        rest = label[leading_ident(label).len()..].trim_start();
    }
    is_rust_expr_kw(leading_ident(rest))
}

fn rust_after_expr_delim(stmt: &str, idx: usize) -> Option<&str> {
    let bytes = stmt.as_bytes();
    match bytes[idx] {
        b'=' if bytes.get(idx + 1) == Some(&b'>') => Some(&stmt[idx + 2..]),
        b'=' if bytes.get(idx + 1) != Some(&b'=')
            && !matches!(
                idx.checked_sub(1).and_then(|p| bytes.get(p)),
                Some(b'=' | b'!' | b'<' | b'>')
            ) =>
        {
            Some(&stmt[idx + 1..])
        }
        b'(' | b'[' | b',' => Some(&stmt[idx + 1..]),
        _ => None,
    }
}

fn rust_expr_starter(stmt: &str) -> bool {
    if rust_return_or_break_starter(stmt) {
        return true;
    }
    (0..stmt.len()).any(|idx| {
        rust_after_expr_delim(stmt, idx).is_some_and(|after| is_rust_expr_kw(leading_ident(after)))
    })
}

fn brace_keywords(lang: GaugeLang) -> (&'static [&'static str], &'static [&'static str]) {
    match lang {
        GaugeLang::Rust => (&["else"], &["if", "for", "while", "loop", "match"]),
        GaugeLang::Go => (&["else"], &["if", "for", "switch", "select"]),
        GaugeLang::TypeScript => (
            &["else", "catch", "finally"],
            &["if", "for", "while", "switch", "try"],
        ),
        GaugeLang::Python => (&[], &[]),
    }
}

fn classify_brace_header(header: &str, lang: GaugeLang) -> BraceBlockKind {
    let stmt = strip_label_or_case(extract_active_header(header, lang));
    if stmt.is_empty() || stmt.ends_with("=>") {
        return BraceBlockKind::Other;
    }
    let first = leading_ident(stmt);
    let (cont, starters) = brace_keywords(lang);
    if cont.contains(&first) {
        BraceBlockKind::Continuation
    } else if starters.contains(&first) || (lang == GaugeLang::Rust && rust_expr_starter(stmt)) {
        BraceBlockKind::Starter
    } else {
        BraceBlockKind::Other
    }
}

#[derive(Default)]
struct BraceBumpyTracker {
    cf_stack: Vec<bool>,
    cf_depth: usize,
    bumps: usize,
    max_depth: usize,
    seg_start: usize,
}

impl BraceBumpyTracker {
    fn on_open(&mut self, kind: BraceBlockKind, idx: usize) {
        let is_cf = !matches!(kind, BraceBlockKind::Other);
        self.cf_stack.push(is_cf);
        if is_cf {
            self.cf_depth += 1;
            self.max_depth = self.max_depth.max(self.cf_depth);
            self.bumps +=
                usize::from(matches!(kind, BraceBlockKind::Starter) && self.cf_depth == 2);
        }
        self.seg_start = idx + 1;
    }

    fn on_close(&mut self, idx: usize) {
        if self.cf_stack.pop().unwrap_or(false) {
            self.cf_depth = self.cf_depth.saturating_sub(1);
        }
        self.seg_start = idx + 1;
    }
}

fn measure_brace_bumpy_road(body_masked: &str, lang: GaugeLang) -> (usize, usize) {
    let err_braces = if lang == GaugeLang::Go {
        collect_go_err_guard_braces(body_masked)
    } else {
        BTreeSet::new()
    };
    let mut tracker = BraceBumpyTracker::default();
    for (idx, byte) in body_masked.bytes().enumerate() {
        if byte == b'{' {
            let kind = if err_braces.contains(&idx) {
                BraceBlockKind::Other
            } else {
                classify_brace_header(&body_masked[tracker.seg_start..idx], lang)
            };
            tracker.on_open(kind, idx);
        } else if byte == b'}' {
            tracker.on_close(idx);
        }
    }
    (tracker.bumps, tracker.max_depth)
}

fn count_brace_body_sloc(body_masked: &str) -> usize {
    body_masked
        .lines()
        .filter(|line| {
            let trimmed = line.trim();
            !trimmed.is_empty() && !matches!(trimmed, "{" | "}" | "};" | "}," | ")")
        })
        .count()
}

fn collect_brace_raw_calls(body_masked: &str) -> Vec<(Option<String>, String)> {
    let Some(call_re) = BRACE_CALL_RE.as_ref() else {
        return Vec::new();
    };
    call_re
        .captures_iter(body_masked)
        .map(|cap| {
            (
                cap.get(1).map(|m| m.as_str().to_string()),
                cap[2].to_string(),
            )
        })
        .collect()
}

fn measure_brace_cut(
    raw: &Text,
    masked: &Text,
    bounds: &BraceBounds,
    lang: GaugeLang,
) -> (usize, usize, BTreeSet<String>) {
    let (param_cut, param_names) = match lang {
        GaugeLang::TypeScript => {
            parse_ts_params(raw.sl(bounds.open_paren + 1, bounds.close_paren.saturating_sub(1)))
        }
        GaugeLang::Rust => {
            parse_rust_params(raw.sl(bounds.open_paren + 1, bounds.close_paren.saturating_sub(1)))
        }
        GaugeLang::Go => {
            parse_go_params(raw.sl(bounds.open_paren + 1, bounds.close_paren.saturating_sub(1)))
        }
        GaugeLang::Python => (0, BTreeSet::new()),
    };
    let context_bag_penalty = context_bag_cut_penalty_brace(
        raw,
        masked,
        bounds.open_brace + 1,
        bounds.close_brace.saturating_sub(1),
        &param_names,
    );
    (
        param_cut
            + count_brace_return_arity(masked.sl(bounds.close_paren, bounds.open_brace), lang)
            + context_bag_penalty,
        context_bag_penalty,
        param_names,
    )
}

fn build_brace_parsed_fn(
    raw: &Text,
    masked: &Text,
    span: BraceFnSpan,
    lang: GaugeLang,
) -> ParsedFn {
    let body_masked = masked.sl(
        span.bounds.open_brace + 1,
        span.bounds.close_brace.saturating_sub(1),
    );
    let cc = measure_brace_body_cc(body_masked, lang);
    let cut_info = measure_brace_cut(raw, masked, &span.bounds, lang);
    let bumpy = measure_brace_bumpy_road(body_masked, lang);
    ParsedFn {
        name: span.name,
        owner_class: span.owner_class,
        receiver_name: span.receiver_name,
        is_public: span.is_public,
        file_id: 0,
        line: raw.newlines_before(span.header_start) + 1,
        sloc: count_brace_body_sloc(body_masked),
        raw_cc: cc.0,
        dispatch_adjusted_cc: cc.1,
        cut: cut_info.0,
        context_bag_penalty: cut_info.1,
        raw_calls: collect_brace_raw_calls(body_masked),
        callees: BTreeSet::new(),
        unused_params: find_unused_params(body_masked, &cut_info.2),
        table_bound: false,
        has_external_table_ref: false,
        body_text: body_masked.to_string(),
        bumps: bumpy.0,
        max_depth: bumpy.1,
    }
}

fn parse_brace_functions(source: &str, lang: GaugeLang) -> Vec<ParsedFn> {
    let raw = Text::new(source);
    let masked = mask_brace_source(&raw, lang);
    collect_brace_spans(&masked, lang)
        .into_iter()
        .map(|span| build_brace_parsed_fn(&raw, &masked, span, lang))
        .collect()
}

fn parse_functions_for_lang(source: &str, lang: GaugeLang) -> Vec<ParsedFn> {
    match lang {
        GaugeLang::Python => parse_py_functions(source),
        _ => parse_brace_functions(source, lang),
    }
}

fn is_anchored_name(name: &str) -> bool {
    let bare = short_fn_name(name);
    bare == "main"
        || bare == "init"
        || bare == "constructor"
        || bare.starts_with("test_")
        || bare.starts_with("Test")
        || (bare.starts_with("__") && bare.ends_with("__"))
}

struct SccState {
    next_index: usize,
    index: Vec<Option<usize>>,
    lowlink: Vec<usize>,
    on_stack: Vec<bool>,
    stack: Vec<usize>,
    anchors: Vec<bool>,
}

fn pop_scc_anchor(state: &mut SccState, root: usize, self_loop: bool) {
    let mut member_count = 0usize;
    let mut min_member = root;
    while let Some(popped) = state.stack.pop() {
        state.on_stack[popped] = false;
        member_count += 1;
        min_member = min_member.min(popped);
        if popped == root {
            break;
        }
    }
    if member_count > 1 || self_loop {
        state.anchors[min_member] = true;
    }
}

fn tarjan_visit(
    node: usize,
    fns: &[ParsedFn],
    name_to_idx: &BTreeMap<String, usize>,
    transparent: &[bool],
    state: &mut SccState,
) {
    let my_idx = state.next_index;
    state.next_index += 1;
    state.index[node] = Some(my_idx);
    state.lowlink[node] = my_idx;
    state.stack.push(node);
    state.on_stack[node] = true;

    let mut self_loop = false;
    for callee in &fns[node].callees {
        let Some(&next) = name_to_idx.get(callee).filter(|&&idx| transparent[idx]) else {
            continue;
        };
        self_loop |= next == node;
        if state.index[next].is_none() {
            tarjan_visit(next, fns, name_to_idx, transparent, state);
            state.lowlink[node] = state.lowlink[node].min(state.lowlink[next]);
        } else if state.on_stack[next] {
            state.lowlink[node] = state.lowlink[node].min(state.index[next].unwrap_or(my_idx));
        }
    }

    if state.lowlink[node] == my_idx {
        pop_scc_anchor(state, node, self_loop);
    }
}

fn tarjan_cycle_anchors(
    fns: &[ParsedFn],
    name_to_idx: &BTreeMap<String, usize>,
    transparent: &[bool],
) -> Vec<bool> {
    let mut state = SccState {
        next_index: 0,
        index: vec![None; fns.len()],
        lowlink: vec![0; fns.len()],
        on_stack: vec![false; fns.len()],
        stack: Vec::new(),
        anchors: vec![false; fns.len()],
    };
    for node in 0..fns.len() {
        if transparent[node] && state.index[node].is_none() {
            tarjan_visit(node, fns, name_to_idx, transparent, &mut state);
        }
    }
    state.anchors
}

fn fold_direct_callees(
    idx: usize,
    fns: &[ParsedFn],
    name_to_idx: &BTreeMap<String, usize>,
    transparent: &[bool],
) -> (usize, Vec<String>) {
    let folded: Vec<usize> = fns[idx]
        .callees
        .iter()
        .filter_map(|name| name_to_idx.get(name).copied())
        .filter(|&c_idx| c_idx != idx && transparent[c_idx])
        .collect();
    let extra: usize = folded
        .iter()
        .map(|&c_idx| fns[c_idx].dispatch_adjusted_cc.saturating_sub(1))
        .sum();
    (
        fns[idx].dispatch_adjusted_cc + extra,
        folded
            .iter()
            .map(|&c_idx| fns[c_idx].name.clone())
            .collect(),
    )
}

fn build_name_index(fns: &[ParsedFn], primary_count: usize) -> BTreeMap<String, usize> {
    let mut name_to_idx: BTreeMap<String, usize> = BTreeMap::new();
    for (idx, func) in fns.iter().take(primary_count).enumerate() {
        name_to_idx.entry(func.name.clone()).or_insert(idx);
    }
    let mut sibling_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for func in fns.iter().skip(primary_count) {
        *sibling_counts.entry(func.name.as_str()).or_insert(0) += 1;
    }
    for (offset, func) in fns.iter().skip(primary_count).enumerate() {
        if sibling_counts.get(func.name.as_str()).copied() == Some(1) {
            name_to_idx
                .entry(func.name.clone())
                .or_insert(primary_count + offset);
        }
    }
    name_to_idx
}

fn resolve_call_target(
    receiver: Option<&str>,
    callee: &str,
    owner_class: Option<&str>,
    receiver_name: Option<&str>,
    name_to_idx: &BTreeMap<String, usize>,
    primary_count: usize,
) -> Option<String> {
    let is_self_recv = matches!(receiver, Some("self" | "cls" | "this" | "Self"))
        || (receiver.is_some() && receiver == receiver_name);
    if is_self_recv {
        if let Some(cls) = owner_class {
            let qualified = format!("{cls}::{callee}");
            return name_to_idx.contains_key(&qualified).then_some(qualified);
        }
        if receiver == Some("self") {
            return name_to_idx.contains_key(callee).then(|| callee.to_string());
        }
        return None;
    }
    match receiver {
        Some(recv) => {
            let qualified = format!("{recv}::{callee}");
            if name_to_idx.contains_key(&qualified) {
                return Some(qualified);
            }
            name_to_idx
                .get(callee)
                .is_some_and(|&idx| idx >= primary_count)
                .then(|| callee.to_string())
        }
        None => name_to_idx.contains_key(callee).then(|| callee.to_string()),
    }
}

fn resolve_fn_callees(
    func: &mut ParsedFn,
    name_to_idx: &BTreeMap<String, usize>,
    primary_count: usize,
    sibling_locals: &[BTreeSet<String>],
) {
    let local_names = func
        .file_id
        .checked_sub(1)
        .and_then(|i| sibling_locals.get(i));
    for (receiver, callee) in &func.raw_calls {
        if receiver.is_none() && local_names.is_some_and(|set| set.contains(callee)) {
            continue;
        }
        let target = resolve_call_target(
            receiver.as_deref(),
            callee,
            func.owner_class.as_deref(),
            func.receiver_name.as_deref(),
            name_to_idx,
            primary_count,
        );
        if let Some(key) = target
            && key != func.name
        {
            func.callees.insert(key);
        }
    }
}

#[derive(Default)]
struct StaticTables {
    private_tables: BTreeMap<String, Vec<String>>,
    external_targets: BTreeSet<String>,
}

impl StaticTables {
    fn record(&mut self, table_name: &str, is_exported: bool, refs: Vec<(String, bool)>) {
        if is_exported {
            self.external_targets
                .extend(refs.into_iter().map(|(name, _)| name));
            return;
        }
        let privates: Vec<String> = refs
            .into_iter()
            .filter(|(_, is_pub)| !is_pub)
            .map(|(name, _)| name)
            .collect();
        if !privates.is_empty() {
            self.private_tables
                .entry(table_name.to_string())
                .or_default()
                .extend(privates);
        }
    }

    fn mark_targets(&self, fns: &mut [ParsedFn], name_to_idx: &BTreeMap<String, usize>) {
        for target in &self.external_targets {
            if let Some(&idx) = name_to_idx.get(target) {
                fns[idx].has_external_table_ref = true;
            }
        }
        for target in self.private_tables.values().flatten() {
            if let Some(&idx) = name_to_idx.get(target) {
                fns[idx].table_bound = true;
            }
        }
    }

    fn wire_callees(&self, fns: &mut [ParsedFn]) {
        for func in fns {
            for (table, targets) in &self.private_tables {
                if !body_invokes_table(&func.body_text, table) {
                    continue;
                }
                func.callees
                    .extend(targets.iter().filter(|t| t.as_str() != func.name).cloned());
            }
        }
    }
}

fn collect_fn_refs_in_slice(
    slice: &str,
    fns: &[ParsedFn],
    name_to_idx: &BTreeMap<String, usize>,
    primary_count: usize,
) -> Vec<(String, bool)> {
    let Some(re) = IDENT_RE.as_ref() else {
        return Vec::new();
    };
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for cap in re.captures_iter(slice) {
        let Some(m) = cap.get(1) else {
            continue;
        };
        if slice
            .get(m.end()..)
            .unwrap_or("")
            .trim_start()
            .starts_with('(')
        {
            continue;
        }
        let Some(&idx) = name_to_idx.get(m.as_str()).filter(|&&i| i < primary_count) else {
            continue;
        };
        if seen.insert(m.as_str().to_string()) {
            out.push((m.as_str().to_string(), fns[idx].is_public));
        }
    }
    out
}

fn collect_py_container_slice(cleaned: &[String], start_line: usize, opener: char) -> String {
    let closer = match opener {
        '{' => '}',
        '[' => ']',
        _ => ')',
    };
    let joined = cleaned[start_line..].join("\n");
    let Some(start) = joined.find(opener) else {
        return String::new();
    };
    let mut depth = 0i32;
    for (offset, ch) in joined[start..].char_indices() {
        depth += i32::from(ch == opener) - i32::from(ch == closer);
        if depth == 0 {
            return joined[start..=start + offset].to_string();
        }
    }
    joined[start..].to_string()
}

fn extract_py_static_tables(
    source: &str,
    fns: &[ParsedFn],
    name_to_idx: &BTreeMap<String, usize>,
    primary_count: usize,
) -> StaticTables {
    let mut out = StaticTables::default();
    let Some(re) = PY_TABLE_BIND_RE.as_ref() else {
        return out;
    };
    let cleaned = strip_strings_and_comments(&source.lines().collect::<Vec<_>>());
    for (idx, line) in cleaned.iter().enumerate() {
        let Some(cap) = re.captures(line.trim()) else {
            continue;
        };
        let slice = collect_py_container_slice(&cleaned, idx, cap[2].chars().next().unwrap_or('{'));
        out.record(
            &cap[1],
            false,
            collect_fn_refs_in_slice(&slice, fns, name_to_idx, primary_count),
        );
    }
    out
}

fn brace_table_meta<'a>(lang: GaugeLang, cap: &'a regex::Captures<'a>) -> (&'a str, bool) {
    match lang {
        GaugeLang::Go => {
            let name = cap.get(1).map_or("", |m| m.as_str());
            (
                name,
                name.bytes().next().is_some_and(|b| b.is_ascii_uppercase()),
            )
        }
        GaugeLang::Rust => {
            let vis = cap.get(1).map_or("", |m| m.as_str());
            let exported =
                vis.starts_with("pub ") || vis.starts_with("pub\t") || vis.starts_with("pub\n");
            (cap.get(2).map_or("", |m| m.as_str()), exported)
        }
        _ => (cap.get(2).map_or("", |m| m.as_str()), cap.get(1).is_some()),
    }
}

fn extract_brace_static_tables(
    source: &str,
    lang: GaugeLang,
    fns: &[ParsedFn],
    name_to_idx: &BTreeMap<String, usize>,
    primary_count: usize,
) -> StaticTables {
    let mut out = StaticTables::default();
    let re = match lang {
        GaugeLang::TypeScript => TS_TABLE_BIND_RE.as_ref(),
        GaugeLang::Rust => RUST_TABLE_BIND_RE.as_ref(),
        GaugeLang::Go => GO_TABLE_BIND_RE.as_ref(),
        GaugeLang::Python => None,
    };
    let Some(re) = re else {
        return out;
    };
    let masked = mask_brace_source(&Text::new(source), lang);
    for cap in re.captures_iter(&masked.s) {
        let Some(whole) = cap.get(0) else {
            continue;
        };
        let open = masked.index(whole.end()).saturating_sub(1);
        let slice = masked.sl(open + 1, matching_close(&masked.c, open).saturating_sub(1));
        let (name, exported) = brace_table_meta(lang, &cap);
        out.record(
            name,
            exported,
            collect_fn_refs_in_slice(slice, fns, name_to_idx, primary_count),
        );
    }
    out
}

fn after_balanced_delim(rest: &str, open: u8, close: u8) -> Option<&str> {
    let bytes = rest.as_bytes();
    if bytes.first() != Some(&open) {
        return None;
    }
    let mut depth = 0usize;
    for (idx, &b) in bytes.iter().enumerate() {
        if b == open {
            depth += 1;
        } else if b == close {
            depth -= 1;
            if depth == 0 {
                return rest.get(idx + 1..);
            }
        }
    }
    None
}

fn is_table_lookup_call_after(after_table: &str) -> bool {
    let trimmed = after_table.trim_start();
    let tail = if trimmed.starts_with('[') {
        after_balanced_delim(trimmed, b'[', b']')
    } else if let Some(after_dot) = trimmed.strip_prefix('.') {
        after_dot
            .trim_start()
            .strip_prefix("get")
            .and_then(|s| after_balanced_delim(s.trim_start(), b'(', b')'))
    } else {
        None
    };
    let Some(after_lookup) = tail else {
        return false;
    };
    let call_head = after_lookup.trim_start();
    call_head.starts_with('(')
        || call_head
            .strip_prefix("?.")
            .is_some_and(|s| s.trim_start().starts_with('('))
}

fn assigned_lookup_var(prefix: &str) -> Option<&str> {
    let line = prefix.rsplit(['\n', ';']).next()?.trim();
    let lhs = line
        .rsplit_once(":=")
        .or_else(|| line.rsplit_once('='))?
        .0
        .trim();
    if lhs.ends_with(['=', '!', '<', '>']) {
        return None;
    }
    let first_binding = lhs.split(',').next()?.split(':').next()?.trim();
    let ident = first_binding
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '$')
        .rfind(|s| !s.is_empty())?;
    (!matches!(ident, "const" | "let" | "var" | "if" | "return")).then_some(ident)
}

fn body_calls_ident(body: &str, ident: &str) -> bool {
    let bytes = body.as_bytes();
    let needle = ident.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = body.get(pos..).and_then(|s| s.find(ident)) {
        let idx = pos + rel;
        pos = idx + 1;
        if !is_word_boundary(bytes, idx, needle) || preceded_by_dot(bytes, idx) {
            continue;
        }
        let after = body.get(idx + needle.len()..).unwrap_or("").trim_start();
        if after.starts_with('(')
            || after
                .strip_prefix("?.")
                .is_some_and(|s| s.trim_start().starts_with('('))
        {
            return true;
        }
    }
    false
}

fn body_invokes_table(body: &str, table: &str) -> bool {
    let bytes = body.as_bytes();
    let needle = table.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = body.get(pos..).and_then(|s| s.find(table)) {
        let idx = pos + rel;
        pos = idx + 1;
        if !is_word_boundary(bytes, idx, needle) {
            continue;
        }
        let after = body.get(idx + needle.len()..).unwrap_or("");
        if is_table_lookup_call_after(after) {
            return true;
        }
        let trimmed = after.trim_start();
        let is_lookup = trimmed.starts_with('[')
            || trimmed
                .strip_prefix('.')
                .is_some_and(|s| s.trim_start().starts_with("get("));
        if is_lookup
            && let Some(var) = assigned_lookup_var(&body[..idx])
            && body_calls_ident(body, var)
        {
            return true;
        }
    }
    false
}

fn collect_rust_match_fn_refs(
    body: &str,
    fns: &[ParsedFn],
    name_to_idx: &BTreeMap<String, usize>,
    primary_count: usize,
) -> Vec<String> {
    let mut targets = Vec::new();
    let bytes = body.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = body.get(pos..).and_then(|s| s.find("match")) {
        let idx = pos + rel;
        pos = idx + 5;
        if !is_word_boundary(bytes, idx, b"match") {
            continue;
        }
        let Some(open) = find_brace_after_kw(bytes, idx + 5) else {
            continue;
        };
        let Some(close) = find_matching_byte_brace(bytes, open) else {
            continue;
        };
        let called_var =
            assigned_lookup_var(&body[..idx]).is_some_and(|v| body_calls_ident(body, v));
        let immediate_call = body
            .get(close + 1..)
            .unwrap_or("")
            .trim_start()
            .trim_start_matches(')')
            .trim_start()
            .starts_with('(');
        if !called_var && !immediate_call {
            continue;
        }
        let arm_slice = body.get(open + 1..close).unwrap_or("");
        targets.extend(
            collect_fn_refs_in_slice(arm_slice, fns, name_to_idx, primary_count)
                .into_iter()
                .filter(|(_, is_pub)| !is_pub)
                .map(|(name, _)| name),
        );
    }
    targets
}

fn wire_rust_match_dispatch(
    fns: &mut [ParsedFn],
    name_to_idx: &BTreeMap<String, usize>,
    primary_count: usize,
) {
    let matches: Vec<(usize, Vec<String>)> = fns
        .iter()
        .take(primary_count)
        .enumerate()
        .map(|(i, f)| {
            (
                i,
                collect_rust_match_fn_refs(&f.body_text, fns, name_to_idx, primary_count),
            )
        })
        .filter(|(_, found)| !found.is_empty())
        .collect();
    for (caller_idx, targets) in matches {
        for target in targets {
            if let Some(&t_idx) = name_to_idx.get(&target) {
                fns[t_idx].table_bound = true;
            }
            if target != fns[caller_idx].name {
                fns[caller_idx].callees.insert(target);
            }
        }
    }
}

fn apply_static_table_dispatch(
    source: &str,
    lang: GaugeLang,
    fns: &mut [ParsedFn],
    name_to_idx: &BTreeMap<String, usize>,
    primary_count: usize,
) {
    let tables = match lang {
        GaugeLang::Python => extract_py_static_tables(source, fns, name_to_idx, primary_count),
        _ => extract_brace_static_tables(source, lang, fns, name_to_idx, primary_count),
    };
    tables.mark_targets(fns, name_to_idx);
    tables.wire_callees(&mut fns[..primary_count]);
    if lang == GaugeLang::Rust {
        wire_rust_match_dispatch(fns, name_to_idx, primary_count);
    }
}

fn is_table_target_transparent(func: &ParsedFn) -> bool {
    !func.is_public
        && !func.has_external_table_ref
        && (func.sloc <= TRANSPARENT_TABLE_SLOC
            || !func.unused_params.is_empty()
            || func.cut > TRANSPARENT_CUT_THRESHOLD)
}

fn is_fn_transparent(func: &ParsedFn, in_deg: usize, is_sibling: bool) -> bool {
    if in_deg != 1 || is_anchored_name(&func.name) {
        return false;
    }
    if func.table_bound {
        return is_table_target_transparent(func);
    }
    let cut_limit = if func.is_public {
        if is_sibling {
            return false;
        }
        TRANSPARENT_PUBLIC_CUT_THRESHOLD
    } else {
        TRANSPARENT_CUT_THRESHOLD
    };
    let honest_params = func.unused_params.is_empty() && func.context_bag_penalty == 0;
    if func.cut > cut_limit {
        return !(honest_params
            && func.cut <= PIPELINE_STAGE_MAX_CUT
            && func.sloc >= PIPELINE_STAGE_MIN_SLOC);
    }
    func.sloc <= TRANSPARENT_MICRO_SLOC && !(honest_params && func.cut <= PURE_HELPER_MAX_CUT)
}

fn compute_transparency(
    fns: &[ParsedFn],
    name_to_idx: &BTreeMap<String, usize>,
    primary_count: usize,
) -> (Vec<usize>, Vec<bool>) {
    let mut in_degree = vec![0usize; fns.len()];
    for func in fns {
        for callee in &func.callees {
            if let Some(&c_idx) = name_to_idx.get(callee) {
                in_degree[c_idx] += 1;
            }
        }
    }
    let mut transparent: Vec<bool> = fns
        .iter()
        .enumerate()
        .map(|(i, f)| is_fn_transparent(f, in_degree[i], i >= primary_count))
        .collect();
    let anchors = tarjan_cycle_anchors(fns, name_to_idx, &transparent);
    for (slot, anchored) in transparent.iter_mut().zip(anchors) {
        if anchored {
            *slot = false;
        }
    }
    (in_degree, transparent)
}

fn analyze_gauge_with_siblings(
    source: &str,
    sibling_sources: &[String],
    lang: GaugeLang,
) -> Vec<GaugeFn> {
    let mut fns = parse_functions_for_lang(source, lang);
    let primary_count = fns.len();
    if primary_count == 0 {
        return Vec::new();
    }
    let mut sibling_locals = Vec::with_capacity(sibling_sources.len());
    for (sib_idx, sibling) in sibling_sources.iter().enumerate() {
        let mut parsed = parse_functions_for_lang(sibling, lang);
        let locals: BTreeSet<String> = parsed.iter().map(|f| f.name.clone()).collect();
        for f in &mut parsed {
            f.file_id = sib_idx + 1;
        }
        sibling_locals.push(locals);
        fns.extend(parsed);
    }
    let name_to_idx = build_name_index(&fns, primary_count);
    for func in &mut fns {
        resolve_fn_callees(func, &name_to_idx, primary_count, &sibling_locals);
    }
    apply_static_table_dispatch(source, lang, &mut fns, &name_to_idx, primary_count);
    let (in_degree, transparent) = compute_transparency(&fns, &name_to_idx, primary_count);

    let mut results = Vec::with_capacity(primary_count);
    for (i, f) in fns.iter().take(primary_count).enumerate() {
        let (effective_cc, folded) = fold_direct_callees(i, &fns, &name_to_idx, &transparent);
        let dummy_table_params = if f.table_bound && !f.is_public && !f.has_external_table_ref {
            f.unused_params.clone()
        } else {
            Vec::new()
        };
        results.push(GaugeFn {
            name: f.name.clone(),
            line: f.line,
            sloc: f.sloc,
            raw_cc: f.raw_cc,
            dispatch_adjusted_cc: f.dispatch_adjusted_cc,
            cut: f.cut,
            in_degree: in_degree[i],
            transparent: transparent[i],
            effective_cc,
            folded_callees: folded,
            dummy_table_params,
        });
    }
    results
}

/// Computes gauge-invariant complexity for every Python function in `source`.
pub fn analyze_python_gauge(source: &str) -> Vec<GaugeFn> {
    analyze_gauge_with_siblings(source, &[], GaugeLang::Python)
}

/// Computes gauge-invariant complexity for every function in `source` based on `path`'s language.
pub fn analyze_gauge(path: &str, source: &str) -> Vec<GaugeFn> {
    let Some(lang) = GaugeLang::from_path(path) else {
        return Vec::new();
    };
    analyze_gauge_with_siblings(source, &[], lang)
}

/// Computes Bumpy Road nesting metrics for every function in `source`.
pub fn analyze_bumpy_road(path: &str, source: &str) -> Vec<BumpyRoadReport> {
    let Some(lang) = GaugeLang::from_path(path) else {
        return Vec::new();
    };
    parse_functions_for_lang(source, lang)
        .into_iter()
        .map(|f| {
            let bumpy_road_count = usize::from(
                (f.bumps >= 2 && f.max_depth >= 3) || (f.bumps >= 3 && f.max_depth >= 2),
            );
            BumpyRoadReport {
                name: f.name,
                line: f.line,
                bumps: f.bumps,
                max_depth: f.max_depth,
                bumpy_road_count,
            }
        })
        .collect()
}

/// Checks every function in `source` for Bumpy Road nesting distribution (`loki/bumpy-road`).
pub fn check_bumpy_road(path: &str, source: &str) -> Vec<String> {
    if crate::testgate::is_test_path(path) {
        return Vec::new();
    }
    analyze_bumpy_road(path, source)
        .into_iter()
        .filter(BumpyRoadReport::is_bumpy)
        .map(|r| {
            format!(
                concat!(
                    "{}:{}: loki/bumpy-road: `{}` has {} nested control-flow bump(s) (max depth {}) ",
                    "| Fix: flatten nesting with early returns or extract cohesive sub-steps.",
                ),
                path, r.line, r.name, r.bumps, r.max_depth,
            )
        })
        .collect()
}

fn format_gauge_findings(path: &str, gauges: Vec<GaugeFn>, limit: usize) -> Vec<String> {
    let mut findings = Vec::new();
    for f in gauges {
        if !f.dummy_table_params.is_empty() && f.in_degree <= 1 {
            findings.push(format!(
                concat!(
                    "{}:{}: loki/dummy-table-param: `{}` is a table-dispatch target with unused ",
                    "padding param(s) ({}) | Fix: inline into caller or narrow the dispatch signature.",
                ),
                path,
                f.line,
                f.name,
                f.dummy_table_params.join(", "),
            ));
        }
        if f.transparent || f.folded_callees.is_empty() || f.effective_cc <= limit {
            continue;
        }
        let msg = format!(
            concat!(
                "{}:{}: loki/cc-gauge: `{}` has raw CC {} but gauge-invariant CC* {} ",
                "after folding {} single-caller helper(s) ({}) ",
                "| Fix: simplify branching or extract a reusable/narrow-cut (<=3) abstraction.",
            ),
            path,
            f.line,
            f.name,
            f.raw_cc,
            f.effective_cc,
            f.folded_callees.len(),
            f.folded_callees.join(", "),
        );
        findings.push(msg);
    }
    findings
}

fn is_sibling_source_file(sib: &Path, target: &Path, lang: GaugeLang) -> bool {
    if !sib.is_file() || sib == target || sib.file_name() == target.file_name() {
        return false;
    }
    let Some(name) = sib.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if lang == GaugeLang::Python && name.starts_with("__") {
        return false;
    }
    !crate::testgate::is_test_path(name) && GaugeLang::from_path(name) == Some(lang)
}

fn read_sibling_sources(root: &Path, path: &str, lang: GaugeLang) -> Vec<String> {
    let target = root.join(path);
    let Some(entries) = target.parent().and_then(|dir| std::fs::read_dir(dir).ok()) else {
        return Vec::new();
    };
    let mut candidates: Vec<std::path::PathBuf> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|sib| is_sibling_source_file(sib, &target, lang))
        .collect();
    candidates.sort();
    candidates
        .into_iter()
        .take(MAX_GAUGE_SIBLINGS)
        .filter_map(|sib| std::fs::read_to_string(sib).ok())
        .collect()
}

/// Single-file gauge-invariant complexity check.
pub fn check_cc_gauge(path: &str, source: &str, limit: usize) -> Vec<String> {
    if crate::testgate::is_test_path(path) {
        return Vec::new();
    }
    let Some(lang) = GaugeLang::from_path(path) else {
        return Vec::new();
    };
    format_gauge_findings(path, analyze_gauge_with_siblings(source, &[], lang), limit)
}

/// Package-aware gauge-invariant complexity check: also folds single-caller sibling-module
/// helpers so moving a 1-caller helper to another file does not hide its complexity.
pub fn check_cc_gauge_in_package(
    root: &Path,
    path: &str,
    source: &str,
    limit: usize,
) -> Vec<String> {
    if crate::testgate::is_test_path(path) {
        return Vec::new();
    }
    let Some(lang) = GaugeLang::from_path(path) else {
        return Vec::new();
    };
    let siblings = read_sibling_sources(root, path, lang);
    format_gauge_findings(
        path,
        analyze_gauge_with_siblings(source, &siblings, lang),
        limit,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wide_shave_vs_flat_dispatch() {
        let shaved = "\
def orchestrate(a, b, c, d, flag=False):
    if a:
        x = _part_one(a, b, c, d, flag=flag)
    if b:
        y = _part_two(a, b, c, d, flag=flag)
    if c:
        return x + y
    return 0

def _part_one(a, b, c, d, flag=False):
    if a and b:
        return c
    if d or flag:
        return a
    if c and d:
        return b
    return 0

def _part_two(a, b, c, d, flag=False):
    if a or b:
        return d
    if c and flag:
        return a
    if b and d:
        return c
    return 0
";
        let hits = check_cc_gauge("app.py", shaved, DEFAULT_GAUGE_CC_LIMIT);
        assert!(
            hits.iter()
                .any(|h| h.contains("loki/cc-gauge") && h.contains("orchestrate")),
            "expected cc-gauge finding, got {hits:?}"
        );

        let flat_eval = "\
def evaluate(node):
    if node.kind == 'a':
        return 1
    elif node.kind == 'b':
        return 2
    elif node.kind == 'c':
        return 3
    elif node.kind == 'd':
        return 4
    elif node.kind == 'e':
        return 5
    return 0
";
        let flat_res = analyze_python_gauge(flat_eval);
        assert_eq!(flat_res[0].dispatch_adjusted_cc, 2);
    }

    #[test]
    fn redteam_regressions() {
        let doc_only = r#"
def explain():
    """if alpha and beta or gamma for item in items while active except ValueError: call_me()"""
    return "if alpha and beta or gamma"
"#;
        let doc_res = analyze_python_gauge(doc_only);
        assert_eq!(doc_res[0].raw_cc, 1, "docstring keywords must not add CC");

        let isinstance_guards = "\
def check_types(alpha, beta, gamma, delta, epsilon):
    if isinstance(alpha, int):
        return 1
    if isinstance(beta, int):
        return 2
    if isinstance(gamma, int):
        return 3
    if isinstance(delta, int):
        return 4
    if isinstance(epsilon, int):
        return 5
    return 0
";
        let guard_res = analyze_python_gauge(isinstance_guards);
        assert_eq!(
            guard_res[0].dispatch_adjusted_cc, 6,
            "`if isinstance` must not match `in` flat-dispatch discount"
        );

        let oneline_above = "\
def noop(): return None
def orchestrate(alpha, beta, gamma, delta):  # trailing comment
    if alpha:
        return _step_one(alpha, beta, gamma, delta)
    if beta:
        return _step_two(alpha, beta, gamma, delta)
    return 0
def _step_one(alpha, beta, gamma, delta):
    if alpha and beta and gamma and delta:
        return 1
    if alpha or beta or gamma:
        return 2
    return 0
def _step_two(alpha, beta, gamma, delta):
    if alpha and beta and gamma:
        return 1
    if delta or beta or gamma:
        return 2
    return 0
";
        let one_hits = check_cc_gauge("app.py", oneline_above, DEFAULT_GAUGE_CC_LIMIT);
        assert!(
            one_hits.iter().any(|h| h.contains("orchestrate")),
            "one-line def and trailing comment must not silence gauge: {one_hits:?}"
        );

        let mutual = "\
def _walk_left(alpha, beta, gamma, delta):
    if alpha and beta and gamma and delta:
        return _walk_right(alpha, beta, gamma, delta)
    if alpha or beta or gamma:
        return 1
    return 0
def _walk_right(alpha, beta, gamma, delta):
    if alpha and beta and gamma and delta:
        return _walk_left(alpha, beta, gamma, delta)
    if alpha or beta or gamma:
        return 2
    return 0
";
        let mut_hits = check_cc_gauge("app.py", mutual, 12);
        assert!(
            mut_hits.iter().any(|h| h.contains("_walk_left")),
            "mutual recursion cycle must anchor and report: {mut_hits:?}"
        );
    }

    #[test]
    fn cross_file_single_caller_folding() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pkg = dir.path().join("pkg");
        std::fs::create_dir_all(&pkg).expect("mkdir");
        let helper = "\
def _sibling_part_a(a, b, c, d, flag=False):
    if a and b:
        return 1
    if c or d:
        return 2
    if flag:
        return 3
    return 0

def _sibling_part_b(a, b, c, d, flag=False):
    if a or b:
        return 4
    if c and d:
        return 5
    if flag:
        return 6
    return 0
";
        std::fs::write(pkg.join("helpers.py"), helper).expect("write helper");
        let caller = "\
from pkg.helpers import _sibling_part_a, _sibling_part_b

def orchestrate(a, b, c, d, flag=False):
    if a:
        x = _sibling_part_a(a, b, c, d, flag=flag)
    if b:
        y = _sibling_part_b(a, b, c, d, flag=flag)
    return (x, y)
";
        let hits = check_cc_gauge_in_package(dir.path(), "pkg/runner.py", caller, 12);
        assert!(
            hits.iter()
                .any(|h| h.contains("orchestrate") && h.contains("_sibling_part_a")),
            "expected cross-file folding: {hits:?}"
        );
    }
}
