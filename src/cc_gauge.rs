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

use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::LazyLock;

const TRANSPARENT_CUT_THRESHOLD: usize = 3;
const TRANSPARENT_MICRO_SLOC: usize = 6;
const MAX_GAUGE_SIBLINGS: usize = 32;
pub const DEFAULT_GAUGE_CC_LIMIT: usize = 15;

static PY_DEF_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(").ok());

static CALL_IDENT_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(").ok());

static FLAT_EQ_BRANCH_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(concat!(
        r"^(?:el)?if\s+(?:isinstance\(\s*([A-Za-z_][A-Za-z0-9_.]*)\s*,",
        r"|([A-Za-z_][A-Za-z0-9_.]*)\s*(?:==|\bin\b)\s*)",
    ))
    .ok()
});

static BRANCH_TOKEN_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\b(?:if|elif|for|while|except|and|or)\b").ok());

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
}

struct ParsedFn {
    name: String,
    line: usize,
    sloc: usize,
    raw_cc: usize,
    dispatch_adjusted_cc: usize,
    cut: usize,
    callees: BTreeSet<String>,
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

fn classify_param_segment(seg: &str) -> (usize, usize) {
    let trimmed = seg.trim();
    if trimmed.is_empty() || trimmed == "/" || trimmed == "*" {
        return (0, 0);
    }
    let head = trimmed.split('=').next().unwrap_or(trimmed);
    let base = head.split(':').next().unwrap_or(head);
    let ident = base.trim().trim_start_matches('*').trim();

    if ident.is_empty() || ident == "self" || ident == "cls" {
        return (0, 0);
    }
    let is_flag = trimmed.contains(": bool")
        || trimmed.contains("= True")
        || trimmed.contains("= False")
        || trimmed.contains("=True")
        || trimmed.contains("=False");
    (1, usize::from(is_flag))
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

fn count_cut(header: &str) -> usize {
    let Some(open) = header.find('(') else {
        return 0;
    };
    let Some(close) = header.rfind(')') else {
        return 0;
    };
    let raw_params = &header[open + 1..close];
    let mut params = 0usize;
    let mut flags = 0usize;
    let mut depth = 0usize;
    let mut start = 0usize;

    for (pos, ch) in raw_params.char_indices() {
        match ch {
            '[' | '(' | '{' => depth += 1,
            ']' | ')' | '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                let (p, f) = classify_param_segment(&raw_params[start..pos]);
                params += p;
                flags += f;
                start = pos + 1;
            }
            _ => {}
        }
    }
    let (p, f) = classify_param_segment(&raw_params[start..]);
    params += p;
    flags += f;

    let tuple_arity = count_tuple_return_arity(&header[close + 1..]);
    params + tuple_arity + 2 * flags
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

    let max_flat_if = subject_counts.values().copied().max().unwrap_or(0);
    let flat_dispatch = max_flat_if.max(case_arms);
    let adjusted = if flat_dispatch >= 4 {
        raw_cc.saturating_sub(flat_dispatch - 1).max(1)
    } else {
        raw_cc
    };
    (raw_cc, adjusted)
}

fn collect_callees(cleaned_lines: &[String], self_name: &str) -> BTreeSet<String> {
    let mut callees = BTreeSet::new();
    let Some(call_re) = CALL_IDENT_RE.as_ref() else {
        return callees;
    };
    for code in cleaned_lines {
        for cap in call_re.captures_iter(code) {
            let callee = &cap[1];
            if callee != self_name {
                callees.insert(callee.to_string());
            }
        }
    }
    callees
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

fn parse_py_functions(source: &str) -> Vec<ParsedFn> {
    let Some(def_re) = PY_DEF_RE.as_ref() else {
        return Vec::new();
    };
    let lines: Vec<&str> = source.lines().collect();
    let mut out = Vec::new();

    for (idx, raw) in lines.iter().enumerate() {
        let Some(cap) = def_re.captures(raw.trim()) else {
            continue;
        };
        let name = cap[1].to_string();
        let def_indent = indent_width(raw);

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

        let mut end_idx = body_start;
        while end_idx < lines.len() {
            let line = lines[end_idx];
            let lt = line.trim();
            if !lt.is_empty() && !lt.starts_with('#') && indent_width(line) <= def_indent {
                break;
            }
            end_idx += 1;
        }

        let body = &lines[body_start..end_idx];
        let sloc = body
            .iter()
            .filter(|l| {
                let t = l.trim();
                !t.is_empty() && !t.starts_with('#')
            })
            .count();
        let cleaned = strip_strings_and_comments(body);
        let (raw_cc, dispatch_adjusted_cc) = measure_body_cc(&cleaned);

        out.push(ParsedFn {
            callees: collect_callees(&cleaned, &name),
            name,
            line: idx + 1,
            sloc,
            raw_cc,
            dispatch_adjusted_cc,
            cut: count_cut(&header),
        });
    }
    out
}

fn is_anchored_name(name: &str) -> bool {
    name == "main" || name.starts_with("test_") || (name.starts_with("__") && name.ends_with("__"))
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

fn fold_cc(
    idx: usize,
    fns: &[ParsedFn],
    name_to_idx: &BTreeMap<String, usize>,
    transparent: &[bool],
    visiting: &mut Vec<bool>,
    folded: &mut Vec<String>,
) -> usize {
    if visiting[idx] {
        return fns[idx].dispatch_adjusted_cc;
    }
    visiting[idx] = true;
    let mut total = fns[idx].dispatch_adjusted_cc;
    for callee_name in &fns[idx].callees {
        let Some(&c_idx) = name_to_idx.get(callee_name) else {
            continue;
        };
        if !transparent[c_idx] || visiting[c_idx] {
            continue;
        }
        let child_cc = fold_cc(c_idx, fns, name_to_idx, transparent, visiting, folded);
        total += child_cc.saturating_sub(1);
        folded.push(fns[c_idx].name.clone());
    }
    visiting[idx] = false;
    total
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
        .map(|(i, f)| {
            let is_public_sibling = i >= primary_count && !f.name.starts_with('_');
            !is_public_sibling
                && in_degree[i] == 1
                && !is_anchored_name(&f.name)
                && (f.cut > TRANSPARENT_CUT_THRESHOLD || f.sloc <= TRANSPARENT_MICRO_SLOC)
        })
        .collect();
    let anchors = tarjan_cycle_anchors(fns, name_to_idx, &transparent);
    for (slot, anchored) in transparent.iter_mut().zip(anchors) {
        if anchored {
            *slot = false;
        }
    }
    (in_degree, transparent)
}

fn analyze_gauge_with_siblings(source: &str, sibling_sources: &[String]) -> Vec<GaugeFn> {
    let mut fns = parse_py_functions(source);
    let primary_count = fns.len();
    if primary_count == 0 {
        return Vec::new();
    }
    for sibling in sibling_sources {
        fns.extend(parse_py_functions(sibling));
    }
    let name_to_idx = build_name_index(&fns, primary_count);
    let (in_degree, transparent) = compute_transparency(&fns, &name_to_idx, primary_count);

    let mut results = Vec::with_capacity(primary_count);
    for (i, f) in fns.iter().take(primary_count).enumerate() {
        let mut visiting = vec![false; fns.len()];
        let mut folded = Vec::new();
        let effective_cc = fold_cc(
            i,
            &fns,
            &name_to_idx,
            &transparent,
            &mut visiting,
            &mut folded,
        );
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
        });
    }
    results
}

/// Computes gauge-invariant complexity for every Python function in `source`.
pub fn analyze_python_gauge(source: &str) -> Vec<GaugeFn> {
    analyze_gauge_with_siblings(source, &[])
}

fn format_gauge_findings(path: &str, gauges: Vec<GaugeFn>, limit: usize) -> Vec<String> {
    let mut findings = Vec::new();
    for f in gauges {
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

fn is_sibling_python_file(sib: &Path, target: &Path) -> bool {
    if !sib.is_file() || sib == target {
        return false;
    }
    let Some(name) = sib.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    name.ends_with(".py") && !name.starts_with("__") && !crate::testgate::is_test_path(name)
}

fn read_sibling_python_sources(root: &Path, path: &str) -> Vec<String> {
    let target = root.join(path);
    let Some(entries) = target.parent().and_then(|dir| std::fs::read_dir(dir).ok()) else {
        return Vec::new();
    };
    let mut candidates: Vec<std::path::PathBuf> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|sib| is_sibling_python_file(sib, &target))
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
    if !path.ends_with(".py") || crate::testgate::is_test_path(path) {
        return Vec::new();
    }
    format_gauge_findings(path, analyze_python_gauge(source), limit)
}

/// Package-aware gauge-invariant complexity check: also folds single-caller sibling-module
/// helpers so moving a 1-caller helper to another file does not hide its complexity.
pub fn check_cc_gauge_in_package(
    root: &Path,
    path: &str,
    source: &str,
    limit: usize,
) -> Vec<String> {
    if !path.ends_with(".py") || crate::testgate::is_test_path(path) {
        return Vec::new();
    }
    let siblings = read_sibling_python_sources(root, path);
    format_gauge_findings(path, analyze_gauge_with_siblings(source, &siblings), limit)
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
