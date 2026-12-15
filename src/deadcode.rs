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

fn leading_spaces(raw: &str) -> usize {
    raw.bytes()
        .take_while(|&b| b == b' ' || b == b'\t')
        .map(|b| if b == b'\t' { 4 } else { 1 })
        .sum()
}

fn is_indented_py_private_def(raw: &str, trimmed: &str) -> bool {
    (raw.starts_with(' ') || raw.starts_with('\t'))
        && trimmed
            .strip_prefix("async def ")
            .or_else(|| trimmed.strip_prefix("def "))
            .is_some_and(|rest| rest.starts_with('_') && !rest.starts_with("__"))
}

fn header_end_line(lines: &[&str], start: usize, limit: usize) -> usize {
    let mut depth = 0i32;
    for (i, raw) in lines.iter().enumerate().take(limit).skip(start) {
        let code = raw.split("//").next().unwrap_or(raw);
        let code = code.split('#').next().unwrap_or(code);
        for b in code.bytes() {
            match b {
                b'(' => depth += 1,
                b')' => depth -= 1,
                _ => {}
            }
        }
        if depth <= 0 {
            return i + 1;
        }
    }
    start + 1
}

fn extract_internal_fns(text: &str) -> Vec<InternalFn> {
    let lines = py::splitlines(text, false);
    let mut headers: Vec<(usize, usize, String)> = Vec::new();
    let mut stop = lines.len();
    for (i, raw) in lines.iter().enumerate() {
        let trimmed = raw.trim();
        if trimmed == "#[cfg(test)]" {
            stop = i;
            break;
        }
        let indented = raw.starts_with(' ') || raw.starts_with('\t');
        if indented && !is_indented_py_private_def(raw, trimmed) {
            continue;
        }
        let prev = i.checked_sub(1).map_or("", |p| lines[p].trim());
        if let Some(name) = parse_internal_header(trimmed, prev) {
            headers.push((i, leading_spaces(raw), name));
        }
    }
    let mut out = Vec::new();
    for (idx, (start, fn_indent, name)) in headers.iter().enumerate() {
        let limit = headers
            .get(idx + 1)
            .map_or(stop, |(next, _, _)| *next)
            .min(stop);
        let body_start = header_end_line(&lines, *start, limit);
        let mut body_lines = Vec::new();
        let mut end_idx = limit;
        for (offset, raw) in lines[body_start..limit].iter().enumerate() {
            let t = raw.trim();
            if t.is_empty() || t.starts_with("//") || t.starts_with('#') {
                continue;
            }
            if leading_spaces(raw) <= *fn_indent {
                end_idx = body_start + offset + usize::from(t == "}");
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
    strip_slash_comment: bool,
) -> (usize, usize) {
    let mut total = 0usize;
    let mut direct_calls = 0usize;
    for (idx, raw) in lines.iter().enumerate() {
        let ln = idx + 1;
        if ln >= own_start_1 && ln <= own_end_1 {
            continue;
        }
        let code_part = if strip_slash_comment {
            raw.split("//").next().unwrap_or(raw)
        } else {
            raw
        };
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
    let strip_slash = !relative.ends_with(".py");
    let (external_refs, direct_calls) =
        count_external_code_refs(after_lines, &f.name, f.line, f.end_line, strip_slash);
    if external_refs == 0 && !relative.ends_with(".go") {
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

fn is_dispatch_target_path(path: &str) -> bool {
    if is_test_path(path) {
        return false;
    }
    let lower = path.to_ascii_lowercase();
    [".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"]
        .iter()
        .any(|ext| lower.ends_with(ext))
}

fn any_fn_name(trimmed: &str) -> Option<&str> {
    const PREFIXES: [&str; 6] = [
        "async def ",
        "def ",
        "export async function ",
        "export function ",
        "async function ",
        "function ",
    ];
    let rest = PREFIXES.iter().find_map(|p| trimmed.strip_prefix(p))?;
    let name = rest.split(['(', '<', ' ']).next()?.trim();
    let valid = !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    valid.then_some(name)
}

fn collect_defined_fns(lines: &[&str]) -> HashSet<String> {
    lines
        .iter()
        .filter_map(|raw| any_fn_name(raw.trim()).map(String::from))
        .collect()
}

fn is_callable_entry_value(val: &str, defined_fns: &HashSet<String>) -> bool {
    let v = val.trim().trim_end_matches(',').trim();
    if v.is_empty() {
        return false;
    }
    if v.starts_with("lambda ") || v.starts_with("lambda:") || v.contains("=>") {
        return true;
    }
    if v.contains('(') || v.contains(' ') {
        return false;
    }
    let target = v
        .strip_prefix("self.")
        .or_else(|| v.strip_prefix("cls."))
        .or_else(|| v.strip_prefix("this."))
        .unwrap_or(v);
    defined_fns.contains(target)
}

fn entry_value_after_colon(trimmed: &str) -> Option<&str> {
    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b == b'\'' {
            i += 1;
            while i < bytes.len() && bytes[i] != b {
                i += if bytes[i] == b'\\' { 2 } else { 1 };
            }
            i = (i + 1).min(bytes.len());
            continue;
        }
        if b == b':' {
            return Some(&trimmed[i + 1..]);
        }
        i += 1;
    }
    None
}

fn strip_line_comment_text(raw: &str) -> &str {
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b == b'\'' {
            i += 1;
            while i < bytes.len() && bytes[i] != b {
                i += if bytes[i] == b'\\' { 2 } else { 1 };
            }
            i = (i + 1).min(bytes.len());
            continue;
        }
        if b == b'#' || (b == b'/' && bytes.get(i + 1) == Some(&b'/')) {
            return &raw[..i];
        }
        i += 1;
    }
    raw
}

fn brace_after_assign(trimmed: &str) -> Option<usize> {
    if trimmed.starts_with("if ") {
        return None;
    }
    let code = strip_line_comment_text(trimmed);
    let eq = code.find('=')?;
    if code.as_bytes().get(eq + 1) == Some(&b'=')
        || (eq > 0 && matches!(code.as_bytes()[eq - 1], b'!' | b'<' | b'>'))
    {
        return None;
    }
    let rel = code[eq + 1..].find('{')?;
    Some(eq + 1 + rel)
}

fn scan_brace_chunk(code: &str, depth: &mut usize, body: &mut String) -> bool {
    let bytes = code.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b == b'\'' {
            let start = i;
            i += 1;
            while i < bytes.len() && bytes[i] != b {
                i += if bytes[i] == b'\\' { 2 } else { 1 };
            }
            i = (i + 1).min(bytes.len());
            body.push_str(&code[start..i]);
            continue;
        }
        if b == b'{' {
            *depth += 1;
        } else if b == b'}' {
            *depth -= 1;
            if *depth == 0 {
                return true;
            }
        }
        body.push(b as char);
        i += 1;
    }
    false
}

fn collect_brace_body(lines: &[&str], open_idx: usize, open_col: usize) -> Option<(String, usize)> {
    let mut body = String::new();
    let mut depth = 1usize;
    let limit = (open_idx + 60).min(lines.len());
    for (offset, raw) in lines[open_idx..limit].iter().enumerate() {
        let trimmed = raw.trim();
        let slice = if offset == 0 {
            &trimmed[open_col + 1..]
        } else {
            trimmed
        };
        if scan_brace_chunk(strip_line_comment_text(slice), &mut depth, &mut body) {
            return Some((body, open_idx + offset + 1));
        }
        body.push(' ');
    }
    None
}

fn extract_assign_var(trimmed: &str) -> Option<String> {
    let lhs = trimmed.split_once('=')?.0.trim();
    let lhs_no_type = lhs.split(':').next().unwrap_or(lhs).trim();
    let ident = lhs_no_type
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .rfind(|part| !part.is_empty())?;
    let first = ident.bytes().next()?;
    (first.is_ascii_alphabetic() || first == b'_').then(|| ident.to_string())
}

fn to_upper_snake(ident: &str) -> String {
    let mut out = String::with_capacity(ident.len() + 4);
    let mut prev_lower = false;
    for ch in ident.chars() {
        if ch.is_ascii_uppercase() && prev_lower {
            out.push('_');
        }
        out.push(ch.to_ascii_uppercase());
        prev_lower = ch.is_ascii_lowercase() || ch.is_ascii_digit();
    }
    out
}

fn split_top_level_entries(body: &str) -> Vec<&str> {
    let bytes = body.as_bytes();
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut paren = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b == b'\'' {
            i += 1;
            while i < bytes.len() && bytes[i] != b {
                i += if bytes[i] == b'\\' { 2 } else { 1 };
            }
            i = (i + 1).min(bytes.len());
            continue;
        }
        match b {
            b'(' | b'[' | b'{' => paren += 1,
            b')' | b']' | b'}' => paren = paren.saturating_sub(1),
            b',' if paren == 0 => {
                let part = body[start..i].trim();
                if !part.is_empty() {
                    out.push(part);
                }
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    let tail = body[start..].trim();
    if !tail.is_empty() {
        out.push(tail);
    }
    out
}

fn scan_dispatch_literal(
    lines: &[&str],
    open_idx: usize,
    open_col: usize,
    defined_fns: &HashSet<String>,
) -> Option<(usize, usize)> {
    let (body, end_line) = collect_brace_body(lines, open_idx, open_col)?;
    let entries = split_top_level_entries(&body);
    if entries.len() < 4 {
        return None;
    }
    let all_callable = entries.iter().all(|entry| {
        entry_value_after_colon(entry).is_some_and(|val| is_callable_entry_value(val, defined_fns))
    });
    all_callable.then_some((entries.len(), end_line))
}

fn find_rebuilt_dispatch_tables(text: &str) -> Vec<(String, usize, usize, usize, Option<String>)> {
    let lines = py::splitlines(text, false);
    let defined_fns = collect_defined_fns(&lines);
    let mut cur_fn: Option<(String, usize)> = None;
    let mut found = Vec::new();
    for (idx, raw) in lines.iter().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        let indent = leading_spaces(raw);
        if let Some((_, fn_indent)) = &cur_fn
            && indent <= *fn_indent
        {
            cur_fn = None;
        }
        if let Some(name) = any_fn_name(trimmed) {
            cur_fn = (!matches!(name, "__init__" | "constructor")).then(|| (name.into(), indent));
            continue;
        }
        let Some((ref fn_name, _)) = cur_fn else {
            continue;
        };
        if let Some(open_col) = brace_after_assign(trimmed)
            && let Some((entries, end_line)) =
                scan_dispatch_literal(&lines, idx, open_col, &defined_fns)
        {
            found.push((
                fn_name.clone(),
                idx + 1,
                end_line,
                entries,
                extract_assign_var(trimmed),
            ));
        }
    }
    found
}

/// Detects newly added callable dispatch tables rebuilt inside a function body on every call.
pub fn check_rebuilt_dispatch_tables(
    relative: &str,
    before: &str,
    after: &str,
) -> Vec<DeadCodeFinding> {
    if !is_dispatch_target_path(relative) {
        return Vec::new();
    }
    let old_fns: HashSet<String> = find_rebuilt_dispatch_tables(before)
        .into_iter()
        .map(|(name, _, _, _, _)| name)
        .collect();
    find_rebuilt_dispatch_tables(after)
        .into_iter()
        .filter(|(name, _, _, _, _)| !old_fns.contains(name))
        .map(|(fn_name, line, end_line, entries, var)| {
            let msg = match var {
                Some(var_name) => {
                    let const_name = to_upper_snake(&var_name);
                    format!(
                        "dispatch table `{var_name}` ({entries} handlers, L{line}-L{end_line}) rebuilt per call in `{fn_name}`; hoist to module-level `{const_name}`"
                    )
                }
                None => format!(
                    "dispatch table ({entries} handlers, L{line}-L{end_line}) rebuilt per call in `{fn_name}`; hoist to module-level constant"
                ),
            };
            DeadCodeFinding {
                line,
                rule: "loki/rebuilt-dispatch-table",
                message: msg,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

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

    fn sprawl_count(path: &str, after: &str) -> usize {
        check_dead_and_wrappers(path, "", after)
            .iter()
            .filter(|f| matches!(f.rule, "loki/micro-helper-sprawl"))
            .count()
    }

    #[test]
    fn multi_line_python_signatures_measure_the_real_body() {
        let long = "\
class View:
    def _parse_form(
        self, form: dict, strict: bool = False
    ) -> dict:
        out = {}
        for key, value in form.items():
            out[key] = value.strip()
        if strict:
            out.pop(\"csrf\", None)
        return out

    def _describe_access(
        self,
        actor: str,
    ) -> str:
        parts = [actor]
        parts.append(\"read\")
        parts.append(\"write\")
        joined = \", \".join(parts)
        return joined

    def _example_paths(
        self, base: str
    ) -> list[str]:
        paths = []
        for suffix in (\"a\", \"b\"):
            paths.append(base + suffix)
        paths.sort()
        return paths

    def run(self, form):
        return self._parse_form(form), self._describe_access(\"x\"), self._example_paths(\"/\")
";
        assert_eq!(
            sprawl_count("view.py", long),
            0,
            "multi-line signatures with long bodies are not micro-helpers"
        );

        let short = "\
class View:
    def _step_a(
        self, x: int
    ) -> int:
        y = x + 1
        return y * 2

    def _step_b(
        self, x: int
    ) -> int:
        y = x - 1
        return y * 3

    def _step_c(
        self, x: int
    ) -> int:
        y = x + 5
        return y // 2

    def run(self, x):
        return self._step_a(x) + self._step_b(x) + self._step_c(x)
";
        assert_eq!(
            sprawl_count("view.py", short),
            1,
            "multi-line signatures with <=3-line bodies are still micro-helpers"
        );
    }

    #[test]
    fn multi_line_rust_signatures_measure_the_real_body() {
        let src = "\
fn step_a(
    x: i32,
    y: i32,
) -> i32 {
    let a = x + y;
    let b = a * 2;
    let c = b - 1;
    c + a
}

fn step_b(
    x: i32,
) -> i32 {
    let a = x + 1;
    let b = a * 3;
    let c = b - 2;
    c + a
}

fn step_c(
    x: i32, // comment (unbalanced
) -> i32 {
    let a = x + 5;
    let b = a / 2;
    let c = b - 3;
    c + a
}

pub fn run(x: i32) -> i32 {
    step_a(x, 1) + step_b(x) + step_c(x)
}
";
        assert_eq!(
            sprawl_count("lib.rs", src),
            0,
            "multi-line Rust signatures with long bodies are not micro-helpers"
        );
    }

    #[test]
    fn flags_private_method_sprawl() {
        let cls = "\
class Runner:
    def _step_a(self, x):
        y = x + 1
        return y * 2

    def _step_b(self, x):
        y = x - 1
        return y * 3

    def _step_c(self, x):
        y = x + 5
        return y // 2

    def run(self, x):
        return self._step_a(x) + self._step_b(x) + self._step_c(x)
";
        let findings = check_dead_and_wrappers("runner.py", "", cls);
        assert!(
            findings
                .iter()
                .any(|f| f.rule == "loki/micro-helper-sprawl"),
            "{findings:?}"
        );
        assert!(
            !findings.iter().any(|f| f.message.contains("`run`")),
            "public methods must not be flagged as unwired: {findings:?}"
        );
    }

    #[test]
    fn flags_rebuilt_dispatch_table() {
        let rebuilt = "\
class Evaluator:
    def evaluate(self, node):
        handlers = {
            \"lit\": lambda n: n.value,
            \"var\": self.variable,
            \"list\": self.list_value,
            \"index\": self.index_value,
        }
        return handlers[node.kind](node)

    def variable(self, node):
        return node.name

    def list_value(self, node):
        return []

    def index_value(self, node):
        return 0
";
        let findings = check_rebuilt_dispatch_tables("pipe_eval.py", "", rebuilt);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].rule, "loki/rebuilt-dispatch-table");
        assert!(findings[0].message.contains("`evaluate`"), "{findings:?}");
        assert!(check_rebuilt_dispatch_tables("pipe_eval.py", rebuilt, rebuilt).is_empty());

        let safe = "\
class Evaluator:
    def __init__(self):
        self.handlers = {
            \"lit\": lambda n: n.value,
            \"var\": self.variable,
            \"list\": self.list_value,
            \"index\": self.index_value,
        }

    def to_dict(self):
        data = {
            \"id\": self.id,
            \"name\": self.name,
            \"email\": self.email,
            \"role\": self.role,
        }
        return data

    def variable(self, node):
        return node.name

    def list_value(self, node):
        return []

    def index_value(self, node):
        return 0
";
        assert!(
            check_rebuilt_dispatch_tables("pipe_eval.py", "", safe).is_empty(),
            "__init__ tables and data dicts must not be flagged"
        );

        let packed = "\
def eval_var(n): return n
def eval_attr(n): return n
def eval_index(n): return n
def eval_call(n): return n

def evaluate(node):
    handlers = {\"var\": eval_var, \"attr\": eval_attr,
                \"index\": eval_index, \"call\": eval_call}
    return handlers[node.kind](node)
";
        let packed_hits = check_rebuilt_dispatch_tables("pipe_eval.py", "", packed);
        assert_eq!(packed_hits.len(), 1, "{packed_hits:?}");
        assert_eq!(packed_hits[0].rule, "loki/rebuilt-dispatch-table");
    }
}
