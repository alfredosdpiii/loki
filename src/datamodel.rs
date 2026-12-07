//! Deterministic data-modeling guardrails: catches repeated parameter clumps and ad-hoc
//! stringly-typed dict records that should be modeled as named types (`@dataclass`, `struct`,
//! `NamedTuple`, or `TypedDict`).

use crate::py;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataModelFinding {
    pub line: usize,
    pub rule: &'static str,
    pub message: String,
}

fn is_test_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.contains("/test")
        || lower.starts_with("test/")
        || lower.starts_with("tests/")
        || lower.starts_with("test_")
        || lower.contains("_test.")
        || lower.contains(".test.")
        || lower.contains(".spec.")
}

fn is_clump_target_path(path: &str) -> bool {
    if is_test_path(path) {
        return false;
    }
    let lower = path.to_ascii_lowercase();
    [
        ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".rs", ".go", ".ex", ".exs",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}

fn is_record_target_path(path: &str) -> bool {
    if is_test_path(path) {
        return false;
    }
    let lower = path.to_ascii_lowercase();
    [
        ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".ex", ".exs",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}

fn extract_param_slice(trimmed: &str) -> Option<&str> {
    const PREFIXES: [&str; 11] = [
        "pub async fn ",
        "pub(crate) fn ",
        "pub fn ",
        "async fn ",
        "fn ",
        "async def ",
        "defp ",
        "def ",
        "func ",
        "export function ",
        "function ",
    ];
    let rest = PREFIXES.iter().find_map(|p| trimmed.strip_prefix(p))?;
    let (_, after_open) = rest.split_once('(')?;
    let (params, _) = after_open.split_once(')')?;
    Some(params)
}

fn normalize_param_name(raw: &str) -> Option<String> {
    let without_elixir_default = raw.split("\\\\").next()?.trim();
    let without_default = without_elixir_default.split('=').next()?.trim();
    let without_type = without_default.split(':').next()?.trim();
    let cleaned = without_type
        .trim_start_matches('*')
        .trim_start_matches('&')
        .trim_start_matches("mut ")
        .trim_end_matches('?')
        .trim();
    let ident = cleaned.split_whitespace().next()?;
    let valid = !ident.is_empty()
        && ident
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if !valid || matches!(ident, "self" | "cls" | "this") {
        return None;
    }
    Some(ident.to_string())
}

fn collect_data_clumps(text: &str) -> BTreeMap<Vec<String>, (usize, usize)> {
    let mut groups: BTreeMap<Vec<String>, (usize, usize)> = BTreeMap::new();
    for (idx, raw) in py::splitlines(text, false).into_iter().enumerate() {
        let trimmed = raw.trim();
        if trimmed == "#[cfg(test)]" {
            break;
        }
        let Some(param_slice) = extract_param_slice(trimmed) else {
            continue;
        };
        let params: Vec<String> = param_slice
            .split(',')
            .filter_map(normalize_param_name)
            .collect();
        if params.len() < 3 || params.iter().all(|p| p.len() == 1) {
            continue;
        }
        let entry = groups.entry(params).or_insert((idx + 1, 0));
        entry.1 += 1;
    }
    groups.retain(|_, &mut (_, count)| count >= 5);
    groups
}

/// Detects newly introduced parameter clumps (`>= 5` functions sharing the same `>= 3` params).
pub fn check_data_clumps(relative: &str, before: &str, after: &str) -> Vec<DataModelFinding> {
    if !is_clump_target_path(relative) {
        return Vec::new();
    }
    let old = collect_data_clumps(before);
    let mut out = Vec::new();
    for (params, (line, count)) in collect_data_clumps(after) {
        if old.contains_key(&params) {
            continue;
        }
        let sig = params.join(", ");
        out.push(DataModelFinding {
            line,
            rule: "loki/data-clump",
            message: format!(
                "({sig}) repeated across {count} functions; group into a dataclass/struct or method"
            ),
        });
    }
    out
}

#[derive(Default)]
struct DictRecordUsage {
    first_line: usize,
    keys: BTreeSet<String>,
    hits: usize,
    tag_checked: bool,
}

fn is_benign_dict_ident(ident: &str) -> bool {
    ident.len() < 2
        || matches!(
            ident,
            "env"
                | "environ"
                | "headers"
                | "request"
                | "req"
                | "response"
                | "res"
                | "params"
                | "kwargs"
                | "options"
                | "opts"
                | "config"
                | "cfg"
                | "settings"
                | "meta"
                | "metadata"
                | "cache"
                | "store"
                | "session"
                | "cookies"
                | "query"
                | "body"
                | "payload"
                | "json"
                | "data"
                | "row"
                | "rows"
                | "record"
                | "result"
                | "results"
                | "output"
                | "state"
                | "ctx"
                | "context"
                | "self"
                | "cls"
                | "this"
                | "vars"
                | "variables"
                | "globals"
                | "locals"
                | "attrs"
                | "props"
                | "fields"
                | "extra"
                | "labels"
                | "tags"
                | "annotations"
                | "metrics"
                | "stats"
                | "counts"
                | "totals"
                | "errors"
                | "warnings"
                | "messages"
                | "events"
                | "items"
                | "values"
                | "entries"
                | "args"
                | "argv"
                | "os"
                | "sys"
                | "re"
        )
}

fn is_ident_key(key: &str) -> bool {
    let len = key.len();
    (2..=24).contains(&len)
        && key.bytes().next().is_some_and(|b| b.is_ascii_alphabetic())
        && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn parse_string_subscript(line: &str, open_bracket: usize) -> Option<(&str, usize)> {
    let bytes = line.as_bytes();
    if bytes.get(open_bracket) != Some(&b'[') {
        return None;
    }
    let quote = *bytes.get(open_bracket + 1)?;
    if quote != b'"' && quote != b'\'' {
        return None;
    }
    let start = open_bracket + 2;
    let mut end = start;
    while end < bytes.len() && bytes[end] != quote {
        if bytes[end] == b'\\' {
            return None;
        }
        end += 1;
    }
    if bytes.get(end) != Some(&quote) || bytes.get(end + 1) != Some(&b']') {
        return None;
    }
    let key = &line[start..end];
    is_ident_key(key).then_some((key, end + 1))
}

fn is_dict_tag_check(line: &str, close_bracket: usize, key: &str) -> bool {
    if !matches!(key, "kind" | "type" | "tag" | "op") {
        return false;
    }
    let after = line[close_bracket + 1..].trim_start();
    const OPS: [&str; 8] = [
        "== \"", "== '", "!= \"", "!= '", "=== \"", "=== '", "!== \"", "!== '",
    ];
    OPS.iter().any(|op| after.starts_with(op))
}

fn strip_comment(raw: &str, is_py: bool) -> &str {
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
        let comment = if is_py {
            b == b'#'
        } else {
            b == b'/' && bytes.get(i + 1) == Some(&b'/')
        };
        if comment {
            return &raw[..i];
        }
        i += 1;
    }
    raw
}

fn scan_dict_record_line(
    line: &str,
    line_no: usize,
    usage: &mut BTreeMap<String, DictRecordUsage>,
) {
    let bytes = line.as_bytes();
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
        if !(b.is_ascii_alphabetic() || b == b'_') {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
            i += 1;
        }
        let Some((key, close)) = parse_string_subscript(line, i) else {
            continue;
        };
        let ident = &line[start..i];
        i = close + 1;
        if is_benign_dict_ident(ident) {
            continue;
        }
        let entry = usage.entry(ident.to_string()).or_default();
        if entry.first_line == 0 {
            entry.first_line = line_no;
        }
        entry.keys.insert(key.to_string());
        entry.hits += 1;
        entry.tag_checked |= is_dict_tag_check(line, close, key);
    }
}

fn collect_stringly_records(text: &str, is_py: bool) -> BTreeMap<String, DictRecordUsage> {
    let mut usage = BTreeMap::new();
    for (idx, raw) in py::splitlines(text, false).into_iter().enumerate() {
        let code = strip_comment(raw, is_py);
        if code.contains('[') {
            scan_dict_record_line(code, idx + 1, &mut usage);
        }
    }
    usage.retain(|_, u| {
        let distinct = u.keys.len();
        (u.tag_checked && distinct >= 2 && u.hits >= 4) || (distinct >= 4 && u.hits >= 8)
    });
    usage
}

/// Detects newly introduced ad-hoc stringly-typed dict records (`node["kind"]`, `node["left"]`).
pub fn check_stringly_typed_records(
    relative: &str,
    before: &str,
    after: &str,
) -> Vec<DataModelFinding> {
    if !is_record_target_path(relative) {
        return Vec::new();
    }
    let is_py = relative.to_ascii_lowercase().ends_with(".py");
    let old = collect_stringly_records(before, is_py);
    let mut out = Vec::new();
    for (ident, u) in collect_stringly_records(after, is_py) {
        if old.contains_key(&ident) {
            continue;
        }
        let keys: Vec<&str> = u.keys.iter().take(4).map(String::as_str).collect();
        let preview = keys.join(", ");
        let hits = u.hits;
        let msg = format!(
            "dict `{ident}` indexed with keys ({preview}; {hits} hits); use a @dataclass or class"
        );
        out.push(DataModelFinding {
            line: u.first_line,
            rule: "loki/stringly-typed-record",
            message: msg,
        });
    }
    out
}

fn py_indent(raw: &str) -> usize {
    raw.bytes()
        .take_while(|&b| b == b' ' || b == b'\t')
        .map(|b| if b == b'\t' { 4 } else { 1 })
        .sum()
}

fn is_typed_record_class(trimmed: &str, prev_was_dataclass: bool) -> Option<String> {
    let rest = trimmed.strip_prefix("class ")?;
    let name = rest.split(['(', ':', ' ']).next()?.trim();
    if name.is_empty() {
        return None;
    }
    let is_named_record =
        prev_was_dataclass || rest.contains("NamedTuple") || rest.contains("TypedDict");
    is_named_record.then(|| name.to_string())
}

fn is_untyped_field_annotation(raw_ann: &str) -> bool {
    let cleaned = raw_ann
        .split('#')
        .next()
        .unwrap_or(raw_ann)
        .trim()
        .trim_end_matches("| None")
        .trim_start_matches("None |")
        .trim();
    matches!(
        cleaned,
        "Any"
            | "typing.Any"
            | "object"
            | "tuple"
            | "dict"
            | "list"
            | "set"
            | "tuple[Any, ...]"
            | "dict[str, Any]"
            | "list[Any]"
    )
}

fn collect_untyped_record_fields(text: &str) -> BTreeMap<(String, String), (usize, String)> {
    let mut out = BTreeMap::new();
    let mut prev_dataclass = false;
    let mut cur_class: Option<(String, usize)> = None;
    for (idx, raw) in py::splitlines(text, false).into_iter().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = py_indent(raw);
        if let Some((_, cls_indent)) = &cur_class
            && (indent <= *cls_indent
                || trimmed.starts_with("def ")
                || trimmed.starts_with("async def ")
                || trimmed.starts_with('@'))
        {
            cur_class = None;
        }
        if trimmed.starts_with("@dataclass") {
            prev_dataclass = true;
            continue;
        }
        if let Some(cls_name) = is_typed_record_class(trimmed, prev_dataclass) {
            cur_class = Some((cls_name, indent));
            prev_dataclass = false;
            continue;
        }
        prev_dataclass = false;
        let Some((ref cls_name, _)) = cur_class else {
            continue;
        };
        let Some((lhs, rhs)) = trimmed.split_once(':') else {
            continue;
        };
        let field = lhs.trim();
        if !field
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            continue;
        }
        let ann = rhs.split('=').next().unwrap_or(rhs).trim();
        if is_untyped_field_annotation(ann) {
            out.insert((cls_name.clone(), field.into()), (idx + 1, ann.into()));
        }
    }
    out
}

/// Detects newly introduced bare `tuple`/`dict`/`list`/`Any` fields on `@dataclass`/`NamedTuple`/`TypedDict`.
pub fn check_untyped_record_fields(
    relative: &str,
    before: &str,
    after: &str,
) -> Vec<DataModelFinding> {
    if is_test_path(relative) || !relative.to_ascii_lowercase().ends_with(".py") {
        return Vec::new();
    }
    let old = collect_untyped_record_fields(before);
    let mut out = Vec::new();
    for ((cls, field), (line, ann)) in collect_untyped_record_fields(after) {
        if old.contains_key(&(cls.clone(), field.clone())) {
            continue;
        }
        let msg = format!(
            "untyped field `{cls}.{field}: {ann}`; parameterize container or use typed variant"
        );
        out.push(DataModelFinding {
            line,
            rule: "loki/untyped-record-field",
            message: msg,
        });
    }
    out
}

fn has_bare_object_annotation(trimmed: &str) -> bool {
    let is_def = trimmed.starts_with("def ") || trimmed.starts_with("async def ");
    if !is_def || trimmed.contains("__eq__") || trimmed.contains("__ne__") {
        return false;
    }
    trimmed.contains(": object")
        || trimmed.contains(": Any")
        || trimmed.contains("-> object")
        || trimmed.contains("-> Any")
}

fn count_object_signatures(text: &str) -> (usize, usize) {
    let mut first_line = 0usize;
    let mut count = 0usize;
    for (idx, raw) in py::splitlines(text, false).into_iter().enumerate() {
        if has_bare_object_annotation(raw.trim()) {
            first_line = if first_line == 0 { idx + 1 } else { first_line };
            count += 1;
        }
    }
    (first_line, count)
}

fn has_bare_callable_token(code: &str) -> bool {
    let bytes = code.as_bytes();
    let needle = b"Callable";
    let mut i = 0usize;
    while i + needle.len() <= bytes.len() {
        let Some(pos) = code[i..].find("Callable") else {
            break;
        };
        let start = i + pos;
        let end = start + needle.len();
        let prev_ok =
            start == 0 || !(bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'_');
        let next = bytes.get(end).copied();
        let next_ok = next.is_none_or(|b| !(b.is_ascii_alphanumeric() || b == b'_' || b == b'['));
        if prev_ok && next_ok {
            return true;
        }
        i = end;
    }
    false
}

fn has_untyped_callable(trimmed: &str) -> bool {
    if trimmed.is_empty()
        || trimmed.starts_with('#')
        || trimmed.starts_with("from ")
        || trimmed.starts_with("import ")
        || trimmed.contains("isinstance(")
    {
        return false;
    }
    let code = strip_comment(trimmed, true);
    if !code.contains("Callable") {
        return false;
    }
    if code.contains("Callable[...") {
        return true;
    }
    (code.contains(':') || code.contains("->") || code.starts_with("type "))
        && has_bare_callable_token(code)
}

fn count_untyped_callables(text: &str) -> (usize, usize) {
    let mut first_line = 0usize;
    let mut count = 0usize;
    for (idx, raw) in py::splitlines(text, false).into_iter().enumerate() {
        if has_untyped_callable(raw.trim()) {
            first_line = if first_line == 0 { idx + 1 } else { first_line };
            count += 1;
        }
    }
    (first_line, count)
}

fn count_cast_calls(text: &str) -> (usize, usize) {
    let mut first_line = 0usize;
    let mut count = 0usize;
    for (idx, raw) in py::splitlines(text, false).into_iter().enumerate() {
        let trimmed = raw.trim();
        if trimmed.starts_with('#')
            || trimmed.starts_with("from ")
            || trimmed.starts_with("import ")
        {
            continue;
        }
        let hits = trimmed.matches("cast(").count();
        if hits > 0 {
            first_line = if first_line == 0 { idx + 1 } else { first_line };
            count += hits;
        }
    }
    (first_line, count)
}

fn parse_mixed_field_line(trimmed: &str) -> Option<(String, String)> {
    if trimmed.starts_with("def ") || trimmed.starts_with("async def ") {
        return None;
    }
    let (lhs, rhs) = trimmed.split_once(':')?;
    let field = lhs.trim();
    if field.is_empty()
        || !field
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return None;
    }
    let ann = rhs.split('=').next().unwrap_or("").trim();
    let parts: Vec<&str> = ann.split('|').map(str::trim).collect();
    let has_str = parts.contains(&"str");
    let has_scalar = parts.iter().any(|p| matches!(*p, "int" | "float" | "bool"));
    (parts.len() >= 2 && has_str && has_scalar).then(|| (field.to_string(), ann.to_string()))
}

fn collect_mixed_raw_parsed_fields(text: &str) -> BTreeMap<(String, String), (usize, String)> {
    let mut out = BTreeMap::new();
    let mut active_class: Option<(String, usize)> = None;
    for (idx, raw) in py::splitlines(text, false).into_iter().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = raw.len() - raw.trim_start().len();
        if let Some(rest) = trimmed.strip_prefix("class ") {
            let name = rest.split(['(', ':']).next().unwrap_or("").trim();
            active_class = (!name.is_empty()).then(|| (name.to_string(), indent));
            continue;
        }
        let Some((ref cls, cls_indent)) = active_class else {
            continue;
        };
        if indent <= cls_indent {
            active_class = None;
            continue;
        }
        if let Some((field, ann)) = parse_mixed_field_line(trimmed) {
            out.insert((cls.clone(), field), (idx + 1, ann));
        }
    }
    out
}

/// Flags loose Python typing workarounds: pervasive `: object`/`-> object` signatures,
/// repeated `typing.cast(...)` escapes, and mixed raw-string/parsed-scalar fields (`float | str`).
pub fn check_loose_python_types(
    relative: &str,
    before: &str,
    after: &str,
) -> Vec<DataModelFinding> {
    if !relative.ends_with(".py") || is_test_path(relative) {
        return Vec::new();
    }
    let mut out = Vec::new();
    let (obj_line, obj_count) = count_object_signatures(after);
    if obj_count >= 3 && count_object_signatures(before).1 < 3 {
        let message = format!(
            concat!(
                "{} functions use bare `object`/`Any` in signatures | Fix: define a typed ",
                "union alias (e.g. `type Value = ...`) instead of erasing types to `object`.",
            ),
            obj_count,
        );
        out.push(DataModelFinding {
            line: obj_line,
            rule: "loki/untyped-object-signature",
            message,
        });
    }
    let (cast_line, casts) = count_cast_calls(after);
    if casts >= 2 && count_cast_calls(before).1 < 2 {
        let message = format!(
            concat!(
                "{} `cast(...)` calls bypass static type checking | Fix: narrow with ",
                "`isinstance(...)` or use a typed dataclass/union instead of `cast(...)`.",
            ),
            casts,
        );
        out.push(DataModelFinding {
            line: cast_line,
            rule: "loki/python-cast-dodge",
            message,
        });
    }
    let (callable_line, callables) = count_untyped_callables(after);
    if callables > count_untyped_callables(before).1 {
        let message = format!(
            concat!(
                "{} untyped `Callable` / `Callable[..., ...]` annotation(s) erase handler ",
                "parameter types | Fix: specify exact parameter types (`Callable[[Arg], Ret]`) ",
                "or define a `Protocol`.",
            ),
            callables,
        );
        out.push(DataModelFinding {
            line: callable_line,
            rule: "loki/untyped-callable",
            message,
        });
    }
    let old_mixed = collect_mixed_raw_parsed_fields(before);
    for (key, (line, ann)) in collect_mixed_raw_parsed_fields(after) {
        if old_mixed.contains_key(&key) {
            continue;
        }
        let message = format!(
            concat!(
                "`{}.{}: {}` mixes raw template `str` with parsed scalar | Fix: resolve ",
                "templates at parse/bind time or store a typed expression wrapper.",
            ),
            key.0, key.1, ann,
        );
        out.push(DataModelFinding {
            line,
            rule: "loki/mixed-raw-parsed-field",
            message,
        });
    }
    out
}

fn is_mutator_method_name(name: &str) -> bool {
    if name.starts_with("__") {
        return true;
    }
    const PREFIXES: [&str; 13] = [
        "set_",
        "with_",
        "add_",
        "register_",
        "reset",
        "clear",
        "update",
        "init",
        "setup",
        "configure",
        "load",
        "bind",
        "parse",
    ];
    let bare = name.trim_start_matches('_');
    PREFIXES.iter().any(|p| bare.starts_with(p))
        || matches!(
            bare,
            "advance" | "consume" | "next" | "push" | "pop" | "emit" | "write" | "open" | "close"
        )
}

fn extract_self_assigned_attr(trimmed: &str) -> Option<String> {
    let rest = trimmed.strip_prefix("self.")?;
    let attr: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    let after = rest[attr.len()..].trim_start();
    let is_assign = after.starts_with('=') && !after.starts_with("==");
    (!attr.is_empty() && is_assign).then_some(attr)
}

fn flush_mutable_method(
    out: &mut BTreeMap<String, (usize, Vec<String>)>,
    current: &mut Option<(String, usize, usize, BTreeSet<String>)>,
) {
    let Some((name, line, _, attrs)) = current.take() else {
        return;
    };
    if attrs.len() >= 3 && !is_mutator_method_name(&name) {
        out.insert(name, (line, attrs.into_iter().collect()));
    }
}

fn parse_def_name(trimmed: &str) -> Option<String> {
    let rest = trimmed
        .strip_prefix("def ")
        .or_else(|| trimmed.strip_prefix("async def "))?;
    Some(rest.split('(').next().unwrap_or("").trim().to_string())
}

fn collect_mutable_call_methods(text: &str) -> BTreeMap<String, (usize, Vec<String>)> {
    let mut out = BTreeMap::new();
    let mut current: Option<(String, usize, usize, BTreeSet<String>)> = None;
    for (idx, raw) in py::splitlines(text, false).into_iter().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = raw.len() - raw.trim_start().len();
        if let Some(name) = parse_def_name(trimmed) {
            flush_mutable_method(&mut out, &mut current);
            current = (indent > 0).then(|| (name, idx + 1, indent, BTreeSet::new()));
            continue;
        }
        let Some((_, _, method_indent, ref mut attrs)) = current else {
            continue;
        };
        if indent <= method_indent {
            flush_mutable_method(&mut out, &mut current);
        } else if let Some(attr) = extract_self_assigned_attr(trimmed) {
            attrs.insert(attr);
        }
    }
    flush_mutable_method(&mut out, &mut current);
    out
}

/// Flags non-mutator methods that overwrite `>= 3` distinct `self.<attr>` fields per call
/// (scratchpad state on `self` instead of explicit parameters or a local context).
pub fn check_mutable_call_state(
    relative: &str,
    before: &str,
    after: &str,
) -> Vec<DataModelFinding> {
    if !relative.ends_with(".py") || is_test_path(relative) {
        return Vec::new();
    }
    let old = collect_mutable_call_methods(before);
    let mut out = Vec::new();
    for (method, (line, attrs)) in collect_mutable_call_methods(after) {
        if old.contains_key(&method) {
            continue;
        }
        let joined = attrs.join(", ");
        let message = format!(
            concat!(
                "`{}` overwrites {} `self` fields per call ({}) | Fix: pass per-call state ",
                "as parameters or a short-lived local context instead of mutating `self`.",
            ),
            method,
            attrs.len(),
            joined,
        );
        out.push(DataModelFinding {
            line,
            rule: "loki/mutable-call-state",
            message,
        });
    }
    out
}

fn count_anonymous_dispatch_handlers(text: &str) -> (usize, usize) {
    let mut first_line = 0usize;
    let mut count = 0usize;
    let mut saw_register = false;
    for (idx, raw) in py::splitlines(text, false).into_iter().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('@') {
            saw_register |= trimmed.contains(".register");
            continue;
        }
        if saw_register && (trimmed.starts_with("def _(") || trimmed.starts_with("async def _(")) {
            first_line = if first_line == 0 { idx + 1 } else { first_line };
            count += 1;
        }
        saw_register = false;
    }
    (first_line, count)
}

/// Flags `@*.register` singledispatch handlers named `_`, which erase frame names in tracebacks.
pub fn check_anonymous_dispatch_handlers(
    relative: &str,
    before: &str,
    after: &str,
) -> Vec<DataModelFinding> {
    if !relative.ends_with(".py") || is_test_path(relative) {
        return Vec::new();
    }
    let (line, count) = count_anonymous_dispatch_handlers(after);
    if count < 2 || count_anonymous_dispatch_handlers(before).1 >= 2 {
        return Vec::new();
    }
    let message = format!(
        concat!(
            "{} `@*.register` handlers are named `_`, erasing stack-trace frames ",
            "| Fix: give each handler a descriptive name (e.g. `_eval_binary`).",
        ),
        count,
    );
    vec![DataModelFinding {
        line,
        rule: "loki/anonymous-dispatch-handler",
        message,
    }]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_data_clump() {
        let clump = "\
def eval_a(node, ctx, enforce=False):
    return node

def eval_b(node, ctx, enforce):
    return node

def eval_c(node, ctx, enforce):
    return node

def eval_d(node, ctx, enforce):
    return node

def eval_e(node, ctx, enforce):
    return node
";
        let hits = check_data_clumps("pipe_eval.py", "", clump);
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert_eq!(hits[0].rule, "loki/data-clump");
        assert!(hits[0].message.contains("node, ctx, enforce"), "{hits:?}");
        assert!(check_data_clumps("pipe_eval.py", clump, clump).is_empty());

        let mut math = String::new();
        for idx in 0..5 {
            math.push_str(&format!("def vec_{idx}(x, y, z):\n    return x + y + z\n"));
        }
        assert!(check_data_clumps("math_ops.py", "", &math).is_empty());
    }

    #[test]
    fn flags_stringly_typed_record() {
        let ast_dict = "\
def evaluate(node):
    if node[\"kind\"] == \"binary\":
        return evaluate(node[\"left\"]) + evaluate(node[\"right\"])
    if node[\"kind\"] == \"lit\":
        return node[\"value\"]
";
        let hits = check_stringly_typed_records("eval.py", "", ast_dict);
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert_eq!(hits[0].rule, "loki/stringly-typed-record");
        assert!(hits[0].message.contains("`node`"), "{hits:?}");
        assert!(check_stringly_typed_records("eval.py", ast_dict, ast_dict).is_empty());

        let benign = "\
def handle(req, config):
    if config[\"kind\"] == \"prod\":
        return req[\"headers\"] + config[\"host\"] + config[\"port\"] + config[\"token\"]
";
        assert!(check_stringly_typed_records("app.py", "", benign).is_empty());
    }

    #[test]
    fn flags_untyped_dataclass_fields() {
        let untyped = "\
@dataclass
class Node:
    kind: str
    args: tuple = ()
    meta: dict = field(default_factory=dict)
";
        let hits = check_untyped_record_fields("parser.py", "", untyped);
        assert_eq!(hits.len(), 2, "{hits:?}");
        assert_eq!(hits[0].rule, "loki/untyped-record-field");
        assert!(check_untyped_record_fields("parser.py", untyped, untyped).is_empty());

        let typed = "\
@dataclass
class Binary:
    op: str
    left: Expr
    right: Expr
    tags: list[str] = field(default_factory=list)
";
        assert!(check_untyped_record_fields("parser.py", "", typed).is_empty());
    }

    #[test]
    fn flags_elixir_clumps_and_stringly_maps() {
        let elixir = "\
defmodule Orders do
  def calc_a(order, ledger, strict \\\\ false), do: order
  defp calc_b(order, ledger, strict), do: order
  defp calc_c(order, ledger, strict), do: order
  defp calc_d(order, ledger, strict), do: order
  defp calc_e(order, ledger, strict), do: order

  def dispatch(node) do
    if node[\"kind\"] == \"binary\" do
      node[\"left\"] + node[\"right\"]
    else
      node[\"value\"]
    end
  end
end
";
        let clumps = check_data_clumps("lib/orders.ex", "", elixir);
        assert_eq!(clumps.len(), 1, "{clumps:?}");
        assert_eq!(clumps[0].rule, "loki/data-clump");
        assert!(clumps[0].message.contains("order, ledger, strict"));

        let records = check_stringly_typed_records("lib/orders.ex", "", elixir);
        assert_eq!(records.len(), 1, "{records:?}");
        assert_eq!(records[0].rule, "loki/stringly-typed-record");
        assert!(records[0].message.contains("`node`"));
    }

    #[test]
    fn flags_loose_python_types_and_casts() {
        let src = "\
from typing import cast

@dataclass
class TaskSpec:
    timeout: float | str | None = None

def eval_a(val: object) -> object:
    return cast(dict[str, object], val)

def eval_b(val: object) -> object:
    return cast(list[object], val)

def eval_c(val: object) -> object:
    return val
";
        let hits = check_loose_python_types("eval.py", "", src);
        assert!(
            hits.iter()
                .any(|h| h.rule == "loki/untyped-object-signature"),
            "{hits:?}"
        );
        assert!(
            hits.iter().any(|h| h.rule == "loki/python-cast-dodge"),
            "{hits:?}"
        );
        assert!(
            hits.iter().any(|h| h.rule == "loki/mixed-raw-parsed-field"),
            "{hits:?}"
        );
        assert!(check_loose_python_types("eval.py", src, src).is_empty());

        let bad_callable = "\
from collections.abc import Callable
handlers: dict[str, Callable[..., int]] = {}
bare: dict[str, Callable] = {}
";
        let callable_hits = check_loose_python_types("dispatch.py", "", bad_callable);
        assert!(
            callable_hits
                .iter()
                .any(|h| h.rule == "loki/untyped-callable"),
            "{callable_hits:?}"
        );
        let ok_callable = "\
from collections.abc import Callable
handlers: dict[str, Callable[[str, int], bool]] = {}
zero_arg: Callable[[], None]
is_fn = isinstance(handlers, Callable)
";
        assert!(check_loose_python_types("dispatch.py", "", ok_callable).is_empty());
    }

    #[test]
    fn flags_mutable_per_call_self_state() {
        let src = "\
class TaskChecker:
    def __init__(self):
        self.in_requires = False
        self.body = []
        self.declared = set()

    def _check_body(self, body, declared):
        self.in_requires = True
        self.body = body
        self.declared = declared
        return len(self.body)
";
        let hits = check_mutable_call_state("validate.py", "", src);
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert_eq!(hits[0].rule, "loki/mutable-call-state");
        assert!(hits[0].message.contains("_check_body"), "{hits:?}");
        assert!(check_mutable_call_state("validate.py", src, src).is_empty());
    }

    #[test]
    fn flags_anonymous_dispatch() {
        let src = "\
class Eval:
    @singledispatchmethod
    def eval(self, node):
        raise TypeError

    @eval.register
    def _(self, node: int):
        return node

    @eval.register
    def _(self, node: str):
        return node
";
        let hits = check_anonymous_dispatch_handlers("interp.py", "", src);
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert_eq!(hits[0].rule, "loki/anonymous-dispatch-handler");
        assert!(check_anonymous_dispatch_handlers("interp.py", src, src).is_empty());
    }
}
