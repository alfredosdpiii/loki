//! Deterministic data-modeling guardrails: catches repeated parameter clumps and ad-hoc
//! stringly-typed dict records that should be modeled as named types (`@dataclass`, `struct`,
//! `NamedTuple`, or `TypedDict`).

use crate::py;
use crate::hygiene::added_lines;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataModelFinding {
    pub line: usize,
    pub rule: &'static str,
    pub message: String,
}

fn is_test_path(path: &str) -> bool {
    crate::testgate::is_test_path(path)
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

fn parse_def_name(trimmed: &str) -> Option<String> {
    let rest = trimmed
        .strip_prefix("def ")
        .or_else(|| trimmed.strip_prefix("async def "))?;
    Some(rest.split('(').next().unwrap_or("").trim().to_string())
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum BoundaryLang {
    Python,
    TsJs,
    Rust,
    Go,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReturnKind {
    BareBool,
    NonBool,
    Unknown,
}

struct BoundaryFn {
    name: String,
    line: usize,
    ret: ReturnKind,
    body: String,
}

fn boundary_lang(path: &str) -> Option<BoundaryLang> {
    if is_test_path(path) {
        return None;
    }
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".py") {
        Some(BoundaryLang::Python)
    } else if [".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"]
        .iter()
        .any(|ext| lower.ends_with(ext))
    {
        Some(BoundaryLang::TsJs)
    } else if lower.ends_with(".rs") {
        Some(BoundaryLang::Rust)
    } else if lower.ends_with(".go") {
        Some(BoundaryLang::Go)
    } else {
        None
    }
}

fn is_validation_or_error_name(name: &str) -> bool {
    let lower = name.trim_start_matches('_').to_ascii_lowercase();
    lower.starts_with("validate")
        || lower.starts_with("check")
        || lower.starts_with("verify")
        || (lower.starts_with("handle") && lower.ends_with("error"))
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn take_ident(s: &str) -> &str {
    let end = s.bytes().position(|b| !is_ident_byte(b)).unwrap_or(s.len());
    &s[..end]
}

fn skip_to_eol(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && bytes[i] != b'\n' {
        i += 1;
    }
    i
}

fn skip_block_comment(bytes: &[u8], mut i: usize, out: &mut String) -> usize {
    i += 2;
    while i + 1 < bytes.len() {
        if bytes[i] == b'*' && bytes[i + 1] == b'/' {
            return i + 2;
        }
        if bytes[i] == b'\n' {
            out.push('\n');
        }
        i += 1;
    }
    bytes.len()
}

fn skip_triple_quote(bytes: &[u8], mut i: usize, quote: u8, out: &mut String) -> usize {
    i += 3;
    while i + 2 < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if bytes[i] == quote && bytes[i + 1] == quote && bytes[i + 2] == quote {
            out.push(' ');
            return i + 3;
        }
        if bytes[i] == b'\n' {
            out.push('\n');
        }
        i += 1;
    }
    out.push(' ');
    bytes.len()
}

fn skip_quoted(bytes: &[u8], mut i: usize, quote: u8, out: &mut String) -> usize {
    i += 1;
    while i < bytes.len() {
        let ch = bytes[i];
        if ch == b'\\' && quote != b'`' {
            i += 2;
            continue;
        }
        if ch == quote {
            out.push(' ');
            return i + 1;
        }
        if ch == b'\n' {
            out.push('\n');
            if quote != b'`' {
                out.push(' ');
                return i + 1;
            }
        }
        i += 1;
    }
    out.push(' ');
    bytes.len()
}

fn starts_triple_quote(bytes: &[u8], i: usize, b: u8) -> bool {
    (b == b'"' || b == b'\'') && i + 2 < bytes.len() && bytes[i + 1] == b && bytes[i + 2] == b
}

fn advance_strip_token(bytes: &[u8], i: usize, is_py: bool, out: &mut String) -> usize {
    let b = bytes[i];
    let next = bytes.get(i + 1).copied();
    if (is_py && b == b'#') || (!is_py && b == b'/' && next == Some(b'/')) {
        return skip_to_eol(bytes, i);
    }
    if !is_py && b == b'/' && next == Some(b'*') {
        return skip_block_comment(bytes, i, out);
    }
    if is_py && starts_triple_quote(bytes, i, b) {
        return skip_triple_quote(bytes, i, b, out);
    }
    if b == b'"' || b == b'\'' || (!is_py && b == b'`') {
        return skip_quoted(bytes, i, b, out);
    }
    out.push(b as char);
    i + 1
}

fn strip_strings_and_comments(text: &str, is_py: bool) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        i = advance_strip_token(bytes, i, is_py, &mut out);
    }
    out
}

fn find_matching_paren(s: &str, open_idx: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (offset, b) in s.as_bytes()[open_idx..].iter().enumerate() {
        if *b == b'(' {
            depth += 1;
        } else if *b == b')' {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return Some(open_idx + offset);
            }
        }
    }
    None
}

fn classify_py_return(after_paren: &str) -> ReturnKind {
    let trimmed = after_paren.trim().trim_end_matches(':').trim();
    let Some(ret_ty) = trimmed.strip_prefix("->") else {
        return ReturnKind::Unknown;
    };
    if ret_ty.trim() == "bool" {
        ReturnKind::BareBool
    } else {
        ReturnKind::NonBool
    }
}

fn gather_py_signature(lines: &[&str], start: usize) -> Option<(String, usize)> {
    let mut sig = String::new();
    for (idx, line) in lines.iter().enumerate().skip(start) {
        sig.push_str(strip_comment(line, true));
        sig.push('\n');
        let clean = strip_strings_and_comments(&sig, true);
        if let Some(open) = clean.find('(')
            && let Some(close) = find_matching_paren(&clean, open)
            && clean[close + 1..].contains(':')
        {
            return Some((clean, idx));
        }
    }
    None
}

fn collect_py_body(lines: &[&str], start: usize, def_indent: usize) -> String {
    let mut body = String::new();
    for line in lines.iter().skip(start) {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if py_indent(line) <= def_indent {
            break;
        }
        body.push_str(line);
        body.push('\n');
    }
    body
}

fn parse_py_boundary_fn(lines: &[&str], start: usize) -> Option<(BoundaryFn, usize)> {
    let name = parse_def_name(lines[start].trim())?;
    if !is_validation_or_error_name(&name) {
        return None;
    }
    let (clean_sig, sig_end) = gather_py_signature(lines, start)?;
    let open = clean_sig.find('(')?;
    let close = find_matching_paren(&clean_sig, open)?;
    let (ret_part, inline_body) = clean_sig[close + 1..].split_once(':')?;
    let body = if inline_body.trim().is_empty() {
        collect_py_body(lines, sig_end + 1, py_indent(lines[start]))
    } else {
        format!("{inline_body}\n")
    };
    Some((
        BoundaryFn {
            name,
            line: start + 1,
            ret: classify_py_return(ret_part),
            body,
        },
        sig_end + 1,
    ))
}

fn collect_py_boundary_fns(text: &str) -> Vec<BoundaryFn> {
    let lines = py::splitlines(text, false);
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        if let Some((func, next_i)) = parse_py_boundary_fn(&lines, i) {
            out.push(func);
            i = next_i;
        } else {
            i += 1;
        }
    }
    out
}

fn parse_rust_fn_name(trimmed: &str) -> Option<String> {
    let mut rest = trimmed;
    if let Some(after_pub) = rest.strip_prefix("pub") {
        rest = if let Some(inner) = after_pub.strip_prefix('(') {
            inner.split_once(')')?.1.trim_start()
        } else if after_pub.starts_with(char::is_whitespace) {
            after_pub.trim_start()
        } else {
            return None;
        };
    }
    for kw in ["default ", "const ", "async ", "unsafe "] {
        if let Some(after) = rest.strip_prefix(kw) {
            rest = after.trim_start();
        }
    }
    let name = take_ident(rest.strip_prefix("fn ")?.trim_start());
    (!name.is_empty()).then(|| name.to_string())
}

fn parse_go_fn_name(trimmed: &str) -> Option<String> {
    let mut rest = trimmed.strip_prefix("func ")?.trim_start();
    if rest.starts_with('(') {
        let close = find_matching_paren(rest, 0)?;
        rest = rest[close + 1..].trim_start();
    }
    let name = take_ident(rest);
    (!name.is_empty()).then(|| name.to_string())
}

fn parse_ts_fn_header(trimmed: &str) -> Option<(String, bool)> {
    let mut rest = trimmed;
    for kw in [
        "export ",
        "default ",
        "public ",
        "private ",
        "protected ",
        "static ",
        "readonly ",
        "async ",
    ] {
        while let Some(after) = rest.strip_prefix(kw) {
            rest = after.trim_start();
        }
    }
    if let Some(after_fn) = rest.strip_prefix("function ") {
        let name = take_ident(after_fn.trim_start());
        return (!name.is_empty()).then(|| (name.to_string(), false));
    }
    for decl in ["const ", "let ", "var "] {
        if let Some(after_decl) = rest.strip_prefix(decl) {
            let name = take_ident(after_decl.trim_start());
            return (!name.is_empty() && after_decl.contains("=>"))
                .then(|| (name.to_string(), true));
        }
    }
    let name = take_ident(rest);
    let after_name = rest.get(name.len()..)?.trim_start();
    (!name.is_empty() && (after_name.starts_with('(') || after_name.starts_with('<')))
        .then(|| (name.to_string(), false))
}

fn classify_ts_return(trimmed: &str, is_arrow: bool) -> ReturnKind {
    let pre = if is_arrow {
        trimmed.split("=>").next().unwrap_or("").trim()
    } else {
        trimmed
    };
    let Some(ret_ty) = pre.strip_prefix(':') else {
        return ReturnKind::Unknown;
    };
    match ret_ty.trim() {
        "boolean" | "Promise<boolean>" => ReturnKind::BareBool,
        _ => ReturnKind::NonBool,
    }
}

fn classify_brace_return(lang: BoundaryLang, after_paren: &str, is_arrow: bool) -> ReturnKind {
    let trimmed = after_paren.trim();
    match lang {
        BoundaryLang::Rust => {
            let ret_ty = trimmed
                .strip_prefix("->")
                .map(|s| s.split("where").next().unwrap_or("").trim());
            if ret_ty == Some("bool") {
                ReturnKind::BareBool
            } else {
                ReturnKind::NonBool
            }
        }
        BoundaryLang::Go => {
            if trimmed == "bool" {
                ReturnKind::BareBool
            } else {
                ReturnKind::NonBool
            }
        }
        BoundaryLang::TsJs => classify_ts_return(trimmed, is_arrow),
        BoundaryLang::Python => ReturnKind::Unknown,
    }
}

fn extract_brace_body(clean_tail: &str) -> Option<String> {
    let open = clean_tail.find('{')?;
    let mut depth = 0usize;
    for (offset, ch) in clean_tail[open..].char_indices() {
        if ch == '{' {
            depth += 1;
        } else if ch == '}' {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return Some(clean_tail[open + 1..open + offset].to_string());
            }
        }
    }
    None
}

fn parse_brace_header(trimmed: &str, lang: BoundaryLang) -> Option<(String, bool)> {
    match lang {
        BoundaryLang::Rust => parse_rust_fn_name(trimmed).map(|n| (n, false)),
        BoundaryLang::Go => parse_go_fn_name(trimmed).map(|n| (n, false)),
        BoundaryLang::TsJs => parse_ts_fn_header(trimmed),
        BoundaryLang::Python => None,
    }
}

fn parse_brace_boundary_fn(lines: &[&str], idx: usize, lang: BoundaryLang) -> Option<BoundaryFn> {
    let (name, is_arrow) = parse_brace_header(lines[idx].trim(), lang)?;
    if !is_validation_or_error_name(&name) {
        return None;
    }
    let clean_tail = strip_strings_and_comments(&lines[idx..].join("\n"), false);
    let search_from = clean_tail.find(&name).unwrap_or(0) + name.len();
    let open_paren = search_from + clean_tail[search_from..].find('(')?;
    let close_paren = find_matching_paren(&clean_tail, open_paren)?;
    let after_paren = &clean_tail[close_paren + 1..];
    let brace_pos = after_paren.find('{')?;
    if after_paren[..brace_pos].contains(';') {
        return None;
    }
    let body = extract_brace_body(&after_paren[brace_pos..])?;
    Some(BoundaryFn {
        name,
        line: idx + 1,
        ret: classify_brace_return(lang, &after_paren[..brace_pos], is_arrow),
        body,
    })
}

fn collect_brace_boundary_fns(text: &str, lang: BoundaryLang) -> Vec<BoundaryFn> {
    let lines = py::splitlines(text, false);
    let mut out = Vec::new();
    for (idx, raw) in lines.iter().enumerate() {
        if lang == BoundaryLang::Rust && raw.trim() == "#[cfg(test)]" {
            break;
        }
        if let Some(func) = parse_brace_boundary_fn(&lines, idx, lang) {
            out.push(func);
        }
    }
    out
}

fn contains_word_token(haystack: &str, needle: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut start = 0;
    while let Some(rel) = haystack[start..].find(needle) {
        let pos = start + rel;
        if pos == 0 || !is_ident_byte(bytes[pos - 1]) {
            return true;
        }
        start = pos + 1;
    }
    false
}

fn body_logs_or_collects_error(clean_body: &str) -> bool {
    let lower = clean_body.to_ascii_lowercase();
    if lower.contains("stderr")
        || lower.contains("eprintln!")
        || lower.contains("eprint!")
        || lower.contains("console.error")
        || lower.contains("console.warn")
    {
        return true;
    }
    const CALL_TOKENS: [&str; 27] = [
        "print(",
        "println(",
        "printf(",
        "fprint(",
        "fprintf(",
        "fprintln(",
        "println!(",
        "error(",
        "error!(",
        "warn(",
        "warn!(",
        "warning(",
        "log_error(",
        "record_error(",
        "report_error(",
        "emit_error(",
        "add_error(",
        "log_warning(",
        "record_warning(",
        "report_warning(",
        "emit_warning(",
        "add_warning(",
        "errors.append(",
        "errors.push(",
        "errors.add(",
        "errs.append(",
        "errs.push(",
    ];
    CALL_TOKENS
        .iter()
        .any(|tok| contains_word_token(&lower, tok))
}

fn is_bare_bool_expr(expr: &str) -> Option<bool> {
    let trimmed = expr
        .trim()
        .trim_end_matches(';')
        .trim()
        .trim_start_matches('(')
        .trim_end_matches(')')
        .trim();
    match trimmed {
        "True" | "true" => Some(true),
        "False" | "false" => Some(false),
        _ => None,
    }
}

fn unwrap_control_prefix(stmt: &str, is_py: bool) -> &str {
    if is_py
        && (stmt.starts_with("if ")
            || stmt.starts_with("elif ")
            || stmt.starts_with("else:")
            || stmt.starts_with("except"))
        && let Some((_, tail)) = stmt.split_once(':')
    {
        return tail.trim();
    }
    if !is_py
        && stmt.starts_with("if")
        && let Some(open) = stmt.find('(')
        && let Some(close) = find_matching_paren(stmt, open)
    {
        return stmt[close + 1..].trim();
    }
    stmt
}

fn stmt_raises_or_throws(stmt: &str, lang: BoundaryLang) -> bool {
    match lang {
        BoundaryLang::Python => stmt == "raise" || stmt.starts_with("raise "),
        BoundaryLang::TsJs => stmt.starts_with("throw "),
        BoundaryLang::Rust => stmt.contains("Err("),
        BoundaryLang::Go => false,
    }
}

fn stmt_bare_bool_return(stmt: &str, lang: BoundaryLang) -> Option<bool> {
    if let Some(after_ret) = stmt.strip_prefix("return ").or_else(|| {
        stmt.strip_prefix("return(")
            .map(|s| s.trim_end_matches(')'))
    }) {
        return is_bare_bool_expr(after_ret);
    }
    if lang == BoundaryLang::Rust {
        return is_bare_bool_expr(stmt);
    }
    None
}

fn scan_return_and_raise(clean_body: &str, lang: BoundaryLang) -> (bool, bool, bool) {
    let is_py = lang == BoundaryLang::Python;
    let mut returns_bool = false;
    let mut returns_false = false;
    let mut has_raise_or_throw = false;

    for piece in clean_body.lines().flat_map(|line| line.split(';')) {
        let stmt = unwrap_control_prefix(piece.trim(), is_py);
        if stmt.is_empty() {
            continue;
        }
        has_raise_or_throw |= stmt_raises_or_throws(stmt, lang);
        if let Some(val) = stmt_bare_bool_return(stmt, lang) {
            returns_bool = true;
            returns_false |= !val;
        }
    }
    (returns_bool, returns_false, has_raise_or_throw)
}

fn is_lossy_boundary_fn(func: &BoundaryFn, lang: BoundaryLang) -> bool {
    if func.ret == ReturnKind::NonBool {
        return false;
    }
    let clean_body = if lang == BoundaryLang::Python {
        strip_strings_and_comments(&func.body, true)
    } else {
        func.body.clone()
    };
    if !body_logs_or_collects_error(&clean_body) {
        return false;
    }
    let (returns_bool, returns_false, has_raise_or_throw) =
        scan_return_and_raise(&clean_body, lang);
    match func.ret {
        ReturnKind::BareBool => !has_raise_or_throw || returns_false,
        ReturnKind::Unknown => returns_bool && !has_raise_or_throw,
        ReturnKind::NonBool => false,
    }
}

fn collect_lossy_error_boundaries(text: &str, lang: BoundaryLang) -> BTreeMap<String, usize> {
    let funcs = match lang {
        BoundaryLang::Python => collect_py_boundary_fns(text),
        _ => collect_brace_boundary_fns(text, lang),
    };
    let mut out = BTreeMap::new();
    for func in funcs {
        if is_lossy_boundary_fn(&func, lang) {
            out.entry(func.name).or_insert(func.line);
        }
    }
    out
}

/// Flags newly introduced validation/error-handling functions that log/print/collect errors
/// while collapsing their return value to a bare `bool` instead of returning structured errors.
pub fn check_lossy_error_boundary(
    relative: &str,
    before: &str,
    after: &str,
) -> Vec<DataModelFinding> {
    let Some(lang) = boundary_lang(relative) else {
        return Vec::new();
    };
    let old = collect_lossy_error_boundaries(before, lang);
    let mut out = Vec::new();
    for (name, line) in collect_lossy_error_boundaries(after, lang) {
        if old.contains_key(&name) {
            continue;
        }
        let message = format!(
            concat!(
                "`{}` logs/collects errors while collapsing its return to bare `bool` ",
                "| Fix: return structured errors (`Result`/error list) or raise instead of returning a bare boolean.",
            ),
            name,
        );
        out.push(DataModelFinding {
            line,
            rule: "loki/lossy-error-boundary",
            message,
        });
    }
    out
}

/// TypeScript strict-typing anti-dodge parity (`loki/ts-any-dodge`, `loki/ts-suppression-no-reason`).
pub fn check_loose_ts_types(path: &str, before: &str, after: &str) -> Vec<DataModelFinding> {
    if is_test_path(path) {
        return Vec::new();
    }
    let lower = path.to_ascii_lowercase();
    if !(lower.ends_with(".ts") || lower.ends_with(".tsx")) || lower.ends_with(".d.ts") {
        return Vec::new();
    }
    let added = added_lines(before, after);
    if added.is_empty() {
        return Vec::new();
    }
    let mut findings = Vec::new();
    let mut colon_any_sites: Vec<usize> = Vec::new();

    for (idx, line) in after.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();

        // Check unexplained @ts-ignore / @ts-expect-error on added lines
        if added.contains(&line_no)
            && (trimmed.starts_with("// @ts-ignore") || trimmed.starts_with("//@ts-ignore"))
        {
            findings.push(DataModelFinding {
                line: line_no,
                rule: "loki/ts-suppression-no-reason",
                message: "uses `@ts-ignore` to silence TypeScript errors | Fix: narrow the type or use `@ts-expect-error <reason>` only for verified upstream type bugs.".into(),
            });
            continue;
        }
        if added.contains(&line_no)
            && let Some(rest) = trimmed
                .strip_prefix("// @ts-expect-error")
                .or_else(|| trimmed.strip_prefix("//@ts-expect-error"))
            && rest.trim().trim_start_matches(':').trim().len() < 8
        {
            findings.push(DataModelFinding {
                line: line_no,
                rule: "loki/ts-suppression-no-reason",
                message: "bare `@ts-expect-error` without an explanation | Fix: fix the type mismatch or document the concrete reason.".into(),
            });
            continue;
        }
        if trimmed.starts_with("//") || trimmed.starts_with('*') || trimmed.starts_with("/*") {
            continue;
        }
        let code = line.split("//").next().unwrap_or("");
        if added.contains(&line_no)
            && (code.contains(" as any")
                || code.contains(" as unknown as ")
                || code.contains("Record<string, any>"))
        {
            findings.push(DataModelFinding {
                line: line_no,
                rule: "loki/ts-any-dodge",
                message: "bypasses TypeScript checking via `as any` / `as unknown as` / `Record<string, any>` | Fix: narrow with a type guard or define an explicit interface/union.".into(),
            });
        }
        if code.contains(": any") && !code.contains(": anyOf") {
            colon_any_sites.push(line_no);
        }
    }

    if colon_any_sites.len() >= 3 && colon_any_sites.iter().any(|ln| added.contains(ln)) {
        findings.push(DataModelFinding {
            line: colon_any_sites[0],
            rule: "loki/ts-any-dodge",
            message: format!(
                "{} `: any` annotations weaken type safety in this module | Fix: replace `: any` with `unknown` + narrowing or explicit domain types.",
                colon_any_sites.len()
            ),
        });
    }
    findings
}

/// Go strict-typing anti-dodge parity (`loki/go-any-sprawl`, `loki/go-unchecked-type-assert`).
pub fn check_loose_go_types(path: &str, before: &str, after: &str) -> Vec<DataModelFinding> {
    if is_test_path(path) || !path.ends_with(".go") {
        return Vec::new();
    }
    let added = added_lines(before, after);
    if added.is_empty() {
        return Vec::new();
    }
    let mut findings = Vec::new();
    let mut any_fn_lines: Vec<usize> = Vec::new();

    for (idx, line) in after.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();
        if trimmed.starts_with("//") {
            continue;
        }
        let code = line.split("//").next().unwrap_or("");
        if trimmed.starts_with("func ")
            && (code.contains(" any")
                || code.contains("[]any")
                || code.contains("map[string]any")
                || code.contains("interface{}"))
        {
            any_fn_lines.push(line_no);
        }
        // Unchecked single-value type assertion: `v := x.(MyType)` without `, ok :=`
        if added.contains(&line_no)
            && code.contains(".(")
            && !code.contains(".(type)")
            && let Some((lhs, _)) = code.split_once(":=")
            && !lhs.contains(',')
            && !code.contains("switch ")
        {
            findings.push(DataModelFinding {
                line: line_no,
                rule: "loki/go-unchecked-type-assert",
                message: "unchecked Go type assertion panics on unexpected concrete type | Fix: use comma-ok form `v, ok := x.(T)` and handle `!ok`.".into(),
            });
        }
    }

    if any_fn_lines.len() >= 3 && any_fn_lines.iter().any(|ln| added.contains(ln)) {
        findings.push(DataModelFinding {
            line: any_fn_lines[0],
            rule: "loki/go-any-sprawl",
            message: format!(
                "{} Go functions use untyped `any`/`interface{{}}` signatures | Fix: define a concrete struct, generic constraint, or narrow interface.",
                any_fn_lines.len()
            ),
        });
    }
    findings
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
