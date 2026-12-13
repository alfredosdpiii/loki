//! Deterministic Python & Markdown PR-review rules (`<5 ms`, pure Rust).
//!
//! Distilled from recurring production PR review findings (`aqua` + `ai-parser-studio`):
//! - `loki/py-per-request-threadpool`
//! - `loki/py-retry-starvation`
//! - `loki/py-ascii-only-control-strip`
//! - `loki/py-float-nonfinite`
//! - `loki/py-date-unvalidated-year`
//! - `loki/py-kwarg-flag-bypass`
//! - `loki/py-schema-default-true`
//! - `loki/py-count-is-not-none`
//! - `loki/doc-count-mismatch`

use regex::Regex;
use std::sync::LazyLock;

const RETRY_FN_TOKENS: [&str; 5] = ["retry", "sweep", "drain", "reconcile", "worker"];

const STARVATION_GUARD_TOKENS: [&str; 10] = [
    "attempt",
    "retry_count",
    "retries",
    "next_retry",
    "updated_at",
    "last_attempt",
    "backoff",
    "dead_letter",
    "cursor",
    "after_id",
];

const FLOAT_CONTEXT_TOKENS: [&str; 16] = [
    "parse",
    "valid",
    "calc",
    "norm",
    "amount",
    "price",
    "total",
    "sum",
    "score",
    "post_process",
    "coerce",
    "clean",
    "extract",
    "convert",
    "metric",
    "rate",
];

const FINITE_GUARD_TOKENS: [&str; 4] = ["isfinite", "isnan", "isinf", "allow_nan=False"];

const DATE_GUARD_TOKENS: [&str; 10] = [
    "MINYEAR",
    "MAXYEAR",
    "ValueError",
    "OverflowError",
    "year <",
    "year >",
    "<= year",
    "< year",
    "year not in",
    "range(1, 10000)",
];

const DISPATCH_PATH_TOKENS: [&str; 6] = ["tool", "dispatch", "fraud", "handler", "router", "api"];

const PARTIAL_SCHEMA_TOKENS: [&str; 6] =
    ["override", "patch", "update", "feature", "flag", "partial"];

static PY_DEF_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(").ok());

static PY_CLASS_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^class\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)").ok());

static POOL_EXEC_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\b(ThreadPoolExecutor|ProcessPoolExecutor)\s*\(").ok());

static ORDER_BY_ID_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)\border\s+by\b[^;\n]*\bid\b").ok());

static ASCII_CTRL_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?:\\x00-\\x1[fF]|\\u0000-\\u001[fF]|",
        r"\\x00-\\x08|ord\([^)]+\)\s*<\s*(?:32|0x20))",
    ))
    .ok()
});

static FLOAT_CALL_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\bfloat\s*\(\s*([^)]+)\)").ok());

static DATE_CALL_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\b(?:datetime\.)?(date|datetime)\s*\(\s*",
        r"(?:year\s*=\s*)?([A-Za-z_][A-Za-z0-9_.\[\]]*)\s*,",
    ))
    .ok()
});

static BYPASS_KWARG_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\b((?:skip|bypass|disable)_[a-z0-9_]+)\s*(?::[^=,)]*)?=").ok());

static STAR_DISPATCH_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"\*\*(?:[a-z0-9_]*args|payload|params|inputs?|data|kwargs)\b").ok()
});

static BOOL_DEFAULT_TRUE_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(concat!(
        r"^[A-Za-z_][A-Za-z0-9_]*\s*:\s*",
        r"(?:Optional\[)?bool(?:\s*\|\s*None|\])?\s*=\s*",
        r"(?:True\b|Field\([^)]*default\s*=\s*True\b)",
    ))
    .ok()
});

static COUNT_NOT_NONE_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\bif\s+([A-Za-z0-9_.]*\b(?:",
        r"queued|updated|deleted|inserted|created|removed|",
        r"processed|failed|skipped|matched|count|",
        r"num_[a-z0-9_]+|[a-z0-9_]+_count",
        r"))\s+is\s+not\s+None\s*:",
    ))
    .ok()
});

static MD_HEADING_OUTLINE_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^(?:\d+(?:\.\d+)+[.)]?|\d+[.)])\s+").ok());

static MD_HEADING_QUALIFIER_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)\b(?:",
        r"v\d+(?:\.\d+)*|",
        r"\d+\.\d+(?:\.\d+)*|",
        r"(?:wave|tier|phase|step|checkpoint|cp|section|part|chapter|",
        r"stage|level|sprint|release|milestone|version|ver)\s+\d+(?:\.\d+)*",
        r")\b",
    ))
    .ok()
});

static MD_HEADING_COUNT_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?i)\b(\d{1,3})\s+(?:[a-z0-9_-]+\s+)?(",
        r"codes?|rules?|checks?|steps?|endpoints?|statuses|fields?|",
        r"stages?|modes?|tiers?|phases?|errors?|items?|flags?|",
        r"hooks?|gates?|categories|types?|events?|signals?",
        r")\b",
    ))
    .ok()
});

static MD_ORDERED_ITEM_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^\d+[.)]\s+\S").ok());

static TUPLE_RETURN_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"->\s*(?:tuple|Tuple)\[").ok());

static GETATTR_DISPATCH_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\bgetattr\s*\(\s*self\s*,\s*",
        r#"(?:[A-Z_][A-Z0-9_]*\s*[\[.]|[a-z_][a-z0-9_]*\s*\)|f?["'][^"']*["']\s*\+|f["'])"#,
    ))
    .ok()
});

static GETATTR_DYNAMIC_STR_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"\bgetattr\s*\(\s*self\s*,\s*(?:f["']|["'][^"']*["']\s*\+)"#).ok()
});

const BUG_EXCEPTION_NAMES: [&str; 4] = [
    "AttributeError",
    "NameError",
    "UnboundLocalError",
    "RecursionError",
];

const DOMAIN_EXCEPTION_NAMES: [&str; 10] = [
    "OSError",
    "IOError",
    "ValueError",
    "KeyError",
    "JSONDecodeError",
    "TOMLDecodeError",
    "UnicodeError",
    "UnicodeDecodeError",
    "TimeoutError",
    "CacheError",
];

fn indent_width(line: &str) -> usize {
    line.bytes()
        .take_while(|b| *b == b' ' || *b == b'\t')
        .count()
}

struct EnclosingDef<'a> {
    name: &'a str,
    def_idx: usize,
    def_indent: usize,
}

fn enclosing_py_def<'a>(all_lines: &[&'a str], line_no: usize) -> Option<EnclosingDef<'a>> {
    let idx = line_no.checked_sub(1)?;
    let cur_indent = indent_width(all_lines.get(idx)?);
    if cur_indent == 0 {
        return None;
    }

    let def_re = PY_DEF_RE.as_ref()?;
    let mut min_indent = cur_indent;

    for pos in (0..idx).rev() {
        let candidate = all_lines[pos];
        let trimmed = candidate.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let ind = indent_width(candidate);
        if ind >= min_indent {
            continue;
        }
        min_indent = ind;
        if let Some(cap) = def_re.captures(trimmed) {
            let name = cap.get(1)?.as_str();
            return Some(EnclosingDef {
                name,
                def_idx: pos,
                def_indent: ind,
            });
        }
        if ind == 0 {
            return None;
        }
    }
    None
}

fn py_def_body_slice<'a>(all_lines: &'a [&'a str], scope: &EnclosingDef<'_>) -> &'a [&'a str] {
    let start = scope.def_idx;
    let mut end = (start + 1).min(all_lines.len());

    while end < all_lines.len() && end - start < 120 {
        let line = all_lines[end];
        let trimmed = line.trim();
        if !trimmed.is_empty()
            && !trimmed.starts_with('#')
            && indent_width(line) <= scope.def_indent
        {
            break;
        }
        end += 1;
    }
    &all_lines[start..end]
}

fn enclosing_py_class<'a>(all_lines: &[&'a str], line_no: usize) -> Option<(&'a str, &'a str)> {
    let idx = line_no.checked_sub(1)?;
    let cur_indent = indent_width(all_lines.get(idx)?);
    if cur_indent == 0 {
        return None;
    }

    let class_re = PY_CLASS_RE.as_ref()?;

    for pos in (0..idx).rev() {
        let candidate = all_lines[pos];
        let trimmed = candidate.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let ind = indent_width(candidate);
        if ind >= cur_indent {
            continue;
        }
        if let Some(cap) = class_re.captures(trimmed) {
            let class_name = cap.get(1)?.as_str();
            let bases = cap.get(2)?.as_str();
            return Some((class_name, bases));
        }
        if trimmed.starts_with("def ") || trimmed.starts_with("async def ") || ind == 0 {
            return None;
        }
    }
    None
}

fn check_per_request_threadpool(
    path: &str,
    line_no: usize,
    line: &str,
    all_lines: &[&str],
) -> Option<String> {
    let cap = POOL_EXEC_RE.as_ref()?.captures(line)?;
    let pool = cap.get(1)?.as_str();
    let scope = enclosing_py_def(all_lines, line_no)?;
    if scope.name == "main" {
        return None;
    }

    let fn_name = scope.name;
    Some(format!(
        "{path}:{line_no}: loki/py-per-request-threadpool: \
         creating `{pool}` inside `{fn_name}` spawns a new pool per call \
         | Fix: share a module-level pool with a timeout."
    ))
}

fn check_retry_starvation(
    path: &str,
    line_no: usize,
    line: &str,
    all_lines: &[&str],
) -> Option<String> {
    if !ORDER_BY_ID_RE.as_ref()?.is_match(line) {
        return None;
    }
    let scope = enclosing_py_def(all_lines, line_no)?;
    let fn_lower = scope.name.to_ascii_lowercase();
    if !RETRY_FN_TOKENS.iter().any(|tok| fn_lower.contains(tok)) {
        return None;
    }

    let idx = line_no.saturating_sub(1);
    let win_end = (idx + 5).min(all_lines.len());
    let has_limit = all_lines[idx..win_end]
        .iter()
        .any(|l| l.to_ascii_lowercase().contains("limit"));
    if !has_limit {
        return None;
    }

    let body_lower = py_def_body_slice(all_lines, &scope)
        .join("\n")
        .to_ascii_lowercase();
    if STARVATION_GUARD_TOKENS
        .iter()
        .any(|tok| body_lower.contains(tok))
    {
        return None;
    }

    let fn_name = scope.name;
    Some(format!(
        "{path}:{line_no}: loki/py-retry-starvation: \
         `ORDER BY id ... LIMIT` in `{fn_name}` has no attempt/retry guard \
         (failing rows starve later rows) \
         | Fix: filter or order by `attempt_count` / `next_retry_at` / `updated_at`."
    ))
}

fn check_ascii_only_control_strip(
    path: &str,
    line_no: usize,
    line: &str,
    after: &str,
) -> Option<String> {
    if !ASCII_CTRL_RE.as_ref()?.is_match(line) || after.contains("unicodedata.category") {
        return None;
    }

    Some(format!(
        concat!(
            "{}:{}: loki/py-ascii-only-control-strip: ",
            "strips ASCII controls only, letting Unicode BiDi/C1 controls pass through ",
            "| Fix: filter via `unicodedata.category(ch)` (Cc/Cf/Zl/Zp/Co/Cs) + NFC.",
        ),
        path, line_no,
    ))
}

fn is_literal_float_arg(arg: &str) -> bool {
    let trimmed = arg.trim();
    let lower = trimmed.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "\"inf\"" | "'-inf'" | "\"-inf\"" | "'inf'" | "\"nan\"" | "'nan'"
    ) {
        return true;
    }
    trimmed
        .chars()
        .all(|c| c.is_ascii_digit() || matches!(c, '.' | '+' | '-' | '_'))
}

fn has_word_token(haystack: &str, tokens: &[&str]) -> bool {
    let lower = haystack.to_ascii_lowercase();
    lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|part| tokens.contains(&part))
}

fn check_float_nonfinite(
    path: &str,
    line_no: usize,
    line: &str,
    all_lines: &[&str],
) -> Option<String> {
    let cap = FLOAT_CALL_RE.as_ref()?.captures(line)?;
    let arg = cap.get(1)?.as_str();
    if is_literal_float_arg(arg) {
        return None;
    }

    let scope = enclosing_py_def(all_lines, line_no)?;
    let relevant = has_word_token(scope.name, &FLOAT_CONTEXT_TOKENS)
        || has_word_token(path, &FLOAT_CONTEXT_TOKENS);
    if !relevant {
        return None;
    }

    let body = py_def_body_slice(all_lines, &scope).join("\n");
    if FINITE_GUARD_TOKENS.iter().any(|tok| body.contains(tok)) {
        return None;
    }

    let fn_name = scope.name;
    Some(format!(
        concat!(
            "{}:{}: loki/py-float-nonfinite: ",
            "`float(...)` in `{}` accepts `NaN`/`Inf` without a finiteness guard ",
            "| Fix: check `math.isfinite(val)` after conversion.",
        ),
        path, line_no, fn_name,
    ))
}

fn check_date_unvalidated_year(
    path: &str,
    line_no: usize,
    line: &str,
    all_lines: &[&str],
) -> Option<String> {
    let cap = DATE_CALL_RE.as_ref()?.captures(line)?;
    let ctor = cap.get(1)?.as_str();
    let scope = enclosing_py_def(all_lines, line_no)?;

    let body = py_def_body_slice(all_lines, &scope).join("\n");
    if DATE_GUARD_TOKENS.iter().any(|tok| body.contains(tok)) {
        return None;
    }

    let fn_name = scope.name;
    Some(format!(
        "{path}:{line_no}: loki/py-date-unvalidated-year: \
         `{ctor}(...)` built from dynamic year in `{fn_name}` without range/error guard \
         | Fix: validate year bounds or catch `(ValueError, OverflowError)`."
    ))
}

fn is_inside_def_header(all_lines: &[&str], line_no: usize) -> bool {
    let Some(idx) = line_no.checked_sub(1) else {
        return false;
    };
    let trimmed = all_lines[idx].trim_start();
    if trimmed.starts_with("def ") || trimmed.starts_with("async def ") {
        return true;
    }

    let start = idx.saturating_sub(12);
    for pos in (start..idx).rev() {
        let prev = all_lines[pos].trim();
        if prev.ends_with("):") || prev.contains(") ->") {
            return false;
        }
        if prev.starts_with("def ") || prev.starts_with("async def ") {
            return true;
        }
    }
    false
}

fn check_kwarg_flag_bypass(
    path: &str,
    line_no: usize,
    line: &str,
    after: &str,
    all_lines: &[&str],
) -> Option<String> {
    let cap = BYPASS_KWARG_RE.as_ref()?.captures(line)?;
    let param = cap.get(1)?.as_str();
    if !is_inside_def_header(all_lines, line_no) {
        return None;
    }

    let dispatch_risk = STAR_DISPATCH_RE
        .as_ref()
        .is_some_and(|re| re.is_match(after))
        || has_word_token(path, &DISPATCH_PATH_TOKENS);
    if !dispatch_risk {
        return None;
    }

    Some(format!(
        "{path}:{line_no}: loki/py-kwarg-flag-bypass: \
         `{param}` kwarg on a `**`-dispatched function can be toggled by untrusted callers \
         | Fix: remove bypass flag from external signature or strip before `**` dispatch."
    ))
}

fn check_schema_default_true(
    path: &str,
    line_no: usize,
    line: &str,
    all_lines: &[&str],
) -> Option<String> {
    let trimmed = line.trim();
    if !BOOL_DEFAULT_TRUE_RE.as_ref()?.is_match(trimmed) {
        return None;
    }

    let (class_name, bases) = enclosing_py_class(all_lines, line_no)?;
    if !(bases.contains("BaseModel") || bases.contains("Schema")) {
        return None;
    }

    let name_lower = class_name.to_ascii_lowercase();
    if !PARTIAL_SCHEMA_TOKENS
        .iter()
        .any(|tok| name_lower.contains(tok))
    {
        return None;
    }

    Some(format!(
        concat!(
            "{}:{}: loki/py-schema-default-true: ",
            "`{}` partial schema defaults bool field to `True` ",
            "| Fix: default to `bool | None = None` so opted-out tenants stay disabled.",
        ),
        path, line_no, class_name,
    ))
}

fn check_count_is_not_none(
    path: &str,
    line_no: usize,
    line: &str,
    all_lines: &[&str],
) -> Option<String> {
    let cap = COUNT_NOT_NONE_RE.as_ref()?.captures(line)?;
    let var = cap.get(1)?.as_str();
    let leaf = var.rsplit('.').next().unwrap_or(var);
    if leaf.starts_with("max_")
        || leaf.starts_with("min_")
        || leaf.starts_with("limit_")
        || leaf.starts_with("expected_")
    {
        return None;
    }
    if let Some(scope) = enclosing_py_def(all_lines, line_no) {
        let header = all_lines[scope.def_idx..(scope.def_idx + 5).min(all_lines.len())].join(" ");
        let optional_param = header.contains(&format!("{leaf}: int | None"))
            || header.contains(&format!("{leaf}: Optional[int]"))
            || header.contains(&format!("{leaf}=None"))
            || header.contains(&format!("{leaf} = None"));
        if optional_param {
            return None;
        }
    }

    Some(format!(
        "{path}:{line_no}: loki/py-count-is-not-none: \
         count `{var}` checked with `is not None` (always true for `0`) \
         | Fix: use `if {var} > 0:` or `if {var}:`."
    ))
}

fn tuple_return_shape(inner: &str) -> (usize, bool) {
    let mut depth = 0usize;
    let mut elements = 1usize;
    let mut has_nested_tuple = false;
    let bytes = inner.as_bytes();

    for (pos, &ch) in bytes.iter().enumerate() {
        match ch {
            b'[' | b'(' => depth += 1,
            b']' | b')' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => elements += 1,
            _ => {}
        }
        let rest = &inner[pos..];
        if rest.starts_with("tuple[") || rest.starts_with("Tuple[") {
            has_nested_tuple = true;
        }
    }
    (elements, has_nested_tuple)
}

fn extract_bracket_inner(text: &str) -> Option<&str> {
    let mut depth = 0usize;
    for (pos, ch) in text.char_indices() {
        match ch {
            '[' => depth += 1,
            ']' if depth == 0 => return Some(&text[..pos]),
            ']' => depth -= 1,
            _ => {}
        }
    }
    None
}

fn check_wide_tuple_return(path: &str, line_no: usize, line: &str) -> Option<String> {
    let mat = TUPLE_RETURN_RE.as_ref()?.find(line)?;
    let inner = extract_bracket_inner(&line[mat.end()..])?;
    let (elements, has_nested) = tuple_return_shape(inner);
    if elements < 4 && !has_nested {
        return None;
    }

    Some(format!(
        concat!(
            "{}:{}: loki/wide-tuple-return: ",
            "returning a wide/nested `tuple[...]` ({} fields) obscures field meaning ",
            "| Fix: return a `@dataclass` or `NamedTuple` with named fields.",
        ),
        path, line_no, elements,
    ))
}

fn check_bug_exception_masked(path: &str, line_no: usize, line: &str) -> Option<String> {
    let trimmed = line.trim();
    let is_exc_tuple = trimmed.starts_with("except (")
        || trimmed.contains("except (")
        || (trimmed.contains("ERRORS") && trimmed.contains('='));
    if !is_exc_tuple {
        return None;
    }

    let bug_exc = BUG_EXCEPTION_NAMES
        .iter()
        .copied()
        .find(|tok| line.contains(tok))?;
    let has_domain_exc = DOMAIN_EXCEPTION_NAMES.iter().any(|tok| line.contains(tok));
    if !has_domain_exc {
        return None;
    }

    Some(format!(
        concat!(
            "{}:{}: loki/py-bug-exception-masked: ",
            "catching `{}` alongside domain/IO errors masks real programming bugs ",
            "| Fix: catch only expected domain/IO exceptions and let `{}` surface.",
        ),
        path, line_no, bug_exc, bug_exc,
    ))
}

fn count_one_line_return_methods(all_lines: &[&str], line_no: usize) -> usize {
    let Some(idx) = line_no.checked_sub(1) else {
        return 0;
    };
    let start = idx.saturating_sub(25);
    let end = (idx + 60).min(all_lines.len());
    let mut count = 0usize;

    for pos in start..end {
        let trimmed = all_lines[pos].trim();
        if !trimmed.starts_with("def ") || !trimmed.contains("(self") {
            continue;
        }
        let def_indent = indent_width(all_lines[pos]);
        let mut body_lines = 0usize;
        let mut is_return = false;

        for next in all_lines.iter().take(end).skip(pos + 1) {
            let nt = next.trim();
            if nt.is_empty() || nt.starts_with('#') {
                continue;
            }
            if indent_width(next) <= def_indent {
                break;
            }
            body_lines += 1;
            is_return = body_lines == 1 && nt.starts_with("return ");
            if body_lines > 1 {
                break;
            }
        }
        if body_lines == 1 && is_return {
            count += 1;
        }
    }
    count
}

fn check_getattr_dispatch_smell(
    path: &str,
    line_no: usize,
    line: &str,
    all_lines: &[&str],
) -> Option<String> {
    if GETATTR_DYNAMIC_STR_RE
        .as_ref()
        .is_some_and(|re| re.is_match(line))
    {
        return Some(format!(
            concat!(
                "{}:{}: loki/getattr-dispatch-smell: ",
                "dynamic string `getattr(self, ...)` dispatch breaks static type checking ",
                "| Fix: use a `match` statement over AST/node types.",
            ),
            path, line_no,
        ));
    }
    if !GETATTR_DISPATCH_RE.as_ref()?.is_match(line) {
        return None;
    }
    let tiny_methods = count_one_line_return_methods(all_lines, line_no);
    if tiny_methods < 3 {
        return None;
    }

    Some(format!(
        concat!(
            "{}:{}: loki/getattr-dispatch-smell: ",
            "`getattr(self, ...)` dispatches over {} one-line methods, hiding branches ",
            "| Fix: use a `match` statement or direct callable dict.",
        ),
        path, line_no, tiny_methods,
    ))
}

/// Runs the Python PR-review footgun checks on a single added Python line.
pub fn check_py_pr_line(
    path: &str,
    line_no: usize,
    line: &str,
    after: &str,
    all_lines: &[&str],
) -> Vec<String> {
    let mut hits = Vec::new();
    hits.extend(check_per_request_threadpool(path, line_no, line, all_lines));
    hits.extend(check_retry_starvation(path, line_no, line, all_lines));
    hits.extend(check_ascii_only_control_strip(path, line_no, line, after));
    hits.extend(check_float_nonfinite(path, line_no, line, all_lines));
    hits.extend(check_date_unvalidated_year(path, line_no, line, all_lines));
    hits.extend(check_kwarg_flag_bypass(
        path, line_no, line, after, all_lines,
    ));
    hits.extend(check_schema_default_true(path, line_no, line, all_lines));
    hits.extend(check_count_is_not_none(path, line_no, line, all_lines));
    hits.extend(check_wide_tuple_return(path, line_no, line));
    hits.extend(check_bug_exception_masked(path, line_no, line));
    hits.extend(check_getattr_dispatch_smell(path, line_no, line, all_lines));
    hits.extend(crate::py_audit_rules::check_py_audit_line(
        path, line_no, line, after, all_lines,
    ));
    hits
}

fn is_bullet_line(trimmed: &str) -> bool {
    trimmed.starts_with("- ")
        || trimmed.starts_with("* ")
        || MD_ORDERED_ITEM_RE
            .as_ref()
            .is_some_and(|re| re.is_match(trimmed))
}

fn count_section_items(section_lines: &[&str]) -> usize {
    let mut in_fence = false;
    let mut min_bullet_indent: Option<usize> = None;
    let mut bullets: Vec<usize> = Vec::new();
    let mut table_rows = 0usize;
    let mut seen_table_sep = false;

    for raw in section_lines {
        let trimmed = raw.trim();
        if trimmed.starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        if is_bullet_line(trimmed) {
            let ind = indent_width(raw);
            min_bullet_indent = Some(min_bullet_indent.map_or(ind, |cur| cur.min(ind)));
            bullets.push(ind);
            continue;
        }
        if trimmed.starts_with('|') && trimmed.ends_with('|') {
            if trimmed.contains("---") {
                seen_table_sep = true;
            } else if seen_table_sep {
                table_rows += 1;
            }
        }
    }

    let top_bullets = min_bullet_indent.map_or(0, |min_ind| {
        bullets.iter().filter(|&&ind| ind == min_ind).count()
    });
    if top_bullets >= 2 {
        return top_bullets;
    }
    if table_rows >= 2 {
        return table_rows;
    }
    0
}

fn find_section_end(all_lines: &[&str], start_idx: usize, level: usize) -> usize {
    let mut end = start_idx + 1;
    while end < all_lines.len() {
        let trimmed = all_lines[end].trim();
        if trimmed.starts_with('#') {
            let next_level = trimmed.bytes().take_while(|b| *b == b'#').count();
            if next_level <= level && trimmed.as_bytes().get(next_level) == Some(&b' ') {
                break;
            }
        }
        end += 1;
    }
    end
}

fn parse_md_heading(line: &str) -> Option<(usize, &str)> {
    let trimmed = line.trim();
    let level = trimmed.bytes().take_while(|&b| b == b'#').count();
    if !(1..=6).contains(&level) {
        return None;
    }
    let rest = trimmed.get(level..)?;
    if !rest.starts_with(char::is_whitespace) {
        return None;
    }
    Some((level, rest.trim()))
}

fn normalize_heading_for_count(title: &str) -> String {
    let stripped = MD_HEADING_OUTLINE_RE
        .as_ref()
        .map_or(title, |re| match re.find(title) {
            Some(m) => &title[m.end()..],
            None => title,
        });
    MD_HEADING_QUALIFIER_RE.as_ref().map_or_else(
        || stripped.to_string(),
        |re| re.replace_all(stripped, " ").into_owned(),
    )
}

/// Checks Markdown headings claiming an item count (e.g. `## 22 outcome codes`) against the
/// actual bullet/table item count in that section when touched by the diff.
pub fn check_doc_count_mismatch(path: &str, after: &str, added: &[(usize, &str)]) -> Vec<String> {
    if !path.ends_with(".md") {
        return Vec::new();
    }
    let Some(heading_re) = MD_HEADING_COUNT_RE.as_ref() else {
        return Vec::new();
    };

    let all_lines: Vec<&str> = after.lines().collect();
    let mut hits = Vec::new();
    let mut idx = 0usize;

    while idx < all_lines.len() {
        let Some((level, title)) = parse_md_heading(all_lines[idx]) else {
            idx += 1;
            continue;
        };
        let normalized = normalize_heading_for_count(title);
        let Some(cap) = heading_re.captures(&normalized) else {
            idx += 1;
            continue;
        };
        let claimed: usize = cap
            .get(1)
            .and_then(|m| m.as_str().parse().ok())
            .unwrap_or(0);
        let noun = cap.get(2).map_or("items", |m| m.as_str());
        if claimed < 2 {
            idx += 1;
            continue;
        }

        let end = find_section_end(&all_lines, idx, level);
        let heading_line = idx + 1;
        let touched = added
            .iter()
            .any(|&(line_no, _)| line_no >= heading_line && line_no <= end);
        idx = end;
        if !touched {
            continue;
        }

        let actual = count_section_items(&all_lines[heading_line..end]);
        if actual < 2 || actual == claimed {
            continue;
        }
        hits.push(format!(
            concat!(
                "{}:{}: loki/doc-count-mismatch: ",
                "heading claims {} {} but section lists {} items ",
                "| Fix: update the heading count or add the missing item(s).",
            ),
            path, heading_line, claimed, noun, actual,
        ));
    }
    hits
}

#[cfg(test)]
mod tests {
    use crate::pr_rules::check_backend_footguns;

    #[test]
    fn threadpool_scope_check() {
        let bad = "\
from concurrent.futures import ThreadPoolExecutor

async def create_upload():
    pool = ThreadPoolExecutor(max_workers=16)
    return pool
";
        let hits = check_backend_footguns("aqua/main.py", Some(""), bad);
        assert!(
            hits.iter()
                .any(|h| h.contains("loki/py-per-request-threadpool")),
            "expected threadpool finding, got {hits:?}"
        );

        let good = "\
from concurrent.futures import ThreadPoolExecutor

_UPLOAD_POOL = ThreadPoolExecutor(max_workers=4)

async def create_upload():
    return _UPLOAD_POOL
";
        let clean = check_backend_footguns("aqua/main.py", Some(""), good);
        assert!(clean.is_empty(), "unexpected: {clean:?}");
    }

    #[test]
    fn retry_starvation_check() {
        let bad = "\
def sweep_pending_uploads(conn):
    rows = conn.execute(
        'SELECT id FROM uploads WHERE status = ? ORDER BY id ASC LIMIT 10',
        ('pending',),
    )
    return rows
";
        let hits = check_backend_footguns("aqua/main.py", Some(""), bad);
        assert!(
            hits.iter().any(|h| h.contains("loki/py-retry-starvation")),
            "expected starvation finding, got {hits:?}"
        );

        let good = "\
def sweep_pending_uploads(conn):
    rows = conn.execute(
        'SELECT id FROM uploads WHERE attempt_count < 3 ORDER BY id ASC LIMIT 10',
    )
    return rows
";
        let clean = check_backend_footguns("aqua/main.py", Some(""), good);
        assert!(clean.is_empty(), "unexpected: {clean:?}");
    }

    #[test]
    fn ascii_control_strip_check() {
        let bad = "\
import re

def sanitize(name: str) -> str:
    return re.sub(r'[\\x00-\\x1f]', '', name)
";
        let hits = check_backend_footguns("aqua/malware.py", Some(""), bad);
        assert!(
            hits.iter()
                .any(|h| h.contains("loki/py-ascii-only-control-strip")),
            "expected control-strip finding, got {hits:?}"
        );

        let good = "\
import unicodedata

def sanitize(name: str) -> str:
    norm = unicodedata.normalize('NFC', name)
    return ''.join(ch for ch in norm if unicodedata.category(ch) not in {'Cc', 'Cf'})
";
        let clean = check_backend_footguns("aqua/malware.py", Some(""), good);
        assert!(clean.is_empty(), "unexpected: {clean:?}");
    }

    #[test]
    fn float_and_date_year_checks() {
        let bad = "\
from datetime import date

def parse_amount(raw: str) -> float:
    return float(raw)

def parse_period(year: int, month: int) -> date:
    return date(year, month, 1)
";
        let hits = check_backend_footguns("ai_parser/post_processors.py", Some(""), bad);
        assert!(
            hits.iter().any(|h| h.contains("loki/py-float-nonfinite")),
            "expected float finding, got {hits:?}"
        );
        assert!(
            hits.iter()
                .any(|h| h.contains("loki/py-date-unvalidated-year")),
            "expected date finding, got {hits:?}"
        );

        let good = "\
import math
from datetime import date

def parse_amount(raw: str) -> float:
    val = float(raw)
    if not math.isfinite(val):
        raise ValueError('non-finite')
    return val

def parse_period(year: int, month: int) -> date:
    if not (1900 <= year <= 2100):
        raise ValueError('bad year')
    return date(year, month, 1)
";
        let clean = check_backend_footguns("ai_parser/post_processors.py", Some(""), good);
        assert!(clean.is_empty(), "unexpected: {clean:?}");
    }

    #[test]
    fn kwarg_and_schema_checks() {
        let bad = "\
from pydantic import BaseModel

class TenantFeaturesOverride(BaseModel):
    enable_ocr: bool = True
    enable_fraud: bool = True

def detect_zero_runs(rows, skip_zero_runs: bool = False):
    return rows if skip_zero_runs else [r for r in rows if r]

def dispatch(fn, function_args):
    return fn(**function_args)
";
        let hits = check_backend_footguns("fraud/helpers.py", Some(""), bad);
        assert!(
            hits.iter()
                .any(|h| h.contains("loki/py-schema-default-true")),
            "expected schema-default-true finding, got {hits:?}"
        );
        assert!(
            hits.iter().any(|h| h.contains("loki/py-kwarg-flag-bypass")),
            "expected kwarg-flag-bypass finding, got {hits:?}"
        );

        let good = "\
from pydantic import BaseModel

class TenantFeaturesOverride(BaseModel):
    enable_ocr: bool | None = None
";
        let clean = check_backend_footguns("fraud/schemas.py", Some(""), good);
        assert!(clean.is_empty(), "unexpected: {clean:?}");
    }

    #[test]
    fn count_and_doc_mismatch_checks() {
        let py_bad = "\
def refuse(conn):
    queued = _refuse(conn)
    if queued is not None:
        return True
    return False
";
        let py_hits = check_backend_footguns("aqua/main.py", Some(""), py_bad);
        assert!(
            py_hits
                .iter()
                .any(|h| h.contains("loki/py-count-is-not-none")),
            "expected count-is-not-none finding, got {py_hits:?}"
        );

        let md_bad = "\
## 4 outcome codes

- `OK`: accepted
- `DENIED`: rejected
- `QUARANTINED`: held
";
        let md_hits = check_backend_footguns("docs/API_OUTCOME_CODES.md", Some(""), md_bad);
        assert!(
            md_hits
                .iter()
                .any(|h| h.contains("loki/doc-count-mismatch")),
            "expected doc-count-mismatch finding, got {md_hits:?}"
        );

        let md_good = "\
## 3 outcome codes

- `OK`: accepted
- `DENIED`: rejected
- `QUARANTINED`: held
";
        let md_clean = check_backend_footguns("docs/API_OUTCOME_CODES.md", Some(""), md_good);
        assert!(md_clean.is_empty(), "unexpected: {md_clean:?}");
    }

    #[test]
    fn wide_tuple_and_bug_exc_checks() {
        let bad = "\
def execute_task() -> tuple[tuple[bool, bool, dict], list | None, bool | None, str | None]:
    try:
        return load_cache()
    except (OSError, ValueError, AttributeError, RecursionError) as err:
        raise CacheError(str(err)) from err
";
        let hits = check_backend_footguns("runner.py", Some(""), bad);
        assert!(
            hits.iter().any(|h| h.contains("loki/wide-tuple-return")),
            "expected wide-tuple-return, got {hits:?}"
        );
        assert!(
            hits.iter()
                .any(|h| h.contains("loki/py-bug-exception-masked")),
            "expected py-bug-exception-masked, got {hits:?}"
        );

        let good = "\
def execute_task() -> tuple[bool, str]:
    try:
        return load_cache()
    except (OSError, ValueError) as err:
        raise CacheError(str(err)) from err
";
        let clean = check_backend_footguns("runner.py", Some(""), good);
        assert!(clean.is_empty(), "unexpected: {clean:?}");
    }

    #[test]
    fn getattr_dispatch_check() {
        let bad = "\
EVALUATORS = {'literal': 'literal', 'string': 'string', 'ref': 'reference'}

class Evaluator:
    def evaluate(self, expr):
        return getattr(self, EVALUATORS[expr.kind])(expr)

    def literal(self, expr):
        return expr.value

    def string(self, expr):
        return self.ctx.interpolate(expr.name)

    def reference(self, expr):
        return self.ctx.resolve(expr.name)
";
        let hits = check_backend_footguns("runtime.py", Some(""), bad);
        assert!(
            hits.iter()
                .any(|h| h.contains("loki/getattr-dispatch-smell")),
            "expected getattr-dispatch-smell, got {hits:?}"
        );
    }
}
