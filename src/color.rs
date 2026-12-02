//! Deterministic "Color" axis for Sandi Metz's Squint Test: detects flat functions that mix
//! high-level delegation with hardcoded magic literals and low-level mechanics, while staying
//! silent on clean lookup tables and uniform-abstraction code.

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ColorMetrics {
    pub magic_in_logic: usize,
    pub color_entropy: f64,
    pub color_transitions: f64,
    pub abstraction_mix: f64,
}

fn is_comment(trimmed: &str) -> bool {
    trimmed.starts_with("//")
        || trimmed.starts_with('#')
        || trimmed.starts_with("/*")
        || trimmed.starts_with('*')
}

fn is_table_entry(trimmed: &str) -> bool {
    trimmed.ends_with(',')
        && (trimmed.contains(':') || trimmed.contains("=>"))
        && !trimmed.contains('(')
        && !trimmed.starts_with("if ")
}

fn is_ident_start(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == b'_'
}

fn is_ident_continue(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn is_rust_loop_label(bytes: &[u8], end: usize) -> bool {
    if bytes.get(end) != Some(&b':') {
        return false;
    }
    let rest = &bytes[end + 1..];
    let trimmed = rest
        .iter()
        .position(|&byte| !byte.is_ascii_whitespace())
        .map_or(&[][..], |idx| &rest[idx..]);
    trimmed.starts_with(b"for ")
        || trimmed.starts_with(b"while ")
        || trimmed.starts_with(b"loop")
        || trimmed.starts_with(b"{")
}

fn preceded_by_jump_kw(bytes: &[u8], start: usize) -> bool {
    let prefix = &bytes[..start];
    prefix.ends_with(b"break ") || prefix.ends_with(b"continue ")
}

/// Returns the byte index past a Rust lifetime or loop label (`'a`, `'static`, `'_`, `'outer`)
/// starting at `bytes[start] == b'\''`, or `None` when `start` opens a quoted literal.
pub(crate) fn rust_lifetime_end(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start) != Some(&b'\'')
        || !bytes
            .get(start + 1)
            .is_some_and(|&byte| is_ident_start(byte))
    {
        return None;
    }
    let mut end = start + 2;
    while end < bytes.len() && is_ident_continue(bytes[end]) {
        end += 1;
    }
    if bytes.get(end) == Some(&b'\'') {
        return None;
    }
    if (start > 0 && matches!(bytes[start - 1], b'&' | b'<'))
        || is_rust_loop_label(bytes, end)
        || preceded_by_jump_kw(bytes, start)
    {
        return Some(end);
    }
    let mut scan = end;
    while scan < bytes.len() && bytes[scan] != b'\'' {
        scan += if bytes[scan] == b'\\' { 2 } else { 1 };
    }
    if scan >= bytes.len()
        || bytes
            .get(scan + 1)
            .is_some_and(|&byte| is_ident_continue(byte))
    {
        return Some(end);
    }
    None
}

fn skip_quoted(bytes: &[u8], start: usize) -> (usize, usize) {
    let quote = bytes[start];
    let mut i = start + 1;
    while i < bytes.len() && bytes[i] != quote {
        i += if bytes[i] == b'\\' { 2 } else { 1 };
    }
    if i >= bytes.len() {
        return (bytes.len(), 0);
    }
    let inner_len = i.saturating_sub(start + 1);
    (i + 1, usize::from(inner_len >= 2))
}

fn skip_number(text: &str, bytes: &[u8], start: usize) -> (usize, usize) {
    let mut i = start;
    while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
        i += 1;
    }
    let trivial = matches!(
        &text[start..i],
        "0" | "1" | "2" | "10" | "100" | "0.0" | "1.0"
    );
    (i, usize::from(!trivial))
}

fn count_magic_literals(trimmed: &str) -> usize {
    let bytes = trimmed.as_bytes();
    let mut count = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\''
            && let Some(end) = rust_lifetime_end(bytes, i)
        {
            i = end;
            continue;
        }
        if b == b'"' || b == b'\'' {
            let (next, add) = skip_quoted(bytes, i);
            count += add;
            i = next;
        } else if b.is_ascii_digit()
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            let (next, add) = skip_number(trimmed, bytes, i);
            count += add;
            i = next;
        } else {
            i += 1;
        }
    }
    count
}

fn is_low_level_line(trimmed: &str) -> bool {
    const ASSIGN_PREFIXES: [&str; 3] = ["let ", "const ", "var "];
    trimmed.contains('[')
        || trimmed.contains(" = ")
        || ASSIGN_PREFIXES.iter().any(|p| trimmed.starts_with(p))
}

const CONTROL_PREFIXES: [&str; 11] = [
    "if ", "else", "elif ", "for ", "while ", "match ", "switch ", "case ", "try", "except",
    "catch ",
];
const RETURN_PREFIXES: [&str; 6] = ["return", "raise ", "throw ", "break", "continue", "yield "];

fn control_or_return_color(trimmed: &str) -> Option<usize> {
    if CONTROL_PREFIXES.iter().any(|k| trimmed.starts_with(k)) {
        Some(0)
    } else if RETURN_PREFIXES.iter().any(|k| trimmed.starts_with(k)) {
        Some(1)
    } else {
        None
    }
}

fn line_color(trimmed: &str, magic_count: usize, table_entry: bool) -> usize {
    if is_comment(trimmed) {
        return 5;
    }
    if table_entry {
        return 3;
    }
    if let Some(col) = control_or_return_color(trimmed) {
        return col;
    }
    if magic_count > 0 {
        return 3;
    }
    if !is_low_level_line(trimmed) && trimmed.contains('(') {
        return 2;
    }
    4
}

/// Measures Sandi Metz's syntax-color / abstraction-level metrics across a function body.
pub fn measure_color(body: &[&str]) -> ColorMetrics {
    let mut magic_in_logic = 0usize;
    let mut hist = [0usize; 6];
    let mut switches = 0usize;
    let mut prev: Option<usize> = None;

    for &raw in body {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let table = is_table_entry(trimmed);
        let magic = if is_comment(trimmed) || table {
            0
        } else {
            count_magic_literals(trimmed)
        };
        let col = line_color(trimmed, magic, table);
        hist[col] += 1;
        if prev.is_some_and(|p| p != col) {
            switches += 1;
        }
        prev = Some(col);
        magic_in_logic += magic;
    }

    let total: usize = hist.iter().sum();
    if total == 0 {
        return ColorMetrics::default();
    }
    let denom = total as f64;
    let entropy: f64 = hist
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / denom;
            -p * p.ln()
        })
        .sum();
    let call_ratio = hist[2] as f64 / denom;
    let low_lit_ratio = (hist[3] + hist[4]) as f64 / denom;
    ColorMetrics {
        magic_in_logic,
        color_entropy: entropy / 6.0_f64.ln(),
        color_transitions: switches as f64 / total.saturating_sub(1).max(1) as f64,
        abstraction_mix: 2.0 * call_ratio.min(low_lit_ratio),
    }
}

/// Returns excess energy and explanation when a function mixes magic literals in logic with
/// differing levels of abstraction; returns `None` on uniform-color code and lookup tables.
pub fn color_energy(sloc: usize, m: &ColorMetrics) -> Option<(f64, String)> {
    if sloc < 10 || m.magic_in_logic < 5 {
        return None;
    }
    let magic_density = (1.0 + m.magic_in_logic as f64 / sloc as f64).ln();
    if magic_density < 0.45
        || m.color_entropy < 0.60
        || m.color_transitions < 0.55
        || m.abstraction_mix < 0.25
    {
        return None;
    }
    let e = ((magic_density - 0.35) * 3.5
        + (m.color_entropy - 0.55) * 3.0
        + (m.abstraction_mix - 0.20) * 3.0)
        .clamp(0.0, 4.5);
    (e >= 1.0).then(|| {
        (
            e,
            format!(
                "mixed_abstraction={:.2}, magic_in_logic={}",
                m.abstraction_mix, m.magic_in_logic
            ),
        )
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PositionalRecordFinding {
    pub line: usize,
    pub rule: &'static str,
    pub message: String,
}

#[derive(Default)]
struct RecordUsage {
    first_line: usize,
    indices: u8,
    hits: usize,
    tag_checked: bool,
}

fn is_positional_target_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    if lower.contains("/test")
        || lower.starts_with("test_")
        || lower.contains("_test.")
        || lower.contains(".test.")
        || lower.contains(".spec.")
    {
        return false;
    }
    [".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"]
        .iter()
        .any(|ext| lower.ends_with(ext))
}

fn is_benign_sequence_ident(ident: &str) -> bool {
    ident.len() < 2
        || matches!(
            ident,
            "match"
                | "argv"
                | "groups"
                | "parts"
                | "tokens"
                | "lines"
                | "rows"
                | "cols"
                | "bytes"
                | "chars"
                | "cells"
                | "fields"
                | "self"
                | "cls"
                | "this"
                | "super"
                | "sys"
                | "os"
                | "re"
                | "json"
        )
}

fn strip_line_comment(raw: &str, is_py: bool) -> &str {
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b == b'\'' {
            i = skip_quoted(bytes, i).0;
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

const TAG_OPS: [&str; 12] = [
    "== \"", "== '", "!= \"", "!= '", "=== \"", "=== '", "!== \"", "!== '", "in {", "in (",
    "not in {", "not in (",
];

fn is_tag_check_around(line: &str, ident_start: usize, close_bracket: usize, slot: u8) -> bool {
    if slot != 0 {
        return false;
    }
    if line[..ident_start].trim_end().ends_with('[') {
        return true;
    }
    let after = line[close_bracket + 1..].trim_start();
    TAG_OPS.iter().any(|op| after.starts_with(op))
}

fn parse_slot(bytes: &[u8], i: usize) -> Option<u8> {
    let d = *bytes.get(i + 1)?;
    (bytes.get(i) == Some(&b'[') && matches!(d, b'0'..=b'5') && bytes.get(i + 2) == Some(&b']'))
        .then(|| d - b'0')
}

fn record_slot(
    usage: &mut std::collections::BTreeMap<String, RecordUsage>,
    ident: &str,
    line_no: usize,
    slot: u8,
    tag_checked: bool,
) {
    let entry = usage.entry(ident.to_string()).or_default();
    if entry.first_line == 0 {
        entry.first_line = line_no;
    }
    entry.indices |= 1u8 << slot;
    entry.hits += 1;
    entry.tag_checked |= tag_checked;
}

fn scan_positional_line(
    line: &str,
    line_no: usize,
    usage: &mut std::collections::BTreeMap<String, RecordUsage>,
) {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' || b == b'\'' {
            i = skip_quoted(bytes, i).0;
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
        let Some(slot) = parse_slot(bytes, i) else {
            continue;
        };
        let ident = &line[start..i];
        let close = i + 2;
        i = close + 1;
        if !is_benign_sequence_ident(ident) {
            record_slot(
                usage,
                ident,
                line_no,
                slot,
                is_tag_check_around(line, start, close, slot),
            );
        }
    }
}

fn collect_positional_records(
    text: &str,
    is_py: bool,
) -> std::collections::BTreeMap<String, RecordUsage> {
    let mut usage = std::collections::BTreeMap::new();
    for (idx, raw) in crate::py::splitlines(text, false).into_iter().enumerate() {
        let code = strip_line_comment(raw, is_py);
        if code.contains('[') {
            scan_positional_line(code, idx + 1, &mut usage);
        }
    }
    usage.retain(|_, u| {
        let distinct = u.indices.count_ones();
        (distinct >= 2 && u.hits >= 4) || (u.tag_checked && distinct >= 2)
    });
    usage
}

fn format_slots(ident: &str, mask: u8) -> String {
    (0u8..=5)
        .filter(|s| mask & (1u8 << s) != 0)
        .map(|s| format!("{ident}[{s}]"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Detects newly introduced positional tuple records (`node[0]`, `node[1]`, `args[0]`, `args[1]`)
/// in Python/JS/TS files and recommends named fields (`@dataclass`, `NamedTuple`, or typed object).
pub fn check_positional_records(
    relative: &str,
    before: &str,
    after: &str,
) -> Vec<PositionalRecordFinding> {
    if !is_positional_target_path(relative) {
        return Vec::new();
    }
    let is_py = relative.to_ascii_lowercase().ends_with(".py");
    let old = collect_positional_records(before, is_py);
    let mut out = Vec::new();
    for (ident, u) in collect_positional_records(after, is_py) {
        if old.contains_key(&ident) {
            continue;
        }
        let slots = format_slots(&ident, u.indices);
        out.push(PositionalRecordFinding {
            line: u.first_line,
            rule: "loki/positional-record",
            message: format!(
                "positional tuple indexing on `{ident}` ({slots}; {} hits); use a @dataclass, NamedTuple, or typed object with named fields",
                u.hits
            ),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{check_positional_records, color_energy, measure_color};

    #[test]
    fn flags_mixed_abstraction_and_ignores_clean_lookup_table() {
        let table = [
            "    table = {",
            "        \"ok\": 200,",
            "        \"created\": 201,",
            "        \"missing\": 404,",
            "        \"denied\": 403,",
            "        \"conflict\": 409,",
            "        \"gone\": 410,",
            "        \"error\": 500,",
            "    }",
            "    return table.get(code, 500)",
        ];
        assert!(color_energy(10, &measure_color(&table)).is_none());

        let mixed = [
            "    user = service.authenticate(req)",
            "    raw = req.headers[\"X-Legacy-Tenant-Token\"][7:39]",
            "    if raw == \"tenant_prod_legacy_v2\":",
            "        cache.invalidate(user.id)",
            "    payload = req.body[12:128]",
            "    status = 422 if payload == \"ERR_MALFORMED_V1\" else 202",
            "    service.audit_log(user, \"LEGACY_ROUTE_FALLBACK\", status)",
            "    retry_ms = 3750 if status == 422 else 1250",
            "    cache.put(raw, payload, retry_ms)",
            "    headers = {\"X-Retry-After\": \"3750\", \"X-Fallback-Mode\": \"compat-v2\"}",
            "    service.emit_metric(\"legacy.fallback.hit\", 1)",
            "    return service.respond(status, headers, payload)",
        ];
        let hit = color_energy(12, &measure_color(&mixed));
        assert!(hit.is_some(), "should flag mixed abstraction");
        if let Some((e, label)) = hit {
            assert!(e >= 2.0, "expected strong color energy, got {e}");
            assert!(label.contains("mixed_abstraction="), "{label}");
        }
    }

    #[test]
    fn flags_positional_tuple_records_and_ignores_benign_indexing() {
        let ast_tuples = "def evaluate(node, ctx):\n    if node[0] == \"string\":\n        return ctx.interpolate(node[1])\n    return evaluate(node[2], ctx)\n";
        let findings = check_positional_records("pipe_eval.py", "", ast_tuples);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].rule, "loki/positional-record");
        assert!(findings[0].message.contains("`node`"), "{findings:?}");

        let benign = "def parse(lines, match, argv):\n    first = lines[0]\n    second = lines[1]\n    name = match[1] or match[2]\n    path = argv[1]\n    p = (1, 2)\n    return first, second, name, path, p[0] + p[1], items[0]\n";
        assert!(check_positional_records("app.py", "", benign).is_empty());
        assert!(check_positional_records("pipe_eval.py", ast_tuples, ast_tuples).is_empty());
    }

    #[test]
    fn lifetimes_ignored_as_magic_literals() {
        let with_lifetimes = [
            "fn parse<'a, 'b: 'a>(input: &'a str, fallback: &'b str) -> &'a str {",
            "    let head: &'a str = input.trim();",
            "    let tag: &'static str = fallback;",
            "    'outer: for part in head.split(',') {",
            "        let item: &'a str = part.trim();",
            "        if item.is_empty() {",
            "            continue 'outer;",
            "        }",
            "        let rest: Option<&'a str> = item.strip_prefix('/');",
            "        if let Some(found) = rest {",
            "            return found;",
            "        }",
            "    }",
            "    tag",
            "}",
        ];
        let metrics = measure_color(&with_lifetimes);
        assert_eq!(
            metrics.magic_in_logic, 0,
            "Rust lifetimes and loop labels must not inflate magic_in_logic: {metrics:?}"
        );
        assert!(color_energy(with_lifetimes.len(), &metrics).is_none());

        let single_quoted_py = [
            "    if raw == 'tenant_prod_legacy_v2':",
            "        msg = 'hello world'",
            "        headers = {'X-Retry-After': '3750', 'X-Fallback-Mode': 'compat-v2'}",
            "        note = 'don\\'t stop'",
        ];
        assert_eq!(
            measure_color(&single_quoted_py).magic_in_logic,
            7,
            "single-quoted Python/JS strings must still count as magic literals"
        );
    }
}
