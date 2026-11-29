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

fn skip_quoted(bytes: &[u8], start: usize) -> (usize, usize) {
    let quote = bytes[start];
    let mut i = start + 1;
    while i < bytes.len() && bytes[i] != quote {
        i += if bytes[i] == b'\\' { 2 } else { 1 };
    }
    let inner_len = i.saturating_sub(start + 1);
    let next = (i + 1).min(bytes.len());
    (next, usize::from(inner_len >= 2))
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

#[cfg(test)]
mod tests {
    use super::{color_energy, measure_color};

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
        let Some((e, label)) = color_energy(12, &measure_color(&mixed)) else {
            panic!("should flag mixed abstraction");
        };
        assert!(e >= 2.0, "expected strong color energy, got {e}");
        assert!(label.contains("mixed_abstraction="), "{label}");
    }
}
