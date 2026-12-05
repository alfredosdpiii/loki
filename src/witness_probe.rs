//! Witness probes (`loki/probe-accepts`, `<5 ms`, pure Rust).
//!
//! Instead of matching regexes for the absence of a specific guard, `witness_probe`
//! executes newly written Python validator predicates inside a bounded (2k-fuel)
//! pure-Rust mini-interpreter against hostile boundary inputs and emits a concrete
//! counterexample witness whenever `fn(hostile) == fn(benign)`.
//!
//! Anything outside the mini-interpreter's semantics cleanly abstains (`None`),
//! keeping false positives near zero.

use regex::Regex;
use std::collections::BTreeMap;
use std::sync::LazyLock;

const MAX_FUEL: usize = 2_000;

static PY_DEF_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)").ok());

#[derive(Debug, Clone, PartialEq)]
pub enum Val {
    Str(String),
    Int(i64),
    Float(f64),
    Bool(bool),
    NoneVal,
    List(Vec<Val>),
}

impl Val {
    fn is_truthy(&self) -> bool {
        match self {
            Val::Bool(b) => *b,
            Val::Int(n) => *n != 0,
            Val::Float(f) => *f != 0.0,
            Val::Str(s) => !s.is_empty(),
            Val::List(v) => !v.is_empty(),
            Val::NoneVal => false,
        }
    }

    fn display_py(&self) -> String {
        match self {
            Val::Bool(true) => "True".into(),
            Val::Bool(false) => "False".into(),
            Val::Int(n) => n.to_string(),
            Val::Float(f) => f.to_string(),
            Val::Str(s) => format!("{s:?}"),
            Val::NoneVal => "None".into(),
            Val::List(v) => format!("[{} items]", v.len()),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SinkKind {
    Path,
    Digit,
    Float,
}

#[derive(Debug, Clone)]
pub struct WitnessFinding {
    pub fn_name: String,
    pub line: usize,
    pub hostile: String,
    pub benign: String,
    pub verdict: String,
    pub reason: &'static str,
}

fn indent_width(line: &str) -> usize {
    line.bytes()
        .take_while(|b| *b == b' ' || *b == b'\t')
        .count()
}

fn spend(fuel: &mut usize) -> Option<()> {
    if *fuel == 0 {
        return None;
    }
    *fuel -= 1;
    Some(())
}

fn find_top_level(expr: &str, needle: &str) -> Option<usize> {
    let bytes = expr.as_bytes();
    let nbytes = needle.as_bytes();
    if nbytes.len() > bytes.len() {
        return None;
    }
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut escaped = false;

    for i in 0..=bytes.len() - nbytes.len() {
        let ch = bytes[i];
        if let Some(q) = quote {
            escaped = !escaped && ch == b'\\';
            if !escaped && ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            b'\'' | b'"' => {
                quote = Some(ch);
                continue;
            }
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
        if depth == 0 && &bytes[i..i + nbytes.len()] == nbytes {
            return Some(i);
        }
    }
    None
}

fn strip_outer_parens(expr: &str) -> &str {
    let trimmed = expr.trim();
    if !(trimmed.starts_with('(') && trimmed.ends_with(')')) {
        return trimmed;
    }
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    for (i, ch) in trimmed.bytes().enumerate() {
        if let Some(q) = quote {
            escaped = !escaped && ch == b'\\';
            if !escaped && ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            b'\'' | b'"' => quote = Some(ch),
            b'(' => depth += 1,
            b')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 && i < trimmed.len() - 1 {
                    return trimmed;
                }
            }
            _ => {}
        }
    }
    &trimmed[1..trimmed.len() - 1]
}

fn unquote_py_str(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    if bytes.len() < 2 {
        return None;
    }
    let q = bytes[0];
    if (q != b'\'' && q != b'"') || bytes[bytes.len() - 1] != q {
        return None;
    }
    let inner = &s[1..s.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }

        let esc = chars.next()?;
        match esc {
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            '0' => out.push('\0'),
            'x' => {
                let hi = chars.next()?;
                let lo = chars.next()?;
                let hex = format!("{hi}{lo}");
                let byte = u8::from_str_radix(&hex, 16).ok()?;
                out.push(byte as char);
            }
            '\\' => out.push('\\'),
            '\'' => out.push('\''),
            '"' => out.push('"'),
            other => {
                out.push('\\');
                out.push(other);
            }
        }
    }
    Some(out)
}

fn split_top_level_commas(text: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    let mut start = 0usize;

    for (i, ch) in text.bytes().enumerate() {
        if let Some(q) = quote {
            escaped = !escaped && ch == b'\\';
            if !escaped && ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            b'\'' | b'"' => quote = Some(ch),
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                parts.push(text[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    let tail = text[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}

fn py_str_isdigit(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_digit() || matches!(c, '²' | '³' | '¹' | '٠'..='٩' | '０'..='９'))
}

fn py_path_parts(s: &str) -> Vec<Val> {
    let mut parts = Vec::new();
    if s.starts_with('/') {
        parts.push(Val::Str("/".into()));
    }
    for seg in s.split(['/', '\\']) {
        if !seg.is_empty() {
            parts.push(Val::Str(seg.into()));
        }
    }
    parts
}

fn eval_membership(lhs: &Val, rhs: &Val) -> Option<bool> {
    match (lhs, rhs) {
        (Val::Str(needle), Val::Str(hay)) => Some(hay.contains(needle.as_str())),
        (item, Val::List(items)) => Some(items.contains(item)),
        _ => None,
    }
}

fn eval_method(recv: Val, method: &str, args: Vec<Val>) -> Option<Val> {
    match (recv, method) {
        (Val::Str(s), "split") => {
            let items: Vec<Val> = match args.first() {
                None => s.split_whitespace().map(|p| Val::Str(p.into())).collect(),
                Some(Val::Str(sep)) => s.split(sep.as_str()).map(|p| Val::Str(p.into())).collect(),
                _ => return None,
            };
            Some(Val::List(items))
        }
        (Val::Str(s), "startswith") => match args.first()? {
            Val::Str(p) => Some(Val::Bool(s.starts_with(p.as_str()))),
            Val::List(ps) => Some(Val::Bool(
                ps.iter()
                    .any(|v| matches!(v, Val::Str(p) if s.starts_with(p.as_str()))),
            )),
            _ => None,
        },
        (Val::Str(s), "endswith") => match args.first()? {
            Val::Str(p) => Some(Val::Bool(s.ends_with(p.as_str()))),
            _ => None,
        },
        (Val::Str(s), "strip") => Some(Val::Str(s.trim().into())),
        (Val::Str(s), "lower") => Some(Val::Str(s.to_ascii_lowercase())),
        (Val::Str(s), "isdigit") => Some(Val::Bool(py_str_isdigit(&s))),
        (Val::Str(s), "isascii") => Some(Val::Bool(s.is_ascii())),
        (Val::Str(s), "is_absolute") => Some(Val::Bool(s.starts_with('/') || s.starts_with('\\'))),
        (Val::Str(s), "replace") => match (args.first(), args.get(1)) {
            (Some(Val::Str(a)), Some(Val::Str(b))) => Some(Val::Str(s.replace(a.as_str(), b))),
            _ => None,
        },
        _ => None,
    }
}

fn eval_builtin(name: &str, args: Vec<Val>) -> Option<Val> {
    match name {
        "Path" | "PurePath" | "PurePosixPath" => match args.first()? {
            Val::Str(s) => Some(Val::Str(s.clone())),
            _ => None,
        },
        "os.path.isabs" => match args.first()? {
            Val::Str(s) => Some(Val::Bool(s.starts_with('/') || s.starts_with('\\'))),
            _ => None,
        },
        "len" => match args.first()? {
            Val::Str(s) => Some(Val::Int(s.chars().count() as i64)),
            Val::List(v) => Some(Val::Int(v.len() as i64)),
            _ => None,
        },
        "int" => match args.first()? {
            Val::Str(s) => s.trim().parse::<i64>().ok().map(Val::Int),
            Val::Int(n) => Some(Val::Int(*n)),
            _ => None,
        },
        "float" => match args.first()? {
            Val::Str(s) => s.trim().parse::<f64>().ok().map(Val::Float),
            Val::Int(n) => Some(Val::Float(*n as f64)),
            Val::Float(f) => Some(Val::Float(*f)),
            _ => None,
        },
        "math.isfinite" | "isfinite" => match args.first()? {
            Val::Float(f) => Some(Val::Bool(f.is_finite())),
            Val::Int(_) => Some(Val::Bool(true)),
            _ => None,
        },
        "math.isnan" | "isnan" => match args.first()? {
            Val::Float(f) => Some(Val::Bool(f.is_nan())),
            Val::Int(_) => Some(Val::Bool(false)),
            _ => None,
        },
        "math.isinf" | "isinf" => match args.first()? {
            Val::Float(f) => Some(Val::Bool(f.is_infinite())),
            Val::Int(_) => Some(Val::Bool(false)),
            _ => None,
        },
        "bool" => Some(Val::Bool(args.first()?.is_truthy())),
        _ => None,
    }
}

fn find_matching_open_paren(expr: &str) -> Option<usize> {
    if !expr.ends_with(')') {
        return None;
    }
    let bytes = expr.as_bytes();
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    for i in (0..bytes.len()).rev() {
        let ch = bytes[i];
        if let Some(q) = quote {
            if ch == q && (i == 0 || bytes[i - 1] != b'\\') {
                quote = None;
            }
            continue;
        }
        match ch {
            b'\'' | b'"' => quote = Some(ch),
            b')' => depth += 1,
            b'(' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

fn eval_call_or_attr(expr: &str, env: &BTreeMap<String, Val>, fuel: &mut usize) -> Option<Val> {
    if let Some(base) = expr.strip_suffix(".parts") {
        if let Val::Str(s) = eval_expr(base, env, fuel)? {
            return Some(Val::List(py_path_parts(&s)));
        }
        return None;
    }
    let open = find_matching_open_paren(expr)?;
    let callee = expr[..open].trim();
    let arg_str = &expr[open + 1..expr.len() - 1];
    let raw_args = split_top_level_commas(arg_str);
    let mut args = Vec::with_capacity(raw_args.len());
    for a in raw_args {
        args.push(eval_expr(a, env, fuel)?);
    }

    if let Some(val) = eval_builtin(callee, args.clone()) {
        return Some(val);
    }
    let dot = callee.rfind('.')?;
    let recv_expr = callee[..dot].trim();
    let method = callee[dot + 1..].trim();
    let recv = eval_expr(recv_expr, env, fuel)?;
    eval_method(recv, method, args)
}

fn eval_expr(raw: &str, env: &BTreeMap<String, Val>, fuel: &mut usize) -> Option<Val> {
    spend(fuel)?;
    let expr = strip_outer_parens(raw);
    if expr.is_empty() {
        return None;
    }
    if let Some(pos) = find_top_level(expr, " or ") {
        let lhs = eval_expr(&expr[..pos], env, fuel)?;
        if lhs.is_truthy() {
            return Some(Val::Bool(true));
        }
        return Some(Val::Bool(
            eval_expr(&expr[pos + 4..], env, fuel)?.is_truthy(),
        ));
    }
    if let Some(pos) = find_top_level(expr, " and ") {
        let lhs = eval_expr(&expr[..pos], env, fuel)?;
        if !lhs.is_truthy() {
            return Some(Val::Bool(false));
        }
        return Some(Val::Bool(
            eval_expr(&expr[pos + 5..], env, fuel)?.is_truthy(),
        ));
    }
    if let Some(rest) = expr.strip_prefix("not ") {
        return Some(Val::Bool(!eval_expr(rest, env, fuel)?.is_truthy()));
    }
    if let Some(pos) = find_top_level(expr, " not in ") {
        let lhs = eval_expr(&expr[..pos], env, fuel)?;
        let rhs = eval_expr(&expr[pos + 8..], env, fuel)?;
        return Some(Val::Bool(!eval_membership(&lhs, &rhs)?));
    }
    if let Some(pos) = find_top_level(expr, " in ") {
        let lhs = eval_expr(&expr[..pos], env, fuel)?;
        let rhs = eval_expr(&expr[pos + 4..], env, fuel)?;
        return Some(Val::Bool(eval_membership(&lhs, &rhs)?));
    }
    if let Some(pos) = find_top_level(expr, " == ") {
        let lhs = eval_expr(&expr[..pos], env, fuel)?;
        let rhs = eval_expr(&expr[pos + 4..], env, fuel)?;
        return Some(Val::Bool(lhs == rhs));
    }
    if let Some(pos) = find_top_level(expr, " != ") {
        let lhs = eval_expr(&expr[..pos], env, fuel)?;
        let rhs = eval_expr(&expr[pos + 4..], env, fuel)?;
        return Some(Val::Bool(lhs != rhs));
    }
    eval_atom(expr, env, fuel)
}

fn eval_atom(expr: &str, env: &BTreeMap<String, Val>, fuel: &mut usize) -> Option<Val> {
    if expr == "True" {
        return Some(Val::Bool(true));
    }
    if expr == "False" {
        return Some(Val::Bool(false));
    }
    if expr == "None" {
        return Some(Val::NoneVal);
    }
    if let Some(s) = unquote_py_str(expr) {
        return Some(Val::Str(s));
    }
    if let Ok(n) = expr.parse::<i64>() {
        return Some(Val::Int(n));
    }
    if let Ok(f) = expr.parse::<f64>() {
        return Some(Val::Float(f));
    }
    if (expr.starts_with('[') && expr.ends_with(']'))
        || (expr.starts_with('{') && expr.ends_with('}'))
        || (expr.starts_with('(') && expr.ends_with(')'))
    {
        let inner = &expr[1..expr.len() - 1];
        let mut items = Vec::new();
        for part in split_top_level_commas(inner) {
            items.push(eval_expr(part, env, fuel)?);
        }
        return Some(Val::List(items));
    }
    if let Some(v) = env.get(expr) {
        return Some(v.clone());
    }
    eval_call_or_attr(expr, env, fuel)
}

fn eval_if_action(next_line: &str, env: &BTreeMap<String, Val>, fuel: &mut usize) -> Option<Val> {
    if let Some(ret) = next_line.strip_prefix("return ") {
        return eval_expr(ret, env, fuel);
    }
    if next_line.starts_with("raise ") {
        return Some(Val::Bool(false));
    }
    None
}

fn eval_py_body(body: &[&str], param_name: &str, input: Val) -> Option<Val> {
    let mut env = BTreeMap::new();
    env.insert(param_name.to_string(), input);
    let mut fuel = MAX_FUEL;
    let mut idx = 0usize;

    while idx < body.len() {
        spend(&mut fuel)?;
        let line = body[idx].trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("\"\"\"") {
            idx += 1;
            continue;
        }
        if let Some(ret) = line.strip_prefix("return ") {
            return eval_expr(ret, &env, &mut fuel);
        }
        if let Some(cond_raw) = line.strip_prefix("if ").and_then(|s| s.strip_suffix(':')) {
            let cond = eval_expr(cond_raw, &env, &mut fuel)?.is_truthy();
            let next_line = body.get(idx + 1).map(|l| l.trim()).unwrap_or("");
            if cond {
                return eval_if_action(next_line, &env, &mut fuel);
            }
            idx += 2;
            continue;
        }
        if let Some((lhs, rhs)) = line.split_once('=') {
            let var = lhs.trim();
            if !var.contains(' ')
                && !rhs.starts_with('=')
                && var.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                let val = eval_expr(rhs.trim(), &env, &mut fuel)?;
                env.insert(var.to_string(), val);
                idx += 1;
                continue;
            }
        }
        return None;
    }
    None
}

fn classify_sink(fn_name: &str, body_text: &str) -> Option<SinkKind> {
    let lower = fn_name.to_ascii_lowercase();
    if lower.contains("traversal")
        || lower.contains("path")
        || lower.contains("vault")
        || body_text.contains("\"..\"")
        || body_text.contains("'..'")
    {
        return Some(SinkKind::Path);
    }
    if body_text.contains(".isdigit()") {
        return Some(SinkKind::Digit);
    }
    if body_text.contains("float(") {
        return Some(SinkKind::Float);
    }
    None
}

fn probes_for_sink(kind: SinkKind) -> (&'static str, &'static [(&'static str, &'static str)]) {
    match kind {
        SinkKind::Path => (
            "notes.txt",
            &[
                ("/tmp/other", "absolute path discards root in `root / name`"),
                ("../secret", "parent directory traversal escapes root"),
                ("..\\secret", "backslash traversal escapes root"),
                ("a\0b", "embedded NUL byte"),
            ],
        ),
        SinkKind::Digit => (
            "42",
            &[(
                "²",
                "non-ASCII superscript digit passes `.isdigit()` but crashes `int()`",
            )],
        ),
        SinkKind::Float => (
            "3.14",
            &[
                ("nan", "NaN float poisons downstream arithmetic/JSON"),
                ("inf", "Inf float poisons downstream arithmetic/JSON"),
            ],
        ),
    }
}

fn extract_single_param(raw_params: &str) -> Option<String> {
    let params: Vec<&str> = split_top_level_commas(raw_params)
        .into_iter()
        .filter(|p| !p.starts_with("self") && !p.starts_with("cls"))
        .collect();
    if params.len() != 1 {
        return None;
    }
    let ident = params[0].split('=').next()?.split(':').next()?.trim();
    if ident.is_empty() {
        return None;
    }
    Some(ident.to_string())
}

fn find_first_witness(
    fn_name: &str,
    line: usize,
    param: &str,
    body: &[&str],
    kind: SinkKind,
) -> Option<WitnessFinding> {
    let (benign, hostiles) = probes_for_sink(kind);
    let benign_out = eval_py_body(body, param, Val::Str(benign.into()))?;
    for &(hostile, reason) in hostiles {
        let Some(hostile_out) = eval_py_body(body, param, Val::Str(hostile.into())) else {
            continue;
        };
        if hostile_out == benign_out {
            return Some(WitnessFinding {
                fn_name: fn_name.to_string(),
                line,
                hostile: hostile.to_string(),
                benign: benign.to_string(),
                verdict: hostile_out.display_py(),
                reason,
            });
        }
    }
    None
}

/// Runs witness probes against simple validator predicates in `source`.
pub fn probe_python_validators(source: &str) -> Vec<WitnessFinding> {
    let Some(def_re) = PY_DEF_RE.as_ref() else {
        return Vec::new();
    };
    let lines: Vec<&str> = source.lines().collect();
    let mut findings = Vec::new();

    for (idx, raw) in lines.iter().enumerate() {
        let Some(cap) = def_re.captures(raw.trim()) else {
            continue;
        };
        let fn_name = &cap[1];
        let Some(param) = extract_single_param(&cap[2]) else {
            continue;
        };
        let def_indent = indent_width(raw);
        let mut end_idx = idx + 1;
        while end_idx < lines.len() && end_idx - idx < 25 {
            let line = lines[end_idx];
            let lt = line.trim();
            if !lt.is_empty() && !lt.starts_with('#') && indent_width(line) <= def_indent {
                break;
            }
            end_idx += 1;
        }

        let body = &lines[idx + 1..end_idx];
        let body_text = body.join("\n");
        let Some(kind) = classify_sink(fn_name, &body_text) else {
            continue;
        };
        if let Some(hit) = find_first_witness(fn_name, idx + 1, &param, body, kind) {
            findings.push(hit);
        }
    }
    findings
}

/// Formats witness-probe findings as standard Loki diagnostics.
pub fn check_witness_probes(path: &str, source: &str) -> Vec<String> {
    if !path.ends_with(".py") || crate::testgate::is_test_path(path) {
        return Vec::new();
    }
    probe_python_validators(source)
        .into_iter()
        .map(|w| {
            format!(
                concat!(
                    "{}:{}: loki/probe-accepts: `{}({:?})` returned `{}` (same as benign `{:?}`): {} ",
                    "| Witness: `assert {}({:?}) != {}({:?})`",
                ),
                path,
                w.line,
                w.fn_name,
                w.hostile,
                w.verdict,
                w.benign,
                w.reason,
                w.fn_name,
                w.hostile,
                w.fn_name,
                w.benign,
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mvault_digit_and_float_witnesses() {
        let mvault_real = "\
def has_traversal(value: str) -> bool:
    return \"\\x00\" in value or \"..\" in value.replace(\"\\\\\", \"/\").split(\"/\")
";
        let path_hits = check_witness_probes("mvault_viewer.py", mvault_real);
        assert!(
            path_hits
                .iter()
                .any(|h| h.contains("loki/probe-accepts") && h.contains("/tmp/other")),
            "expected /tmp/other witness, got {path_hits:?}"
        );

        let mvault_fixed = "\
def has_traversal(name: str) -> bool:
    return Path(name).is_absolute() or '..' in Path(name).parts or '\\0' in name
";
        assert!(
            check_witness_probes("mvault_viewer.py", mvault_fixed).is_empty(),
            "fixed validator should not fire"
        );

        let digit_bug = "\
def is_valid_id(raw: str) -> bool:
    return raw.isdigit()
";
        let digit_hits = check_witness_probes("ids.py", digit_bug);
        assert!(
            digit_hits
                .iter()
                .any(|h| h.contains("loki/probe-accepts") && h.contains("²")),
            "expected superscript-2 witness, got {digit_hits:?}"
        );

        let float_bug = "\
def is_valid_amount(raw: str) -> bool:
    val = float(raw)
    return True
";
        let float_hits = check_witness_probes("calc.py", float_bug);
        assert!(
            float_hits
                .iter()
                .any(|h| h.contains("loki/probe-accepts") && h.contains("nan")),
            "expected nan witness, got {float_hits:?}"
        );
    }
}
