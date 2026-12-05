//! Anti-gaming & security/hang Python rules distilled from independent audits (`<5 ms`, pure Rust).
//!
//! - `loki/py-traversal-missing-abs`: `".." in ...` path check without `is_absolute`/`startswith("/")`/`is_relative_to`
//! - `loki/py-http-handler-unbounded`: `self.rfile.read(...)` without an upper-bound cap
//! - `loki/py-lint-evasion-construct`: computed `IPv4Address(0)` S104 dodge & `from m import x as x` F401 dodge
//! - `loki/py-subprocess-no-timeout`: `subprocess.run`/`check_output`/`check_call`/`call` without a concrete timeout
//! - `loki/py-unbounded-while-io`: `while True:` performing network/subprocess I/O without a page/attempt/deadline bound
//! - `loki/py-mtime-in-hash`: `st_mtime`/`st_mtime_ns` fed into content hashing
//! - `loki/wide-tuple-return` (literal form): `return (a, b, c, d)` with `>= 4` elements

use regex::Regex;
use std::sync::LazyLock;

const PACKAGE_INIT_SUFFIX: &str = "/__init__.py";

const ABS_PATH_GUARDS: [&str; 6] = [
    "is_absolute",
    "startswith(\"/\")",
    "startswith('/')",
    "is_relative_to",
    "os.path.isabs",
    "startswith(\"\\\\\")",
];

const BODY_CAP_TOKENS: [&str; 6] = ["max_", "MAX_", "limit", "LIMIT", "cap", "CAP"];

const IO_CALL_TOKENS: [&str; 7] = [
    "urlopen(",
    "requests.",
    "httpx.",
    "subprocess.",
    "request_bytes(",
    ".fetch(",
    "urllib.",
];

const LOOP_BOUND_TOKENS: [&str; 9] = [
    "max_", "MAX_", "limit", "LIMIT", "deadline", "timeout", "attempts", "retries", "page >",
];

static PY_DEF_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(").ok());

static TRAVERSAL_DOTDOT_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"["']\.\.["']\s+in\s+"#).ok());

static COMPUTED_BIND_ALL_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\b(?:IPv4Address|ip_address)\s*\(\s*0\s*\)").ok());

static SELF_ALIAS_IMPORT_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(concat!(
        r"^\s*(?:from\s+\S+\s+import\s+\(?\s*)?",
        r"([A-Za-z_][A-Za-z0-9_]*)\s+as\s+([A-Za-z_][A-Za-z0-9_]*)",
    ))
    .ok()
});

static SUBPROCESS_CALL_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\bsubprocess\.(?:run|check_output|check_call|call)\s*\(").ok());

static TIMEOUT_NONE_PARAM_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\btimeout\s*(?::[^=,)]*)?=\s*None\b").ok());

static SELF_CALL_RETURN_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"^return\s+(?:await\s+)?self\.([A-Za-z_][A-Za-z0-9_]*)\s*\(([^()]*)\)\s*$").ok()
});

static ISINSTANCE_SILENT_ZERO_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"\bif\s+isinstance\s*\([^\n]+\)\s+else\s+(?:0(?:\.0)?\b|''|"")"#).ok()
});

fn indent_width(line: &str) -> usize {
    line.bytes()
        .take_while(|b| *b == b' ' || *b == b'\t')
        .count()
}

fn enclosing_fn_window<'a>(
    all_lines: &'a [&'a str],
    line_no: usize,
) -> Option<(&'a str, &'a [&'a str])> {
    let idx = line_no.checked_sub(1)?;
    let cur_indent = indent_width(all_lines.get(idx)?);
    if cur_indent == 0 {
        return None;
    }

    let def_re = PY_DEF_RE.as_ref()?;
    let mut min_indent = cur_indent;
    let mut found: Option<(&str, usize, usize)> = None;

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
            found = Some((cap.get(1)?.as_str(), pos, ind));
            break;
        }
        if ind == 0 {
            return None;
        }
    }

    let (fn_name, start, def_indent) = found?;
    let mut end = (start + 1).min(all_lines.len());
    while end < all_lines.len() && end - start < 100 {
        let line = all_lines[end];
        let trimmed = line.trim();
        if !trimmed.is_empty() && !trimmed.starts_with('#') && indent_width(line) <= def_indent {
            break;
        }
        end += 1;
    }
    Some((fn_name, &all_lines[start..end]))
}

fn check_traversal_missing_abs(
    path: &str,
    line_no: usize,
    line: &str,
    all_lines: &[&str],
) -> Option<String> {
    if !TRAVERSAL_DOTDOT_RE.as_ref()?.is_match(line) {
        return None;
    }
    let (fn_name, body_lines) = enclosing_fn_window(all_lines, line_no)?;
    let body = body_lines.join("\n");
    if ABS_PATH_GUARDS.iter().any(|tok| body.contains(tok)) {
        return None;
    }

    Some(format!(
        concat!(
            "{}:{}: loki/py-traversal-missing-abs: ",
            "`{}` checks `\"..\"` traversal without rejecting absolute paths ",
            "| Fix: reject `Path(name).is_absolute()` or verify `resolved.is_relative_to(root)`.",
        ),
        path, line_no, fn_name,
    ))
}

fn check_http_handler_unbounded(
    path: &str,
    line_no: usize,
    line: &str,
    all_lines: &[&str],
) -> Option<String> {
    if !line.contains("self.rfile.read(") {
        return None;
    }
    let (fn_name, body_lines) = enclosing_fn_window(all_lines, line_no)?;
    let body = body_lines.join("\n");
    if BODY_CAP_TOKENS.iter().any(|tok| body.contains(tok)) {
        return None;
    }

    Some(format!(
        concat!(
            "{}:{}: loki/py-http-handler-unbounded: ",
            "`self.rfile.read(...)` in `{}` has no upper-bound size cap ",
            "| Fix: reject `Content-Length > MAX_BODY_BYTES` before reading.",
        ),
        path, line_no, fn_name,
    ))
}

fn is_package_init_path(path: &str) -> bool {
    path.ends_with(PACKAGE_INIT_SUFFIX) || path == &PACKAGE_INIT_SUFFIX[1..]
}

fn check_lint_evasion_construct(
    path: &str,
    line_no: usize,
    line: &str,
    after: &str,
) -> Option<String> {
    if COMPUTED_BIND_ALL_RE.as_ref()?.is_match(line) {
        return Some(format!(
            concat!(
                "{}:{}: loki/py-lint-evasion-construct: ",
                "computed `IPv4Address(0)` / `ip_address(0)` obscures bind-all `0.0.0.0` ",
                "| Fix: bind `127.0.0.1` or use an explicit `0.0.0.0` literal with rationale.",
            ),
            path, line_no,
        ));
    }

    if is_package_init_path(path) || after.contains("__all__") {
        return None;
    }
    let cap = SELF_ALIAS_IMPORT_RE.as_ref()?.captures(line)?;
    let lhs = cap.get(1)?.as_str();
    let rhs = cap.get(2)?.as_str();
    if lhs != rhs {
        return None;
    }

    Some(format!(
        concat!(
            "{}:{}: loki/py-lint-evasion-construct: ",
            "redundant self-alias `{}` as `{}` outside package init dodges unused-import checks ",
            "| Fix: remove unused import or declare explicit `__all__`.",
        ),
        path, line_no, lhs, rhs,
    ))
}

fn check_subprocess_no_timeout(
    path: &str,
    line_no: usize,
    line: &str,
    all_lines: &[&str],
) -> Option<String> {
    if !SUBPROCESS_CALL_RE.as_ref()?.is_match(line) {
        return None;
    }
    let idx = line_no.saturating_sub(1);
    let call_end = (idx + 8).min(all_lines.len());
    let call_window = all_lines[idx..call_end].join("\n");

    let missing_timeout = !call_window.contains("timeout=");
    let default_none_timeout = call_window.contains("timeout=timeout")
        && enclosing_fn_window(all_lines, line_no).is_some_and(|(_, body)| {
            let header = body.iter().take(6).copied().collect::<Vec<_>>().join(" ");
            TIMEOUT_NONE_PARAM_RE
                .as_ref()
                .is_some_and(|re| re.is_match(&header))
        });

    if !missing_timeout && !default_none_timeout {
        return None;
    }

    Some(format!(
        concat!(
            "{}:{}: loki/py-subprocess-no-timeout: ",
            "`subprocess` call has no bounded `timeout=` (may hang indefinitely) ",
            "| Fix: pass an explicit numeric timeout (e.g. `timeout=30`).",
        ),
        path, line_no,
    ))
}

fn check_unbounded_while_io(
    path: &str,
    line_no: usize,
    line: &str,
    all_lines: &[&str],
) -> Option<String> {
    if line.trim() != "while True:" {
        return None;
    }
    let idx = line_no.saturating_sub(1);
    let loop_indent = indent_width(line);
    let mut end = (idx + 1).min(all_lines.len());

    while end < all_lines.len() && end - idx < 45 {
        let next = all_lines[end];
        let trimmed = next.trim();
        if !trimmed.is_empty() && !trimmed.starts_with('#') && indent_width(next) <= loop_indent {
            break;
        }
        end += 1;
    }

    let body = all_lines[idx..end].join("\n");
    let has_io = IO_CALL_TOKENS.iter().any(|tok| body.contains(tok));
    let has_bound = LOOP_BOUND_TOKENS.iter().any(|tok| body.contains(tok));
    if !has_io || has_bound {
        return None;
    }

    Some(format!(
        concat!(
            "{}:{}: loki/py-unbounded-while-io: ",
            "`while True:` performs network/subprocess I/O with no max-iteration or deadline bound ",
            "| Fix: cap iterations (e.g. `for _ in range(MAX_PAGES):`) or check a monotonic deadline.",
        ),
        path, line_no,
    ))
}

fn check_mtime_in_hash(
    path: &str,
    line_no: usize,
    line: &str,
    all_lines: &[&str],
) -> Option<String> {
    if !(line.contains("st_mtime") || line.contains("st_mtime_ns")) {
        return None;
    }
    let (fn_name, body_lines) = enclosing_fn_window(all_lines, line_no)?;
    let body = body_lines.join("\n");
    if !(body.contains(".update(") || body.contains("hashlib.")) {
        return None;
    }

    Some(format!(
        concat!(
            "{}:{}: loki/py-mtime-in-hash: ",
            "`{}` feeds `st_mtime` into a content hash, breaking cache hits on file rewrites ",
            "| Fix: hash file contents and permissions without `st_mtime`.",
        ),
        path, line_no, fn_name,
    ))
}

fn count_top_level_commas(expr: &str) -> usize {
    let mut depth = 0usize;
    let mut commas = 0usize;
    let mut quote: Option<u8> = None;
    let mut escaped = false;

    for ch in expr.bytes() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if ch == b'\\' {
                escaped = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            b'\'' | b'"' => quote = Some(ch),
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => commas += 1,
            _ => {}
        }
    }
    commas
}

fn check_wide_tuple_literal_return(path: &str, line_no: usize, line: &str) -> Option<String> {
    let rest = line.trim().strip_prefix("return ")?.trim();
    if rest.ends_with(',') {
        return None;
    }
    let inner = rest
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .unwrap_or(rest);
    let elements = count_top_level_commas(inner) + 1;
    if elements < 4 {
        return None;
    }

    Some(format!(
        concat!(
            "{}:{}: loki/wide-tuple-return: ",
            "returning a {}-element positional tuple obscures field meaning ",
            "| Fix: return a `@dataclass` or `NamedTuple`.",
        ),
        path, line_no, elements,
    ))
}

fn parse_param_names(raw_params: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;

    for (pos, ch) in raw_params.char_indices() {
        match ch {
            '[' | '(' | '{' => depth += 1,
            ']' | ')' | '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                names.extend(extract_param_ident(&raw_params[start..pos]));
                start = pos + 1;
            }
            _ => {}
        }
    }
    if let Some(name) = extract_param_ident(&raw_params[start..]) {
        names.push(name);
    }
    names
}

fn extract_param_ident(segment: &str) -> Option<String> {
    let head = segment.split('=').next()?.split(':').next()?.trim();
    let ident = head.trim_start_matches('*').trim();
    if ident.is_empty() || ident == "/" || ident == "self" {
        return None;
    }
    Some(ident.to_string())
}

fn extract_call_arg_ident(segment: &str) -> Option<String> {
    let trimmed = segment.trim();
    if trimmed.is_empty() {
        return None;
    }
    let ident = if let Some((key, val)) = trimmed.split_once('=') {
        let k = key.trim();
        let v = val.trim();
        if k != v {
            return None;
        }
        k
    } else {
        trimmed.trim_start_matches('*').trim()
    };
    let valid = !ident.is_empty() && ident.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    valid.then(|| ident.to_string())
}

fn parse_call_arg_idents(raw_args: &str) -> Option<Vec<String>> {
    let mut idents = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;

    for (pos, ch) in raw_args.char_indices() {
        match ch {
            '[' | '(' | '{' => depth += 1,
            ']' | ')' | '}' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                idents.push(extract_call_arg_ident(&raw_args[start..pos])?);
                start = pos + 1;
            }
            _ => {}
        }
    }
    idents.push(extract_call_arg_ident(&raw_args[start..])?);
    Some(idents)
}

fn check_self_passthrough(
    path: &str,
    line_no: usize,
    line: &str,
    all_lines: &[&str],
) -> Option<String> {
    let trimmed = line.trim();
    let cap = PY_DEF_RE.as_ref()?.captures(trimmed)?;
    let fn_name = cap.get(1)?.as_str();
    if fn_name.starts_with("__") && fn_name.ends_with("__") {
        return None;
    }

    let idx = line_no.checked_sub(1)?;
    let def_indent = indent_width(line);
    if def_indent == 0 {
        return None;
    }

    let mut header = String::new();
    let mut body_start = idx + 1;
    let header_limit = (idx + 8).min(all_lines.len());
    for (pos, raw) in all_lines.iter().enumerate().take(header_limit).skip(idx) {
        header.push_str(raw.trim());
        header.push(' ');
        body_start = pos + 1;
        if raw.trim().ends_with(':') {
            break;
        }
    }

    let open = header.find('(')?;
    let close = header.rfind(')')?;
    let params_raw = &header[open + 1..close];
    if !params_raw.trim_start().starts_with("self") {
        return None;
    }
    let params = parse_param_names(params_raw);
    if params.len() < 2 {
        return None;
    }

    let mut body_lines: Vec<&str> = Vec::new();
    let body_limit = (body_start + 8).min(all_lines.len());
    for raw in all_lines.iter().take(body_limit).skip(body_start) {
        let bt = raw.trim();
        if bt.is_empty() || bt.starts_with('#') {
            continue;
        }
        if indent_width(raw) <= def_indent {
            break;
        }
        body_lines.push(bt);
        if body_lines.len() > 1 {
            return None;
        }
    }

    let single = *body_lines.first()?;
    let ret_cap = SELF_CALL_RETURN_RE.as_ref()?.captures(single)?;
    let callee = ret_cap.get(1)?.as_str();
    if callee == fn_name {
        return None;
    }
    let call_args = parse_call_arg_idents(ret_cap.get(2)?.as_str())?;
    if call_args != params {
        return None;
    }

    Some(format!(
        concat!(
            "{}:{}: loki/py-self-passthrough: ",
            "`{}` forwards the exact same {} arguments verbatim to `self.{}` ",
            "| Fix: call `self.{}` directly instead of adding a pass-through wrapper.",
        ),
        path,
        line_no,
        fn_name,
        params.len(),
        callee,
        callee,
    ))
}

fn brace_delta_outside_strings(slice: &str) -> i32 {
    let mut delta = 0i32;
    let mut quote: Option<u8> = None;
    let mut escaped = false;

    for ch in slice.bytes() {
        if let Some(q) = quote {
            escaped = !escaped && ch == b'\\';
            if !escaped && ch == q {
                quote = None;
            }
            continue;
        }
        match ch {
            b'\'' | b'"' => quote = Some(ch),
            b'{' => delta += 1,
            b'}' => delta -= 1,
            _ => {}
        }
    }
    delta
}

fn check_lambda_dispatch_table(
    path: &str,
    line_no: usize,
    line: &str,
    all_lines: &[&str],
) -> Option<String> {
    let eq_pos = line.find('=')?;
    let after_eq = line[eq_pos + 1..].trim_start();
    if !after_eq.starts_with('{') {
        return None;
    }
    let brace_pos = line.len() - after_eq.len();
    let idx = line_no.checked_sub(1)?;
    let limit = (idx + 24).min(all_lines.len());
    let mut depth = 0i32;
    let mut lambdas = 0usize;

    for (offset, raw) in all_lines[idx..limit].iter().enumerate() {
        let slice = if offset == 0 { &raw[brace_pos..] } else { raw };
        lambdas += slice.matches("lambda ").count() + slice.matches("lambda:").count();
        depth += brace_delta_outside_strings(slice);
        if depth <= 0 {
            break;
        }
    }
    if lambdas < 3 {
        return None;
    }

    Some(format!(
        concat!(
            "{}:{}: loki/py-lambda-dispatch-table: ",
            "dict of {} lambdas hides branches from complexity checks ",
            "| Fix: use a clear `match`/`if` chain or named helper functions.",
        ),
        path, line_no, lambdas,
    ))
}

fn check_isinstance_silent_zero(path: &str, line_no: usize, line: &str) -> Option<String> {
    if !ISINSTANCE_SILENT_ZERO_RE.as_ref()?.is_match(line) {
        return None;
    }
    Some(format!(
        concat!(
            "{}:{}: loki/py-isinstance-silent-zero: ",
            "`if isinstance(...) else 0/\"\"` turns type-narrowing bugs into silent zero values ",
            "| Fix: raise `TypeError` or assert the narrowed type instead of falling back silently.",
        ),
        path, line_no,
    ))
}

/// Runs the anti-gaming and security/hang audit rules on one added Python line.
pub fn check_py_audit_line(
    path: &str,
    line_no: usize,
    line: &str,
    after: &str,
    all_lines: &[&str],
) -> Vec<String> {
    let mut hits = Vec::new();
    hits.extend(check_traversal_missing_abs(path, line_no, line, all_lines));
    hits.extend(check_http_handler_unbounded(path, line_no, line, all_lines));
    hits.extend(check_lint_evasion_construct(path, line_no, line, after));
    hits.extend(check_subprocess_no_timeout(path, line_no, line, all_lines));
    hits.extend(check_unbounded_while_io(path, line_no, line, all_lines));
    hits.extend(check_mtime_in_hash(path, line_no, line, all_lines));
    hits.extend(check_wide_tuple_literal_return(path, line_no, line));
    hits.extend(check_self_passthrough(path, line_no, line, all_lines));
    hits.extend(check_lambda_dispatch_table(path, line_no, line, all_lines));
    hits.extend(check_isinstance_silent_zero(path, line_no, line));
    hits
}

#[cfg(test)]
mod tests {
    use crate::pr_rules::check_backend_footguns;

    #[test]
    fn traversal_and_http_cap_checks() {
        let bad = "\
def has_traversal(name: str) -> bool:
    return '..' in name.split('/')

class Handler:
    def do_POST(self):
        length = int(self.headers['Content-Length'])
        body = self.rfile.read(length)
        return body
";
        let hits = check_backend_footguns("viewer.py", Some(""), bad);
        assert!(
            hits.iter()
                .any(|h| h.contains("loki/py-traversal-missing-abs")),
            "expected traversal finding, got {hits:?}"
        );
        assert!(
            hits.iter()
                .any(|h| h.contains("loki/py-http-handler-unbounded")),
            "expected http-handler-unbounded finding, got {hits:?}"
        );

        let good = "\
from pathlib import Path

def has_traversal(root: Path, name: str) -> bool:
    if Path(name).is_absolute() or '..' in name.split('/'):
        return True
    return False
";
        let clean = check_backend_footguns("viewer.py", Some(""), good);
        assert!(clean.is_empty(), "unexpected: {clean:?}");
    }

    #[test]
    fn lint_evasion_and_mtime_checks() {
        let bad = "\
import hashlib
import ipaddress
from catalog import (valid_value as valid_value,)

DEFAULT_HOST = str(ipaddress.IPv4Address(0))

def digest_tree(stat):
    h = hashlib.sha256()
    h.update(str(stat.st_mtime_ns).encode())
    return h.hexdigest()
";
        let hits = check_backend_footguns("server.py", Some(""), bad);
        assert!(
            hits.iter()
                .filter(|h| h.contains("loki/py-lint-evasion-construct"))
                .count()
                == 2,
            "expected 2 lint-evasion findings, got {hits:?}"
        );
        assert!(
            hits.iter().any(|h| h.contains("loki/py-mtime-in-hash")),
            "expected mtime-in-hash finding, got {hits:?}"
        );
    }

    #[test]
    fn subprocess_while_io_and_tuple_checks() {
        let bad = "\
import subprocess

def run_cmd(cmd, timeout: float | None = None):
    return subprocess.run(cmd, timeout=timeout)

def fetch_all(url):
    page = 1
    while True:
        data = urlopen(f'{url}?page={page}')
        if not data:
            break
        page += 1

def value_key(item):
    return (item.kind, item.name, item.scope, item.node, item.extra)
";
        let hits = check_backend_footguns("releases.py", Some(""), bad);
        assert!(
            hits.iter()
                .any(|h| h.contains("loki/py-subprocess-no-timeout")),
            "expected subprocess-no-timeout finding, got {hits:?}"
        );
        assert!(
            hits.iter()
                .any(|h| h.contains("loki/py-unbounded-while-io")),
            "expected unbounded-while-io finding, got {hits:?}"
        );
        assert!(
            hits.iter().any(|h| h.contains("loki/wide-tuple-return")),
            "expected wide-tuple-return finding, got {hits:?}"
        );
    }

    #[test]
    fn self_passthrough_check() {
        let bad = "\
class Runner:
    def call_task(
        self, name: str, args: list, kwargs: dict, frame: object, variant: str
    ):
        return self.call(name, args, kwargs, frame, variant)

    async def call_async(self, name: str, args: list):
        return await self.run_async(name, args)

    def call_kw(self, name: str, args: list):
        return self.call(name=name, args=args)
";
        let hits = check_backend_footguns("runner.py", Some(""), bad);
        assert_eq!(
            hits.iter()
                .filter(|h| h.contains("loki/py-self-passthrough"))
                .count(),
            3,
            "expected 3 py-self-passthrough findings, got {hits:?}"
        );

        let good = "\
def parse_pipeline(text: str):
    return Parser(text).parse_file()

class Parser:
    def peek(self, k: int = 0):
        return self.lx.peek(k)

    def run_strict(self, name: str, args: list):
        return self.call(name, args, strict=True)

    def override_consts(self, a: int, b: int):
        return self.bar(a=1, b=2)

    def transform_args(self, a: int, b: int):
        return self.bar(a + 1, b)
";
        let clean = check_backend_footguns("parser.py", Some(""), good);
        assert!(clean.is_empty(), "unexpected: {clean:?}");
    }

    #[test]
    fn lambda_dispatch_table_check() {
        let bad = "\
SCALAR_CHECKS = {
    'int': lambda v: isinstance(v, int) and not isinstance(v, bool),
    'float': lambda v: isinstance(v, (int, float)),
    'bool': lambda v: isinstance(v, bool),
}
";
        let hits = check_backend_footguns("values.py", Some(""), bad);
        assert!(
            hits.iter()
                .any(|h| h.contains("loki/py-lambda-dispatch-table")),
            "expected py-lambda-dispatch-table finding, got {hits:?}"
        );
    }

    #[test]
    fn dynamic_getattr_and_zero() {
        let bad = "\
class Interp:
    def exec(self, stmt):
        return getattr(self, 'exec_' + type(stmt).__name__.lower())(stmt)

def parse_num(tok):
    return tok.value if isinstance(tok.value, (int, float)) else 0
";
        let hits = check_backend_footguns("interp.py", Some(""), bad);
        assert!(
            hits.iter()
                .any(|h| h.contains("loki/getattr-dispatch-smell")),
            "expected getattr-dispatch-smell, got {hits:?}"
        );
        assert!(
            hits.iter()
                .any(|h| h.contains("loki/py-isinstance-silent-zero")),
            "expected py-isinstance-silent-zero, got {hits:?}"
        );
    }

    #[test]
    fn fable_redteam_zero_false_positives() {
        let sql_and_optional = "\
def query(max_count: int | None = None, raw: str = '1'):
    if max_count is not None:
        pass
    try:
        val = int(raw)
    except (TypeError, ValueError):
        val = 0
    if isinstance(val, (TypeError, ValueError)):
        pass
    opener = '{'
    a = sorted([1], key=lambda x: x)
    b = sorted([2], key=lambda x: x)
    c = sorted([3], key=lambda x: x)
    return 'SELECT a, b, c, d FROM t'
";
        let hits = check_backend_footguns("capital/generate_config.py", Some(""), sql_and_optional);
        assert!(hits.is_empty(), "unexpected FP: {hits:?}");

        let floor_div = "\
def _per_page(cfg):
    return cfg.size

def pages(n, cfg):
    return n // _per_page(cfg)
";
        let dead = crate::deadcode::check_dead_and_wrappers("app/views.py", "", floor_div);
        assert!(dead.is_empty(), "unexpected deadcode FP: {dead:?}");
        assert!(!crate::testgate::is_test_path("app/testimonials/views.py"));
    }
}
