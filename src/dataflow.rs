//! Intra-function def-use, typestate & multi-step local taint engine (`<10 ms`, pure Rust).
//!
//! Catches three semantic defect classes that single-line regex rules miss:
//! 1. `loki/local-taint-sql` / `loki/local-taint-cmd`: tracks untrusted inputs (`req.args`,
//!    `request.GET`, `req.query`, `req.body`, `input(`, `sys.argv`, `c.Query`) across local
//!    variable assignments and transformations (`q = raw.strip()`, `sql = " WHERE " + q`)
//!    into SQL or shell sinks—closing the multi-step concatenation blind spot from Beyond Prompts §V-E.
//! 2. `loki/typestate-resource-leak`: flags acquired resources (`open(`, `sqlite3.connect(`,
//!    `lock.acquire(`) outside `with`/`defer`/`try...finally` that have an early `return`/`raise`
//!    before `.close()`/`.release()`.
//! 3. `loki/post-read-size-cap`: flags unbounded `.read()` / `request.body()` followed later
//!    by a `len(data) > MAX` size check (OOM before cap is enforced).

use crate::py;
use crate::testgate::is_test_path;
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::LazyLock;

static ASSIGN_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:(?:const|let|var)\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=]+)?=\s*(.+)$").ok()
});
static AUG_ASSIGN_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*\+=\s*(.+)$").ok());
static PY_DEF_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^(\s*)(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(").ok());
static BRACE_FN_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:export\s+)?(?:async\s+)?(?:function\s+([A-Za-z_$][A-Za-z0-9_$]*)|func\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*))\s*\(").ok()
});
static RESOURCE_OPEN_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:open|sqlite3\.connect|psycopg2\.connect|socket\.socket)\s*\(").ok()
});
static GO_HTTP_RESP_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*,\s*(?:err|_)\s*:=\s*(?:http\.(?:Get|Post|PostForm|Head)|[A-Za-z_][A-Za-z0-9_]*\.Do)\s*\(").ok()
});
static GO_SQL_ROWS_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*,\s*(?:err|_)\s*:=\s*[A-Za-z_][A-Za-z0-9_.]*\.Query(?:Context)?\s*\(").ok()
});
static UNBOUNDED_READ_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:(?:const|let|var)\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:await\s+)?[A-Za-z0-9_.]+\.(?:read|body|text)\(\s*\)").ok()
});
static IDENT_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\b([A-Za-z_][A-Za-z0-9_]*)\b").ok());

const TAINT_SOURCE_MARKERS: [&str; 14] = [
    "request.args",
    "request.form",
    "request.json",
    "request.GET",
    "request.POST",
    "req.query",
    "req.body",
    "req.params",
    "c.Query(",
    "r.URL.Query()",
    "r.FormValue(",
    "sys.argv",
    "input(",
    "os.environ",
];

const SANITIZER_MARKERS: [&str; 8] = [
    "int(",
    "float(",
    "bool(",
    "shlex.quote(",
    "parseInt(",
    "Number(",
    "strconv.Atoi(",
    "re.fullmatch(",
];

const SQL_SINK_MARKERS: [&str; 6] = [
    ".execute(",
    ".executemany(",
    ".raw(",
    "db.query(",
    "db.Query(",
    "pool.query(",
];

const CMD_SINK_MARKERS: [&str; 6] = [
    "os.system(",
    "os.popen(",
    "execSync(",
    "child_process.exec(",
    "subprocess.run(",
    "subprocess.Popen(",
];

fn added_lines(before: Option<&str>, after: &str) -> HashSet<usize> {
    let prev = before.unwrap_or("");
    if prev.is_empty() {
        return (1..=after.lines().count()).collect();
    }
    let old: Vec<&str> = prev.lines().collect();
    let new: Vec<&str> = after.lines().collect();
    let mut out = HashSet::new();
    for (tag, _, _, j1, j2) in py::opcodes(&old, &new) {
        if matches!(tag, "insert" | "replace") {
            for idx in j1..j2 {
                out.insert(idx + 1);
            }
        }
    }
    out
}

fn extract_functions(path: &str, source: &str) -> Vec<(String, usize, usize)> {
    let lines: Vec<&str> = source.lines().collect();
    let mut fns = Vec::new();
    if path.ends_with(".py") {
        let Some(re) = PY_DEF_RE.as_ref() else {
            return fns;
        };
        let mut i = 0;
        while i < lines.len() {
            if let Some(caps) = re.captures(lines[i]) {
                let indent = caps.get(1).map_or(0, |m| m.as_str().len());
                let name = caps[2].to_string();
                let mut end = i + 1;
                while end < lines.len() {
                    let t = lines[end].trim();
                    if !t.is_empty() && !t.starts_with('#') {
                        let ind = lines[end].len() - lines[end].trim_start().len();
                        if ind <= indent {
                            break;
                        }
                    }
                    end += 1;
                }
                fns.push((name, i + 1, end));
                i = end;
                continue;
            }
            i += 1;
        }
    } else if matches!(
        Path::new(path).extension().and_then(|e| e.to_str()),
        Some("js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs" | "go")
    ) {
        let Some(re) = BRACE_FN_RE.as_ref() else {
            return fns;
        };
        let mut i = 0;
        while i < lines.len() {
            if let Some(caps) = re.captures(lines[i]) {
                let name = caps
                    .get(1)
                    .or_else(|| caps.get(2))
                    .map_or("fn", |m| m.as_str())
                    .to_string();
                let mut depth = 0i32;
                let mut saw_open = false;
                let mut end = i + 1;
                for (j, l) in lines.iter().enumerate().skip(i) {
                    for b in l.bytes() {
                        if b == b'{' {
                            depth += 1;
                            saw_open = true;
                        } else if b == b'}' {
                            depth -= 1;
                        }
                    }
                    end = j + 1;
                    if saw_open && depth <= 0 {
                        break;
                    }
                }
                fns.push((name, i + 1, end));
                i = end;
                continue;
            }
            i += 1;
        }
    }
    fns
}

fn rhs_references_tainted(rhs: &str, tainted: &HashMap<String, usize>) -> Option<(String, usize)> {
    let re = IDENT_RE.as_ref()?;
    for caps in re.captures_iter(rhs) {
        let ident = &caps[1];
        if let Some(&src_line) = tainted.get(ident) {
            return Some((ident.to_string(), src_line));
        }
    }
    None
}

fn has_string_building(expr: &str) -> bool {
    expr.contains(" + ")
        || expr.contains("+ ")
        || expr.contains("f\"")
        || expr.contains("f'")
        || expr.contains("${")
        || expr.contains(".format(")
        || expr.contains("fmt.Sprintf(")
}

fn is_parameterized_sql_call(line: &str) -> bool {
    // e.g. cursor.execute("SELECT ... WHERE id = ?", (val,))
    let Some(start) = line.find('(') else {
        return false;
    };
    let args = &line[start + 1..];
    if let Some((first, rest)) = args.split_once(',') {
        let first_t = first.trim();
        let literal_query = (first_t.starts_with('"') || first_t.starts_with('\''))
            && !first_t.starts_with("f\"")
            && !first_t.starts_with("f'")
            && !first_t.contains(" + ");
        return literal_query && !rest.trim().is_empty();
    }
    false
}

struct FnCtx<'a> {
    path: &'a str,
    fn_name: &'a str,
    added: &'a HashSet<usize>,
}

#[derive(Default)]
struct FnFlowState {
    tainted: HashMap<String, usize>,
    tainted_sql: HashMap<String, usize>,
    open_resources: HashMap<String, usize>,
    unbounded_reads: HashMap<String, usize>,
    reported_leak: bool,
    reported_cap: bool,
}

fn update_taint_state(raw: &str, line_no: usize, state: &mut FnFlowState) {
    if let Some(caps) = ASSIGN_RE.as_ref().and_then(|re| re.captures(raw)) {
        let lhs = caps[1].to_string();
        let rhs = caps[2].trim();
        if SANITIZER_MARKERS.iter().any(|s| rhs.contains(s)) {
            state.tainted.remove(&lhs);
            state.tainted_sql.remove(&lhs);
        } else if TAINT_SOURCE_MARKERS.iter().any(|s| rhs.contains(s)) {
            state.tainted.insert(lhs, line_no);
        } else if let Some((_, origin)) = rhs_references_tainted(rhs, &state.tainted) {
            state.tainted.insert(lhs.clone(), origin);
            if has_string_building(rhs) {
                state.tainted_sql.insert(lhs, origin);
            }
        }
    }
    if let Some(caps) = AUG_ASSIGN_RE.as_ref().and_then(|re| re.captures(raw)) {
        let lhs = caps[1].to_string();
        let rhs = caps[2].trim();
        if let Some((_, origin)) = rhs_references_tainted(rhs, &state.tainted) {
            state.tainted.insert(lhs.clone(), origin);
            state.tainted_sql.insert(lhs, origin);
        }
    }
}

fn check_taint_sinks(
    ctx: &FnCtx<'_>,
    trimmed: &str,
    line_no: usize,
    state: &FnFlowState,
    blocking: &mut Vec<String>,
) {
    if SQL_SINK_MARKERS.iter().any(|s| trimmed.contains(s))
        && !is_parameterized_sql_call(trimmed)
        && let Some((var, origin)) = rhs_references_tainted(trimmed, &state.tainted_sql)
    {
        blocking.push(format!(
            "{}:{line_no}: loki/local-taint-sql: `{}` passes string-built tainted variable `{var}` (from line {origin}) into SQL sink \
             | Fix: use parameterized query placeholders instead of concatenating/interpolating untrusted input.",
            ctx.path, ctx.fn_name
        ));
    }
    if CMD_SINK_MARKERS.iter().any(|s| trimmed.contains(s))
        && (!trimmed.contains("subprocess.") || trimmed.contains("shell=True"))
        && let Some((var, origin)) = rhs_references_tainted(trimmed, &state.tainted)
    {
        blocking.push(format!(
            "{}:{line_no}: loki/local-taint-cmd: `{}` passes tainted variable `{var}` (from line {origin}) into shell sink \
             | Fix: pass an argument list with `shell=False` or validate against an explicit allowlist.",
            ctx.path, ctx.fn_name
        ));
    }
}

fn check_typestate_resource(
    ctx: &FnCtx<'_>,
    raw: &str,
    tail: &[&str],
    line_no: usize,
    state: &mut FnFlowState,
    advisory: &mut Vec<String>,
) {
    let trimmed = raw.trim();
    if !trimmed.starts_with("with ")
        && let Some(caps) = RESOURCE_OPEN_RE.as_ref().and_then(|re| re.captures(raw))
    {
        state.open_resources.insert(caps[1].to_string(), line_no);
    }
    state
        .open_resources
        .retain(|var, _| !trimmed.contains(&format!("{var}.close(")));
    let is_exit = trimmed.starts_with("return ")
        || trimmed == "return"
        || trimmed.starts_with("raise ");
    if state.reported_leak || state.open_resources.is_empty() || !is_exit {
        return;
    }
    let later_has_close = tail.iter().any(|l| {
        state
            .open_resources
            .keys()
            .any(|v| l.contains(&format!("{v}.close(")))
    });
    let has_finally = tail.iter().any(|l| l.trim() == "finally:");
    if !later_has_close || has_finally {
        return;
    }
    if let Some((var, opened_ln)) = state
        .open_resources
        .iter()
        .find(|(_, opened_ln)| ctx.added.contains(&line_no) || ctx.added.contains(opened_ln))
    {
        advisory.push(format!(
            "{}:{line_no}: loki/typestate-resource-leak: `{}` exits early while resource `{var}` (opened line {opened_ln}) is still open \
             | Fix: manage `{var}` with a `with` context manager or `try ... finally: {var}.close()`.",
            ctx.path, ctx.fn_name
        ));
        state.reported_leak = true;
    }
}

fn check_post_read_cap(
    ctx: &FnCtx<'_>,
    raw: &str,
    line_no: usize,
    state: &mut FnFlowState,
    advisory: &mut Vec<String>,
) {
    let trimmed = raw.trim();
    if let Some(caps) = UNBOUNDED_READ_RE.as_ref().and_then(|re| re.captures(raw)) {
        state.unbounded_reads.insert(caps[1].to_string(), line_no);
    }
    if state.reported_cap || !(trimmed.contains('>') || trimmed.contains(">=")) {
        return;
    }
    for (var, read_ln) in &state.unbounded_reads {
        let checks_len = trimmed.contains(&format!("len({var})"))
            || trimmed.contains(&format!("{var}.length"))
            || trimmed.contains(&format!("{var}.byteLength"));
        if checks_len && (ctx.added.contains(&line_no) || ctx.added.contains(read_ln)) {
            advisory.push(format!(
                "{}:{read_ln}: loki/post-read-size-cap: `{}` reads `{var}` unboundedly before checking size at line {line_no} \
                 | Fix: enforce the byte limit while reading (`stream.read(MAX + 1)`).",
                ctx.path, ctx.fn_name
            ));
            state.reported_cap = true;
            break;
        }
    }
}

fn check_go_unclosed_resource(
    ctx: &FnCtx<'_>,
    raw: &str,
    tail: &[&str],
    line_no: usize,
    advisory: &mut Vec<String>,
) {
    if let Some(caps) = GO_HTTP_RESP_RE.as_ref().and_then(|re| re.captures(raw)) {
        let var = &caps[1];
        let close_needle = format!("{var}.Body.Close()");
        let has_close = tail.iter().any(|l| l.contains(&close_needle));
        if !has_close {
            advisory.push(format!(
                "{}:{line_no}: loki/go-unclosed-resource: `{}` opens HTTP response `{var}` without `{close_needle}` (bodyclose leak) \
                 | Fix: add `defer {close_needle}` immediately after checking `err != nil`.",
                ctx.path, ctx.fn_name
            ));
        }
    } else if let Some(caps) = GO_SQL_ROWS_RE.as_ref().and_then(|re| re.captures(raw)) {
        let var = &caps[1];
        let close_needle = format!("{var}.Close()");
        let has_close = tail.iter().any(|l| l.contains(&close_needle));
        if !has_close {
            advisory.push(format!(
                "{}:{line_no}: loki/go-unclosed-resource: `{}` opens SQL rows `{var}` without `{close_needle}` (sqlclosecheck leak) \
                 | Fix: add `defer {close_needle}` immediately after checking `err != nil`.",
                ctx.path, ctx.fn_name
            ));
        }
    }
}

/// Runs intra-function def-use, multi-step local taint, typestate leak, and post-read cap checks.
/// Returns `(blocking, advisory)`.
pub fn check_dataflow(
    path: &str,
    before: Option<&str>,
    after: &str,
) -> (Vec<String>, Vec<String>) {
    if is_test_path(path) {
        return (Vec::new(), Vec::new());
    }
    let added = added_lines(before, after);
    if added.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let lines: Vec<&str> = after.lines().collect();
    let mut blocking = Vec::new();
    let mut advisory = Vec::new();
    let is_py = path.ends_with(".py");
    let is_go = path.ends_with(".go");

    for (fn_name, start, end) in extract_functions(path, after) {
        let end = end.min(lines.len());
        let ctx = FnCtx {
            path,
            fn_name: &fn_name,
            added: &added,
        };
        let mut state = FnFlowState::default();
        let fn_slice = &lines[(start - 1)..end];
        for (offset, &raw) in fn_slice.iter().enumerate() {
            let idx = (start - 1) + offset;
            let line_no = idx + 1;
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
                continue;
            }
            update_taint_state(raw, line_no, &mut state);
            if added.contains(&line_no) {
                check_taint_sinks(&ctx, trimmed, line_no, &state, &mut blocking);
            }
            if is_py {
                check_typestate_resource(
                    &ctx,
                    raw,
                    &lines[(idx + 1)..end],
                    line_no,
                    &mut state,
                    &mut advisory,
                );
            } else if is_go && added.contains(&line_no) {
                check_go_unclosed_resource(&ctx, raw, &lines[(idx + 1)..end], line_no, &mut advisory);
            }
            check_post_read_cap(&ctx, raw, line_no, &mut state, &mut advisory);
        }
    }

    (blocking, advisory)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catches_multistep_sql_concatenation_taint() {
        let bad = "\
def search_users(request, cursor):
    raw = request.args.get('q', '')
    q = raw.strip()
    sql = 'SELECT * FROM users'
    sql += ' WHERE name = ' + q
    return cursor.execute(sql)
";
        let (b, _) = check_dataflow("src/users.py", None, bad);
        assert_eq!(b.len(), 1, "{b:?}");
        assert!(b[0].contains("loki/local-taint-sql"));

        let safe = "\
def search_users(request, cursor):
    raw = request.args.get('id', '0')
    uid = int(raw)
    sql = 'SELECT * FROM users WHERE id = ' + str(uid)
    return cursor.execute(sql)
";
        let (b2, _) = check_dataflow("src/users.py", None, safe);
        assert!(b2.is_empty(), "sanitized int() should pass: {b2:?}");
    }

    #[test]
    fn catches_typestate_resource_leak_and_post_read_size_cap() {
        let bad = "\
def process_upload(path, stream, max_bytes):
    f = open(path, 'w')
    data = stream.read()
    if len(data) > max_bytes:
        return None
    f.write(data)
    f.close()
    return True
";
        let (_, w) = check_dataflow("src/upload.py", None, bad);
        assert!(
            w.iter().any(|m| m.contains("loki/typestate-resource-leak")),
            "{w:?}"
        );
        assert!(
            w.iter().any(|m| m.contains("loki/post-read-size-cap")),
            "{w:?}"
        );
    }
}
