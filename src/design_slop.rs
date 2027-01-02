//! Frontier design-slop guardrails (`<10 ms`, pure Rust, zero LLM).
//!
//! Targets the late-2026 design-level slop failure modes documented by LibraryUseBench,
//! LibraryDesignBench, and SlopCodeBench ("Slop Is Moving Up the Stack", Nov 2026):
//! - `loki/dep-reinvention`: reimplementing a non-trivial function already exported by an
//!   imported library or workspace package.
//! - `loki/dual-fallback-parser`: swallowing a domain parser error and falling back to a
//!   second ad-hoc `ast.parse`/regex parser, or writing a large `ImportError` fallback for a
//!   dependency already declared in the project manifest.
//! - `loki/ambiguous-none-on-error`: narrowed `except (...): return None/{}/False` inside
//!   `load_`/`read_`/`check_`/`verify_`/`has_`/`exists`/`resolve_` functions (silent fail-open).
//! - `loki/manual-schema-ladder`: `>= 4` manual `if not isinstance(...): raise` /
//!   `if x is None: raise` guards in one function, or `type(x) == T` instead of `isinstance`.
//! - `loki/ephemeral-task-leak`: production identifiers/params/docstrings leaking task
//!   scaffolding (`checkpoint2`, `part_1`, `phase2`, `ticket_123`).
//! - `loki/error-factory-sprawl`: `>= 4` single-statement error-constructor wrapper functions.
//! - `loki/py2-idiom-regression`: zero-tool fallback catching `class X(object):` and explicit
//!   `Exception.__init__(self, ...)`.

use crate::py;
use crate::testgate::is_test_path;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

const MAX_DEP_SCAN_FILES: usize = 40;
const MAX_DEP_FILE_BYTES: u64 = 128 * 1024;
const MIN_REINVENTION_SYMBOL_LEN: usize = 10;

static PY_DEF_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"^(\s*)(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)").ok()
});
static JS_FN_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(").ok()
});
static PY_IMPORT_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:from\s+([A-Za-z_][A-Za-z0-9_.]*)\s+import\b|import\s+([A-Za-z_][A-Za-z0-9_.]*))")
        .ok()
});
static JS_IMPORT_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"(?:from\s+['"]([^'"./][^'"]*)['"]|require\(\s*['"]([^'"./][^'"]*)['"]\s*\))"#)
        .ok()
});
static TYPE_EQ_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"\btype\s*\(\s*[A-Za-z_][A-Za-z0-9_.]*\s*\)\s*(?:==|!=)\s*([A-Za-z_][A-Za-z0-9_.]*)")
        .ok()
});
static EPHEMERAL_IDENT_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(checkpoint_?\d+|part_?\d+|phase_?\d+|step_?\d+|ticket_?\d+)\b").ok()
});
static PY2_CLASS_OBJ_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"^\s*class\s+[A-Za-z_][A-Za-z0-9_]*\s*\(\s*object\s*\)\s*:").ok()
});
static PY2_EXPLICIT_INIT_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:Exception|BaseException|[A-Z][A-Za-z0-9_]*Error)\.__init__\s*\(\s*self\b")
        .ok()
});
static ERROR_RETURN_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"^\s*return\s+[A-Z][A-Za-z0-9_]*(?:Error|Exception|Fault|Failure)\s*\(").ok()
});
static EXCEPT_CLAUSE_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^\s*except\b([^:]*):").ok());
static IMPORT_ERROR_TRY_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^\s*(?:import|from)\s+([A-Za-z_][A-Za-z0-9_]*)").ok());

const FAIL_OPEN_FN_PREFIXES: [&str; 9] = [
    "load_", "read_", "check_", "verify_", "has_", "exists", "resolve_", "allow_", "is_",
];

fn added_line_numbers(before: Option<&str>, after: &str) -> HashSet<usize> {
    let prev = before.unwrap_or("");
    if prev.is_empty() {
        return (1..=after.lines().count()).collect();
    }
    let old: Vec<&str> = prev.lines().collect();
    let new: Vec<&str> = after.lines().collect();
    let mut added = HashSet::new();
    for (tag, _, _, j1, j2) in py::opcodes(&old, &new) {
        if matches!(tag, "insert" | "replace") {
            for idx in j1..j2 {
                added.insert(idx + 1);
            }
        }
    }
    added
}

fn is_python(path: &str) -> bool {
    path.ends_with(".py")
}

fn is_js_ts(path: &str) -> bool {
    matches!(
        Path::new(path).extension().and_then(|e| e.to_str()),
        Some("js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs")
    )
}

fn extract_python_functions(source: &str) -> Vec<(String, usize, usize, usize, String)> {
    let Some(def_re) = PY_DEF_RE.as_ref() else {
        return Vec::new();
    };
    let lines: Vec<&str> = source.lines().collect();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < lines.len() {
        if let Some(caps) = def_re.captures(lines[i]) {
            let indent = caps.get(1).map_or(0, |m| m.as_str().len());
            let name = caps[2].to_string();
            let params = caps[3].to_string();
            let start = i;
            let mut end = i + 1;
            while end < lines.len() {
                let l = lines[end];
                let trimmed = l.trim();
                if !trimmed.is_empty() && !trimmed.starts_with('#') {
                    let cur_indent = l.len() - l.trim_start().len();
                    if cur_indent <= indent {
                        break;
                    }
                }
                end += 1;
            }
            out.push((name, start + 1, end, indent, params));
            i = end;
            continue;
        }
        i += 1;
    }
    out
}

/// Flags `loki/ambiguous-none-on-error`: narrowed `except (...): return None/{}/False` inside
/// loader/checker/verifier functions that silently turns failures into permissive/empty state.
pub fn check_ambiguous_none_on_error(
    path: &str,
    before: Option<&str>,
    after: &str,
) -> Vec<String> {
    if is_test_path(path) || !is_python(path) {
        return Vec::new();
    }
    let added = added_line_numbers(before, after);
    if added.is_empty() {
        return Vec::new();
    }
    let Some(except_re) = EXCEPT_CLAUSE_RE.as_ref() else {
        return Vec::new();
    };
    let lines: Vec<&str> = after.lines().collect();
    let mut out = Vec::new();

    for (name, start, end, _, _) in extract_python_functions(after) {
        let lower_name = name.to_ascii_lowercase();
        let stripped = lower_name.trim_start_matches('_');
        if !FAIL_OPEN_FN_PREFIXES
            .iter()
            .any(|p| stripped.starts_with(p))
        {
            continue;
        }
        for line_idx in (start - 1)..end.min(lines.len()) {
            let line = lines[line_idx];
            let Some(caps) = except_re.captures(line) else {
                continue;
            };
            let has_pragma = line.contains("pragma: no cover");
            let exc_clause = caps[1].trim();
            let exc_indent = line.len() - line.trim_start().len();
            let mut body_lines = Vec::new();
            let mut body_has_added = added.contains(&(line_idx + 1));
            for (j, &b) in lines
                .iter()
                .enumerate()
                .take(end.min(lines.len()))
                .skip(line_idx + 1)
            {
                let bt = b.trim();
                if bt.is_empty() || bt.starts_with('#') {
                    continue;
                }
                let bi = b.len() - b.trim_start().len();
                if bi <= exc_indent {
                    break;
                }
                if added.contains(&(j + 1)) {
                    body_has_added = true;
                }
                body_lines.push(bt);
            }
            if !body_has_added || body_lines.len() != 1 {
                continue;
            }
            let single = body_lines[0].split('#').next().unwrap_or("").trim();
            let is_ambiguous_return = matches!(
                single,
                "return None" | "return {}" | "return []" | "return False" | "return set()"
            );
            if !is_ambiguous_return {
                continue;
            }
            // Don't double-flag bare `except:` / `except Exception:` unless paired with pragma: no cover.
            let is_bare_or_broad = exc_clause.is_empty()
                || exc_clause == "Exception"
                || exc_clause.starts_with("Exception as ");
            if is_bare_or_broad && !has_pragma {
                continue;
            }
            let pragma_note = if has_pragma {
                " (with `# pragma: no cover`)"
            } else {
                ""
            };
            out.push(format!(
                "{path}:{}: loki/ambiguous-none-on-error: `{name}` catches `{}` and returns `{single}`{pragma_note}, \
                 masking failures as absent/empty state | Fix: propagate a typed domain error or return an explicit Result/status.",
                line_idx + 1,
                if exc_clause.is_empty() { "Exception" } else { exc_clause },
            ));
            break;
        }
    }
    out
}

/// Flags `loki/manual-schema-ladder` (`>= 4` inline `if not isinstance(...): raise` or
/// `if x is None: raise` checks in one function, plus `type(x) == T` instead of `isinstance`).
pub fn check_manual_schema_ladder(
    path: &str,
    before: Option<&str>,
    after: &str,
) -> Vec<String> {
    if is_test_path(path) || !is_python(path) {
        return Vec::new();
    }
    let added = added_line_numbers(before, after);
    if added.is_empty() {
        return Vec::new();
    }
    let lines: Vec<&str> = after.lines().collect();
    let mut out = Vec::new();

    // 1. type(x) == T / type(x) != T
    if let Some(re) = TYPE_EQ_RE.as_ref() {
        for (idx, line) in lines.iter().enumerate() {
            let line_no = idx + 1;
            if !added.contains(&line_no) {
                continue;
            }
            let code = line.split('#').next().unwrap_or("");
            if let Some(caps) = re.captures(code) {
                let target_type = &caps[1];
                if matches!(target_type, "bool" | "int") {
                    continue;
                }
                out.push(format!(
                    "{path}:{line_no}: loki/manual-schema-ladder: exact `type(...) == {target_type}` comparison breaks subclasses \
                     | Fix: use `isinstance(x, {target_type})`."
                ));
            }
        }
    }

    // 2. Manual isinstance / is-None raise ladders (>= 4 in one function)
    for (name, start, end, _, _) in extract_python_functions(after) {
        let mut guards = 0usize;
        let mut touched = false;
        for line_idx in (start - 1)..end.min(lines.len()) {
            let t = lines[line_idx].trim();
            let is_isinstance_guard = t.starts_with("if not isinstance(")
                && (t.contains("raise ")
                    || lines
                        .get(line_idx + 1)
                        .is_some_and(|next| next.trim().starts_with("raise ")));
            let is_none_guard = t.starts_with("if ")
                && t.contains(" is None:")
                && (t.contains("raise ")
                    || lines
                        .get(line_idx + 1)
                        .is_some_and(|next| next.trim().starts_with("raise ")));
            if is_isinstance_guard || is_none_guard {
                guards += 1;
                if added.contains(&(line_idx + 1)) {
                    touched = true;
                }
            }
        }
        if guards >= 4 && touched {
            out.push(format!(
                "{path}:{start}: loki/manual-schema-ladder: `{name}` has {guards} inline `isinstance`/`is None` raise guards \
                 | Fix: parse external payloads at the boundary with a `@dataclass`, `TypedDict`, or schema validator."
            ));
        }
    }
    out
}

/// Flags `loki/dual-fallback-parser`:
/// 1) swallowing a domain parser exception and running a second ad-hoc `ast.parse`/regex parser;
/// 2) writing a >=15-line `ImportError` fallback for a dependency already declared in manifests.
pub fn check_dual_fallback_parser(
    root: &Path,
    path: &str,
    before: Option<&str>,
    after: &str,
) -> Vec<String> {
    if is_test_path(path) || !is_python(path) {
        return Vec::new();
    }
    let added = added_line_numbers(before, after);
    if added.is_empty() {
        return Vec::new();
    }
    let lines: Vec<&str> = after.lines().collect();
    let mut out = Vec::new();

    // Pattern A: try parse_* -> except *Error: pass -> ast.parse / re.search fallback
    for (name, start, end, _, _) in extract_python_functions(after) {
        let slice_end = end.min(lines.len());
        let mut parse_swallow_line: Option<usize> = None;
        for idx in (start - 1)..slice_end {
            let t = lines[idx].trim();
            if t == "try:" {
                let window_end = (idx + 8).min(slice_end);
                let window = &lines[idx..window_end];
                let calls_parse = window
                    .iter()
                    .any(|l| l.contains("parse_") || l.contains(".parse("));
                let swallows = window.windows(2).any(|w| {
                    w[0].trim().starts_with("except ") && w[1].trim() == "pass"
                });
                if calls_parse && swallows {
                    parse_swallow_line = Some(idx + 1);
                }
            }
            if let Some(swallow_ln) = parse_swallow_line
                && (idx + 1) > swallow_ln
                && (idx + 1) <= swallow_ln + 20
                && (t.contains("ast.parse(") || t.contains("re.compile(") || t.contains("re.match("))
                && ((swallow_ln..=(idx + 1)).any(|ln| added.contains(&ln)))
            {
                out.push(format!(
                    "{path}:{}: loki/dual-fallback-parser: `{name}` swallows a parser error and falls back to a second ad-hoc parser \
                     | Fix: fix the primary parser or surface the parse error instead of maintaining two diverging parsers.",
                    idx + 1
                ));
                break;
            }
        }
    }

    // Pattern B: ImportError hand-written fallback (>= 15 lines) for a declared project dependency
    let declared = crate::hook::declared_python_dependencies(root);
    if !declared.is_empty()
        && let Some(imp_re) = IMPORT_ERROR_TRY_RE.as_ref()
    {
        for idx in 0..lines.len() {
            if lines[idx].trim() != "try:" {
                continue;
            }
            let try_indent = lines[idx].len() - lines[idx].trim_start().len();
            let mut imported_dep: Option<String> = None;
            let mut except_idx: Option<usize> = None;
            for (j, &line_j) in lines
                .iter()
                .enumerate()
                .take((idx + 12).min(lines.len()))
                .skip(idx + 1)
            {
                let t = line_j.trim();
                let ind = line_j.len() - line_j.trim_start().len();
                if ind == try_indent && t.starts_with("except ") && t.contains("ImportError") {
                    except_idx = Some(j);
                    break;
                }
                if imported_dep.is_none()
                    && let Some(caps) = imp_re.captures(line_j)
                {
                    let pkg = caps[1].to_ascii_lowercase().replace('_', "-");
                    if declared.contains(&pkg)
                        || declared.contains(&caps[1].to_ascii_lowercase())
                        || (pkg == "yaml" && declared.contains("pyyaml"))
                        || (pkg == "bs4" && declared.contains("beautifulsoup4"))
                    {
                        imported_dep = Some(caps[1].to_string());
                    }
                }
            }
            let (Some(dep), Some(ex_i)) = (imported_dep, except_idx) else {
                continue;
            };
            let mut fallback_sloc = 0usize;
            let mut touched = added.contains(&(ex_i + 1));
            for (k, &l) in lines.iter().enumerate().skip(ex_i + 1) {
                let t = l.trim();
                if t.is_empty() || t.starts_with('#') {
                    continue;
                }
                let ind = l.len() - l.trim_start().len();
                if ind <= try_indent {
                    break;
                }
                fallback_sloc += 1;
                if added.contains(&(k + 1)) {
                    touched = true;
                }
            }
            if fallback_sloc >= 15 && touched {
                out.push(format!(
                    "{path}:{}: loki/dual-fallback-parser: {fallback_sloc}-line `ImportError` fallback reimplements declared dependency `{dep}` \
                     | Fix: depend on `{dep}` directly instead of shipping a diverging hand-written copy.",
                    ex_i + 1
                ));
            }
        }
    }
    out
}

fn rust_cfg_test_start_line(src: &str) -> Option<usize> {
    for (idx, line) in src.lines().enumerate() {
        if line.starts_with("#[cfg(test)]") || line.trim() == "#[cfg(test)]" {
            return Some(idx + 1);
        }
    }
    None
}

/// Flags `loki/ephemeral-task-leak`: newly added production parameters/identifiers/docstrings
/// containing benchmark/task scaffolding names (`checkpoint2`, `part_1`, `phase2`, `ticket_42`).
pub fn check_ephemeral_task_leak(
    path: &str,
    before: Option<&str>,
    after: &str,
) -> Vec<String> {
    if is_test_path(path) {
        return Vec::new();
    }
    let ext = Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("");
    if !matches!(
        ext,
        "py" | "ts" | "tsx" | "js" | "jsx" | "rs" | "go" | "ex" | "exs"
    ) {
        return Vec::new();
    }
    let added = added_line_numbers(before, after);
    if added.is_empty() {
        return Vec::new();
    }
    let Some(re) = EPHEMERAL_IDENT_RE.as_ref() else {
        return Vec::new();
    };
    let rs_test_start = (ext == "rs").then(|| rust_cfg_test_start_line(after)).flatten();
    let mut out = Vec::new();
    for (idx, line) in after.lines().enumerate() {
        let line_no = idx + 1;
        if rs_test_start.is_some_and(|start| line_no >= start) {
            break;
        }
        if !added.contains(&line_no) {
            continue;
        }
        let trimmed = line.trim();
        // Skip URLs or explicit doc references to external RFCs/specs.
        if trimmed.contains("http://") || trimmed.contains("https://") {
            continue;
        }
        if let Some(m) = re.find(trimmed) {
            let token = m.as_str();
            // Require identifier-context (def/fn/param/doc/comment) rather than arbitrary test data.
            let is_code_symbol = trimmed.starts_with("def ")
                || trimmed.starts_with("async def ")
                || trimmed.starts_with("fn ")
                || trimmed.starts_with("pub fn ")
                || trimmed.starts_with("function ")
                || trimmed.starts_with("export function ")
                || trimmed.contains(&format!("{token}="))
                || trimmed.contains(&format!("{token}:"))
                || trimmed.starts_with("\"\"\"")
                || trimmed.starts_with("# ")
                || trimmed.starts_with("// ");
            if is_code_symbol {
                out.push(format!(
                    "{path}:{line_no}: loki/ephemeral-task-leak: production code references ephemeral task label `{token}` \
                     | Fix: rename to a domain concept instead of leaking prompt/checkpoint scaffolding."
                ));
                if out.len() >= 3 {
                    break;
                }
            }
        }
    }
    out
}

/// Flags `loki/error-factory-sprawl`: `>= 4` tiny 1-2 line error-constructor wrappers in one module.
pub fn check_error_factory_sprawl(
    path: &str,
    before: Option<&str>,
    after: &str,
) -> Vec<String> {
    if is_test_path(path) || !is_python(path) {
        return Vec::new();
    }
    let added = added_line_numbers(before, after);
    if added.is_empty() {
        return Vec::new();
    }
    let Some(ret_re) = ERROR_RETURN_RE.as_ref() else {
        return Vec::new();
    };
    let lines: Vec<&str> = after.lines().collect();
    let mut factories: Vec<(String, usize)> = Vec::new();
    let mut any_added = false;

    for (name, start, end, _, _) in extract_python_functions(after) {
        let body: Vec<(usize, &str)> = ((start)..end.min(lines.len()))
            .filter_map(|i| {
                let t = lines[i].trim();
                (!t.is_empty() && !t.starts_with('#')).then_some((i + 1, t))
            })
            .collect();
        if body.len() == 1 && ret_re.is_match(body[0].1) {
            if added.contains(&start) || added.contains(&body[0].0) {
                any_added = true;
            }
            factories.push((name, start));
        }
    }
    if factories.len() >= 4 && any_added {
        let names: Vec<&str> = factories.iter().take(4).map(|(n, _)| n.as_str()).collect();
        vec![format!(
            "{path}:{}: loki/error-factory-sprawl: {} single-line error-constructor wrapper functions ({}) \
             | Fix: construct the error class directly or use classmethods/an ErrorCode enum.",
            factories[0].1,
            factories.len(),
            names.join(", ")
        )]
    } else {
        Vec::new()
    }
}

/// Zero-tool fallback flagging Python 2 idiom regressions (`class X(object):`,
/// explicit `Exception.__init__(self, ...)`).
pub fn check_py2_idiom_regression(
    path: &str,
    before: Option<&str>,
    after: &str,
) -> Vec<String> {
    if is_test_path(path) || !is_python(path) {
        return Vec::new();
    }
    let added = added_line_numbers(before, after);
    if added.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for (idx, line) in after.lines().enumerate() {
        let line_no = idx + 1;
        if !added.contains(&line_no) {
            continue;
        }
        if PY2_CLASS_OBJ_RE
            .as_ref()
            .is_some_and(|re| re.is_match(line))
        {
            out.push(format!(
                "{path}:{line_no}: loki/py2-idiom-regression: redundant `(object)` base class \
                 | Fix: write `class Name:` (Python 3 classes inherit from `object` implicitly)."
            ));
        } else if PY2_EXPLICIT_INIT_RE
            .as_ref()
            .is_some_and(|re| re.is_match(line))
        {
            out.push(format!(
                "{path}:{line_no}: loki/py2-idiom-regression: explicit `Base.__init__(self, ...)` call \
                 | Fix: use `super().__init__(...)`."
            ));
        }
    }
    out
}

fn find_python_pkg_dirs(root: &Path, pkg: &str) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    // 1. Local workspace package
    for base in [root.to_path_buf(), root.join("src")] {
        let candidate = base.join(pkg);
        if candidate.is_dir() {
            dirs.push(candidate);
        }
    }
    // 2. Project-local venv site-packages (fast, bounded)
    for venv in [".venv", "venv"] {
        let lib_dir = root.join(venv).join("lib");
        if let Ok(entries) = std::fs::read_dir(&lib_dir) {
            for entry in entries.flatten() {
                let sp = entry.path().join("site-packages").join(pkg);
                if sp.is_dir() {
                    dirs.push(sp);
                }
                let py_file = entry
                    .path()
                    .join("site-packages")
                    .join(format!("{pkg}.py"));
                if py_file.is_file() {
                    dirs.push(py_file);
                }
            }
        }
    }
    dirs
}

fn collect_exported_symbols_from_py(path: &Path, out: &mut BTreeMap<String, String>) {
    let Ok(meta) = std::fs::metadata(path) else {
        return;
    };
    if meta.len() > MAX_DEP_FILE_BYTES {
        return;
    }
    let Ok(text) = std::fs::read_to_string(path) else {
        return;
    };
    let Some(def_re) = PY_DEF_RE.as_ref() else {
        return;
    };
    let file_label = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    for line in text.lines() {
        if let Some(caps) = def_re.captures(line) {
            let name = &caps[2];
            if !name.starts_with('_') && name.len() >= MIN_REINVENTION_SYMBOL_LEN {
                out.entry(name.to_string())
                    .or_insert_with(|| file_label.clone());
            }
        }
    }
}

fn index_python_dependency_exports(root: &Path, pkg: &str) -> BTreeMap<String, String> {
    let mut exports = BTreeMap::new();
    let mut scanned = 0usize;
    for dir_or_file in find_python_pkg_dirs(root, pkg) {
        if dir_or_file.is_file() {
            collect_exported_symbols_from_py(&dir_or_file, &mut exports);
            continue;
        }
        let mut stack = vec![dir_or_file];
        while let Some(dir) = stack.pop() {
            if scanned >= MAX_DEP_SCAN_FILES {
                break;
            }
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                if scanned >= MAX_DEP_SCAN_FILES {
                    break;
                }
                let p = entry.path();
                if p.is_dir() {
                    let name = entry.file_name();
                    let s = name.to_string_lossy();
                    if !s.starts_with('.') && s != "__pycache__" && s != "tests" {
                        stack.push(p);
                    }
                } else if matches!(
                    p.extension().and_then(|e| e.to_str()),
                    Some("py" | "pyi")
                ) {
                    scanned += 1;
                    collect_exported_symbols_from_py(&p, &mut exports);
                }
            }
        }
    }
    exports
}

fn index_js_dependency_exports(root: &Path, pkg: &str) -> BTreeMap<String, String> {
    let mut exports = BTreeMap::new();
    let pkg_dir = root.join("node_modules").join(pkg);
    if !pkg_dir.is_dir() {
        return exports;
    }
    let fn_re = Regex::new(
        r"\bexport\s+(?:declare\s+)?(?:async\s+)?(?:function|const)\s+([A-Za-z_$][A-Za-z0-9_$]*)",
    )
    .ok();
    let Some(re) = fn_re else {
        return exports;
    };
    let mut scanned = 0usize;
    let mut stack = vec![pkg_dir];
    while let Some(dir) = stack.pop() {
        if scanned >= MAX_DEP_SCAN_FILES {
            break;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            if scanned >= MAX_DEP_SCAN_FILES {
                break;
            }
            let p = entry.path();
            if p.is_dir() {
                let s = entry.file_name().to_string_lossy().into_owned();
                if s != "node_modules" && !s.starts_with('.') {
                    stack.push(p);
                }
            } else if p.to_string_lossy().ends_with(".d.ts")
                && std::fs::metadata(&p).is_ok_and(|m| m.len() <= MAX_DEP_FILE_BYTES)
                && let Ok(text) = std::fs::read_to_string(&p)
            {
                scanned += 1;
                let file_label = p
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                for caps in re.captures_iter(&text) {
                    let name = &caps[1];
                    if name.len() >= MIN_REINVENTION_SYMBOL_LEN {
                        exports
                            .entry(name.to_string())
                            .or_insert_with(|| file_label.clone());
                    }
                }
            }
        }
    }
    exports
}

/// Advisory `loki/dep-reinvention`: flags newly defined functions whose non-trivial name
/// (`>= 10` chars) matches an exported function of a library already imported in the same file.
pub fn check_dependency_reinvention(
    root: &Path,
    path: &str,
    before: Option<&str>,
    after: &str,
) -> Vec<String> {
    if is_test_path(path) {
        return Vec::new();
    }
    let added = added_line_numbers(before, after);
    if added.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();

    if is_python(path) {
        let Some(imp_re) = PY_IMPORT_RE.as_ref() else {
            return out;
        };
        let mut pkgs: BTreeSet<String> = BTreeSet::new();
        for line in after.lines() {
            if let Some(caps) = imp_re.captures(line) {
                let raw = caps.get(1).or_else(|| caps.get(2)).map(|m| m.as_str());
                if let Some(mod_path) = raw {
                    let top = mod_path.split('.').next().unwrap_or(mod_path);
                    if !top.is_empty() {
                        pkgs.insert(top.to_string());
                    }
                }
            }
        }
        if pkgs.is_empty() {
            return out;
        }
        let mut exported: BTreeMap<String, (String, String)> = BTreeMap::new();
        for pkg in &pkgs {
            for (sym, file_label) in index_python_dependency_exports(root, pkg) {
                exported
                    .entry(sym)
                    .or_insert_with(|| (pkg.clone(), file_label));
            }
        }
        if exported.is_empty() {
            return out;
        }
        for (name, start, _, _, _) in extract_python_functions(after) {
            if !added.contains(&start) {
                continue;
            }
            let clean = name.trim_start_matches('_');
            if clean.len() < MIN_REINVENTION_SYMBOL_LEN {
                continue;
            }
            if let Some((pkg, file_label)) = exported.get(clean) {
                out.push(format!(
                    "{path}:{start}: loki/dep-reinvention: new function `{name}` reimplements `{pkg}.{clean}` \
                     (already exported in `{pkg}/{file_label}`) | Fix: call the imported library symbol instead of hand-writing a copy."
                ));
            }
        }
    } else if is_js_ts(path) {
        let (Some(imp_re), Some(fn_re)) = (JS_IMPORT_RE.as_ref(), JS_FN_RE.as_ref()) else {
            return out;
        };
        let mut pkgs: BTreeSet<String> = BTreeSet::new();
        for caps in imp_re.captures_iter(after) {
            if let Some(raw) = caps.get(1).or_else(|| caps.get(2)).map(|m| m.as_str()) {
                let pkg = if raw.starts_with('@') {
                    raw.split('/').take(2).collect::<Vec<_>>().join("/")
                } else {
                    raw.split('/').next().unwrap_or(raw).to_string()
                };
                if !pkg.is_empty() {
                    pkgs.insert(pkg);
                }
            }
        }
        let mut exported: BTreeMap<String, (String, String)> = BTreeMap::new();
        for pkg in &pkgs {
            for (sym, file_label) in index_js_dependency_exports(root, pkg) {
                exported
                    .entry(sym)
                    .or_insert_with(|| (pkg.clone(), file_label));
            }
        }
        if exported.is_empty() {
            return out;
        }
        for (idx, line) in after.lines().enumerate() {
            let line_no = idx + 1;
            if !added.contains(&line_no) {
                continue;
            }
            if let Some(caps) = fn_re.captures(line) {
                let name = &caps[1];
                if name.len() >= MIN_REINVENTION_SYMBOL_LEN
                    && let Some((pkg, file_label)) = exported.get(name)
                {
                    out.push(format!(
                        "{path}:{line_no}: loki/dep-reinvention: new function `{name}` reimplements `{pkg}.{name}` \
                         (declared in `{pkg}/{file_label}`) | Fix: import and call `{name}` from `{pkg}`."
                    ));
                }
            }
        }
    }

    out
}

/// Runs all frontier design-slop checks on a single file diff and returns `(blocking, advisory)`.
pub fn check_design_slop(
    root: &Path,
    path: &str,
    before: Option<&str>,
    after: &str,
) -> (Vec<String>, Vec<String>) {
    let mut blocking = Vec::new();
    let mut advisory = Vec::new();

    blocking.extend(check_ambiguous_none_on_error(path, before, after));
    blocking.extend(check_dual_fallback_parser(root, path, before, after));
    advisory.extend(check_manual_schema_ladder(path, before, after));
    advisory.extend(check_ephemeral_task_leak(path, before, after));
    advisory.extend(check_error_factory_sprawl(path, before, after));
    advisory.extend(check_py2_idiom_regression(path, before, after));
    advisory.extend(check_dependency_reinvention(root, path, before, after));

    (blocking, advisory)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catches_ambiguous_none_on_error_and_ignores_non_loaders() {
        let bad = "\
def load_rules_mapping(path):
    try:
        return load_yaml(path)
    except (OSError, ValueError):
        return None
";
        let hits = check_ambiguous_none_on_error("src/rules.py", None, bad);
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert!(hits[0].contains("loki/ambiguous-none-on-error"));

        let ok = "\
def compute_bonus(x):
    try:
        return 1 / x
    except ZeroDivisionError:
        return None
";
        assert!(check_ambiguous_none_on_error("src/math.py", None, ok).is_empty());
    }

    #[test]
    fn catches_manual_schema_ladder_and_type_eq() {
        let bad = "\
def parse_cfg(data):
    if type(data) == dict:
        pass
    if not isinstance(data, dict):
        raise ValueError('bad')
    if not isinstance(data.get('a'), str):
        raise ValueError('a')
    if not isinstance(data.get('b'), int):
        raise ValueError('b')
    if data.get('c') is None:
        raise ValueError('c')
";
        let hits = check_manual_schema_ladder("src/cfg.py", None, bad);
        assert_eq!(hits.len(), 2, "{hits:?}");
        assert!(hits.iter().all(|h| h.contains("loki/manual-schema-ladder")));
    }

    #[test]
    fn catches_dual_fallback_parser_and_declared_dep_fallback() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("requirements.txt"), "pyyaml==6.0.2\n").unwrap();
        let bad_dual = "\
def validate_expr(expr):
    try:
        tree = parse_expression(expr)
    except PipelineError:
        pass
    return ast.parse(expr, mode='eval')
";
        let hits = check_dual_fallback_parser(dir.path(), "src/etl.py", None, bad_dual);
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert!(hits[0].contains("loki/dual-fallback-parser"));

        let mut fallback = String::from("try:\n    import yaml\nexcept ImportError:\n");
        for i in 0..16 {
            fallback.push_str(&format!("    x_{i} = {i}\n"));
        }
        let dep_hits = check_dual_fallback_parser(dir.path(), "src/io.py", None, &fallback);
        assert_eq!(dep_hits.len(), 1, "{dep_hits:?}");
        assert!(dep_hits[0].contains("declared dependency `yaml`"));
    }

    #[test]
    fn catches_ephemeral_task_leak_error_sprawl_and_py2_idioms() {
        let code = "\
class OldNode(object):
    def __init__(self, msg, checkpoint2=False):
        Exception.__init__(self, msg)

def invalid(m):
    return ApiError(400, m)

def not_found(m):
    return ApiError(404, m)

def conflict(m):
    return ApiError(409, m)

def forbidden(m):
    return ApiError(403, m)
";
        assert_eq!(check_ephemeral_task_leak("src/api.py", None, code).len(), 1);
        assert_eq!(check_error_factory_sprawl("src/api.py", None, code).len(), 1);
        assert_eq!(check_py2_idiom_regression("src/api.py", None, code).len(), 2);
    }

    #[test]
    fn catches_dependency_reinvention_against_installed_venv_or_workspace_pkg() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pkg = dir
            .path()
            .join(".venv/lib/python3.12/site-packages/bs4");
        std::fs::create_dir_all(&pkg).unwrap();
        std::fs::write(
            pkg.join("dammit.py"),
            "def find_declared_encoding(markup):\n    return 'utf-8'\n",
        )
        .unwrap();
        let src = "\
import bs4

def find_declared_encoding(raw):
    return 'ascii'
";
        let hits = check_dependency_reinvention(dir.path(), "src/clean.py", None, src);
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert!(hits[0].contains("loki/dep-reinvention"));
        assert!(hits[0].contains("bs4.find_declared_encoding"));
    }
}
