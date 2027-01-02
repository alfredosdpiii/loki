//! Rust port of Loki (`packages/coding-agent/src/ultron/loki-engine/loki.py`).
//!
//! Ported: config validation, protected paths, `protect` (every preview harness,
//! all language rule packs, Ruff/Oxlint/TypeScript previews), `hook` (git
//! snapshots, test integrity, lockfile and dependency policy, written slop and the
//! per-language analyzers), `scan`, `slop`, `init` (with and without `--minimal`), `context`, `shell`,
//! `shell-writes` and `explain`. Python source is parsed by CPython (`pyast`), as
//! loki.py does.

pub mod agy;
pub mod analyzers;
pub mod api_contract;
pub mod apply;
pub mod arch;
pub mod attest;
pub mod auto_setup;
pub mod autofix;
pub mod cache;
pub mod calorimeter;
pub mod cc_gauge;
pub mod child;
pub mod ci_parity;
pub mod cognitive;
pub mod cohesion;
pub mod color;
pub mod compat;
pub mod compile_rules;
pub mod config;
pub mod conventions;
pub mod crash_prefix;
pub mod daemon;
pub mod dataflow;
pub mod datamodel;
pub mod deadcode;
pub mod defuse_mpnn;
pub mod design_slop;
pub mod diag;
pub mod diffcov;
pub mod diffguard;
pub mod elixir;
pub mod env_twin;
pub mod event_lex;
pub mod evidence;
pub mod extract_hint;
pub mod extrarules;
pub mod fn_shape_model;
pub mod git;
pub mod graph_jepa;
pub mod hdc_clone;
pub mod hook;
pub mod hygiene;
pub mod hygiene_model;
pub mod impact;
pub mod imports;
pub mod infra_rules;
pub mod init;
pub mod installation;
pub mod integrity;
pub mod jsrules;
pub mod langrules;
pub mod learned;
pub mod leases;
pub mod mcp_proxy;
pub mod mcp_serve;
pub mod monotone;
pub mod mutate;
pub mod nits;
pub mod obligations;
pub mod pr_rules;
pub mod pre_pr;
pub mod preread;
pub mod proc;
pub mod project;
pub mod py;
pub mod py_audit_rules;
pub mod py_pr_rules;
pub mod pyast;
pub mod pyjson;
pub mod ratchet;
pub mod registry;
pub mod review_packet;
pub mod reward_hack;
pub mod role_knn;
pub mod rule_lifecycle;
pub mod rules;
pub mod run;
pub mod sandbox;
pub mod scan;
pub mod schema_guard;
pub mod scope_guard;
pub mod scope_ssm;
pub mod settings;
pub mod settle;
pub mod shape;
pub mod shell;
pub mod slop;
pub mod squint_jepa;
pub mod supplychain;
pub mod symbols;
pub mod taint;
pub mod telemetry;
pub mod testgate;
pub mod text;
pub mod thrash;
pub mod trojan;
pub mod typescript;
pub mod verifier_lock;
pub mod witness_probe;
pub mod wl_hash;

use config::Config;
use regex::Regex;
use serde_json::{Map, Value, json};
use std::path::{Component, Path, PathBuf};
use std::sync::LazyLock;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MAX_VIOLATIONS: usize = 40;
const PREVIEW_LIMIT: usize = 4 * 1024 * 1024;

/// `LOKI_STRICT=1`: a check that cannot run (`NOT CHECKED ...`) blocks instead of warning.
pub fn strict() -> bool {
    std::env::var("LOKI_STRICT").as_deref() == Ok("1")
}

/// An error raised by a check: loki.py's `ValueError` or another exception type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckError {
    Value(String),
    Guard(String, String),
}

impl CheckError {
    /// An `OSError` subclass, named the way CPython names it for the errno.
    pub fn os(error: &std::io::Error, filename: Option<&str>) -> Self {
        CheckError::Guard(os_kind(error).into(), py::os_error(error, filename))
    }

    /// `except OSError` (including `subprocess.TimeoutExpired` when `timeouts`).
    pub fn is_os(&self) -> bool {
        matches!(self, CheckError::Guard(kind, _) if OS_KINDS.contains(&kind.as_str()))
    }

    pub fn is_timeout(&self) -> bool {
        matches!(self, CheckError::Guard(kind, _) if kind == "TimeoutExpired")
    }

    /// `str(error)`.
    pub fn message(&self) -> &str {
        match self {
            CheckError::Value(m) | CheckError::Guard(_, m) => m,
        }
    }

    /// `prefix: error` as loki.py prints it after `loki: `.
    pub fn describe(&self) -> String {
        match self {
            CheckError::Value(m) => format!("invalid hook input: {m}"),
            CheckError::Guard(kind, m) => format!("guard error: {kind}: {m}"),
        }
    }
}

/// A check's `ValueError`.
pub(crate) fn invalid(message: impl Into<String>) -> CheckError {
    CheckError::Value(message.into())
}

const OS_KINDS: [&str; 7] = [
    "OSError",
    "FileNotFoundError",
    "PermissionError",
    "IsADirectoryError",
    "NotADirectoryError",
    "FileExistsError",
    "InterruptedError",
];

/// The `OSError` subclass CPython raises for an errno.
pub fn os_kind(error: &std::io::Error) -> &'static str {
    match error.raw_os_error() {
        Some(2) => "FileNotFoundError",
        Some(1 | 13) => "PermissionError",
        Some(21) => "IsADirectoryError",
        Some(20) => "NotADirectoryError",
        Some(17) => "FileExistsError",
        Some(4) => "InterruptedError",
        _ => "OSError",
    }
}

impl From<proc::RunError> for CheckError {
    fn from(error: proc::RunError) -> Self {
        match error {
            proc::RunError::Os(kind, message) => CheckError::Guard(kind.into(), message),
            proc::RunError::Timeout(message) => CheckError::Guard("TimeoutExpired".into(), message),
        }
    }
}

/// `os.path.abspath(base / path)` without `~` expansion.
pub fn abspath(base: &Path, path: impl AsRef<Path>) -> PathBuf {
    let mut out = PathBuf::from("/");
    for component in base.join(path).components() {
        match component {
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(part) => out.push(part),
            _ => {}
        }
    }
    out
}

/// `os.path.abspath(root / path.expanduser())`.
pub fn lexical_path(root: &Path, path: &str) -> PathBuf {
    let expanded = match (path.strip_prefix('~'), std::env::var_os("HOME")) {
        (Some(rest), Some(home)) if rest.is_empty() || rest.starts_with('/') => {
            format!("{}{rest}", home.to_string_lossy())
        }
        _ => path.to_string(),
    };
    let mut out = PathBuf::from("/");
    for component in root.join(expanded).components() {
        match component {
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(part) => out.push(part),
            _ => {}
        }
    }
    out
}

/// `Path.resolve()` (non-strict): symlinks of the existing prefix resolved.
/// Dangling links resolve to their target, like `os.path.realpath`.
pub fn resolve(path: &Path) -> PathBuf {
    let absolute = std::env::current_dir()
        .map(|cwd| cwd.join(path))
        .unwrap_or_else(|_| path.to_path_buf());
    let mut pending: std::collections::VecDeque<PathBuf> = absolute
        .components()
        .map(|c| PathBuf::from(c.as_os_str()))
        .collect();
    let mut out = PathBuf::from("/");
    let mut hops = 0;
    while let Some(part) = pending.pop_front() {
        match part.components().next() {
            Some(Component::ParentDir) => {
                out.pop();
            }
            Some(Component::Normal(name)) => {
                let next = out.join(name);
                match std::fs::read_link(&next) {
                    Ok(target) if hops < 40 => {
                        hops += 1;
                        if target.is_absolute() {
                            out = PathBuf::from("/");
                        }
                        for component in target.components().rev() {
                            pending.push_front(PathBuf::from(component.as_os_str()));
                        }
                    }
                    _ => out = next,
                }
            }
            _ => {}
        }
    }
    out
}

fn relative_posix(path: &Path, root: &Path) -> Option<String> {
    path.strip_prefix(root)
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
}

/// `path_matches`: `/**` suffix matches a subtree, otherwise `fnmatch`.
pub fn path_matches(path: &str, pattern: &str) -> bool {
    let path = path.replace('\\', "/");
    let pattern = pattern.replace('\\', "/");
    let path = path.strip_prefix("./").unwrap_or(&path);
    let pattern = pattern.strip_prefix("./").unwrap_or(&pattern);
    if let Some(prefix) = pattern.strip_suffix("/**") {
        let prefix = prefix.trim_end_matches('/');
        return path == prefix || path.starts_with(&format!("{prefix}/"));
    }
    py::fnmatch(path, pattern)
}

pub fn valid_path(path: &str) -> Result<(), CheckError> {
    if path.is_empty() || path.contains('\0') {
        return Err(CheckError::Value(
            "path must be a nonempty string without NUL".into(),
        ));
    }
    Ok(())
}

/// `protect_path`: root confinement, directory targets and protected files.
pub fn protect_path(
    path: &str,
    root: &Path,
    config: &Config,
) -> Result<Option<String>, CheckError> {
    protect_path_with(path, root, config, true)
}

/// [`protect_path`]; without `allow_override`, `LOKI_ALLOW_PROTECTED=1` does not lift the protection (`apply`).
pub fn protect_path_with(
    path: &str,
    root: &Path,
    config: &Config,
    allow_override: bool,
) -> Result<Option<String>, CheckError> {
    valid_path(path)?;
    let patterns = config::protected_patterns(config).map_err(CheckError::Value)?;
    let root = resolve(root);
    let lexical = lexical_path(&root, path);
    let resolved = resolve(&lexical);
    let (Some(first), Some(second)) = (
        relative_posix(&lexical, &root),
        relative_posix(&resolved, &root),
    ) else {
        evidence::finding("root-confinement", Some(path));
        return Ok(Some(format!("loki: outside project root: {path}")));
    };
    let relatives = [
        if first.is_empty() { ".".into() } else { first },
        if second.is_empty() {
            ".".into()
        } else {
            second
        },
    ];
    if resolved.is_dir() {
        evidence::finding("directory-target", Some(path));
        return Ok(Some(format!(
            "loki: directory target is not a file: {path}"
        )));
    }
    if allow_override && std::env::var("LOKI_ALLOW_PROTECTED").as_deref() == Ok("1") {
        return Ok(None);
    }
    if relatives
        .iter()
        .any(|r| patterns.iter().any(|p| path_matches(r, p)))
    {
        evidence::finding("protected-path", Some(&relatives[0]));
        return Ok(Some(format!(
            "{PROTECTED_FILE}{}{PROTECTED_FILE_HINT}",
            relatives[0]
        )));
    }
    Ok(None)
}

const PROTECTED_FILE: &str = "loki: protected file: ";
const PROTECTED_FILE_HINT: &str = " (set LOKI_ALLOW_PROTECTED=1 to override)";

static FINDING_PATH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([^:\s][^:\n]*?)(?::\d+)?: ").expect("static pattern"));

/// A finding's file and its identity without the line number, which moves as the file is edited. The engine's own
/// `loki: ...` lines name no file at their start: a protected-file refusal belongs to the file it names, the others
/// to no file. A tool or engine prefix (`git: ...`, `typescript: ...`) names no file either, so a prefix with no
/// `.` or `/` that is no file under `root` is none. No file: an empty path.
pub fn finding_key(root: &Path, finding: &str) -> (String, String) {
    if finding.starts_with("loki: ") {
        let path = finding
            .strip_prefix(PROTECTED_FILE)
            .map(|named| named.split(PROTECTED_FILE_HINT).next().unwrap_or(named));
        return (path.unwrap_or_default().to_string(), finding.to_string());
    }
    match FINDING_PATH.captures(finding) {
        Some(found) if !found[1].contains(['.', '/']) && !root.join(&found[1]).exists() => {
            (String::new(), finding.to_string())
        }
        Some(found) => {
            let path = found[1].to_string();
            let rest = &finding[found[0].len()..];
            (path.clone(), format!("{path}: {rest}"))
        }
        None => (String::new(), finding.to_string()),
    }
}

fn is_patch_preview_tool(harness: &str, name: &str) -> bool {
    matches!(
        (harness, name),
        ("codex", "apply_patch") | ("opencode", "patch") | ("factory", "ApplyPatch")
    )
}

fn is_known_preview_tool(harness: &str, name: &str) -> bool {
    is_patch_preview_tool(harness, name)
        || matches!(
            (harness, name),
            ("claude" | "codex" | "cursor", "Write" | "Edit")
                | ("claude" | "cursor", "MultiEdit")
                | (
                    "windsurf",
                    "Write" | "Edit" | "write_to_file" | "replace_file_content"
                )
                | ("opencode", "Write" | "Edit" | "write" | "edit")
                | ("factory", "Create" | "Edit")
                | ("agy", "write_file" | "edit_file")
                | ("pi", "write" | "edit")
                | ("omp", "write" | "edit")
                | ("ultron", "write")
        )
}

fn extract_write_content(
    old: &str,
    data: &Map<String, Value>,
    harness: &str,
) -> Result<Option<String>, CheckError> {
    let raw = match harness {
        "agy" => data.get("Content"),
        "windsurf" => data.get("content").or_else(|| data.get("CodeContent")),
        _ => data.get("content"),
    };
    let text = match raw {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::String(s)) => s.clone(),
        Some(_) => return Err(CheckError::Value("preview content must be text".into())),
    };
    if harness == "agy" && data.get("Append") == Some(&Value::Bool(true)) {
        return Ok(Some(format!("{old}{text}")));
    }
    Ok(Some(text))
}

fn resolve_replace_all(edit: &Map<String, Value>, field: &str) -> Result<bool, CheckError> {
    if field == "*" {
        return Ok(true);
    }
    match edit.get(field) {
        None => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(CheckError::Value("replacement mode must be boolean".into())),
    }
}

fn apply_preview_edit(
    content: &str,
    edit: &Value,
    fields: (&str, &str, &str),
) -> Result<Option<String>, CheckError> {
    let Some(edit) = edit.as_object() else {
        return Err(CheckError::Value("invalid edit preview".into()));
    };
    let (Some(Value::String(source)), Some(Value::String(replacement))) =
        (edit.get(fields.0), edit.get(fields.1))
    else {
        return Ok(None);
    };
    if source.is_empty() {
        return Ok(None);
    }
    let replace_all = resolve_replace_all(edit, fields.2)?;
    let matches = content.matches(source.as_str()).count();
    if matches == 0 || (matches != 1 && !replace_all) {
        return Ok(None);
    }
    let size =
        content.len() as i64 + matches as i64 * (replacement.len() as i64 - source.len() as i64);
    if size > PREVIEW_LIMIT as i64 {
        return Err(CheckError::Value("preview exceeds 4 MiB".into()));
    }
    Ok(Some(if replace_all {
        content.replace(source.as_str(), replacement)
    } else {
        content.replacen(source.as_str(), replacement, 1)
    }))
}

fn preview_edit_fields(
    harness: &str,
    data: &Map<String, Value>,
) -> (&'static str, &'static str, &'static str) {
    match harness {
        "pi" => ("oldText", "newText", "replace_all"),
        "omp" if data.contains_key("oldText") => ("oldText", "newText", "replace_all"),
        "omp" if data.contains_key("old_text") => ("old_text", "new_text", "replace_all"),
        "factory" => ("old_str", "new_str", "change_all"),
        "agy" => ("Target", "Replacement", "*"),
        "windsurf" if !data.contains_key("old_string") => {
            ("TargetContent", "ReplacementContent", "AllowMultiple")
        }
        "opencode" if !data.contains_key("old_string") => ("oldString", "newString", "replaceAll"),
        _ => ("old_string", "new_string", "replace_all"),
    }
}

fn preview_multi_key(harness: &str, name: &str, data: &Map<String, Value>) -> Option<&'static str> {
    if name == "MultiEdit" {
        Some("edits")
    } else if harness == "agy" && name == "edit_file" && data.contains_key("Edits") {
        Some("Edits")
    } else {
        None
    }
}

fn apply_preview_edits(
    old: &str,
    data: &Map<String, Value>,
    name: &str,
    harness: &str,
    deadline: proc::Deadline,
) -> Result<Option<String>, CheckError> {
    let single = [Value::Object(data.clone())];
    let edits: &[Value] = match preview_multi_key(harness, name, data) {
        Some(key) => match data.get(key) {
            Some(Value::Array(items)) if (1..=256).contains(&items.len()) => items,
            _ => {
                return Err(CheckError::Value(
                    "edit preview requires 1 to 256 edits".into(),
                ));
            }
        },
        None => &single,
    };
    let fields = preview_edit_fields(harness, data);
    let mut content = old.to_string();
    for edit in edits {
        deadline.timeout()?;
        let Some(next) = apply_preview_edit(&content, edit, fields)? else {
            return Ok(None);
        };
        content = next;
    }
    Ok(Some(content))
}

fn load_preview_base(
    root: &Path,
    paths: &[String],
) -> Result<(String, Option<Vec<u8>>, String), CheckError> {
    if paths.len() != 1 {
        return Err(CheckError::Value(
            "single-file preview requires one target".into(),
        ));
    }
    let root = resolve(root);
    let path = lexical_path(&root, &paths[0]);
    let relative = relative_posix(&path, &root)
        .ok_or_else(|| CheckError::Value("invalid preview envelope".into()))?;
    if resolve(&path) != path {
        return Err(CheckError::Value(
            "preview through symlinked paths is unsupported".into(),
        ));
    }
    let (before, mode) = git::candidate_content(&root, &relative, PREVIEW_LIMIT)?;
    if !matches!(mode.as_deref(), None | Some("100644" | "100755")) {
        return Err(CheckError::Value("preview requires a regular file".into()));
    }
    let old = match &before {
        Some(bytes) => proc::decode(bytes).map_err(CheckError::Value)?,
        None => String::new(),
    };
    Ok((relative, before, old))
}

fn compute_preview_content(
    old: &str,
    before: &Option<Vec<u8>>,
    data: &Map<String, Value>,
    name: &str,
    harness: &str,
    deadline: proc::Deadline,
) -> Result<Option<String>, CheckError> {
    if matches!(
        name,
        "Write" | "Create" | "write" | "write_file" | "write_to_file"
    ) {
        return extract_write_content(old, data, harness);
    }
    if before.is_none() {
        return Err(CheckError::Value(
            "edit preview requires an existing file".into(),
        ));
    }
    apply_preview_edits(old, data, name, harness, deadline)
}

type ToolCall<'a> = (&'a str, &'a Map<String, Value>);

fn extract_agy_tool_call(object: &Map<String, Value>) -> Option<ToolCall<'_>> {
    let call = object.get("toolCall")?.as_object()?;
    let name = call.get("name")?.as_str().filter(|n| !n.is_empty())?;
    let args = call.get("args")?.as_object()?;
    Some((name, args))
}

fn extract_tool_call<'a>(payload: &'a Value, harness: &str) -> Option<ToolCall<'a>> {
    let object = payload.as_object()?;
    if harness == "agy" {
        return extract_agy_tool_call(object);
    }
    let name = object
        .get("tool_name")?
        .as_str()
        .filter(|n| !n.is_empty())?;
    let input = object.get("tool_input")?.as_object()?;
    Some((name, input))
}

fn extract_preview_call<'a>(
    payload: &'a Value,
    harness: &str,
) -> Result<Option<ToolCall<'a>>, CheckError> {
    if harness == "agy" {
        return extract_tool_call(payload, harness)
            .map(Some)
            .ok_or_else(|| CheckError::Value("invalid preview envelope".into()));
    }
    let data = payload
        .as_object()
        .and_then(|p| p.get("tool_input"))
        .and_then(Value::as_object)
        .ok_or_else(|| CheckError::Value("invalid preview envelope".into()))?;
    let name = payload
        .get("tool_name")
        .and_then(Value::as_str)
        .unwrap_or("");
    if payload.get("tool_name").is_some_and(|n| !n.is_string()) {
        return Ok(None);
    }
    Ok(Some((name, data)))
}

fn apply_codex_hunk(
    lines: &mut Vec<String>,
    old_chunk: &[String],
    new_chunk: &[String],
    cursor: &mut usize,
) -> Result<(), CheckError> {
    if old_chunk.is_empty() && new_chunk.is_empty() {
        return Ok(());
    }
    if old_chunk.is_empty() {
        let pos = (*cursor).min(lines.len());
        lines.splice(pos..pos, new_chunk.iter().cloned());
        *cursor = pos + new_chunk.len();
        return Ok(());
    }
    let find_from = |start: usize| {
        (start + old_chunk.len() <= lines.len())
            .then(|| {
                (start..=lines.len() - old_chunk.len())
                    .find(|&i| lines[i..i + old_chunk.len()] == *old_chunk)
            })
            .flatten()
    };
    let pos = find_from(*cursor)
        .or_else(|| find_from(0))
        .ok_or_else(|| CheckError::Value("patch hunk did not match file".into()))?;
    lines.splice(pos..pos + old_chunk.len(), new_chunk.iter().cloned());
    *cursor = pos + new_chunk.len();
    Ok(())
}

fn parse_hunk_slice(slice: &[&str]) -> (Vec<String>, Vec<String>) {
    let old_chunk = slice
        .iter()
        .filter_map(|l| l.strip_prefix(' ').or_else(|| l.strip_prefix('-')))
        .map(String::from)
        .collect();
    let new_chunk = slice
        .iter()
        .filter_map(|l| l.strip_prefix(' ').or_else(|| l.strip_prefix('+')))
        .map(String::from)
        .collect();
    (old_chunk, new_chunk)
}

fn apply_codex_update(old_text: &str, body: &[&str]) -> Result<String, CheckError> {
    let had_trailing_nl = old_text.ends_with('\n');
    let mut lines: Vec<String> = old_text.lines().map(String::from).collect();
    let mut cursor = 0usize;
    for slice in body.split(|&l| l == "@@" || l.starts_with("@@ ")) {
        let (old_chunk, new_chunk) = parse_hunk_slice(slice);
        apply_codex_hunk(&mut lines, &old_chunk, &new_chunk, &mut cursor)?;
    }
    let mut out = lines.join("\n");
    if had_trailing_nl || !out.is_empty() {
        out.push('\n');
    }
    Ok(out)
}

fn reconstruct_added_file(body: &[&str]) -> String {
    let added: Vec<&str> = body.iter().filter_map(|l| l.strip_prefix('+')).collect();
    let mut text = added.join("\n");
    if !text.is_empty() {
        text.push('\n');
    }
    text
}

fn reconstruct_patch_op(
    root: &Path,
    op: &str,
    src_rel: &str,
    dst_rel: String,
    body: &[&str],
) -> Result<Option<rules::Change>, CheckError> {
    if op == "Delete" {
        return Ok(None);
    }
    let (old, content) = if op == "Add" {
        (String::new(), reconstruct_added_file(body))
    } else {
        let old = std::fs::read_to_string(root.join(src_rel))
            .map_err(|_| CheckError::Value("edit preview requires an existing file".into()))?;
        let new = apply_codex_update(&old, body)?;
        (old, new)
    };
    if content.len() > PREVIEW_LIMIT {
        return Err(CheckError::Value("preview exceeds 4 MiB".into()));
    }
    Ok(Some((dst_rel, old, content)))
}

fn preview_codex_patch_changes(
    root: &Path,
    data: &Map<String, Value>,
) -> Result<Option<Vec<rules::Change>>, CheckError> {
    let Some(patch) = data
        .get("command")
        .or_else(|| data.get("input"))
        .or_else(|| data.get("patch"))
        .and_then(Value::as_str)
    else {
        return Ok(None);
    };
    let mut lines: Vec<&str> = patch.split('\n').collect();
    if lines.last() == Some(&"") {
        lines.pop();
    }
    if lines.len() < 3 || lines[0] != "*** Begin Patch" || lines[lines.len() - 1] != "*** End Patch"
    {
        return Ok(None);
    }
    let mut changes: Vec<rules::Change> = Vec::new();
    let mut idx = 1usize;
    let end = lines.len() - 1;
    while idx < end {
        let Some(op) = patch_header_op(lines[idx]) else {
            return Err(CheckError::Value("unknown patch operation".into()));
        };
        let src_rel = &lines[idx][format!("*** {op} File: ").len()..];
        idx += 1;
        let dst_rel = if op == "Update" && idx < end && lines[idx].starts_with("*** Move to: ") {
            let moved = lines[idx]["*** Move to: ".len()..].to_string();
            idx += 1;
            moved
        } else {
            src_rel.to_string()
        };
        let body_start = idx;
        while idx < end && patch_header_op(lines[idx]).is_none() {
            idx += 1;
        }
        if let Some(change) =
            reconstruct_patch_op(root, op, src_rel, dst_rel, &lines[body_start..idx])?
        {
            changes.push(change);
        }
    }
    Ok(Some(changes))
}

fn is_omp_edit_header(line: &str) -> bool {
    line.starts_with("@@:open ")
        || matches!(
            line,
            "@@:find" | "@@:rep" | "@@:repn" | "@@:before" | "@@:after"
        )
}

fn unescape_omp_edit_line(line: &str) -> &str {
    let trimmed = line.trim_start_matches('\\');
    if trimmed.len() < line.len() && is_omp_edit_header(trimmed) {
        &line[1..]
    } else {
        line
    }
}

fn omp_target_path(raw: &str) -> Result<String, CheckError> {
    if raw.is_empty() || raw.contains('\0') {
        return Err(invalid("loki: invalid target path"));
    }
    let path = if let Some(idx) = raw.find("://") {
        let scheme = &raw[..idx];
        let valid_scheme = scheme
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-'));
        if valid_scheme {
            if !scheme.eq_ignore_ascii_case("file") {
                return Err(invalid(format!("loki: unsupported target URI: {scheme}")));
            }
            let rest = &raw[idx + 3..];
            if let Some(after_local) = rest.strip_prefix("localhost/") {
                format!("/{after_local}")
            } else if rest.starts_with('/') {
                rest.to_string()
            } else {
                return Err(invalid("loki: unsupported target URI: file"));
            }
        } else {
            raw.to_string()
        }
    } else {
        raw.to_string()
    };
    if path.contains(':') {
        return Err(invalid("loki: unsupported target syntax"));
    }
    valid_path(&path)?;
    Ok(path)
}

fn omp_script_paths(script: &str) -> Result<Vec<String>, CheckError> {
    if script.contains('\0') {
        return Err(invalid("loki: invalid target path"));
    }
    let mut unique = Vec::new();
    for line in script.split('\n') {
        if let Some(raw_target) = line.strip_prefix("@@:open ") {
            let target = omp_target_path(raw_target.trim())?;
            if !unique.contains(&target) {
                unique.push(target);
            }
        }
    }
    if unique.is_empty() {
        return Err(invalid("loki: unsupported omp edit payload"));
    }
    Ok(unique)
}

#[derive(Clone, Copy)]
enum OmpEditAction {
    Rep,
    RepN,
    Before,
    After,
}

struct OmpEditHunk {
    find: Vec<String>,
    action: OmpEditAction,
    body: Vec<String>,
}

fn trim_trailing_blank_spacing(lines: &mut Vec<String>) {
    while lines.last().is_some_and(String::is_empty) {
        lines.pop();
    }
}

fn parse_omp_script_sections(script: &str) -> Option<Vec<(String, Vec<OmpEditHunk>)>> {
    let raw_lines: Vec<&str> = script.split('\n').collect();
    let mut sections: Vec<(String, Vec<OmpEditHunk>)> = Vec::new();
    let mut i = 0usize;
    while i < raw_lines.len() {
        if raw_lines[i].is_empty() {
            i += 1;
            continue;
        }
        let target = raw_lines[i].strip_prefix("@@:open ")?.trim();
        let target_path = omp_target_path(target).ok()?;
        i += 1;
        let mut hunks = Vec::new();
        while i < raw_lines.len() && !raw_lines[i].starts_with("@@:open ") {
            if raw_lines[i].is_empty() {
                i += 1;
                continue;
            }
            if raw_lines[i] != "@@:find" {
                return None;
            }
            i += 1;
            let mut find = Vec::new();
            while i < raw_lines.len()
                && !matches!(
                    raw_lines[i],
                    "@@:rep" | "@@:repn" | "@@:before" | "@@:after" | "@@:find"
                )
                && !raw_lines[i].starts_with("@@:open ")
            {
                let line = unescape_omp_edit_line(raw_lines[i]);
                if line == "…" {
                    return None;
                }
                find.push(line.to_string());
                i += 1;
            }
            if find.is_empty() || i >= raw_lines.len() {
                return None;
            }
            let action = match raw_lines[i] {
                "@@:rep" => OmpEditAction::Rep,
                "@@:repn" => OmpEditAction::RepN,
                "@@:before" => OmpEditAction::Before,
                "@@:after" => OmpEditAction::After,
                _ => return None,
            };
            i += 1;
            let mut body = Vec::new();
            while i < raw_lines.len()
                && raw_lines[i] != "@@:find"
                && !raw_lines[i].starts_with("@@:open ")
            {
                let line = unescape_omp_edit_line(raw_lines[i]);
                if line == "…" {
                    return None;
                }
                body.push(line.to_string());
                i += 1;
            }
            if i < raw_lines.len() {
                trim_trailing_blank_spacing(&mut body);
            } else if body.len() > 1 && body.last().is_some_and(String::is_empty) {
                body.pop();
            }
            hunks.push(OmpEditHunk { find, action, body });
        }
        sections.push((target_path, hunks));
    }
    (!sections.is_empty()).then_some(sections)
}

fn apply_omp_hunks(old: &str, hunks: &[OmpEditHunk]) -> Option<String> {
    let had_trailing_nl = old.ends_with('\n');
    let orig_lines: Vec<String> = old.lines().map(String::from).collect();
    let mut edits: Vec<(usize, usize, Vec<String>)> = Vec::new();
    for hunk in hunks {
        let needle = &hunk.find;
        if needle.is_empty() || needle.len() > orig_lines.len() {
            return None;
        }
        let matches: Vec<usize> = (0..=orig_lines.len() - needle.len())
            .filter(|&start| orig_lines[start..start + needle.len()] == *needle)
            .collect();
        match hunk.action {
            OmpEditAction::Rep => {
                if matches.len() != 1 {
                    return None;
                }
                edits.push((matches[0], matches[0] + needle.len(), hunk.body.clone()));
            }
            OmpEditAction::RepN => {
                if matches.is_empty() {
                    return None;
                }
                for pos in matches {
                    edits.push((pos, pos + needle.len(), hunk.body.clone()));
                }
            }
            OmpEditAction::Before => {
                if matches.len() != 1 {
                    return None;
                }
                edits.push((matches[0], matches[0], hunk.body.clone()));
            }
            OmpEditAction::After => {
                if matches.len() != 1 {
                    return None;
                }
                let end = matches[0] + needle.len();
                edits.push((end, end, hunk.body.clone()));
            }
        }
    }
    edits.sort_by_key(|(start, end, _)| (*start, *end));
    for pair in edits.windows(2) {
        if pair[0].1 > pair[1].0 {
            return None;
        }
    }
    let mut out = orig_lines;
    for (start, end, replacement) in edits.into_iter().rev() {
        out.splice(start..end, replacement);
    }
    let mut rendered = out.join("\n");
    if had_trailing_nl || !rendered.is_empty() {
        rendered.push('\n');
    }
    Some(rendered)
}

fn preview_omp_script_changes(
    root: &Path,
    cwd: Option<&str>,
    script: &str,
) -> Result<Option<Vec<rules::Change>>, CheckError> {
    let Some(sections) = parse_omp_script_sections(script) else {
        return Ok(None);
    };
    let resolved_root = resolve(root);
    let base_dir = cwd.map(Path::new).unwrap_or(&resolved_root);
    let mut changes = Vec::new();
    for (target, hunks) in sections {
        let abs = abspath(base_dir, &target);
        let Some(relative) = relative_posix(&abs, &resolved_root) else {
            return Ok(None);
        };
        if resolve(&abs) != abs {
            return Err(CheckError::Value(
                "preview through symlinked paths is unsupported".into(),
            ));
        }
        let Ok(old) = std::fs::read_to_string(&abs) else {
            return Ok(None);
        };
        let Some(content) = apply_omp_hunks(&old, &hunks) else {
            return Ok(None);
        };
        if content.len() > PREVIEW_LIMIT {
            return Err(CheckError::Value("preview exceeds 4 MiB".into()));
        }
        changes.push((relative, old, content));
    }
    Ok(Some(changes))
}

/// `preview_changes`: the exact post-write content of a host write or edit.
fn preview_changes(
    root: &Path,
    paths: &[String],
    payload: &Value,
    harness: &str,
    deadline: proc::Deadline,
) -> Result<Option<Vec<rules::Change>>, CheckError> {
    let Some((name, data)) = extract_preview_call(payload, harness)? else {
        return Ok(None);
    };
    if !is_known_preview_tool(harness, name) {
        return Ok(None);
    }
    if is_patch_preview_tool(harness, name) {
        return preview_codex_patch_changes(root, data);
    }
    if harness == "omp" && name == "edit" {
        if let Some(raw) = data
            .get("input")
            .or_else(|| data.get("patch"))
            .and_then(Value::as_str)
        {
            if raw.contains("*** Begin Patch") {
                return preview_codex_patch_changes(root, data);
            }
            if raw.contains("@@:open ") {
                let cwd = payload.get("cwd").and_then(Value::as_str);
                return preview_omp_script_changes(root, cwd, raw);
            }
            return Ok(None);
        }
        if paths.len() != 1 {
            return Ok(None);
        }
    }
    let (relative, before, old) = load_preview_base(root, paths)?;
    let Some(content) = compute_preview_content(&old, &before, data, name, harness, deadline)?
    else {
        return Ok(None);
    };
    if content.len() > PREVIEW_LIMIT {
        return Err(CheckError::Value("preview exceeds 4 MiB".into()));
    }
    Ok(Some(vec![(relative, old, content)]))
}

const JS_PREVIEW_RULES: [&str; 11] = [
    "no-empty",
    "no-async-promise-executor",
    "no-promise-executor-return",
    "no-unsafe-finally",
    "no-unsafe-optional-chaining",
    "no-constant-binary-expression",
    "no-debugger",
    "jest/no-disabled-tests",
    "vitest/no-disabled-tests",
    "jest/no-focused-tests",
    "vitest/no-focused-tests",
];

type OxlintPrint = (String, String, String, String, String);
type OxlintFile = (String, (&'static str, String, String));

fn exact_int(v: &Value) -> Option<i64> {
    v.as_i64().filter(|_| v.is_i64() || v.is_u64())
}

fn write_oxlint_workspace(
    work: &Path,
    changes: &[(String, String, String)],
    landmines: Option<&Path>,
) -> Result<(PathBuf, Vec<OxlintFile>), CheckError> {
    let os = |e: std::io::Error| CheckError::os(&e, None);
    let config = work.join("config.json");
    let mut rules: Map<String, Value> = JS_PREVIEW_RULES
        .iter()
        .map(|r| (r.to_string(), json!("error")))
        .collect();
    let plugins = landmines.map_or_else(Vec::new, |dir| landmine_config(dir, &mut rules));
    let document = json!({
        "plugins": ["jest", "vitest"],
        "jsPlugins": plugins,
        "categories": {"correctness": "off"},
        "rules": rules,
    });
    std::fs::write(&config, py::dumps(&document)).map_err(os)?;
    let mut files: Vec<OxlintFile> = Vec::new();
    for (index, (relative, old, new)) in changes.iter().enumerate() {
        for (side, content) in [("before", old), ("after", new)] {
            let content = content
                .replace("eslint", "xslint")
                .replace("oxlint", "xxlint");
            let filename = relative.rsplit('/').next().unwrap_or(relative);
            let name = format!("{side}/{index}/{filename}");
            let path = work.join(&name);
            std::fs::create_dir_all(path.parent().unwrap_or(work)).map_err(os)?;
            std::fs::write(&path, &content).map_err(os)?;
            files.push((name, (side, relative.clone(), content)));
        }
    }
    Ok((config, files))
}

fn extract_oxlint_span(span: &Value, content: &str) -> Result<(i64, String, String), CheckError> {
    let lines = py::splitlines(content, false);
    let encoded = content.as_bytes();
    let (Some(offset), Some(length), Some(line)) = (
        exact_int(&span["offset"]),
        exact_int(&span["length"]),
        exact_int(&span["line"]),
    ) else {
        return Err(invalid("invalid Oxlint preview diagnostic span"));
    };
    if offset < 0
        || length < 0
        || offset + length > encoded.len() as i64
        || line < 1
        || line > lines.len() as i64
    {
        return Err(invalid("invalid Oxlint preview diagnostic span"));
    }
    let snippet = proc::decode(&encoded[offset as usize..(offset + length) as usize])
        .map_err(CheckError::Value)?;
    Ok((
        line,
        py::strip(lines[line as usize - 1]).to_string(),
        snippet,
    ))
}

fn parse_oxlint_diagnostic<'a>(
    item: &Value,
    files: &'a [OxlintFile],
) -> Result<(&'a str, OxlintPrint, i64), CheckError> {
    let Some((_, (side, relative, content))) = item
        .get("filename")
        .and_then(Value::as_str)
        .and_then(|f| files.iter().find(|(name, _)| name == f))
    else {
        return Err(invalid("invalid Oxlint preview diagnostic"));
    };
    let code = item
        .get("code")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let message = item
        .get("message")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty());
    let span = item
        .get("labels")
        .and_then(Value::as_array)
        .and_then(|l| l.first())
        .and_then(|l| l.get("span"))
        .filter(|s| s.is_object());
    let (Some(code), Some(message), Some(span)) = (code, message, span) else {
        return Err(invalid("unpositioned Oxlint preview diagnostic"));
    };
    let (line, line_text, snippet) = extract_oxlint_span(span, content)?;
    let key = (
        relative.clone(),
        code.to_string(),
        message.to_string(),
        line_text,
        snippet,
    );
    Ok((*side, key, line))
}

fn collect_oxlint_violations(
    diagnostics: &[Value],
    files: &[OxlintFile],
) -> Result<Vec<String>, CheckError> {
    let mut before: py::Counter<OxlintPrint> = py::Counter::new();
    let mut after: py::Counter<OxlintPrint> = py::Counter::new();
    let mut locations: std::collections::HashMap<OxlintPrint, i64> =
        std::collections::HashMap::new();
    for item in diagnostics {
        let (side, key, line) = parse_oxlint_diagnostic(item, files)?;
        if side == "before" {
            before.add(key.clone());
        } else {
            after.add(key.clone());
        }
        locations.insert(key, line);
    }
    let mut violations = Vec::new();
    for (key, count) in after.minus(&before) {
        evidence::finding(&format!("preview-{}", key.1), Some(&key.0));
        for _ in 0..count {
            violations.push(format!(
                "{}:{}: {}: {}",
                key.0, locations[&key], key.1, key.2
            ));
        }
    }
    violations.truncate(MAX_VIOLATIONS);
    Ok(violations)
}

fn parse_oxlint_report(
    result: &proc::Output,
    expected_files: usize,
    expected_rules: usize,
) -> Result<Vec<Value>, CheckError> {
    if !(result.code == 0 || result.code == 1) || !py::strip(&proc::text(&result.stderr)).is_empty()
    {
        return Err(invalid(
            "Oxlint preview failed or reported incomplete coverage",
        ));
    }
    let stdout = proc::text(&result.stdout);
    let report: Value = serde_json::from_str(&stdout)
        .map_err(|e| CheckError::Value(pyjson::error_text(&stdout, &e)))?;
    let complete = report.is_object()
        && exact_int(&report["number_of_files"]) == Some(expected_files as i64)
        && exact_int(&report["number_of_rules"]) == Some(expected_rules as i64)
        && report["diagnostics"].is_array();
    if !complete {
        return Err(invalid("invalid or incomplete Oxlint preview report"));
    }
    let diagnostics = report["diagnostics"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    if diagnostics.is_empty() != (result.code == 0) {
        return Err(invalid("Oxlint preview status disagrees with diagnostics"));
    }
    Ok(diagnostics)
}

/// Tier-0 security, architecture, schema, infra, and lease checks that always run before write,
/// including under `pre_write: "security"`.
fn preview_tier0_security(
    root: &Path,
    config: &config::Config,
    changes: &[rules::Change],
    violations: &mut Vec<String>,
) {
    let schema_graph = schema_guard::SchemaGraph::load_from_repo(root);
    for (name, before, after) in changes {
        violations.extend(trojan::check_invisible_unicode(name, after));
        violations.extend(trojan::check_cuckoo_config(name, before, after));
        violations.extend(trojan::check_slopsquatting(root, name, before, after));
        violations.extend(reward_hack::check_reward_hacking(
            root,
            name,
            (!before.is_empty()).then_some(before.as_str()),
            after,
        ));
        violations.extend(infra_rules::check_infra_write_rules(
            name,
            (!before.is_empty()).then_some(before.as_str()),
            after,
        ));
        violations.extend(schema_guard::check_schema_rules(
            &schema_graph,
            name,
            (!before.is_empty()).then_some(before.as_str()),
            after,
        ));
        violations.extend(schema_guard::check_vacuous_authz(
            name,
            (!before.is_empty()).then_some(before.as_str()),
            after,
        ));
        let session = std::env::var("LOKI_SESSION_ID").unwrap_or_else(|_| "default".into());
        if let Some(conflict) = leases::check_lease_conflict(root, name, &session) {
            violations.push(conflict);
        }
        violations.extend(
            arch::check_architecture_with_root(root, config, name, before, after)
                .into_iter()
                .map(|f| format!("{name}:{}: {}: {}", f.line, f.rule, f.message)),
        );
        let (api_block, _) = api_contract::check_api_contracts(
            name,
            (!before.is_empty()).then_some(before.as_str()),
            after,
        );
        violations.extend(api_block);
    }
}

/// Hygiene and nits notes on the lines a write adds: the first time a note is seen it blocks, after that it is
/// advisory, since the model's kinds also fire on code that is fine.
fn preview_hygiene(
    root: &Path,
    config: &config::Config,
    changes: &[rules::Change],
    deadline: proc::Deadline,
    violations: &mut Vec<String>,
    warnings: &mut Vec<String>,
) {
    let mut symbol_notes = Vec::new();
    let git_dir = run::git_dir_for(root);
    for (name, before, after) in changes {
        violations.extend(pr_rules::check_pr_rules(
            name,
            (!before.is_empty()).then_some(before.as_str()),
            after,
        ));
        if let Some(ref gd) = git_dir {
            let flagged = monotone::load_flagged_lines(gd, name);
            if !flagged.is_empty() {
                warnings.extend(monotone::check_edit_fidelity(name, before, after, &flagged));
            }
        }
        for finding in symbols::check_duplicate_symbols(root, name, before, after) {
            symbol_notes.push(format!(
                "{name}:{}: {}: {}",
                finding.line, finding.rule, finding.message
            ));
        }
    }

    let level = hygiene::level(std::env::var(hygiene::HYGIENE_ENV).ok().as_deref(), config);
    let (gaps, mut notes): (Vec<String>, Vec<String>) =
        hygiene::previewed_in(root, changes, level, deadline)
            .into_iter()
            .partition(|note| note.starts_with(run::NOT_CHECKED));
    notes.extend(symbol_notes);
    let (fresh, repeated) = hygiene::first_refusals(root, notes, deadline);
    if !fresh.is_empty() {
        violations.extend(fresh);
        violations.push(HYGIENE_RETRY.into());
    }
    warnings.extend(repeated.into_iter().chain(gaps));
}

const HYGIENE_RETRY: &str = "Fix each note above; a wrong one passes on retry if you say why.";

/// The landmines plugins `loki init` installs, run in the preview when present. The structure plugin is left out:
/// its rules read the file's real location, which the preview's copies do not have.
const LANDMINE_PLUGINS: [&str; 2] = ["testing", "style"];
const LANDMINE_RULES: [&str; 5] = [
    "landmines-testing/no-fixed-sleep",
    "landmines-testing/no-flake-masking",
    "landmines-testing/no-test-doubles",
    "landmines-testing/no-unsignaled-poll",
    "landmines-style/no-comments",
];

fn landmines_dir(root: &Path) -> Option<PathBuf> {
    let local = root.join(".loki/oxlint/landmines");
    if local.join("plugins").is_dir() {
        return Some(local);
    }
    let inherited = config::main_worktree_root(root)?.join(".loki/oxlint/landmines");
    inherited.join("plugins").is_dir().then_some(inherited)
}

fn landmine_config(dir: &Path, rules: &mut Map<String, Value>) -> Vec<Value> {
    rules.extend(
        LANDMINE_RULES
            .iter()
            .map(|rule| (rule.to_string(), json!("error"))),
    );
    let comments = json!(["error", {"allow": ["WARNING", "SAFETY"]}]);
    rules.insert("landmines-style/no-comments".into(), comments);
    LANDMINE_PLUGINS
        .iter()
        .map(|plugin| {
            let specifier = dir.join(format!("plugins/{plugin}.ts"));
            json!({"name": format!("landmines-{plugin}"), "specifier": specifier})
        })
        .collect()
}

/// Oxlint's preview rules over before and after copies; net-new findings block.
fn preview_oxlint(
    root: &Path,
    changes: &[(String, String, String)],
    deadline: proc::Deadline,
) -> Result<Vec<String>, CheckError> {
    let Some(binary) = hook::resolve_tool(root, "oxlint") else {
        return Err(invalid("missing oxlint for content preview"));
    };
    let directory = tempfile::Builder::new()
        .prefix("loki-preview-")
        .tempdir()
        .map_err(|e| CheckError::os(&e, None))?;
    let work = directory.path();
    let landmines = landmines_dir(root);

    let (config, files) = write_oxlint_workspace(work, changes, landmines.as_deref())?;
    let mut command: Vec<String> = vec![
        resolve(Path::new(&binary)).to_string_lossy().into_owned(),
        "-c".into(),
        config.to_string_lossy().into_owned(),
        "--disable-nested-config".into(),
        "--no-ignore".into(),
        "--threads".into(),
        "1".into(),
        "--format".into(),
        "json".into(),
    ];
    command.extend(
        files
            .iter()
            .map(|(name, _)| work.join(name).to_string_lossy().into_owned()),
    );
    let result = proc::run(&command, work, None, &[], deadline.timeout()?)?;
    let rules = JS_PREVIEW_RULES.len() + landmines.map_or(0, |_| LANDMINE_RULES.len());
    let diagnostics = parse_oxlint_report(&result, files.len(), rules)?;
    collect_oxlint_violations(&diagnostics, &files)
}

fn recoverable(error: &CheckError) -> bool {
    matches!(error, CheckError::Value(_)) || error.is_os() || error.is_timeout()
}

fn run_javascript_preview(
    root: &Path,
    config: &config::Config,
    changes: &[rules::Change],
    deadline: proc::Deadline,
    violations: &mut Vec<String>,
) -> Result<(), CheckError> {
    if violations.is_empty() {
        violations.extend(typescript::preview_typescript(
            root, config, changes, deadline,
        )?);
    }
    match preview_oxlint(root, changes, deadline) {
        Ok(found) => {
            violations.extend(found);
            Ok(())
        }
        Err(error) if recoverable(&error) && landmines_dir(root).is_some() => {
            violations.push(format!(
                "loki: the landmines checks could not run ({}); install them with `{}`",
                error.message(),
                init::js_install_command(root)
            ));
            Ok(())
        }
        Err(error) if recoverable(&error) => {
            violations.extend(rules::content_rule_violations(changes, true)?);
            Err(error)
        }
        Err(other) => Err(other),
    }
}

fn handle_preview_error(
    error: CheckError,
    _javascript: bool,
    previewed: bool,
    violations: &mut Vec<String>,
    warnings: &mut Vec<String>,
) -> Result<bool, CheckError> {
    if !recoverable(&error) {
        return Err(error);
    }
    evidence::finding("preview-unavailable", None);
    let suffix = if previewed {
        "; built-in fallback rules applied"
    } else {
        ""
    };
    let message = format!("NOT CHECKED pre-write content: {}{suffix}", error.message());
    if crate::strict() {
        violations.push(message);
        return Ok(true);
    }
    warnings.push(message);
    Ok(false)
}

fn defer_preview_obligations(
    root: &Path,
    paths: &[String],
    violations: &mut Vec<String>,
    warnings: &mut Vec<String>,
) {
    let Some(gd) = run::git_dir_for(root) else {
        return;
    };
    let primary = paths.first().map_or("", String::as_str);
    let mut ledger = obligations::ObligationLedger::load(&gd);
    if violations.is_empty() && !ledger.open.iter().any(|ob| ob.file == primary) {
        return;
    }
    let verdict = ledger.admit(primary, violations);
    let _ = ledger.save(&gd);
    for ob in verdict.deferred {
        warnings.push(format!("{} (deferred obligation)", ob.message));
    }
    *violations = verdict.deny;
    if violations.iter().all(|v| v == HYGIENE_RETRY) {
        violations.clear();
    }
}

/// `preview_violations`: net-new findings in the previewed content.
pub fn preview_violations(
    root: &Path,
    paths: &[String],
    payload: Option<&Value>,
    harness: &str,
    deadline: proc::Deadline,
    warnings: &mut Vec<String>,
    config: &config::Config,
) -> Result<Vec<String>, CheckError> {
    let Some(payload) = payload else {
        return Ok(vec![]);
    };
    let javascript = paths
        .iter()
        .any(|p| rules::language(p) == Some("typescript"));
    let mut violations: Vec<String> = Vec::new();
    let mut previewed = false;
    let attempt = (|| -> Result<(), CheckError> {
        let Some(changes) = preview_changes(root, paths, payload, harness, deadline)? else {
            return Err(CheckError::Value(
                "host operation has no exact content preview".into(),
            ));
        };
        previewed = true;
        violations.extend(rules::content_rule_violations(&changes, false)?);
        preview_tier0_security(root, config, &changes, &mut violations);
        if !config::pre_write_security_only_for(config, harness) {
            violations.extend(hook::preview_ruff(root, &changes, deadline)?);
            preview_hygiene(root, config, &changes, deadline, &mut violations, warnings);
            if javascript {
                run_javascript_preview(root, config, &changes, deadline, &mut violations)?;
            }
        }
        Ok(())
    })();
    if let Err(error) = attempt
        && handle_preview_error(error, javascript, previewed, &mut violations, warnings)?
    {
        return Ok(violations);
    }
    defer_preview_obligations(root, paths, &mut violations, warnings);
    violations.truncate(MAX_VIOLATIONS);
    Ok(violations)
}

fn patch_header_op(line: &str) -> Option<&'static str> {
    ["Add", "Update", "Delete"]
        .into_iter()
        .find(|op| line.starts_with(&format!("*** {op} File: ")))
}

fn consume_update_line(
    line: &str,
    content: &mut usize,
    pending: &mut bool,
    ended: &mut bool,
) -> Result<(), CheckError> {
    if line == "@@" || line.starts_with("@@ ") {
        if *pending {
            return Err(invalid("empty change hunk"));
        }
        *pending = true;
    } else if line.starts_with(['+', '-', ' ']) {
        *content += 1;
        *pending = false;
    } else if line == "*** End of File" && *content > 0 && !*pending {
        *ended = true;
    } else {
        return Err(invalid("unknown patch structural marker"));
    }
    Ok(())
}

fn consume_patch_line(
    line: &str,
    operation: &str,
    content: &mut usize,
    pending: &mut bool,
    ended: &mut bool,
) -> Result<(), CheckError> {
    if *ended || operation == "Delete" {
        return Err(invalid("unexpected patch body"));
    }
    if operation == "Add" {
        if !line.starts_with('+') {
            return Err(invalid("Add requires added content lines"));
        }
        *content += 1;
        return Ok(());
    }
    consume_update_line(line, content, pending, ended)
}

fn consume_patch_body(
    lines: &[&str],
    index: &mut usize,
    operation: &str,
    moved: bool,
) -> Result<(), CheckError> {
    let (mut content, mut pending, mut ended) = (0, false, false);
    while *index < lines.len() - 1 {
        let line = lines[*index];
        if patch_header_op(line).is_some() {
            break;
        }
        consume_patch_line(line, operation, &mut content, &mut pending, &mut ended)?;
        *index += 1;
    }
    if pending
        || (operation == "Add" && content == 0)
        || (operation == "Update" && content == 0 && !moved)
    {
        return Err(invalid("empty patch operation"));
    }
    Ok(())
}

fn parse_patch_operation(
    lines: &[&str],
    index: &mut usize,
    paths: &mut Vec<String>,
) -> Result<(), CheckError> {
    let header = lines[*index];
    let Some(operation) = patch_header_op(header) else {
        return Err(invalid("unknown patch operation"));
    };
    let target = &header[format!("*** {operation} File: ").len()..];
    valid_path(target)?;
    paths.push(target.to_string());
    *index += 1;
    let mut moved = false;
    if operation == "Update" && lines[*index].starts_with("*** Move to: ") {
        let target = &lines[*index]["*** Move to: ".len()..];
        valid_path(target)?;
        paths.push(target.to_string());
        moved = true;
        *index += 1;
    }
    consume_patch_body(lines, index, operation, moved)
}

/// `patch_paths`: the files a Codex `apply_patch` envelope touches.
pub fn patch_paths(patch: &Value) -> Result<Vec<String>, CheckError> {
    let Some(patch) = patch.as_str().filter(|p| !p.contains('\0')) else {
        return Err(invalid("patch must be a string without NUL"));
    };
    let mut lines: Vec<&str> = patch.split('\n').collect();
    if lines.last() == Some(&"") {
        lines.pop();
    }
    if lines.len() < 3 || lines[0] != "*** Begin Patch" || lines[lines.len() - 1] != "*** End Patch"
    {
        return Err(invalid("invalid patch boundaries"));
    }
    let mut paths: Vec<String> = Vec::new();
    let mut index = 1;
    while index < lines.len() - 1 {
        parse_patch_operation(&lines, &mut index, &mut paths)?;
    }
    let mut unique = Vec::new();
    for path in paths {
        if !unique.contains(&path) {
            unique.push(path);
        }
    }
    Ok(unique)
}

fn supported_harness_tools(harness: &str) -> &'static [&'static str] {
    match harness {
        "claude" => &["Write", "Edit", "MultiEdit", "NotebookEdit"],
        "codex" => &["apply_patch", "Write", "Edit"],
        "cursor" => &["Write", "Edit", "MultiEdit"],
        "windsurf" => &["Edit", "Write", "write_to_file", "replace_file_content"],
        "opencode" => &["Edit", "Write", "edit", "write", "patch"],
        "factory" => &["Create", "Edit", "ApplyPatch"],
        "omp" => &["write", "edit"],
        "agy" => &["write_file", "edit_file"],
        "copilot" => &["write_file", "edit_file", "create_file", "Write", "Edit"],
        "gemini" => &["write_file", "replace", "edit_file", "Write", "Edit"],
        _ => &[],
    }
}

fn raw_target_path<'a>(
    harness: &str,
    tool_name: &str,
    input: &'a Map<String, Value>,
) -> Option<&'a Value> {
    match (harness, tool_name) {
        ("agy", _) => input.get("Path").or_else(|| input.get("path")),
        ("omp", _) => input.get("path"),
        ("windsurf", _) => input
            .get("file_path")
            .or_else(|| input.get("TargetFile"))
            .or_else(|| input.get("path")),
        ("cursor", _) => input
            .get("file_path")
            .or_else(|| input.get("target_file"))
            .or_else(|| input.get("path")),
        ("opencode" | "copilot" | "gemini", _) => input
            .get("file_path")
            .or_else(|| input.get("filePath"))
            .or_else(|| input.get("path")),
        (_, "NotebookEdit") => input
            .get("notebook_path")
            .or_else(|| input.get("file_path")),
        _ => input.get("file_path").or_else(|| input.get("path")),
    }
}

fn extract_harness_target_paths(
    harness: &str,
    tool_name: &str,
    input: &Map<String, Value>,
) -> Result<Vec<String>, CheckError> {
    if harness == "omp" {
        if tool_name == "edit"
            && let Some(raw) = input
                .get("input")
                .or_else(|| input.get("patch"))
                .and_then(Value::as_str)
        {
            if raw.contains("*** Begin Patch") {
                let paths = patch_paths(&Value::String(raw.to_string()))?;
                return paths.iter().map(|p| omp_target_path(p)).collect();
            }
            if raw.contains("@@:open ") {
                return omp_script_paths(raw);
            }
            return Err(invalid("loki: unsupported omp edit payload"));
        }
        return match input.get("path").and_then(Value::as_str) {
            Some(p) => Ok(vec![omp_target_path(p)?]),
            None => Err(invalid("loki: invalid target path")),
        };
    }
    if (harness == "codex" && tool_name == "apply_patch")
        || (harness == "opencode" && tool_name == "patch")
        || (harness == "factory" && tool_name == "ApplyPatch")
    {
        let patch = input
            .get("command")
            .or_else(|| input.get("input"))
            .or_else(|| input.get("patch"))
            .unwrap_or(&Value::Null);
        if matches!(harness, "codex" | "factory")
            || patch
                .as_str()
                .is_some_and(|s| s.contains("*** Begin Patch"))
        {
            return patch_paths(patch);
        }
    }
    match raw_target_path(harness, tool_name, input) {
        Some(Value::String(p)) if !p.is_empty() && !p.contains('\0') => Ok(vec![p.clone()]),
        _ => Err(invalid("path must be a nonempty string without NUL")),
    }
}

fn extract_harness_cwd(
    object: &Map<String, Value>,
    harness: &str,
    fallback_cwd: Option<&Path>,
) -> Result<String, CheckError> {
    let raw = object.get("cwd").or_else(|| {
        (harness == "agy")
            .then(|| {
                object
                    .get("workspacePaths")
                    .and_then(Value::as_array)
                    .and_then(|a| a.first())
            })
            .flatten()
    });
    let cwd = match raw {
        Some(Value::String(cwd)) if !cwd.is_empty() && !cwd.contains('\0') => cwd.clone(),
        None => match fallback_cwd {
            Some(root) if root.is_absolute() => root.to_string_lossy().into_owned(),
            _ => return Err(invalid("cwd must be a nonempty string without NUL")),
        },
        _ => return Err(invalid("cwd must be a nonempty string without NUL")),
    };
    if !cwd.starts_with('/') {
        return Err(invalid("cwd must be absolute"));
    }
    Ok(cwd)
}

fn validate_harness_envelope<'a>(
    payload: &'a Value,
    harness: &str,
    fallback_cwd: Option<&Path>,
) -> Result<(String, &'a str, &'a Map<String, Value>), CheckError> {
    let Some(object) = payload.as_object() else {
        return Err(invalid("hook envelope must be an object"));
    };
    let cwd = extract_harness_cwd(object, harness, fallback_cwd)?;
    let Some((name, input)) = extract_tool_call(payload, harness) else {
        let msg = if harness == "agy" {
            "toolCall.name and object toolCall.args are required"
        } else {
            "tool_name and object tool_input are required"
        };
        return Err(invalid(msg));
    };
    if !supported_harness_tools(harness).contains(&name) {
        return Err(invalid(format!("loki: unsupported {harness} tool: {name}")));
    }
    Ok((cwd, name, input))
}

/// `harness_paths_with_root`: like [`harness_paths`], falling back to `fallback_cwd` when the
/// hook payload omits `"cwd"` (while still strictly validating any supplied `"cwd"`).
pub fn harness_paths_with_root(
    payload: &Value,
    harness: &str,
    fallback_cwd: Option<&Path>,
) -> Result<Vec<String>, CheckError> {
    let (cwd, tool_name, input) = validate_harness_envelope(payload, harness, fallback_cwd)?;
    let paths = extract_harness_target_paths(harness, tool_name, input)?;
    let mut unique = Vec::new();
    for path in paths {
        let absolute = abspath(Path::new(&cwd), &path)
            .to_string_lossy()
            .into_owned();
        if !unique.contains(&absolute) {
            unique.push(absolute);
        }
    }
    Ok(unique)
}

/// `harness_paths`: absolute targets of a Claude, Codex, Factory or Antigravity hook envelope.
pub fn harness_paths(payload: &Value, harness: &str) -> Result<Vec<String>, CheckError> {
    harness_paths_with_root(payload, harness, None)
}

static FINDING_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?P<path>[^:\s][^:\n]*?)(?::(?P<line>\d+))?: (?P<rule>[^:\s][^:\n]*?): ")
        .expect("static pattern")
});

/// `hook_report`: the `--format json` document.
pub fn hook_report(
    command: &str,
    messages: &[String],
    warnings: &[String],
    error: Option<&str>,
) -> Value {
    let entry = |text: &String| {
        let mut item = Map::new();
        item.insert("text".into(), json!(text));
        if let Some(caps) = FINDING_RE.captures(text) {
            item.insert("path".into(), json!(&caps["path"]));
            if let Some(line) = caps
                .name("line")
                .and_then(|m| m.as_str().parse::<u64>().ok())
            {
                item.insert("line".into(), json!(line));
            }
            item.insert("rule".into(), json!(&caps["rule"]));
        }
        Value::Object(item)
    };
    let status = if error.is_some() {
        "error"
    } else if messages.is_empty() {
        "passed"
    } else {
        "blocked"
    };
    let mut report = json!({
        "loki": VERSION,
        "command": command,
        "status": status,
        "blocking": messages.iter().take(MAX_VIOLATIONS).map(entry).collect::<Vec<_>>(),
        "advisory": warnings.iter().filter(|w| !w.starts_with("NOT CHECKED")).map(entry).collect::<Vec<_>>(),
        "not_checked": warnings.iter().filter(|w| w.starts_with("NOT CHECKED")).collect::<Vec<_>>(),
    });
    if let (Some(error), Some(map)) = (error, report.as_object_mut()) {
        map.insert("error".into(), json!(error));
    }
    report
}

/// The policy note an Ultron session's prompt carries for the policy under `root`:
/// intentionally `None` so sessions start with zero upfront prompt bias; reactive hooks
/// enforce all guardrails without priming the model before it reads the task.
pub fn session_note(_root: &std::path::Path) -> Option<String> {
    None
}

fn ultron_context(packs: &[String]) -> String {
    let checks = [
        ("core", "secrets, security rules, protected files"),
        ("python", "Ruff (Python)"),
        ("typescript", "Oxlint and type checks (TS/JS)"),
        ("phoenix", "Credo and Sobelow (Elixir)"),
    ];
    let listed: Vec<&str> = checks
        .iter()
        .filter(|(p, _)| packs.iter().any(|name| name == p))
        .map(|(_, c)| *c)
        .collect();
    let mut text = String::from(
        "LOKI guardrails: edit() and write() are checked before the file changes. Change source and configuration with edit()/write(): a bash() command that writes them (redirect, tee, sed -i, cp/mv) is refused. Other writes (Path.write_text, programs) are checked after the cell. A blocked write raises ValueError with the finding: fix the cause and retry. Never weaken Loki, its policy (.loki/), tests or hooks.",
    );
    if !listed.is_empty() {
        text.push_str(&format!(" Checks: {}.", listed.join("; ")));
    }
    text
}

fn phoenix_context(config: &Config) -> Result<Vec<String>, String> {
    let (block, warn) = config::security_policy(config)?;
    let first = if block == "none" {
        "Sobelow blocking is disabled; ".to_string()
    } else {
        format!("Sobelow {block} confidence findings block; ")
    };
    let second = if warn == "none" {
        "warnings are disabled. Lower levels remain visible as info.".to_string()
    } else {
        format!("{warn} findings warn. Lower levels remain visible.")
    };
    Ok(vec![
        "Phoenix/Elixir hooks check formatting, net-new Credo and source-security Sobelow findings. Compilation and HEEx component checks require the project tier; they do not run on every write.".into(),
        first + &second,
        "Use Ecto parameterization, supervised processes, validated changesets and assigns-based authorization.".into(),
    ])
}

fn repo_pack_applies(root: Option<&Path>, pack: &str) -> bool {
    let Some(dir) = root else {
        return true;
    };
    match pack {
        "typescript" => dir.join("package.json").is_file() || dir.join("tsconfig.json").is_file(),
        "phoenix" => dir.join("mix.exs").is_file(),
        _ => true,
    }
}

/// `injected_context_for_root`: session guidance filtered to language packs present in `root`.
pub fn injected_context_for_root(
    root: &Path,
    config: &Config,
    host: Option<&str>,
) -> Result<String, String> {
    build_injected_context(Some(root), config, host)
}

/// `injected_context`: session guidance for the configured rule packs.
pub fn injected_context(config: &Config, host: Option<&str>) -> Result<String, String> {
    build_injected_context(None, config, host)
}

fn build_injected_context(
    root: Option<&Path>,
    config: &Config,
    host: Option<&str>,
) -> Result<String, String> {
    let packs = config::rule_packs(config)?;
    let has = |name: &str| packs.iter().any(|p| p == name) && repo_pack_applies(root, name);
    if host == Some("ultron") {
        return Ok(ultron_context(&packs));
    }
    let mut lines = vec![
        "LOKI POLICY GUIDANCE: fix reported findings instead of weakening Loki, its policy, tests, or hooks.".to_string(),
        "Use file edit tools for source and config changes; shell-command writes are refused.".into(),
    ];
    for (pack, line) in [
        (
            "core",
            "Protected policy, hook, workflow and quality files require independent review.",
        ),
        (
            "python",
            "Python edits must introduce no new Ruff findings and preserve meaningful tests. Prefer cohesive modules (one subsystem per file); small leaf `errors.py`/`types.py` modules are exempt (put shared exceptions in `errors.py`). Use typed union aliases instead of erasing runtime values to `object`/`Any` or `cast(...)`. Keep function CC <= 8 (hard cap 10) and cognitive complexity <= 15 by splitting on coherent responsibilities. When extending existing code with new optional fields or flags, preserve backward compatibility with existing inputs.",
        ),
        (
            "typescript",
            "TypeScript edits must pass Oxlint and enabled project-wide type checks, including consumers.",
        ),
    ] {
        if has(pack) {
            lines.push(line.into());
        }
    }
    if has("phoenix") {
        lines.extend(phoenix_context(config)?);
    }
    if has("shell") {
        lines.push(
            "Shell redirects, substitutions, compound commands and destructive Git operations require review when the shell guard is active."
                .into(),
        );
    }
    Ok(lines.join("\n"))
}
