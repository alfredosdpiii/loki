//! Pre-read structural context injection (`loki read-context`).
//!
//! Emits a concise `<= 2`-line structural brief (CC hotspots, active architecture rules, and
//! nearby reusable helpers) the first time a source file is read in a session.

use crate::arch;
use crate::config;
use crate::shape;
use crate::symbols::{self, SymbolEntry};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_FILE_BYTES: u64 = 256 * 1024;
const MAX_LINE_CHARS: usize = 220;
const MAX_CALL_SITE_SNIPPET_CHARS: usize = 60;
const MAX_CALL_SITE_SCAN_FILES: usize = 500;
const SEEN_TTL_SECS: u64 = 24 * 60 * 60;
const SYMBOL_CACHE_TTL_SECS: u64 = 120;
const CC_NEAR_CAP_MIN: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallSiteHint {
    pub symbol: String,
    pub def_file: String,
    pub call_file: String,
    pub call_line: usize,
    pub snippet: String,
}

const SKIP_DIRS: [&str; 9] = [
    ".git/",
    ".loki/",
    "node_modules/",
    "target/",
    "_build/",
    ".venv/",
    "venv/",
    "vendor/",
    "dist/",
];

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn normalize_relative(root: &Path, file_path: &Path) -> Option<String> {
    let rel = if file_path.is_absolute() {
        if let Ok(stripped) = file_path.strip_prefix(root) {
            stripped.to_path_buf()
        } else {
            let canon_root = std::fs::canonicalize(root).ok()?;
            let canon_file = std::fs::canonicalize(file_path).ok()?;
            canon_file.strip_prefix(&canon_root).ok()?.to_path_buf()
        }
    } else {
        file_path.to_path_buf()
    };
    let s = rel.to_string_lossy().replace('\\', "/");
    let trimmed = s.trim_start_matches("./");
    if trimmed.is_empty() || trimmed.starts_with("../") || trimmed == ".." {
        return None;
    }
    Some(trimmed.to_string())
}

fn is_test_or_ignored(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    SKIP_DIRS.iter().any(|dir| lower.contains(dir))
        || lower.contains("/test")
        || lower.starts_with("test/")
        || lower.starts_with("tests/")
        || lower.starts_with("test_")
        || lower.contains("_test.")
        || lower.contains(".test.")
        || lower.contains(".spec.")
        || lower.contains("fixtures/")
}

fn language_family(path: &str) -> Option<&'static str> {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".py") {
        Some("python")
    } else if [".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"]
        .iter()
        .any(|ext| lower.ends_with(ext))
    {
        Some("js")
    } else if lower.ends_with(".rs") {
        Some("rust")
    } else if lower.ends_with(".go") {
        Some("go")
    } else if lower.ends_with(".ex") || lower.ends_with(".exs") {
        Some("elixir")
    } else {
        None
    }
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let keep = max_chars.saturating_sub(3);
    let prefix: String = text.chars().take(keep).collect();
    format!("{prefix}...")
}

fn seen_cache_path(root: &Path) -> std::path::PathBuf {
    root.join(".loki").join("read-context-seen.json")
}

fn persist_seen_cache(path: &Path, sessions: &Map<String, Value>) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let serialized = serde_json::to_string_pretty(&Value::Object(sessions.clone()))
        .map_err(std::io::Error::other)?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serialized.as_bytes())?;
    std::fs::rename(&tmp, path)
}

fn check_and_mark_seen(root: &Path, session_id: &str, relative: &str) -> bool {
    let path = seen_cache_path(root);
    let now = now_unix_secs();
    let mut sessions: Map<String, Value> = std::fs::read_to_string(&path)
        .ok()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();

    sessions.retain(|_, entry| {
        let updated = entry.get("updated_at").and_then(Value::as_u64).unwrap_or(0);
        now.saturating_sub(updated) <= SEEN_TTL_SECS
    });

    let mut files: BTreeSet<String> = sessions
        .get(session_id)
        .and_then(|entry| entry.get("files"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();

    if files.contains(relative) {
        return true;
    }

    files.insert(relative.to_string());
    let file_values: Vec<Value> = files.into_iter().map(Value::String).collect();
    sessions.insert(
        session_id.to_string(),
        json!({
            "updated_at": now,
            "files": file_values,
        }),
    );

    if persist_seen_cache(&path, &sessions).is_err() {
        return false;
    }
    false
}

fn deserialize_symbol_index(raw: &str) -> Option<BTreeMap<String, Vec<SymbolEntry>>> {
    let map = serde_json::from_str::<Value>(raw)
        .ok()?
        .as_object()?
        .clone();
    let mut out = BTreeMap::new();
    for (name, val) in map {
        let Some(items) = val.as_array() else {
            continue;
        };
        let entries: Vec<SymbolEntry> = items
            .iter()
            .filter_map(|item| {
                Some(SymbolEntry {
                    file: item.get("file")?.as_str()?.to_string(),
                    line: item.get("line")?.as_u64()? as usize,
                    lang: item.get("lang")?.as_str()?.to_string(),
                })
            })
            .collect();
        if !entries.is_empty() {
            out.insert(name, entries);
        }
    }
    Some(out)
}

fn load_symbol_index(root: &Path) -> BTreeMap<String, Vec<SymbolEntry>> {
    let cache = root.join(".loki").join("symbols.json");
    if let Ok(meta) = std::fs::metadata(&cache)
        && let Ok(modified) = meta.modified()
        && modified
            .elapsed()
            .is_ok_and(|age| age.as_secs() < SYMBOL_CACHE_TTL_SECS)
        && let Ok(raw) = std::fs::read_to_string(&cache)
        && let Some(parsed) = deserialize_symbol_index(&raw)
    {
        return parsed;
    }
    symbols::build_symbol_index(root)
}

fn cc_summary(text: &str) -> Option<String> {
    let mut hotspots: Vec<_> = shape::extract_shapes(text)
        .into_iter()
        .filter(|s| s.cc >= CC_NEAR_CAP_MIN)
        .collect();
    if hotspots.is_empty() {
        return None;
    }
    hotspots.sort_by(|a, b| b.cc.cmp(&a.cc).then_with(|| a.line.cmp(&b.line)));
    hotspots.truncate(4);
    let items: Vec<String> = hotspots
        .iter()
        .map(|s| format!("{}:{} ({})", s.name, s.line, s.cc))
        .collect();
    Some(format!("CC near cap(10): {}", items.join(", ")))
}

fn arch_summary(root: &Path, relative: &str) -> Option<String> {
    let cfg = config::load_config(root).ok()?;
    let mut parts = Vec::new();

    let mut forbidden: Vec<String> = Vec::new();
    for rule in arch::forbid_import_rules(&cfg) {
        if crate::path_matches(relative, &rule.from) && !forbidden.contains(&rule.to) {
            forbidden.push(rule.to);
            if forbidden.len() >= 4 {
                break;
            }
        }
    }
    if !forbidden.is_empty() {
        parts.push(format!("arch: forbid {}", forbidden.join(", ")));
    }

    let mut banned: Vec<String> = Vec::new();
    for rule in arch::banned_package_rules(&cfg) {
        if !banned.contains(&rule.package) {
            banned.push(rule.package);
            if banned.len() >= 4 {
                break;
            }
        }
    }
    if !banned.is_empty() {
        parts.push(format!("banned: {}", banned.join(", ")));
    }

    (!parts.is_empty()).then(|| parts.join(" | "))
}

fn parent_dir(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(dir, _)| dir)
}

fn is_helper_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.contains("util")
        || lower.contains("helper")
        || lower.contains("common")
        || lower.contains("shared")
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn read_small_text(path: &Path) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    (meta.is_file() && meta.len() <= MAX_FILE_BYTES)
        .then(|| std::fs::read_to_string(path).ok())
        .flatten()
}

fn walk_lang_dir(root: &Path, dir: &Path, lang: &str, files: &mut Vec<String>) {
    if files.len() >= MAX_CALL_SITE_SCAN_FILES {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(rel) = path.strip_prefix(root) else {
            continue;
        };
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        if path.is_dir() {
            let dir_prefix = format!("{rel_str}/");
            if !SKIP_DIRS.iter().any(|skip| dir_prefix.contains(skip)) {
                walk_lang_dir(root, &path, lang, files);
            }
            continue;
        }
        if !is_test_or_ignored(&rel_str) && language_family(&rel_str) == Some(lang) {
            files.push(rel_str);
            if files.len() >= MAX_CALL_SITE_SCAN_FILES {
                return;
            }
        }
    }
}

fn list_lang_prod_files(root: &Path, lang: &str) -> Vec<String> {
    let mut files: Vec<String> = std::process::Command::new("git")
        .args(["ls-files"])
        .current_dir(root)
        .output()
        .ok()
        .filter(|out| out.status.success())
        .map(|out| {
            String::from_utf8_lossy(&out.stdout)
                .lines()
                .filter(|path| !is_test_or_ignored(path) && language_family(path) == Some(lang))
                .take(MAX_CALL_SITE_SCAN_FILES)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();

    if files.is_empty() {
        walk_lang_dir(root, root, lang, &mut files);
    }
    files.sort();
    files.dedup();
    files
}

fn code_positions(bytes: &[u8]) -> Vec<usize> {
    let mut positions = Vec::with_capacity(bytes.len());
    let mut quote: Option<u8> = None;
    let mut idx = 0;
    while idx < bytes.len() {
        let b = bytes[idx];
        idx += 1;
        if let Some(q) = quote {
            if b == b'\\' {
                idx += 1;
            } else if b == q {
                quote = None;
            }
            continue;
        }
        if matches!(b, b'"' | b'\'' | b'`') {
            quote = Some(b);
            continue;
        }
        positions.push(idx - 1);
    }
    positions
}

fn strip_line_comment<'a>(line: &'a str, lang: &str) -> &'a str {
    let bytes = line.as_bytes();
    let hash_comments = matches!(lang, "python" | "elixir");
    for pos in code_positions(bytes) {
        if hash_comments && bytes[pos] == b'#' {
            return &line[..pos];
        }
        if !hash_comments && bytes[pos] == b'/' && bytes.get(pos + 1) == Some(&b'/') {
            return &line[..pos];
        }
    }
    line
}

fn is_skippable_call_line(code: &str) -> bool {
    const PREFIXES: [&str; 14] = [
        "/*",
        "*",
        "\"\"\"",
        "'''",
        "import ",
        "from ",
        "use ",
        "pub use ",
        "pub(crate) use ",
        "pub(super) use ",
        "export {",
        "export *",
        "export type ",
        "type ",
    ];
    code.is_empty() || PREFIXES.iter().any(|p| code.starts_with(p))
}

fn preceding_word(code: &str, pos: usize) -> Option<&str> {
    let bytes = code.as_bytes();
    let mut end = pos;
    while end > 0 && bytes[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    let mut start = end;
    while start > 0 && is_ident_byte(bytes[start - 1]) {
        start -= 1;
    }
    (start < end).then_some(&code[start..end])
}

fn is_def_keyword(word: &str) -> bool {
    matches!(
        word,
        "def"
            | "defp"
            | "fn"
            | "func"
            | "function"
            | "class"
            | "struct"
            | "enum"
            | "trait"
            | "interface"
    )
}

#[derive(Debug, Clone)]
struct ModuleIdentity {
    segments: Vec<String>,
    stem: String,
    def_dir: String,
    is_package_index: bool,
}

impl ModuleIdentity {
    fn from_path(def_file: &str) -> Self {
        let norm = def_file.replace('\\', "/");
        let norm = norm.trim_start_matches("./");
        let def_dir = parent_dir(norm).to_string();
        let file_name = norm.rsplit('/').next().unwrap_or(norm);
        let file_stem = file_name
            .rsplit_once('.')
            .map_or(file_name, |(stem, _)| stem);
        let is_package_index = matches!(file_stem, "__init__" | "mod" | "lib" | "index");
        let mut segments: Vec<String> = def_dir
            .split('/')
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        if (!is_package_index || segments.is_empty()) && !file_stem.is_empty() {
            segments.push(file_stem.to_string());
        }
        let stem = segments.last().cloned().unwrap_or_default();
        Self {
            segments,
            stem,
            def_dir,
            is_package_index,
        }
    }

    fn rust_module_segments(&self) -> &[String] {
        let start = self
            .segments
            .iter()
            .rposition(|s| s == "src")
            .map_or(0, |idx| idx + 1);
        &self.segments[start..]
    }

    fn matches_segments(&self, imp: &[String], lang: &str) -> bool {
        if lang == "rust" {
            let rs = self.rust_module_segments();
            if rs.is_empty() {
                return self.is_package_index && imp.is_empty();
            }
            return !imp.is_empty() && (imp == rs || (imp.len() >= 2 && rs.ends_with(imp)));
        }
        if imp.is_empty() {
            return false;
        }
        if imp == self.segments.as_slice() {
            return true;
        }
        let stripped = self
            .segments
            .first()
            .is_some_and(|s| matches!(s.as_str(), "src" | "lib" | "app" | "python"))
            .then(|| &self.segments[1..]);
        stripped == Some(imp) || (imp.len() >= 2 && self.segments.ends_with(imp))
    }
}

#[derive(Debug, Default)]
struct ImportInfo {
    directly_imports_symbol: bool,
    imports_symbol_from_foreign: bool,
    module_aliases: BTreeSet<String>,
    defines_symbol_locally: bool,
}

impl ImportInfo {
    fn tier(&self) -> u8 {
        if self.directly_imports_symbol {
            0
        } else if !self.module_aliases.is_empty() {
            1
        } else {
            2
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CallQualifier<'a> {
    Bare,
    Qualified(&'a str),
    UnknownQualified,
}

fn split_alias(item: &str) -> (&str, &str) {
    if let Some((orig, alias)) = item.split_once(" as ") {
        (orig.trim(), alias.trim())
    } else {
        let trimmed = item.trim();
        (trimmed, trimmed)
    }
}

fn split_nonempty_segments(path: &str, sep: char) -> Vec<String> {
    path.split(sep)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

fn resolve_py_spec(spec: &str, call_dir: &str) -> Option<Vec<String>> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return None;
    }
    let dots = trimmed.bytes().take_while(|&b| b == b'.').count();
    let tail = split_nonempty_segments(&trimmed[dots..], '.');
    if dots == 0 {
        return Some(tail);
    }
    let mut segs = split_nonempty_segments(call_dir, '/');
    let up = dots - 1;
    if up > segs.len() {
        return None;
    }
    segs.truncate(segs.len() - up);
    segs.extend(tail);
    Some(segs)
}

fn record_py_from_entry(
    entry: &str,
    symbol: &str,
    matches_def: bool,
    resolved: Option<&[String]>,
    def_mod: &ModuleIdentity,
    info: &mut ImportInfo,
) {
    if entry == "*" {
        info.directly_imports_symbol |= matches_def;
        return;
    }
    let (orig, local) = split_alias(entry);
    if matches_def {
        info.directly_imports_symbol |= orig == symbol && local == symbol;
        return;
    }
    let imports_module = resolved.is_some_and(|base| {
        let mut full = base.to_vec();
        full.push(orig.to_string());
        def_mod.matches_segments(&full, "python")
    });
    if imports_module {
        info.module_aliases.insert(local.to_string());
    } else if local == symbol {
        info.imports_symbol_from_foreign = true;
    }
}

fn parse_py_from_import(
    stmt: &str,
    symbol: &str,
    def_mod: &ModuleIdentity,
    call_dir: &str,
    info: &mut ImportInfo,
) {
    let Some((spec, items_raw)) = stmt
        .strip_prefix("from ")
        .and_then(|r| r.split_once(" import "))
    else {
        return;
    };
    let resolved = resolve_py_spec(spec, call_dir);
    let matches_def = resolved
        .as_deref()
        .is_some_and(|segs| def_mod.matches_segments(segs, "python"));
    let items = items_raw
        .trim()
        .trim_start_matches('(')
        .trim_end_matches(')');
    for entry in items.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        record_py_from_entry(
            entry,
            symbol,
            matches_def,
            resolved.as_deref(),
            def_mod,
            info,
        );
    }
}

fn parse_py_plain_import(
    stmt: &str,
    symbol: &str,
    def_mod: &ModuleIdentity,
    info: &mut ImportInfo,
) {
    let Some(rest) = stmt.strip_prefix("import ") else {
        return;
    };
    for entry in rest.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let (mod_path, alias) = split_alias(entry);
        let segs = split_nonempty_segments(mod_path, '.');
        if def_mod.matches_segments(&segs, "python") {
            let qual = if entry.contains(" as ") {
                alias
            } else {
                segs.last().map_or(alias, String::as_str)
            };
            info.module_aliases.insert(qual.to_string());
        } else if alias == symbol {
            info.imports_symbol_from_foreign = true;
        }
    }
}

fn resolve_js_relative_parts(spec: &str, call_dir: &str) -> Option<Vec<String>> {
    let mut acc = split_nonempty_segments(call_dir, '/');
    for seg in spec.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                acc.pop()?;
            }
            other => acc.push(other.to_string()),
        }
    }
    Some(acc)
}

fn resolve_js_spec(spec: &str, call_dir: &str) -> Option<Vec<String>> {
    const EXTS: [&str; 6] = [".tsx", ".jsx", ".ts", ".js", ".mjs", ".cjs"];
    let mut parts = if spec.starts_with("./") || spec.starts_with("../") {
        resolve_js_relative_parts(spec, call_dir)?
    } else {
        let cleaned = spec
            .trim()
            .trim_start_matches("@/")
            .trim_start_matches("~/");
        split_nonempty_segments(cleaned, '/')
    };
    if let Some(last) = parts.last_mut()
        && let Some(stem) = EXTS.iter().find_map(|ext| last.strip_suffix(ext))
    {
        *last = stem.to_string();
    }
    if parts.len() > 1 && parts.last().is_some_and(|s| s == "index") {
        parts.pop();
    }
    (!parts.is_empty()).then_some(parts)
}

fn parse_js_named_clause(clause: &str, symbol: &str, matches_def: bool, info: &mut ImportInfo) {
    let Some(body) = clause
        .split_once('{')
        .and_then(|(_, rest)| rest.split_once('}'))
        .map(|(inner, _)| inner)
    else {
        return;
    };
    for entry in body.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let (orig, local) = split_alias(entry);
        if matches_def && orig == symbol && local == symbol {
            info.directly_imports_symbol = true;
        } else if !matches_def && local == symbol {
            info.imports_symbol_from_foreign = true;
        }
    }
}

fn parse_js_import(
    stmt: &str,
    symbol: &str,
    def_mod: &ModuleIdentity,
    call_dir: &str,
    info: &mut ImportInfo,
) {
    let Some((clause, after_from)) = stmt
        .strip_prefix("import ")
        .and_then(|r| r.split_once(" from "))
    else {
        return;
    };
    let spec = after_from
        .trim()
        .trim_end_matches(';')
        .trim()
        .trim_matches(|c| c == '\'' || c == '"');
    let matches_def =
        resolve_js_spec(spec, call_dir).is_some_and(|segs| def_mod.matches_segments(&segs, "js"));
    parse_js_named_clause(clause, symbol, matches_def, info);
    if let Some((_, ns)) = clause.split_once("* as ") {
        let alias = ns.split([',', ' ']).next().unwrap_or("").trim();
        if matches_def && !alias.is_empty() {
            info.module_aliases.insert(alias.to_string());
        }
        return;
    }
    let default_part = clause.split(['{', ',']).next().unwrap_or("").trim();
    if default_part.is_empty() || default_part == "type" {
        return;
    }
    if matches_def {
        if default_part == symbol {
            info.directly_imports_symbol = true;
        } else {
            info.module_aliases.insert(default_part.to_string());
        }
    } else if default_part == symbol {
        info.imports_symbol_from_foreign = true;
    }
}

fn resolve_rust_use_prefix(raw_prefix: &str, call_mod: &[String]) -> Option<Vec<String>> {
    let parts: Vec<&str> = raw_prefix
        .split("::")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if parts.is_empty() {
        return None;
    }
    if parts[0] == "crate" {
        return Some(parts[1..].iter().map(|s| (*s).to_string()).collect());
    }
    if parts[0] == "self" {
        let mut out = call_mod.to_vec();
        out.extend(parts[1..].iter().map(|s| (*s).to_string()));
        return Some(out);
    }
    let supers = parts.iter().take_while(|&&p| p == "super").count();
    if supers > 0 {
        if supers > call_mod.len() {
            return None;
        }
        let mut out = call_mod[..call_mod.len() - supers].to_vec();
        out.extend(parts[supers..].iter().map(|s| (*s).to_string()));
        return Some(out);
    }
    Some(parts.into_iter().map(String::from).collect())
}

fn record_rust_use_leaf(
    prefix_segs: &[String],
    leaf: &str,
    symbol: &str,
    def_mod: &ModuleIdentity,
    info: &mut ImportInfo,
) {
    let (orig, local) = split_alias(leaf);
    if orig == "self" {
        if def_mod.matches_segments(prefix_segs, "rust")
            && let Some(alias) = (local != "self")
                .then_some(local)
                .or_else(|| prefix_segs.last().map(String::as_str))
        {
            info.module_aliases.insert(alias.to_string());
        }
        return;
    }
    if def_mod.matches_segments(prefix_segs, "rust")
        && (orig == "*" || (orig == symbol && local == symbol))
    {
        info.directly_imports_symbol = true;
        return;
    }
    let mut full = prefix_segs.to_vec();
    full.push(orig.to_string());
    if def_mod.matches_segments(&full, "rust") {
        info.module_aliases.insert(local.to_string());
    } else if local == symbol {
        info.imports_symbol_from_foreign = true;
    }
}

fn parse_rust_use(
    stmt: &str,
    symbol: &str,
    def_mod: &ModuleIdentity,
    call_mod: &[String],
    info: &mut ImportInfo,
) {
    let Some(body) = stmt
        .trim()
        .trim_start_matches("pub(crate) ")
        .trim_start_matches("pub(super) ")
        .trim_start_matches("pub ")
        .strip_prefix("use ")
        .map(|s| s.trim().trim_end_matches(';').trim())
    else {
        return;
    };
    let Some((before, items)) = body
        .split_once("::{")
        .and_then(|(b, r)| r.strip_suffix('}').map(|i| (b, i)))
        .or_else(|| body.rsplit_once("::"))
    else {
        return;
    };
    let Some(prefix_segs) = resolve_rust_use_prefix(before, call_mod) else {
        return;
    };
    for leaf in items.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        record_rust_use_leaf(&prefix_segs, leaf, symbol, def_mod, info);
    }
}

fn parse_go_import_line(line: &str, def_mod: &ModuleIdentity, info: &mut ImportInfo) {
    let trimmed = line.trim().trim_start_matches("import ").trim();
    let Some((alias_raw, after_q)) = trimmed.split_once('"') else {
        return;
    };
    let Some((path, _)) = after_q.split_once('"') else {
        return;
    };
    let segs = split_nonempty_segments(path, '/');
    let dir_segs = split_nonempty_segments(&def_mod.def_dir, '/');
    if dir_segs.is_empty() || !segs.ends_with(&dir_segs) {
        return;
    }
    let alias = alias_raw.trim();
    let qual = if !alias.is_empty() && alias != "." && alias != "_" {
        alias
    } else {
        dir_segs.last().map_or("", String::as_str)
    };
    if !qual.is_empty() {
        info.module_aliases.insert(qual.to_string());
    }
}

fn starts_import_stmt(code: &str, lang: &str) -> bool {
    match lang {
        "python" => code.starts_with("from ") || code.starts_with("import "),
        "js" | "go" => code.starts_with("import "),
        "rust" => {
            code.starts_with("use ")
                || code.starts_with("pub use ")
                || code.starts_with("pub(crate) use ")
                || code.starts_with("pub(super) use ")
        }
        _ => false,
    }
}

fn is_complete_import_stmt(stmt: &str, lang: &str) -> bool {
    match lang {
        "python" => stmt.matches('(').count() <= stmt.matches(')').count(),
        "js" => stmt.contains(" from ") && (stmt.contains('\'') || stmt.contains('"')),
        "rust" => stmt.ends_with(';'),
        _ => true,
    }
}

fn collapse_go_imports(source: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut in_block = false;
    for raw in source.lines() {
        let code = strip_line_comment(raw, "go").trim();
        if code.starts_with("import (") {
            in_block = true;
        } else if in_block && code == ")" {
            in_block = false;
        } else if (in_block && code.contains('"')) || code.starts_with("import ") {
            out.push(code.to_string());
        }
    }
    out
}

fn collapse_import_statements(source: &str, lang: &str) -> Vec<String> {
    if lang == "go" {
        return collapse_go_imports(source);
    }
    let mut out = Vec::new();
    let mut buf = String::new();
    for raw in source.lines() {
        let code = strip_line_comment(raw, lang).trim();
        if lang == "rust" && code == "#[cfg(test)]" {
            break;
        }
        if buf.is_empty() {
            if !starts_import_stmt(code, lang) {
                continue;
            }
            buf.push_str(code);
        } else {
            buf.push(' ');
            buf.push_str(code);
        }
        if is_complete_import_stmt(&buf, lang) {
            out.push(std::mem::take(&mut buf));
        }
    }
    if !buf.is_empty() {
        out.push(buf);
    }
    out
}

fn line_defines_symbol(code: &str, symbol: &str) -> bool {
    if symbol.is_empty() || code.len() <= symbol.len() {
        return false;
    }
    let bytes = code.as_bytes();
    code_positions(bytes).into_iter().any(|pos| {
        let Some(rest) = code.get(pos..).and_then(|s| s.strip_prefix(symbol)) else {
            return false;
        };
        let before_ok = pos == 0 || !is_ident_byte(bytes[pos - 1]);
        let after_ok = rest.as_bytes().first().is_none_or(|&b| !is_ident_byte(b));
        before_ok && after_ok && preceding_word(code, pos).is_some_and(is_def_keyword)
    })
}

fn parse_import_info(
    source: &str,
    symbol: &str,
    def_mod: &ModuleIdentity,
    call_file: &str,
    lang: &str,
) -> ImportInfo {
    let mut info = ImportInfo::default();
    let call_dir = parent_dir(call_file);
    let call_rust_mod = (lang == "rust")
        .then(|| ModuleIdentity::from_path(call_file))
        .map(|m| m.rust_module_segments().to_vec())
        .unwrap_or_default();
    for stmt in collapse_import_statements(source, lang) {
        match lang {
            "python" => {
                parse_py_from_import(&stmt, symbol, def_mod, call_dir, &mut info);
                parse_py_plain_import(&stmt, symbol, def_mod, &mut info);
            }
            "js" => parse_js_import(&stmt, symbol, def_mod, call_dir, &mut info),
            "rust" => parse_rust_use(&stmt, symbol, def_mod, &call_rust_mod, &mut info),
            "go" => parse_go_import_line(&stmt, def_mod, &mut info),
            _ => {}
        }
    }
    info.defines_symbol_locally = source
        .lines()
        .take_while(|raw| !(lang == "rust" && raw.trim() == "#[cfg(test)]"))
        .any(|raw| {
            let code = strip_line_comment(raw, lang).trim();
            !is_skippable_call_line(code) && line_defines_symbol(code, symbol)
        });
    info
}

fn call_qualifier(code: &str, idx: usize) -> CallQualifier<'_> {
    let bytes = code.as_bytes();
    let mut before = idx;
    while before > 0 && bytes[before - 1].is_ascii_whitespace() {
        before -= 1;
    }
    let op_start = if code[..before].ends_with("::") || code[..before].ends_with("->") {
        before - 2
    } else if code[..before].ends_with('.') {
        before - 1
    } else {
        return CallQualifier::Bare;
    };
    let mut q_end = op_start;
    while q_end > 0 && bytes[q_end - 1].is_ascii_whitespace() {
        q_end -= 1;
    }
    let mut q_start = q_end;
    while q_start > 0 && is_ident_byte(bytes[q_start - 1]) {
        q_start -= 1;
    }
    if q_start < q_end {
        CallQualifier::Qualified(&code[q_start..q_end])
    } else {
        CallQualifier::UnknownQualified
    }
}

fn is_call_at(code: &str, idx: usize, symbol: &str, lang: &str) -> bool {
    let Some(rest) = code.get(idx..).and_then(|s| s.strip_prefix(symbol)) else {
        return false;
    };
    if idx > 0 && is_ident_byte(code.as_bytes()[idx - 1]) {
        return false;
    }
    let has_paren =
        rest.starts_with('(') || (lang == "rust" && rest.starts_with("::<") && rest.contains('('));
    has_paren && !preceding_word(code, idx).is_some_and(is_def_keyword)
}

fn is_allowed_qualifier(
    qual: &str,
    lang: &str,
    def_mod: &ModuleIdentity,
    info: &ImportInfo,
) -> bool {
    if info.module_aliases.contains(qual) {
        return true;
    }
    if !matches!(lang, "rust" | "go") {
        return false;
    }
    qual == def_mod.stem
        || (lang == "rust" && qual == "crate" && def_mod.is_package_index && def_mod.stem == "lib")
}

fn is_valid_call_at(
    code: &str,
    idx: usize,
    symbol: &str,
    lang: &str,
    def_mod: &ModuleIdentity,
    info: &ImportInfo,
    same_dir: bool,
) -> bool {
    if !is_call_at(code, idx, symbol, lang) {
        return false;
    }
    match call_qualifier(code, idx) {
        CallQualifier::Qualified(qual) => is_allowed_qualifier(qual, lang, def_mod, info),
        CallQualifier::UnknownQualified => false,
        CallQualifier::Bare => {
            !info.imports_symbol_from_foreign
                && !info.defines_symbol_locally
                && (info.directly_imports_symbol || (!matches!(lang, "python" | "js") && same_dir))
        }
    }
}

fn find_call_in_source(
    source: &str,
    symbol: &str,
    lang: &str,
    def_mod: &ModuleIdentity,
    info: &ImportInfo,
    call_file: &str,
) -> Option<(usize, String)> {
    let same_dir = parent_dir(call_file) == def_mod.def_dir;
    source
        .lines()
        .enumerate()
        .take_while(|(_, raw)| !(lang == "rust" && raw.trim() == "#[cfg(test)]"))
        .find_map(|(idx, raw)| {
            let code = strip_line_comment(raw, lang).trim();
            if is_skippable_call_line(code) || code.len() <= symbol.len() {
                return None;
            }
            let matched = code_positions(code.as_bytes())
                .into_iter()
                .any(|pos| is_valid_call_at(code, pos, symbol, lang, def_mod, info, same_dir));
            matched.then(|| (idx + 1, truncate_chars(code, MAX_CALL_SITE_SNIPPET_CHARS)))
        })
}

fn ranked_call_site_files(
    root: &Path,
    def_file: &str,
    def_dir: &str,
    lang: &str,
    exclude_file: Option<&str>,
) -> Vec<(u8, String)> {
    let anchor_dir = parent_dir(exclude_file.unwrap_or(def_file));
    let mut files: Vec<(u8, String)> = list_lang_prod_files(root, lang)
        .into_iter()
        .filter(|path| path != def_file && exclude_file != Some(path.as_str()))
        .map(|path| {
            let dir_rank = if parent_dir(&path) == anchor_dir {
                0u8
            } else if parent_dir(&path) == def_dir {
                1u8
            } else {
                2u8
            };
            (dir_rank, path)
        })
        .collect();
    files.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    files
}

fn candidate_call_site(
    root: &Path,
    symbol: &str,
    def_file: &str,
    def_mod: &ModuleIdentity,
    call_file: &str,
    lang: &str,
) -> Option<(u8, CallSiteHint)> {
    let text = read_small_text(&root.join(call_file)).filter(|t| t.contains(symbol))?;
    let info = parse_import_info(&text, symbol, def_mod, call_file, lang);
    let (call_line, snippet) = find_call_in_source(&text, symbol, lang, def_mod, &info, call_file)?;
    Some((
        info.tier(),
        CallSiteHint {
            symbol: symbol.to_string(),
            def_file: def_file.to_string(),
            call_file: call_file.to_string(),
            call_line,
            snippet,
        },
    ))
}

fn find_real_call_site_excluding(
    root: &Path,
    symbol: &str,
    def_file: &str,
    lang: &str,
    exclude_file: Option<&str>,
) -> Option<CallSiteHint> {
    if symbol.is_empty() {
        return None;
    }
    let def_mod = ModuleIdentity::from_path(def_file);
    let mut best: Option<(u8, u8, CallSiteHint)> = None;
    for (dir_rank, call_file) in
        ranked_call_site_files(root, def_file, &def_mod.def_dir, lang, exclude_file)
    {
        let Some((tier, hint)) =
            candidate_call_site(root, symbol, def_file, &def_mod, &call_file, lang)
        else {
            continue;
        };
        if tier == 0 {
            return Some(hint);
        }
        let beats_best = best.as_ref().is_none_or(|(b_tier, b_dir, b_hint)| {
            (tier, dir_rank, &hint.call_file) < (*b_tier, *b_dir, &b_hint.call_file)
        });
        if beats_best {
            best = Some((tier, dir_rank, hint));
        }
    }
    best.map(|(_, _, hint)| hint)
}

/// Locates one real production call site for `symbol` outside `def_file` in the same language.
pub fn find_real_call_site(
    root: &Path,
    symbol: &str,
    def_file: &str,
    lang: &str,
) -> Option<CallSiteHint> {
    find_real_call_site_excluding(root, symbol, def_file, lang, None)
}

fn helper_candidate_rank(file: &str, target_dir: &str) -> u8 {
    if parent_dir(file) == target_dir {
        0
    } else if is_helper_path(file) {
        1
    } else {
        2
    }
}

fn format_reuse_summary(items: Vec<String>, hint: Option<(usize, CallSiteHint)>) -> String {
    const PREFIX: &str = "loki[read] reuse: ";
    const EX_SEP: &str = " | ex: ";
    let clean = || truncate_chars(&format!("{PREFIX}{}", items.join(", ")), MAX_LINE_CHARS);
    let Some((owner_idx, hint)) = hint else {
        return clean();
    };
    let suffix = format!(
        "{EX_SEP}{}:{}: {}",
        hint.call_file, hint.call_line, hint.snippet
    );
    let prefix_len = PREFIX.chars().count();
    let fixed_len = prefix_len + suffix.chars().count();
    let mut kept_len = items.len();
    while kept_len > 1 && fixed_len + items[..kept_len].join(", ").chars().count() > MAX_LINE_CHARS
    {
        kept_len -= 1;
    }
    if owner_idx >= kept_len {
        return clean();
    }
    let kept_joined = items[..kept_len].join(", ");
    if prefix_len + kept_joined.chars().count() + EX_SEP.chars().count() >= MAX_LINE_CHARS {
        return clean();
    }
    truncate_chars(&format!("{PREFIX}{kept_joined}{suffix}"), MAX_LINE_CHARS)
}

/// Structured reusable-helper recommendation returned to `loki mcp-serve` and `read-context`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReusableHelper {
    pub name: String,
    pub file: String,
    pub line: usize,
    pub lang: String,
    pub example: Option<CallSiteHint>,
}

/// Lists nearby reusable helpers in `root` for `relative`, optionally filtered by `query`.
pub fn list_reusable_helpers(
    root: &Path,
    relative: &str,
    query: Option<&str>,
    limit: usize,
) -> Vec<ReusableHelper> {
    let lang = language_family(relative);
    let index = load_symbol_index(root);
    let target_dir = parent_dir(relative);
    let query_lower = query
        .map(|q| q.trim().to_ascii_lowercase())
        .filter(|q| !q.is_empty());

    let mut ranked: Vec<(u8, String, String, usize, String)> = index
        .into_iter()
        .flat_map(|(name, entries)| {
            let q = query_lower.as_deref();
            entries.into_iter().filter_map(move |entry| {
                if entry.file == relative {
                    return None;
                }
                if let Some(expected_lang) = lang
                    && entry.lang != expected_lang
                {
                    return None;
                }
                if let Some(needle) = q {
                    let in_name = name.to_ascii_lowercase().contains(needle);
                    let in_file = entry.file.to_ascii_lowercase().contains(needle);
                    if !in_name && !in_file {
                        return None;
                    }
                }
                let rank = helper_candidate_rank(&entry.file, target_dir);
                Some((rank, entry.file, name.clone(), entry.line, entry.lang))
            })
        })
        .collect();

    ranked.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
    });
    ranked.dedup_by(|a, b| a.1 == b.1 && a.2 == b.2);
    ranked.truncate(limit.clamp(1, 20));

    ranked
        .into_iter()
        .map(|(_, file, name, line, entry_lang)| {
            let example =
                find_real_call_site_excluding(root, &name, &file, &entry_lang, Some(relative));
            ReusableHelper {
                name,
                file,
                line,
                lang: entry_lang,
                example,
            }
        })
        .collect()
}

fn reuse_summary(root: &Path, relative: &str, lang: &str) -> Option<String> {
    let index = load_symbol_index(root);
    let target_dir = parent_dir(relative);
    let mut candidates: Vec<(u8, String, String)> = index
        .into_iter()
        .flat_map(|(name, entries)| {
            entries.into_iter().filter_map(move |entry| {
                (entry.lang == lang && entry.file != relative).then(|| {
                    let rank = helper_candidate_rank(&entry.file, target_dir);
                    (rank, entry.file, name.clone())
                })
            })
        })
        .collect();

    if candidates.is_empty() {
        return None;
    }
    candidates.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
    });
    candidates.dedup_by(|a, b| a.1 == b.1 && a.2 == b.2);
    candidates.truncate(4);

    let hint = candidates
        .iter()
        .enumerate()
        .find_map(|(idx, (_, file, name))| {
            find_real_call_site_excluding(root, name, file, lang, Some(relative))
                .map(|found| (idx, found))
        });
    let items: Vec<String> = candidates
        .into_iter()
        .map(|(_, file, name)| format!("{name} ({file})"))
        .collect();
    Some(format_reuse_summary(items, hint))
}

fn impact_summary(root: &Path, relative: &str) -> Option<String> {
    let graph = crate::graph_jepa::RepoGraph::load_or_build(root);
    let commits = crate::impact::load_recent_commits(root, 120);
    let cochange = crate::impact::CochangeIndex::from_commits(&commits);
    let mut files: Vec<String> = graph.nodes.keys().cloned().collect();
    for commit in &commits {
        for path in commit {
            if !files.contains(path) {
                files.push(path.clone());
            }
        }
    }
    let ranked = crate::impact::rank_impact(
        &graph,
        &cochange,
        &files,
        relative,
        3,
        crate::impact::ImpactMode::Combined,
    );
    crate::impact::format_impact_hint(relative, &ranked)
}

/// Builds a concise `<= 2`-line structural context brief for `file_path`, deduplicated per
/// `(session_id, file_path)` via `.loki/read-context-seen.json`.
/// Always emits an untrusted-data warning when a read file contains hidden/bidi Unicode.
pub fn read_context(root: &Path, file_path: &Path, session_id: Option<&str>) -> Option<String> {
    let relative = normalize_relative(root, file_path)?;
    if relative.starts_with(".git/") || relative.contains("/.git/") {
        return None;
    }

    let text = read_small_text(&root.join(&relative))?;
    let trojan_warn = crate::trojan::read_trojan_warning(&relative, &text);

    if is_test_or_ignored(&relative) {
        return trojan_warn.map(|w| truncate_chars(&w, MAX_LINE_CHARS));
    }
    let Some(lang) = language_family(&relative) else {
        return trojan_warn.map(|w| truncate_chars(&w, MAX_LINE_CHARS));
    };
    let sid = session_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("default");

    if check_and_mark_seen(root, sid, &relative) {
        return trojan_warn.map(|w| truncate_chars(&w, MAX_LINE_CHARS));
    }

    let mut lines = Vec::new();
    if let Some(warn) = trojan_warn {
        lines.push(truncate_chars(&warn, MAX_LINE_CHARS));
    }
    let mut line1_parts = Vec::new();
    if let Some(cc) = cc_summary(&text) {
        line1_parts.push(cc);
    }
    if let Some(arch) = arch_summary(root, &relative) {
        line1_parts.push(arch);
    }
    if !line1_parts.is_empty() {
        let line1 = format!("loki[read] {relative}: {}", line1_parts.join(" | "));
        lines.push(truncate_chars(&line1, MAX_LINE_CHARS));
    }

    let reuse = reuse_summary(root, &relative, lang);
    let impact = impact_summary(root, &relative);
    match (reuse, impact) {
        (Some(r), Some(imp)) => {
            let combined = format!("{r} | {imp}");
            lines.push(truncate_chars(&combined, MAX_LINE_CHARS));
        }
        (Some(r), None) => lines.push(truncate_chars(&r, MAX_LINE_CHARS)),
        (None, Some(imp)) => lines.push(truncate_chars(&imp, MAX_LINE_CHARS)),
        (None, None) => {}
    }

    if lines.is_empty() {
        return None;
    }
    lines.truncate(2);
    Some(lines.join("\n"))
}

fn extract_read_path(harness: &str, payload: &Value) -> Option<String> {
    let input = payload.get("tool_input")?.as_object()?;
    let keys: &[&str] = match harness {
        "agy" => &["Path", "path", "file_path"],
        _ => &["file_path", "Path", "path", "target_file", "filePath"],
    };
    for key in keys {
        if let Some(val) = input.get(*key).and_then(Value::as_str) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn extract_session_id(payload: &Value) -> Option<String> {
    payload
        .get("session_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .or_else(|| crate::agy::conversation_id(Some(payload)))
}

/// CLI helper for `loki read-context --harness <claude|codex|agy>`: parses a `PostToolUse` JSON
/// payload from stdin and returns the JSON stdout response (spooling into AGY pre-invocation
/// when `harness == "agy"`).
pub fn run_read_context(root: &Path, harness: &str, stdin_json: &str) -> String {
    let Ok(payload) = serde_json::from_str::<Value>(stdin_json) else {
        return "{}".to_string();
    };
    let Some(raw_path) = extract_read_path(harness, &payload) else {
        return "{}".to_string();
    };
    let session_id = extract_session_id(&payload);
    if let Some(gd) = crate::run::git_dir_for(root) {
        crate::taint::record_read(&gd, session_id.as_deref().unwrap_or("default"), &raw_path);
    }
    let Some(context) = read_context(root, Path::new(&raw_path), session_id.as_deref()) else {
        return "{}".to_string();
    };

    if harness == "agy" {
        let lines: Vec<String> = context.lines().map(String::from).collect();
        crate::agy::record_post_tool(root, session_id.as_deref(), &[], &lines);
        return "{}".to_string();
    }

    json!({
        "hookSpecificOutput": {
            "hookEventName": "PostToolUse",
            "additionalContext": context,
        }
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::process::Command;

    fn git(dir: &Path, args: &[&str]) {
        let status = Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .status()
            .expect("git command should run");
        assert!(status.success(), "git {args:?} failed");
    }

    fn init_repo(dir: &Path) {
        git(dir, &["init", "-q"]);
        git(dir, &["config", "user.name", "Test"]);
        git(dir, &["config", "user.email", "test@example.com"]);
    }

    #[test]
    fn find_real_call_site_ignores_defs_imports_comments_and_tests() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        init_repo(root);

        fs::create_dir_all(root.join("src/domain")).unwrap();
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::write(
            root.join("src/domain/helpers.py"),
            "def normalize_order_id(raw):
    # normalize_order_id(raw)
    return raw.strip().lower()
",
        )
        .unwrap();
        fs::write(
            root.join("src/domain/consumer.py"),
            concat!(
                "from src.domain.helpers import normalize_order_id
",
                "# normalize_order_id('ignored')
",
                "def fake_normalize_order_id(raw):
",
                "    return raw
",
                "def handle(order):
",
                "    label = 'normalize_order_id(in_string)'
",
                "    clean = normalize_order_id(order.raw_id)
",
                "    return label, clean
",
            ),
        )
        .unwrap();
        fs::write(
            root.join("tests/test_helpers.py"),
            "def test_norm():
    assert normalize_order_id(' A ') == 'a'
",
        )
        .unwrap();
        git(root, &["add", "."]);
        git(root, &["commit", "-q", "-m", "init"]);

        let hint = find_real_call_site(
            root,
            "normalize_order_id",
            "src/domain/helpers.py",
            "python",
        )
        .expect("should locate real prod call site");
        assert_eq!(hint.symbol, "normalize_order_id");
        assert_eq!(hint.def_file, "src/domain/helpers.py");
        assert_eq!(hint.call_file, "src/domain/consumer.py");
        assert_eq!(hint.call_line, 7);
        assert_eq!(hint.snippet, "clean = normalize_order_id(order.raw_id)");
    }

    #[test]
    fn read_context_surfaces_single_call_site_hint_within_budget() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        init_repo(root);

        fs::create_dir_all(root.join("src/domain")).unwrap();
        fs::write(
            root.join("src/domain/helpers.py"),
            "def normalize_order_id(raw):
    return raw.strip().lower()
",
        )
        .unwrap();
        fs::write(
            root.join("src/domain/billing.py"),
            concat!(
                "from src.domain.helpers import normalize_order_id
",
                "def charge(raw_id):
",
                "    order_id = normalize_order_id(raw_id)
",
                "    return order_id
",
            ),
        )
        .unwrap();
        fs::write(
            root.join("src/domain/orders.py"),
            "def load_order(raw):
    return raw
",
        )
        .unwrap();
        git(root, &["add", "."]);
        git(root, &["commit", "-q", "-m", "init"]);

        let ctx = read_context(root, Path::new("src/domain/orders.py"), Some("sess-call"))
            .expect("read_context should emit reuse hint");
        let lines: Vec<&str> = ctx.lines().collect();
        assert!(lines.len() <= 2, "must be <= 2 lines, got: {ctx}");
        for line in &lines {
            assert!(
                line.chars().count() <= MAX_LINE_CHARS,
                "line exceeded MAX_LINE_CHARS: {line}"
            );
        }
        assert!(
            ctx.contains("normalize_order_id (src/domain/helpers.py)"),
            "must keep helper entry format: {ctx}"
        );
        assert!(
            ctx.contains("ex: src/domain/billing.py:3: order_id = normalize_order_id(raw_id)"),
            "expected real call-site hint: {ctx}"
        );
    }

    #[test]
    fn read_context_without_call_site_emits_clean_reuse_list() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        init_repo(root);

        fs::create_dir_all(root.join("src/domain")).unwrap();
        fs::write(
            root.join("src/domain/helpers.py"),
            "def normalize_order_id(raw):
    return raw.strip().lower()
",
        )
        .unwrap();
        fs::write(
            root.join("src/domain/orders.py"),
            "def load_order(raw):
    return raw
",
        )
        .unwrap();
        git(root, &["add", "."]);
        git(root, &["commit", "-q", "-m", "init"]);

        let ctx = read_context(root, Path::new("src/domain/orders.py"), Some("sess-none"))
            .expect("read_context should emit reuse list");
        assert!(ctx.contains("loki[read] reuse:"));
        assert!(ctx.contains("normalize_order_id (src/domain/helpers.py)"));
        assert!(
            !ctx.contains("ex:"),
            "must not fabricate call-site snippet: {ctx}"
        );
    }

    #[test]
    fn find_real_call_site_rejects_foreign_qualified_context_and_prefers_imported_caller() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        init_repo(root);

        fs::create_dir_all(root.join("datasette/views")).unwrap();
        fs::write(
            root.join("datasette/views/__init__.py"),
            "class Context:\n    def __init__(self, name):\n        self.name = name\n",
        )
        .unwrap();
        fs::write(
            root.join("datasette/telemetry.py"),
            concat!(
                "from opentelemetry import context as otel_context_api\n",
                "def start_span():\n",
                "    return otel_context_api.Context()\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("datasette/foreign_bare.py"),
            concat!(
                "from opentelemetry.context import Context\n",
                "def start_foreign():\n",
                "    return Context()\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("datasette/local_shadow.py"),
            concat!(
                "class Context:\n",
                "    pass\n",
                "def make_local():\n",
                "    return Context()\n",
            ),
        )
        .unwrap();
        git(root, &["add", "."]);
        git(root, &["commit", "-q", "-m", "init"]);

        assert!(
            find_real_call_site(root, "Context", "datasette/views/__init__.py", "python").is_none(),
            "must reject foreign qualified, foreign imported, and locally shadowed Context()"
        );

        fs::write(
            root.join("datasette/views/table.py"),
            concat!(
                "from . import Context\n",
                "def render_table():\n",
                "    return Context('table')\n",
            ),
        )
        .unwrap();
        git(root, &["add", "."]);
        git(root, &["commit", "-q", "-m", "add real caller"]);

        let hint = find_real_call_site(root, "Context", "datasette/views/__init__.py", "python")
            .expect("should match real relative-imported caller");
        assert_eq!(hint.call_file, "datasette/views/table.py");
        assert_eq!(hint.call_line, 3);
        assert_eq!(hint.snippet, "return Context('table')");
    }

    #[test]
    fn find_real_call_site_ranks_direct_import_above_module_alias_and_handles_rust_and_js() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        init_repo(root);

        fs::create_dir_all(root.join("datasette/views")).unwrap();
        fs::write(
            root.join("datasette/views/__init__.py"),
            "class Context:\n    pass\n",
        )
        .unwrap();
        fs::write(
            root.join("datasette/a_alias.py"),
            concat!(
                "from datasette import views\n",
                "def build_alias():\n",
                "    return views.Context()\n",
            ),
        )
        .unwrap();
        fs::write(
            root.join("datasette/z_direct.py"),
            concat!(
                "from datasette.views import Context\n",
                "def build_direct():\n",
                "    return Context()\n",
            ),
        )
        .unwrap();

        fs::create_dir_all(root.join("src")).unwrap();
        fs::write(
            root.join("src/helpers.rs"),
            "pub fn normalize_id(raw: &str) -> String { raw.trim().to_string() }\n",
        )
        .unwrap();
        fs::write(
            root.join("src/a_foreign.rs"),
            "pub fn run() { let _ = other_mod::normalize_id(\"x\"); }\n",
        )
        .unwrap();
        fs::write(
            root.join("src/b_stem.rs"),
            "pub fn run() { let _ = helpers::normalize_id(\"x\"); }\n",
        )
        .unwrap();

        fs::create_dir_all(root.join("web")).unwrap();
        fs::write(
            root.join("web/helpers.ts"),
            "export function formatOrder(id: string) { return id.trim(); }\n",
        )
        .unwrap();
        fs::write(
            root.join("web/a_foreign.ts"),
            "import * as ext from 'ext';\nexport const x = ext.formatOrder('1');\n",
        )
        .unwrap();
        fs::write(
            root.join("web/b_consumer.ts"),
            "import * as helpers from './helpers';\nexport const y = helpers.formatOrder('2');\n",
        )
        .unwrap();
        git(root, &["add", "."]);
        git(root, &["commit", "-q", "-m", "init"]);

        let py_hint = find_real_call_site(root, "Context", "datasette/views/__init__.py", "python")
            .expect("should match direct import over module alias");
        assert_eq!(py_hint.call_file, "datasette/z_direct.py");

        let rs_hint = find_real_call_site(root, "normalize_id", "src/helpers.rs", "rust")
            .expect("should accept rust module stem qualifier");
        assert_eq!(rs_hint.call_file, "src/b_stem.rs");

        let ts_hint = find_real_call_site(root, "formatOrder", "web/helpers.ts", "js")
            .expect("should accept imported ts namespace qualifier");
        assert_eq!(ts_hint.call_file, "web/b_consumer.ts");
    }

    #[test]
    fn format_reuse_summary_drops_orphaned_hint_when_owner_is_trimmed() {
        let items = vec![
            "Context (datasette/views/__init__.py)".to_string(),
            "ContextField (datasette/views/__init__.py)".to_string(),
            "alternate_url_json_field (datasette/views/__init__.py)".to_string(),
            "from_extra (datasette/views/__init__.py)".to_string(),
        ];
        let hint = CallSiteHint {
            symbol: "alternate_url_json_field".to_string(),
            def_file: "datasette/views/__init__.py".to_string(),
            call_file: "datasette/views/special.py".to_string(),
            call_line: 68,
            snippet: "alternate_url_json: str = alternate_url_json_field()".to_string(),
        };

        let line = format_reuse_summary(items, Some((2, hint)));
        assert!(
            line.chars().count() <= MAX_LINE_CHARS,
            "line exceeded MAX_LINE_CHARS: {line}"
        );
        assert!(
            !line.contains("ex:"),
            "must not emit orphaned ex: hint when candidate 2 is trimmed: {line}"
        );
        assert!(
            line.contains("Context (datasette/views/__init__.py)")
                && line.contains("alternate_url_json_field (datasette/views/__init__.py)"),
            "clean fallback should keep full reuse list that fits without suffix: {line}"
        );
    }

    #[test]
    fn format_reuse_summary_keeps_hint_for_kept_candidate_within_budget() {
        let items = vec![
            "toError (src/compose.ts)".to_string(),
            "Context (src/context.ts)".to_string(),
            "TEXT_PLAIN (src/context.ts)".to_string(),
            "HTTPException (src/http-exception.ts)".to_string(),
        ];
        let hint = CallSiteHint {
            symbol: "toError".to_string(),
            def_file: "src/compose.ts".to_string(),
            call_file: "src/helper/handler/compose-handlers.ts".to_string(),
            call_line: 81,
            snippet: "c.error = toError(err)".to_string(),
        };

        let line = format_reuse_summary(items, Some((0, hint)));
        assert!(
            line.chars().count() <= MAX_LINE_CHARS,
            "line exceeded MAX_LINE_CHARS: {line}"
        );
        assert!(
            line.contains("toError (src/compose.ts)"),
            "kept candidate 0 must remain on line: {line}"
        );
        assert!(
            line.contains(
                " | ex: src/helper/handler/compose-handlers.ts:81: c.error = toError(err)"
            ),
            "hint for kept candidate 0 must be emitted: {line}"
        );
    }
}
