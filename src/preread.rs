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

fn line_has_symbol_call(code: &str, symbol: &str, lang: &str) -> bool {
    if symbol.is_empty() || code.len() <= symbol.len() {
        return false;
    }
    code_positions(code.as_bytes())
        .into_iter()
        .any(|pos| is_call_at(code, pos, symbol, lang))
}

fn find_call_in_source(source: &str, symbol: &str, lang: &str) -> Option<(usize, String)> {
    source
        .lines()
        .enumerate()
        .take_while(|(_, raw)| !(lang == "rust" && raw.trim() == "#[cfg(test)]"))
        .find_map(|(idx, raw)| {
            let code = strip_line_comment(raw, lang).trim();
            (!is_skippable_call_line(code) && line_has_symbol_call(code, symbol, lang))
                .then(|| (idx + 1, truncate_chars(code, MAX_CALL_SITE_SNIPPET_CHARS)))
        })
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
    let anchor_dir = parent_dir(exclude_file.unwrap_or(def_file));
    let def_dir = parent_dir(def_file);
    let mut files: Vec<String> = list_lang_prod_files(root, lang)
        .into_iter()
        .filter(|path| path != def_file && exclude_file != Some(path.as_str()))
        .collect();
    files.sort_by_key(|path| {
        let rank = if parent_dir(path) == anchor_dir {
            0u8
        } else if parent_dir(path) == def_dir {
            1u8
        } else {
            2u8
        };
        (rank, path.clone())
    });
    files.into_iter().find_map(|call_file| {
        let text = read_small_text(&root.join(&call_file))?;
        let (call_line, snippet) = find_call_in_source(&text, symbol, lang)?;
        Some(CallSiteHint {
            symbol: symbol.to_string(),
            def_file: def_file.to_string(),
            call_file,
            call_line,
            snippet,
        })
    })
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

fn format_reuse_summary(mut items: Vec<String>, hint: Option<CallSiteHint>) -> String {
    let Some(hint) = hint else {
        return format!("loki[read] reuse: {}", items.join(", "));
    };
    let suffix = format!(
        " | ex: {}:{}: {}",
        hint.call_file, hint.call_line, hint.snippet
    );
    let fixed_len = "loki[read] reuse: ".chars().count() + suffix.chars().count();
    while items.len() > 1 && fixed_len + items.join(", ").chars().count() > MAX_LINE_CHARS {
        items.pop();
    }
    truncate_chars(
        &format!("loki[read] reuse: {}{suffix}", items.join(", ")),
        MAX_LINE_CHARS,
    )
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

    let hint = candidates.iter().find_map(|(_, file, name)| {
        find_real_call_site_excluding(root, name, file, lang, Some(relative))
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
}
