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
const SEEN_TTL_SECS: u64 = 24 * 60 * 60;
const SYMBOL_CACHE_TTL_SECS: u64 = 120;
const CC_NEAR_CAP_MIN: usize = 8;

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

fn reuse_summary(root: &Path, relative: &str, lang: &str) -> Option<String> {
    let index = load_symbol_index(root);
    let target_dir = parent_dir(relative);
    let mut candidates: Vec<(u8, String, String)> = Vec::new();

    for (name, entries) in index {
        for entry in entries {
            if entry.lang != lang || entry.file == relative {
                continue;
            }
            let rank = if parent_dir(&entry.file) == target_dir {
                0
            } else if is_helper_path(&entry.file) {
                1
            } else {
                2
            };
            candidates.push((rank, entry.file, name.clone()));
        }
    }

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

    let items: Vec<String> = candidates
        .into_iter()
        .map(|(_, file, name)| format!("{name} ({file})"))
        .collect();
    Some(format!("loki[read] reuse: {}", items.join(", ")))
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

    let abs_path = root.join(&relative);
    let meta = std::fs::metadata(&abs_path).ok()?;
    if !meta.is_file() || meta.len() > MAX_FILE_BYTES {
        return None;
    }
    let text = std::fs::read_to_string(&abs_path).ok()?;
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
