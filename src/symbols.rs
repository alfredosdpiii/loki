//! Local repo symbol index and anti-reinvention check (`loki/duplicate-symbol`).
//!
//! Indexes top-level exported functions and types across tracked source files so
//! pre-write checks can point coding agents at an existing helper to import
//! instead of silently reinventing it in another folder.

use crate::py;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolEntry {
    pub file: String,
    pub line: usize,
    pub lang: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolFinding {
    pub line: usize,
    pub rule: &'static str,
    pub message: String,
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

const GENERIC_NAMES: [&str; 35] = [
    "main", "new", "default", "run", "init", "setup", "teardown", "parse", "render", "handle",
    "execute", "process", "validate", "format", "build", "create", "update", "delete", "get",
    "set", "load", "save", "start", "stop", "close", "reset", "check", "verify", "from", "into",
    "fmt", "clone", "eq", "index", "config",
];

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

fn is_valid_ident(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn is_distinctive_symbol(name: &str) -> bool {
    if !is_valid_ident(name) || name.starts_with('_') || name.len() < 7 {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    if GENERIC_NAMES.contains(&lower.as_str()) || lower.starts_with("test_") {
        return false;
    }
    let has_word_break = name.contains('_')
        || (name.bytes().any(|b| b.is_ascii_lowercase())
            && name.bytes().any(|b| b.is_ascii_uppercase()));
    has_word_break || name.len() >= 10
}

fn extract_ident_prefix(rest: &str) -> Option<&str> {
    let end = rest
        .bytes()
        .position(|b| !(b.is_ascii_alphanumeric() || b == b'_'))
        .unwrap_or(rest.len());
    let ident = &rest[..end];
    is_distinctive_symbol(ident).then_some(ident)
}

fn extract_symbol_on_line(raw: &str, lang: &str) -> Option<String> {
    let indent = raw.len() - raw.trim_start().len();
    let trimmed = raw.trim();

    let rest = match lang {
        "python" => {
            if indent > 0 {
                return None;
            }
            trimmed
                .strip_prefix("async def ")
                .or_else(|| trimmed.strip_prefix("def "))
                .or_else(|| trimmed.strip_prefix("class "))?
        }
        "js" => trimmed
            .strip_prefix("export async function ")
            .or_else(|| trimmed.strip_prefix("export function "))
            .or_else(|| trimmed.strip_prefix("export class "))
            .or_else(|| trimmed.strip_prefix("export const "))?,
        "rust" => {
            if indent > 0 {
                return None;
            }
            trimmed
                .strip_prefix("pub async fn ")
                .or_else(|| trimmed.strip_prefix("pub fn "))
                .or_else(|| trimmed.strip_prefix("pub struct "))
                .or_else(|| trimmed.strip_prefix("pub enum "))?
        }
        "go" => {
            if indent > 0 {
                return None;
            }
            let after = trimmed.strip_prefix("func ")?;
            if after.starts_with('(') {
                return None;
            }
            let first = after.bytes().next()?;
            if !first.is_ascii_uppercase() {
                return None;
            }
            after
        }
        "elixir" => trimmed.strip_prefix("def ")?,
        _ => return None,
    };

    extract_ident_prefix(rest).map(String::from)
}

/// Extracts distinctive exported/top-level symbol names with 1-based line numbers.
pub fn extract_file_symbols(path: &str, text: &str) -> Vec<(String, usize)> {
    let Some(lang) = language_family(path) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();

    for (idx, line) in py::splitlines(text, false).into_iter().enumerate() {
        if line.trim() == "#[cfg(test)]" {
            break;
        }
        if let Some(name) = extract_symbol_on_line(line, lang)
            && seen.insert(name.clone())
        {
            out.push((name, idx + 1));
        }
    }
    out
}

fn tracked_source_files(root: &Path) -> Vec<String> {
    let Ok(out) = std::process::Command::new("git")
        .args(["ls-files"])
        .current_dir(root)
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|path| !is_test_or_ignored(path) && language_family(path).is_some())
        .map(String::from)
        .collect()
}

fn serialize_index(index: &BTreeMap<String, Vec<SymbolEntry>>) -> String {
    let mut map = serde_json::Map::new();
    for (name, entries) in index {
        let arr: Vec<Value> = entries
            .iter()
            .map(|e| json!({ "file": e.file, "line": e.line, "lang": e.lang }))
            .collect();
        map.insert(name.clone(), Value::Array(arr));
    }
    Value::Object(map).to_string()
}

fn deserialize_index(raw: &str) -> Option<BTreeMap<String, Vec<SymbolEntry>>> {
    let obj = serde_json::from_str::<Value>(raw)
        .ok()?
        .as_object()?
        .clone();
    let mut out: BTreeMap<String, Vec<SymbolEntry>> = BTreeMap::new();
    for (name, val) in obj {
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

/// Builds a fresh symbol index from tracked source files in `root` and writes `.loki/symbols.json`.
pub fn build_symbol_index(root: &Path) -> BTreeMap<String, Vec<SymbolEntry>> {
    let mut index: BTreeMap<String, Vec<SymbolEntry>> = BTreeMap::new();
    for rel in tracked_source_files(root) {
        let Some(lang) = language_family(&rel) else {
            continue;
        };
        let Ok(content) = std::fs::read_to_string(root.join(&rel)) else {
            continue;
        };
        for (name, line) in extract_file_symbols(&rel, &content) {
            index.entry(name).or_default().push(SymbolEntry {
                file: rel.clone(),
                line,
                lang: lang.to_string(),
            });
        }
    }

    let loki_dir = root.join(".loki");
    if loki_dir.is_dir() {
        let _ = std::fs::write(loki_dir.join("symbols.json"), serialize_index(&index));
    }
    index
}

fn load_or_build_index(root: &Path) -> BTreeMap<String, Vec<SymbolEntry>> {
    let cache = root.join(".loki").join("symbols.json");
    if let Ok(meta) = std::fs::metadata(&cache)
        && let Ok(modified) = meta.modified()
        && modified.elapsed().is_ok_and(|age| age.as_secs() < 120)
        && let Ok(raw) = std::fs::read_to_string(&cache)
        && let Some(parsed) = deserialize_index(&raw)
    {
        return parsed;
    }
    build_symbol_index(root)
}

/// Returns true iff `relative` exists on disk under `root` and currently defines `symbol`.
pub fn file_defines_symbol(root: &Path, relative: &str, symbol: &str) -> bool {
    let Ok(content) = std::fs::read_to_string(root.join(relative)) else {
        return false;
    };
    extract_file_symbols(relative, &content)
        .iter()
        .any(|(name, _)| name == symbol)
}

/// Flags newly defined top-level helpers that duplicate an exported symbol in another file.
pub fn check_duplicate_symbols(
    root: &Path,
    relative: &str,
    before: &str,
    after: &str,
) -> Vec<SymbolFinding> {
    if is_test_or_ignored(relative) {
        return Vec::new();
    }
    let Some(lang) = language_family(relative) else {
        return Vec::new();
    };
    let old_names: BTreeSet<String> = extract_file_symbols(relative, before)
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    let added: Vec<(String, usize)> = extract_file_symbols(relative, after)
        .into_iter()
        .filter(|(name, _)| !old_names.contains(name))
        .collect();
    if added.is_empty() {
        return Vec::new();
    }

    let index = load_or_build_index(root);
    let mut findings = Vec::new();
    for (name, line) in added {
        let Some(entries) = index.get(&name) else {
            continue;
        };
        let Some(existing) = entries.iter().find(|entry| {
            entry.file != relative
                && entry.lang == lang
                && file_defines_symbol(root, &entry.file, &name)
        }) else {
            continue;
        };
        let loc = format!("{}:{}", existing.file, existing.line);
        let msg = format!(
            "redefines `{name}` (already at `{loc}`); import and reuse `{}`",
            existing.file
        );
        findings.push(SymbolFinding {
            line,
            rule: "loki/duplicate-symbol",
            message: msg,
        });
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_duplicate_helper() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join(".loki")).unwrap();
        std::fs::create_dir_all(root.join("src/utils")).unwrap();
        std::fs::write(
            root.join("src/utils/retry.py"),
            "def retry_with_backoff(fn, attempts=3):\n    return fn()\n",
        )
        .unwrap();

        let mut index = BTreeMap::new();
        index.insert(
            "retry_with_backoff".to_string(),
            vec![SymbolEntry {
                file: "src/utils/retry.py".into(),
                line: 12,
                lang: "python".into(),
            }],
        );
        std::fs::write(root.join(".loki/symbols.json"), serialize_index(&index)).unwrap();

        let after = "def retry_with_backoff(fn, attempts=3):\n    return fn()\n";
        let hits = check_duplicate_symbols(root, "src/workers/sync.py", "", after);
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert_eq!(hits[0].rule, "loki/duplicate-symbol");
        assert!(hits[0].message.contains("src/utils/retry.py:12"));

        // Editing the original file itself does not self-flag.
        assert!(check_duplicate_symbols(root, "src/utils/retry.py", "", after).is_empty());
    }

    #[test]
    fn stale_cache_after_symbol_move_does_not_flag() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join(".loki")).unwrap();
        std::fs::write(
            root.join("backup_scheduler.py"),
            "from strategies import Strategy\n",
        )
        .unwrap();

        let mut index = BTreeMap::new();
        index.insert(
            "Strategy".to_string(),
            vec![SymbolEntry {
                file: "backup_scheduler.py".into(),
                line: 123,
                lang: "python".into(),
            }],
        );
        std::fs::write(root.join(".loki/symbols.json"), serialize_index(&index)).unwrap();

        let after = "class Strategy:\n    pass\n";
        let hits = check_duplicate_symbols(root, "strategies.py", "", after);
        assert!(
            hits.is_empty(),
            "stale symbols.json entry after move should not flag: {hits:?}"
        );
    }
}
