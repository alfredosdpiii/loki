//! TARMAQ on-demand co-change miner and zero-label repo convention miner (`loki conventions`).
//!
//! - **TARMAQ** (*Targeted Association Rule Mining*): mines historical co-changes on demand for
//!   the currently edited file set, surfacing polyglot couplings (e.g., `.rs` <-> `.ts` <-> `.sql`)
//!   that static import graphs cannot see.
//! - **Zero-label convention mining:** infers high-support (`>= 95%`, with abstention below
//!   minimum sample counts) repo-local invariants from tracked source files.

use crate::git::git_output;
use crate::impact::parse_git_log_commits;
use crate::proc::Deadline;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;

const MAX_COMMIT_FILES: usize = 20;
const MIN_TARMAQ_CONFIDENCE: f64 = 0.45;
const MIN_TARMAQ_SUPPORT: usize = 2;
const MIN_CONVENTION_SAMPLES: usize = 8;
const MIN_CONVENTION_SUPPORT: f64 = 0.95;
const MAX_CONVENTION_FILES: usize = 250;

/// One TARMAQ co-change recommendation for the currently edited file set.
#[derive(Debug, Clone, PartialEq)]
pub struct CochangeRule {
    pub path: String,
    pub confidence: f64,
    pub support: usize,
    pub matched_query_size: usize,
    pub is_polyglot: bool,
}

/// One repo-local invariant mined with zero manual configuration.
#[derive(Debug, Clone, PartialEq)]
pub struct RepoConvention {
    pub kind: &'static str,
    pub description: String,
    pub support_ratio: f64,
    pub sample_count: usize,
}

fn file_extension(path: &str) -> &str {
    Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
}

fn max_overlap_commits<'a>(
    commits: &'a [Vec<String>],
    query_set: &HashSet<&str>,
) -> (usize, Vec<Vec<&'a str>>) {
    let mut filtered: Vec<(usize, Vec<&'a str>)> = Vec::new();
    let mut max_k = 0usize;
    for commit in commits {
        let unique: Vec<&str> = commit
            .iter()
            .map(String::as_str)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if unique.len() < 2 || unique.len() > MAX_COMMIT_FILES {
            continue;
        }
        let overlap = unique.iter().filter(|f| query_set.contains(*f)).count();
        if overlap > 0 {
            max_k = max_k.max(overlap);
            filtered.push((overlap, unique));
        }
    }
    let best = filtered
        .into_iter()
        .filter(|(overlap, _)| *overlap == max_k)
        .map(|(_, files)| files)
        .collect();
    (max_k, best)
}

fn count_candidate_support<'a>(
    matching: &[Vec<&'a str>],
    query_set: &HashSet<&str>,
) -> HashMap<&'a str, usize> {
    let mut counts: HashMap<&'a str, usize> = HashMap::new();
    for files in matching {
        for &file in files {
            if !query_set.contains(file) {
                *counts.entry(file).or_insert(0) += 1;
            }
        }
    }
    counts
}

/// Runs TARMAQ targeted association rule mining for `query_files` over `commits`.
pub fn tarmaq_query(
    commits: &[Vec<String>],
    query_files: &[String],
    limit: usize,
) -> Vec<CochangeRule> {
    if query_files.is_empty() || limit == 0 {
        return Vec::new();
    }
    let query_set: HashSet<&str> = query_files.iter().map(String::as_str).collect();
    let query_exts: HashSet<&str> = query_files.iter().map(|p| file_extension(p)).collect();
    let (max_k, matching) = max_overlap_commits(commits, &query_set);
    let denom = matching.len();
    if max_k == 0 || denom < MIN_TARMAQ_SUPPORT {
        return Vec::new();
    }

    let counts = count_candidate_support(&matching, &query_set);
    let mut rules: Vec<CochangeRule> = counts
        .into_iter()
        .filter_map(|(path, support)| {
            let confidence = support as f64 / denom as f64;
            if support < MIN_TARMAQ_SUPPORT || confidence < MIN_TARMAQ_CONFIDENCE {
                return None;
            }
            let ext = file_extension(path);
            let is_polyglot = !ext.is_empty() && !query_exts.contains(ext);
            Some(CochangeRule {
                path: path.to_string(),
                confidence,
                support,
                matched_query_size: max_k,
                is_polyglot,
            })
        })
        .collect();

    rules.sort_by(|a, b| {
        b.confidence
            .total_cmp(&a.confidence)
            .then_with(|| b.support.cmp(&a.support))
            .then_with(|| b.is_polyglot.cmp(&a.is_polyglot))
            .then_with(|| a.path.cmp(&b.path))
    });
    rules.truncate(limit);
    rules
}

fn write_commit_cache(path: &Path, head: &str, commits: &[Vec<String>]) -> std::io::Result<()> {
    let body = serde_json::to_string(&json!({ "head": head, "commits": commits }))
        .map_err(std::io::Error::other)?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, body.as_bytes())?;
    std::fs::rename(&tmp, path)
}

fn fast_git_dir_and_head(root: &Path) -> Option<(std::path::PathBuf, String)> {
    let dot_git = root.join(".git");
    let git_dir = if dot_git.is_dir() {
        dot_git
    } else if dot_git.is_file() {
        let raw = std::fs::read_to_string(&dot_git).ok()?;
        let rel = raw.trim().strip_prefix("gitdir:")?.trim();
        let candidate = Path::new(rel);
        if candidate.is_absolute() {
            candidate.to_path_buf()
        } else {
            root.join(candidate)
        }
    } else {
        return None;
    };
    let head_raw = std::fs::read_to_string(git_dir.join("HEAD")).ok()?;
    let trimmed = head_raw.trim();
    let sha = if let Some(ref_path) = trimmed.strip_prefix("ref:") {
        let ref_rel = ref_path.trim();
        std::fs::read_to_string(git_dir.join(ref_rel))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| trimmed.to_string())
    } else {
        trimmed.to_string()
    };
    Some((git_dir, sha))
}

/// Loads recent non-merge commits from `root` (cached by HEAD SHA in `.git/loki-tarmaq-cache.json`).
pub fn load_repo_commits(root: &Path, max_commits: usize) -> Vec<Vec<String>> {
    let (git_dir, head) = match fast_git_dir_and_head(root) {
        Some((gd, sha)) => (Some(gd), sha),
        None => {
            let deadline = Deadline::after(4.0);
            let sha = git_output(root, &["rev-parse", "HEAD"], deadline, None)
                .ok()
                .map(|b| String::from_utf8_lossy(&b).trim().to_string())
                .unwrap_or_default();
            (crate::run::git_dir_for(root), sha)
        }
    };
    let cache_path = git_dir.as_ref().map(|gd| gd.join("loki-tarmaq-cache.json"));

    if let Some(ref path) = cache_path
        && !head.is_empty()
        && let Ok(raw) = std::fs::read_to_string(path)
        && let Ok(val) = serde_json::from_str::<Value>(&raw)
        && val.get("head").and_then(Value::as_str) == Some(head.as_str())
        && let Some(arr) = val.get("commits").and_then(Value::as_array)
    {
        return arr
            .iter()
            .filter_map(|c| {
                c.as_array().map(|files| {
                    files
                        .iter()
                        .filter_map(Value::as_str)
                        .map(String::from)
                        .collect()
                })
            })
            .collect();
    }

    let deadline = Deadline::after(4.0);
    let limit_arg = format!("-n{max_commits}");
    let Ok(raw) = git_output(
        root,
        &[
            "log",
            "--no-merges",
            "--name-only",
            "--pretty=format:---COMMIT---",
            &limit_arg,
        ],
        deadline,
        None,
    ) else {
        return Vec::new();
    };
    let commits = parse_git_log_commits(&String::from_utf8_lossy(&raw));

    if let Some(path) = cache_path
        && !head.is_empty()
    {
        drop(write_commit_cache(&path, &head, &commits));
    }
    commits
}

const ERROR_ACTION_MARKERS: [&str; 8] = [
    "log.",
    "logger.",
    "tracing::",
    "console.error",
    "console.warn",
    "raise",
    "throw",
    "return err(",
];

fn handler_logs_or_raises(window: &[&str]) -> bool {
    let joined = window.join("\n").to_ascii_lowercase();
    ERROR_ACTION_MARKERS
        .iter()
        .any(|marker| joined.contains(marker))
}

fn count_error_handlers(source: &str) -> (usize, usize) {
    let lines: Vec<&str> = source.lines().collect();
    let mut total = 0usize;
    let mut handled = 0usize;
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        let is_handler = (trimmed.starts_with("except") && trimmed.ends_with(':'))
            || trimmed.starts_with("catch (")
            || trimmed.starts_with("catch(");
        if !is_handler {
            continue;
        }
        total += 1;
        let end = (idx + 5).min(lines.len());
        if handler_logs_or_raises(&lines[idx..end]) {
            handled += 1;
        }
    }
    (total, handled)
}

/// Mines high-support (`>= 95%`) error-handling conventions from tracked source files.
pub fn mine_error_conventions(files: &[(String, String)]) -> Vec<RepoConvention> {
    let mut total = 0usize;
    let mut handled = 0usize;
    for (_, content) in files.iter().take(MAX_CONVENTION_FILES) {
        let (t, h) = count_error_handlers(content);
        total += t;
        handled += h;
    }
    if total < MIN_CONVENTION_SAMPLES {
        return Vec::new();
    }
    let ratio = handled as f64 / total as f64;
    if ratio < MIN_CONVENTION_SUPPORT {
        return Vec::new();
    }
    vec![RepoConvention {
        kind: "error-handling",
        description: format!(
            "{:.1}% ({handled}/{total}) of catch/except blocks in this repo log or re-raise errors",
            ratio * 100.0
        ),
        support_ratio: ratio,
        sample_count: total,
    }]
}

/// Checks a single edited file against mined repo conventions.
pub fn check_file_against_conventions(
    path: &str,
    content: &str,
    conventions: &[RepoConvention],
) -> Vec<String> {
    let has_error_law = conventions.iter().any(|c| c.kind == "error-handling");
    if !has_error_law {
        return Vec::new();
    }
    let (total, handled) = count_error_handlers(content);
    if total > handled {
        let unlogged = total - handled;
        return vec![format!(
            "{path}:1: loki/repo-convention: {unlogged} catch/except block(s) do not log or re-raise \
             (violates >=95% repo-local convention) | Fix: log or propagate the caught error."
        )];
    }
    Vec::new()
}

/// Formats TARMAQ co-change rules and repo conventions as text or JSON.
pub fn format_report(
    rules: &[CochangeRule],
    conventions: &[RepoConvention],
    as_json: bool,
) -> String {
    if as_json {
        let rules_json: Vec<Value> = rules
            .iter()
            .map(|r| {
                json!({
                    "path": r.path,
                    "confidence": (r.confidence * 1000.0).round() / 1000.0,
                    "support": r.support,
                    "matched_query_size": r.matched_query_size,
                    "is_polyglot": r.is_polyglot,
                })
            })
            .collect();
        let conv_json: Vec<Value> = conventions
            .iter()
            .map(|c| {
                json!({
                    "kind": c.kind,
                    "description": c.description,
                    "support_ratio": (c.support_ratio * 1000.0).round() / 1000.0,
                    "sample_count": c.sample_count,
                })
            })
            .collect();
        return serde_json::to_string_pretty(&json!({
            "cochange_rules": rules_json,
            "conventions": conv_json,
        }))
        .unwrap_or_else(|_| "{}".to_string());
    }

    let mut lines = Vec::new();
    if !rules.is_empty() {
        lines.push("TARMAQ co-change suggestions:".to_string());
        for rule in rules {
            let tag = if rule.is_polyglot { " [polyglot]" } else { "" };
            lines.push(format!(
                "  - {} ({:.0}% conf, support={}){tag}",
                rule.path,
                rule.confidence * 100.0,
                rule.support
            ));
        }
    }
    if !conventions.is_empty() {
        lines.push("Zero-label repo conventions (>=95% support):".to_string());
        for conv in conventions {
            lines.push(format!("  - [{}] {}", conv.kind, conv.description));
        }
    }
    if lines.is_empty() {
        lines.push("No high-confidence co-change rules or repo conventions found.".to_string());
    }
    lines.join("\n")
}

/// Loads tracked source files (bounded) to mine repo conventions for `loki conventions`.
pub fn load_tracked_sources(root: &Path) -> Vec<(String, String)> {
    let deadline = Deadline::after(4.0);
    let Ok(raw) = git_output(root, &["ls-files"], deadline, None) else {
        return Vec::new();
    };
    let mut by_path: BTreeMap<String, String> = BTreeMap::new();
    for rel in String::from_utf8_lossy(&raw).lines() {
        if by_path.len() >= MAX_CONVENTION_FILES {
            break;
        }
        let ext = file_extension(rel);
        if !matches!(ext, "py" | "ts" | "tsx" | "js" | "jsx" | "rs" | "go") {
            continue;
        }
        if let Ok(content) = std::fs::read_to_string(root.join(rel)) {
            by_path.insert(rel.to_string(), content);
        }
    }
    by_path.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tarmaq_surfaces_polyglot_cochanges() {
        let commits = vec![
            vec![
                "src/api/orders.rs".into(),
                "web/src/orders.ts".into(),
                "migrations/01.sql".into(),
            ],
            vec!["src/api/orders.rs".into(), "web/src/orders.ts".into()],
            vec!["src/api/orders.rs".into(), "web/src/orders.ts".into()],
            vec!["src/api/users.rs".into(), "web/src/users.ts".into()],
        ];
        let rules = tarmaq_query(&commits, &["src/api/orders.rs".into()], 5);
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].path, "web/src/orders.ts");
        assert!(rules[0].is_polyglot);
        assert!((rules[0].confidence - 1.0).abs() < 1e-6);
    }

    #[test]
    fn mines_and_enforces_95_pct_error_convention() {
        let clean =
            "try:\n    work()\nexcept ValueError as err:\n    logger.error(err)\n    raise\n";
        let files: Vec<(String, String)> = (0..10)
            .map(|idx| (format!("src/m{idx}.py"), clean.to_string()))
            .collect();
        let conventions = mine_error_conventions(&files);
        assert_eq!(conventions.len(), 1);
        assert!(conventions[0].support_ratio >= 0.95);

        let bad = "try:\n    work()\nexcept ValueError:\n    x = 1\n";
        let hits = check_file_against_conventions("src/new.py", bad, &conventions);
        assert_eq!(hits.len(), 1);
        assert!(hits[0].contains("loki/repo-convention"));
    }
}
