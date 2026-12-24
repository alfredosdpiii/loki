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
use regex::Regex;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::LazyLock;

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

const KIND_AUTH_GUARD: &str = "auth-guard";
const KIND_REGISTRATION: &str = "registration";
const KIND_CONFIG_WIRING: &str = "config-wiring";

const LANG_PYTHON: &str = "python";
const LANG_TYPESCRIPT: &str = "typescript";
const LANG_JAVASCRIPT: &str = "javascript";
const LANG_RUST: &str = "rust";
const LANG_GO: &str = "go";

const DEFAULT_ALLOWLIST_ROUTES: [&str; 8] = [
    "/health", "/healthz", "/ready", "/readyz", "/live", "/livez", "/ping", "/metrics",
];

const REGISTRY_EXACT_NAMES: [&str; 12] = [
    "mod.rs",
    "lib.rs",
    "main.rs",
    "index.ts",
    "index.tsx",
    "index.js",
    "index.jsx",
    "index.mjs",
    "index.cjs",
    "__init__.py",
    "app.py",
    "main.py",
];

const REGISTRY_STEMS: [&str; 10] = [
    "router",
    "routes",
    "registry",
    "register",
    "commands",
    "dispatch",
    "dispatcher",
    "cli",
    "handlers",
    "plugins",
];

/// AST/path-family category for sibling invariant mining (finer than coarse file roles).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SiblingFamilyKind {
    RouteHandler,
    ServiceHandler,
    CommandHandler,
    ClassDefinition,
    ModuleFile,
}

impl SiblingFamilyKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RouteHandler => "route-handler",
            Self::ServiceHandler => "service-handler",
            Self::CommandHandler => "command-handler",
            Self::ClassDefinition => "class-definition",
            Self::ModuleFile => "module-file",
        }
    }
}

/// Grouping key isolating sibling invariants to one `(dir_prefix, lang, family)` slice.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SiblingGroupKey {
    pub dir_prefix: String,
    pub lang: &'static str,
    pub family: SiblingFamilyKind,
}

/// One high-support (`>= 95%`, `>= 8` samples) invariant mined from a sibling family.
#[derive(Debug, Clone, PartialEq)]
pub struct SiblingInvariant {
    pub family: SiblingGroupKey,
    pub kind: &'static str,
    pub marker: String,
    pub description: String,
    pub support_ratio: f64,
    pub sample_count: usize,
}

/// Allowlist for valid sibling exceptions (health probes, public routes, paths, symbols).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SiblingAllowlist {
    pub route_patterns: Vec<String>,
    pub path_patterns: Vec<String>,
    pub symbol_patterns: Vec<String>,
}

fn normalize_route(route: &str) -> &str {
    let trimmed = route.trim();
    if trimmed == "/" {
        "/"
    } else {
        trimmed.trim_end_matches('/')
    }
}

fn normalize_rel_path(path: &str) -> String {
    let replaced = path.replace('\\', "/");
    replaced.strip_prefix("./").unwrap_or(&replaced).to_string()
}

impl SiblingAllowlist {
    pub fn with_defaults() -> Self {
        Self {
            route_patterns: DEFAULT_ALLOWLIST_ROUTES
                .iter()
                .map(|r| (*r).to_string())
                .collect(),
            path_patterns: Vec::new(),
            symbol_patterns: Vec::new(),
        }
    }

    pub fn merged_with_defaults(&self) -> Self {
        let mut merged = Self::with_defaults();
        for pat in &self.route_patterns {
            if !merged.route_patterns.iter().any(|existing| existing == pat) {
                merged.route_patterns.push(pat.clone());
            }
        }
        merged.path_patterns = self.path_patterns.clone();
        merged.symbol_patterns = self.symbol_patterns.clone();
        merged
    }

    pub fn is_route_allowed(&self, route: &str) -> bool {
        let norm_route = normalize_route(route);
        self.route_patterns.iter().any(|pat| {
            let norm_pat = normalize_route(pat);
            norm_route == norm_pat
                || (norm_pat != "/" && norm_route.starts_with(&format!("{norm_pat}/")))
                || crate::path_matches(norm_route, norm_pat)
        })
    }

    pub fn is_path_allowed(&self, path: &str) -> bool {
        let norm_path = normalize_rel_path(path);
        self.path_patterns.iter().any(|pat| {
            let norm_pat = normalize_rel_path(pat);
            let prefix = norm_pat.trim_end_matches('/');
            norm_path == norm_pat
                || (!prefix.is_empty() && norm_path.starts_with(&format!("{prefix}/")))
                || crate::path_matches(&norm_path, &norm_pat)
        })
    }

    pub fn is_symbol_allowed(&self, symbol: &str) -> bool {
        self.symbol_patterns
            .iter()
            .any(|pat| symbol == pat || crate::path_matches(symbol, pat))
    }
}

static PY_ROUTE_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r#"^\s*@[A-Za-z_][A-Za-z0-9_.]*\.(?:get|post|put|patch|delete|options|head|route|api_route)\(\s*["']([^"']+)["']"#,
    )
    .ok()
});
static DECORATOR_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^\s*@([A-Za-z_][A-Za-z0-9_.]*)").ok());
static PY_DEF_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(").ok());
static PY_DEPENDS_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\b(?:Depends|Security)\(\s*([A-Za-z_][A-Za-z0-9_.]*)").ok());
static JS_ROUTE_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r#"\b(?:app|router|server|api|routes|[A-Za-z_]\w*Router)\.(?:get|post|put|patch|delete|all)\(\s*["'`](/[^"'`]*)["'`]"#,
    )
    .ok()
});
static NEST_ROUTE_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"^\s*@(?:Get|Post|Put|Patch|Delete)\(\s*["']([^"']*)["']"#).ok());
static RUST_ATTR_ROUTE_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"^\s*#\[(?:[A-Za-z_]\w*::)?(?:get|post|put|patch|delete|route)\(\s*"([^"]+)""#)
        .ok()
});
static RUST_AXUM_ROUTE_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"\.route\(\s*"(/[^"]*)"\s*,"#).ok());
static RUST_FN_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)").ok()
});
static RUST_ATTR_NAME_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^\s*#\[([A-Za-z_][A-Za-z0-9_:]*)").ok());
static GO_ROUTE_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r#"\b[A-Za-z_]\w*\.(?:GET|POST|PUT|PATCH|DELETE|Get|Post|Put|Patch|Delete|HandleFunc|Handle)\(\s*"(/[^"]*)""#,
    )
    .ok()
});
static CALL_IDENT_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(").ok());
static WORD_IDENT_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\b([A-Za-z_][A-Za-z0-9_]*)\b").ok());
static CMD_DEF_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(concat!(
        r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:export\s+)?(?:async\s+)?",
        r"(?:def|fn|function|func)\s+(?:\([^)]+\)\s+)?",
        r"(cmd_[A-Za-z0-9_]+|cmd[A-Z][A-Za-z0-9_]*|Cmd[A-Z][A-Za-z0-9_]*|",
        r"handle_[A-Za-z0-9_]+_command|handle[A-Z][A-Za-z0-9_]*Command)\b",
    ))
    .ok()
});
static CLASS_DEF_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(concat!(
        r"^\s*(?:(?:pub(?:\([^)]*\))?\s+)?struct|",
        r"(?:export\s+(?:default\s+)?)?(?:abstract\s+)?class|",
        r"type)\s+([A-Z][A-Za-z0-9_]*)\b",
    ))
    .ok()
});
static SERVICE_DEF_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(concat!(
        r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:export\s+)?(?:async\s+)?",
        r"(?:def|fn|function|func)\s+(?:\([^)]+\)\s+)?",
        r"((?:handle|process|execute)_[A-Za-z0-9_]+)\b",
    ))
    .ok()
});
static CONFIG_KEY_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(concat!(
        r#"\b(?:config|settings|cfg|app_config|appConfig)\.(?:get|get_str|get_bool|get_int|getString|getBool|getInt|require)\(\s*["']([A-Za-z][A-Za-z0-9_.-]{1,})["']"#,
        r#"|\b(?:config|settings|cfg|app_config|appConfig)\[\s*["']([A-Za-z][A-Za-z0-9_.-]{1,})["']\s*\]"#,
        r#"|\bviper\.(?:Get|GetString|GetBool|GetInt|GetDuration)\(\s*["']([A-Za-z][A-Za-z0-9_.-]{1,})["']"#,
    ))
    .ok()
});
static CONFIG_WIRING_MARKER_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\b(load_config|get_config|validate_config|bind_config|require_config|parse_config|",
        r"init_config|get_settings|load_settings|validate_settings|init_telemetry|",
        r"setup_telemetry|init_tracing|setup_logging|register_metrics|AppConfig|Config::from_env)\b",
    ))
    .ok()
});

#[derive(Debug, Clone)]
struct RouteUnit {
    dir_prefix: String,
    route_path: String,
    symbol: String,
    line: usize,
    auth_markers: BTreeSet<String>,
    public_opt_out: bool,
}

impl RouteUnit {
    fn is_exempt(&self, allowlist: &SiblingAllowlist) -> bool {
        self.public_opt_out
            || allowlist.is_route_allowed(&self.route_path)
            || allowlist.is_symbol_allowed(&self.symbol)
    }
}

#[derive(Debug, Clone)]
struct NamedUnit {
    file: String,
    dir_prefix: String,
    symbol: String,
    line: usize,
    markers: BTreeSet<String>,
}

fn lang_for_path(path: &str) -> Option<&'static str> {
    match file_extension(path) {
        "py" => Some(LANG_PYTHON),
        "ts" | "tsx" => Some(LANG_TYPESCRIPT),
        "js" | "jsx" | "mjs" | "cjs" => Some(LANG_JAVASCRIPT),
        "rs" => Some(LANG_RUST),
        "go" => Some(LANG_GO),
        _ => None,
    }
}

fn parent_dir_prefix(path: &str) -> String {
    let norm = normalize_rel_path(path);
    match Path::new(&norm).parent().and_then(|p| p.to_str()) {
        Some("") | None => ".".to_string(),
        Some(dir) => dir.to_string(),
    }
}

fn file_stem_str(path: &str) -> String {
    Path::new(path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_string()
}

fn is_registry_filename(path: &str) -> bool {
    let name = Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let stem = file_stem_str(path).to_ascii_lowercase();
    REGISTRY_EXACT_NAMES.contains(&name.as_str())
        || REGISTRY_STEMS.contains(&stem.as_str())
        || stem.ends_with("_registry")
        || stem.ends_with("_router")
        || stem.ends_with("_routes")
}

fn is_rust_bin_root(path: &str) -> bool {
    let norm = normalize_rel_path(path);
    if norm == "main.rs" || norm == "src/main.rs" || norm.ends_with("/src/main.rs") {
        return true;
    }
    if !norm.ends_with(".rs") {
        return false;
    }
    let parent = parent_dir_prefix(&norm);
    parent == "src/bin" || parent.ends_with("/src/bin")
}

fn is_alternate_module_registry(family: &SiblingGroupKey, candidate_path: &str) -> bool {
    let norm = normalize_rel_path(candidate_path);
    let parent = parent_dir_prefix(&norm);
    let dir = if family.dir_prefix.is_empty() {
        "."
    } else {
        family.dir_prefix.as_str()
    };
    let same_dir = parent == dir;
    let name = Path::new(&norm)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let in_bin_subdir = (dir == "." && parent == "bin") || parent.strip_prefix(dir) == Some("/bin");
    match family.lang {
        LANG_RUST => {
            (same_dir && matches!(name.as_str(), "lib.rs" | "main.rs" | "mod.rs"))
                || (norm.ends_with(".rs")
                    && in_bin_subdir
                    && (dir == "." || dir == "src" || dir.ends_with("/src")))
        }
        LANG_PYTHON => {
            same_dir
                && matches!(
                    name.as_str(),
                    "__init__.py" | "__main__.py" | "main.py" | "cli.py" | "app.py"
                )
        }
        LANG_TYPESCRIPT | LANG_JAVASCRIPT => {
            matches!(
                lang_for_path(&norm),
                Some(LANG_TYPESCRIPT | LANG_JAVASCRIPT)
            ) && (in_bin_subdir
                || (same_dir
                    && matches!(
                        file_stem_str(&norm).to_ascii_lowercase().as_str(),
                        "index" | "main" | "cli"
                    )))
        }
        LANG_GO => {
            name == "main.go" && (same_dir || norm.starts_with("cmd/") || norm.contains("/cmd/"))
        }
        _ => false,
    }
}

fn is_service_dir(dir_prefix: &str) -> bool {
    dir_prefix.split('/').any(|seg| {
        matches!(
            seg.to_ascii_lowercase().as_str(),
            "service" | "services" | "worker" | "workers" | "job" | "jobs" | "handler" | "handlers"
        )
    })
}

fn is_auth_identifier(ident: &str) -> bool {
    let last = ident.rsplit(['.', ':']).next().unwrap_or(ident);
    let lower = last.to_ascii_lowercase();
    if lower.contains("author") || lower.contains("anonymous") || lower == "no_auth" {
        return false;
    }
    lower.contains("auth")
        || matches!(
            lower.as_str(),
            "login_required"
                | "jwt_required"
                | "verify_token"
                | "validate_token"
                | "check_token"
                | "require_user"
                | "get_current_user"
                | "current_user"
                | "require_role"
                | "require_admin"
                | "require_permission"
                | "permission_required"
                | "check_permission"
                | "check_role"
                | "require_scope"
                | "require_session"
                | "verify_session"
                | "claims"
                | "useguards"
        )
}

fn is_auth_call(ident: &str) -> bool {
    matches!(
        ident.to_ascii_lowercase().as_str(),
        "ensure_auth"
            | "ensureauth"
            | "check_auth"
            | "checkauth"
            | "verify_token"
            | "verifytoken"
            | "validate_token"
            | "validatetoken"
            | "require_user"
            | "requireuser"
            | "require_auth"
            | "requireauth"
            | "authenticate"
            | "authorize"
            | "verify_auth"
            | "verifyauth"
            | "check_permission"
            | "checkpermission"
            | "require_permission"
            | "requirepermission"
            | "require_admin"
            | "requireadmin"
            | "require_role"
            | "requirerole"
            | "assert_authenticated"
            | "get_current_user"
    )
}

fn is_public_opt_out_text(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    [
        "@public_route",
        "@allow_anonymous",
        "#[allow_anonymous]",
        "#[public_route]",
        "@public(",
        "@allowanonymous",
    ]
    .iter()
    .any(|tok| lower.contains(tok))
        || [
            "allow_anonymous",
            "public_route",
            "allowanonymous",
            "publicroute",
        ]
        .iter()
        .any(|word| word_occurrences(&lower, word) > 0)
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn word_occurrences(haystack: &str, needle: &str) -> usize {
    if needle.is_empty() {
        return 0;
    }
    let bytes = haystack.as_bytes();
    let mut count = 0usize;
    let mut start = 0usize;
    while let Some(pos) = haystack[start..].find(needle) {
        let abs = start + pos;
        let end = abs + needle.len();
        if (abs == 0 || !is_ident_byte(bytes[abs - 1]))
            && (end == bytes.len() || !is_ident_byte(bytes[end]))
        {
            count += 1;
        }
        start = abs + 1;
    }
    count
}

fn collect_body_auth_calls(body_lines: &[&str], markers: &mut BTreeSet<String>) {
    let Some(call_re) = CALL_IDENT_RE.as_ref() else {
        return;
    };
    markers.extend(
        body_lines
            .iter()
            .map(|line| line.trim())
            .filter(|trimmed| !trimmed.starts_with('#') && !trimmed.starts_with("//"))
            .flat_map(|trimmed| call_re.captures_iter(trimmed))
            .filter_map(|cap| is_auth_call(&cap[1]).then(|| cap[1].to_string())),
    );
}

fn collect_arg_auth_markers(args_text: &str, markers: &mut BTreeSet<String>) {
    let Some(word_re) = WORD_IDENT_RE.as_ref() else {
        return;
    };
    markers.extend(
        word_re
            .captures_iter(args_text)
            .filter_map(|cap| is_auth_identifier(&cap[1]).then(|| cap[1].to_string())),
    );
}

fn scan_decorator_block(lines: &[&str], markers: &mut BTreeSet<String>) -> bool {
    let mut public_opt_out = false;
    for &line in lines {
        public_opt_out |= is_public_opt_out_text(line);
        if let Some(cap) = DECORATOR_RE.as_ref().and_then(|re| re.captures(line)) {
            let short = cap[1].rsplit('.').next().unwrap_or(&cap[1]);
            if is_auth_identifier(short) {
                markers.insert(format!("@{short}"));
            }
        }
        if let Some(dep_re) = PY_DEPENDS_RE.as_ref() {
            markers.extend(dep_re.captures_iter(line).filter_map(|cap| {
                is_auth_identifier(&cap[1]).then(|| format!("Depends({})", &cap[1]))
            }));
        }
    }
    public_opt_out
}

fn collect_brace_body<'a>(lines: &[&'a str], start: usize) -> Vec<&'a str> {
    let mut body = Vec::new();
    let mut depth = 0i32;
    for &line in lines.iter().skip(start).take(16) {
        depth += line.bytes().filter(|&b| b == b'{').count() as i32;
        depth -= line.bytes().filter(|&b| b == b'}').count() as i32;
        if depth > 0 || !body.is_empty() || line.contains('{') {
            body.push(line);
            if body.len() >= 8 || depth <= 0 {
                break;
            }
        }
    }
    body
}

fn build_py_route(lines: &[&str], idx: usize, dir_prefix: &str) -> Option<RouteUnit> {
    let route_path = PY_ROUTE_RE.as_ref()?.captures(lines[idx])?[1].to_string();
    let dec_start = (0..=idx)
        .rev()
        .take_while(|&i| i == idx || lines[i].trim_start().starts_with('@'))
        .last()
        .unwrap_or(idx);
    let def_idx = ((idx + 1)..(idx + 13).min(lines.len()))
        .find(|&i| PY_DEF_RE.as_ref().is_some_and(|r| r.is_match(lines[i])));
    let mut auth_markers = BTreeSet::new();
    let public_opt_out = scan_decorator_block(
        &lines[dec_start..def_idx.unwrap_or((idx + 1).min(lines.len()))],
        &mut auth_markers,
    );
    if let Some(fi) = def_idx {
        let indent = lines[fi].len() - lines[fi].trim_start().len();
        let sig_end = (fi..(fi + 9).min(lines.len()))
            .find(|&i| {
                let _ = scan_decorator_block(&[lines[i]], &mut auth_markers);
                lines[i].trim_end().ends_with(':')
            })
            .unwrap_or(fi);
        let body: Vec<&str> = lines[sig_end + 1..]
            .iter()
            .copied()
            .filter(|l| !l.trim().is_empty() && !l.trim().starts_with('#'))
            .take_while(|l| l.len() - l.trim_start().len() > indent)
            .take(8)
            .collect();
        collect_body_auth_calls(&body, &mut auth_markers);
    }
    let symbol = def_idx
        .and_then(|i| {
            PY_DEF_RE
                .as_ref()?
                .captures(lines[i])
                .map(|c| c[1].to_string())
        })
        .unwrap_or_else(|| route_path.clone());
    Some(RouteUnit {
        dir_prefix: dir_prefix.to_string(),
        route_path,
        symbol,
        line: idx + 1,
        auth_markers,
        public_opt_out,
    })
}

fn build_js_route(lines: &[&str], idx: usize, dir_prefix: &str) -> Option<RouteUnit> {
    let mut auth_markers = BTreeSet::new();
    if let Some(cap) = JS_ROUTE_RE.as_ref().and_then(|re| re.captures(lines[idx])) {
        collect_body_auth_calls(&collect_brace_body(lines, idx), &mut auth_markers);
        let route_path = cap[1].to_string();
        let after = cap.get(0).map_or("", |m| &lines[idx][m.end()..]);
        collect_arg_auth_markers(after, &mut auth_markers);
        let symbol = after
            .split([',', ')', '('])
            .map(str::trim)
            .rev()
            .find(|s| !s.is_empty() && s.bytes().all(is_ident_byte) && !is_auth_identifier(s))
            .unwrap_or(&route_path)
            .to_string();
        return Some(RouteUnit {
            dir_prefix: dir_prefix.to_string(),
            route_path,
            symbol,
            line: idx + 1,
            auth_markers,
            public_opt_out: is_public_opt_out_text(
                &lines[idx.saturating_sub(1)..(idx + 6).min(lines.len())].join("\n"),
            ),
        });
    }
    let raw = &NEST_ROUTE_RE.as_ref()?.captures(lines[idx])?[1];
    collect_body_auth_calls(&collect_brace_body(lines, idx), &mut auth_markers);
    let route_path = if raw.is_empty() {
        "/".to_string()
    } else {
        raw.to_string()
    };
    let public_opt_out = scan_decorator_block(
        &lines[idx.saturating_sub(4)..(idx + 6).min(lines.len())],
        &mut auth_markers,
    );
    Some(RouteUnit {
        dir_prefix: dir_prefix.to_string(),
        route_path: route_path.clone(),
        symbol: route_path,
        line: idx + 1,
        auth_markers,
        public_opt_out,
    })
}

fn scan_rust_attr_block(lines: &[&str], markers: &mut BTreeSet<String>) -> bool {
    let mut public_opt_out = false;
    for &line in lines {
        public_opt_out |= is_public_opt_out_text(line);
        if let Some(cap) = RUST_ATTR_NAME_RE.as_ref().and_then(|re| re.captures(line))
            && is_auth_identifier(&cap[1])
        {
            markers.insert(format!("#[{}]", &cap[1]));
        }
    }
    public_opt_out
}

fn build_rust_route(lines: &[&str], idx: usize, dir_prefix: &str) -> Option<RouteUnit> {
    let mut auth_markers = BTreeSet::new();
    if let Some(cap) = RUST_ATTR_ROUTE_RE
        .as_ref()
        .and_then(|re| re.captures(lines[idx]))
    {
        let start = (0..=idx)
            .rev()
            .take_while(|&i| i == idx || lines[i].trim_start().starts_with("#["))
            .last()
            .unwrap_or(idx);
        let fn_idx = ((idx + 1)..(idx + 11).min(lines.len()))
            .find(|&i| RUST_FN_RE.as_ref().is_some_and(|r| r.is_match(lines[i])));
        let public_opt_out = scan_rust_attr_block(
            &lines[start..fn_idx.unwrap_or((idx + 1).min(lines.len()))],
            &mut auth_markers,
        );
        if let Some(fi) = fn_idx {
            collect_arg_auth_markers(
                &lines[fi..(fi + 5).min(lines.len())].join(" "),
                &mut auth_markers,
            );
            collect_body_auth_calls(&collect_brace_body(lines, fi), &mut auth_markers);
        }
        let route_path = cap[1].to_string();
        let symbol = fn_idx
            .and_then(|i| {
                RUST_FN_RE
                    .as_ref()?
                    .captures(lines[i])
                    .map(|c| c[1].to_string())
            })
            .unwrap_or_else(|| route_path.clone());
        return Some(RouteUnit {
            dir_prefix: dir_prefix.to_string(),
            route_path,
            symbol,
            line: idx + 1,
            auth_markers,
            public_opt_out,
        });
    }
    let route_path = RUST_AXUM_ROUTE_RE.as_ref()?.captures(lines[idx])?[1].to_string();
    let snippet = lines[idx..(idx + 4).min(lines.len())].join("\n");
    collect_arg_auth_markers(&snippet, &mut auth_markers);
    Some(RouteUnit {
        dir_prefix: dir_prefix.to_string(),
        route_path: route_path.clone(),
        symbol: route_path,
        line: idx + 1,
        auth_markers,
        public_opt_out: is_public_opt_out_text(&snippet),
    })
}

fn build_go_route(lines: &[&str], idx: usize, dir_prefix: &str) -> Option<RouteUnit> {
    let cap = GO_ROUTE_RE.as_ref()?.captures(lines[idx])?;
    let route_path = cap[1].to_string();
    let mut auth_markers = BTreeSet::new();
    collect_arg_auth_markers(
        cap.get(0).map_or("", |m| &lines[idx][m.end()..]),
        &mut auth_markers,
    );
    collect_body_auth_calls(&collect_brace_body(lines, idx), &mut auth_markers);
    Some(RouteUnit {
        dir_prefix: dir_prefix.to_string(),
        route_path: route_path.clone(),
        symbol: route_path,
        line: idx + 1,
        auth_markers,
        public_opt_out: is_public_opt_out_text(&lines[idx.saturating_sub(1)..=idx].join("\n")),
    })
}

fn has_route_hint(lang: &'static str, source: &str) -> bool {
    match lang {
        LANG_PYTHON => source.contains('@'),
        LANG_TYPESCRIPT | LANG_JAVASCRIPT => [
            ".get(", ".post(", ".put(", ".patch(", ".delete(", ".all(", "@Get(", "@Post(", "@Put(",
            "@Patch(", "@Delete(",
        ]
        .iter()
        .any(|tok| source.contains(tok)),
        LANG_RUST => {
            source.contains(".route(")
                || (source.contains("#[")
                    && ["get(", "post(", "put(", "patch(", "delete(", "route("]
                        .iter()
                        .any(|tok| source.contains(tok)))
        }
        LANG_GO => [
            ".GET(",
            ".POST(",
            ".PUT(",
            ".PATCH(",
            ".DELETE(",
            ".Get(",
            ".Post(",
            ".Put(",
            ".Patch(",
            ".Delete(",
            ".HandleFunc(",
            ".Handle(",
        ]
        .iter()
        .any(|tok| source.contains(tok)),
        _ => false,
    }
}

fn extract_routes(path: &str, lang: &'static str, source: &str) -> Vec<RouteUnit> {
    if !has_route_hint(lang, source) {
        return Vec::new();
    }
    let lines: Vec<&str> = source.lines().collect();
    let dir_prefix = parent_dir_prefix(path);
    let builder: fn(&[&str], usize, &str) -> Option<RouteUnit> = match lang {
        LANG_PYTHON => build_py_route,
        LANG_TYPESCRIPT | LANG_JAVASCRIPT => build_js_route,
        LANG_RUST => build_rust_route,
        LANG_GO => build_go_route,
        _ => return Vec::new(),
    };
    (0..lines.len())
        .filter_map(|idx| builder(&lines, idx, &dir_prefix))
        .collect()
}

fn extract_config_wiring_markers(source: &str) -> BTreeSet<String> {
    let has_hint = [
        "_config",
        "_settings",
        "_telemetry",
        "_tracing",
        "_logging",
        "register_metrics",
        "AppConfig",
        "Config::from_env",
    ]
    .iter()
    .any(|tok| source.contains(tok));
    if !has_hint {
        return BTreeSet::new();
    }
    let Some(re) = CONFIG_WIRING_MARKER_RE.as_ref() else {
        return BTreeSet::new();
    };
    source
        .lines()
        .map(str::trim)
        .filter(|trimmed| !trimmed.starts_with('#') && !trimmed.starts_with("//"))
        .flat_map(|trimmed| re.captures_iter(trimmed))
        .map(|cap| cap[1].to_string())
        .collect()
}

fn extract_named_units(
    path: &str,
    source: &str,
    re: Option<&Regex>,
    collect_markers: bool,
) -> Vec<NamedUnit> {
    let Some(re) = re else {
        return Vec::new();
    };
    let lines: Vec<&str> = source.lines().collect();
    let dir_prefix = parent_dir_prefix(path);
    let norm_file = normalize_rel_path(path);
    lines
        .iter()
        .enumerate()
        .filter_map(|(idx, line)| {
            let cap = re.captures(line)?;
            let mut markers = BTreeSet::new();
            if collect_markers {
                let slice = &lines[idx..(idx + 9).min(lines.len())];
                collect_body_auth_calls(slice, &mut markers);
                markers.extend(extract_config_wiring_markers(&slice.join("\n")));
            }
            Some(NamedUnit {
                file: norm_file.clone(),
                dir_prefix: dir_prefix.clone(),
                symbol: cap[1].to_string(),
                line: idx + 1,
                markers,
            })
        })
        .collect()
}

/// Extracts string-literal config keys read via `config.get("...")`, `settings.get("...")`,
/// `config["..."]`, `cfg.get("...")`, or `viper.Get*("...")`.
pub(crate) fn extract_config_keys(source: &str) -> BTreeSet<String> {
    let Some(re) = CONFIG_KEY_RE.as_ref() else {
        return BTreeSet::new();
    };
    source
        .lines()
        .map(str::trim)
        .filter(|trimmed| !trimmed.starts_with('#') && !trimmed.starts_with("//"))
        .flat_map(|trimmed| re.captures_iter(trimmed))
        .flat_map(|cap| (1..=3).filter_map(move |i| cap.get(i).map(|m| m.as_str().to_string())))
        .collect()
}

fn top_supported_marker(marker_sets: &[BTreeSet<String>]) -> Option<(String, usize)> {
    let total = marker_sets.len();
    if total < MIN_CONVENTION_SAMPLES {
        return None;
    }
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for set in marker_sets {
        for marker in set {
            *counts.entry(marker.as_str()).or_insert(0) += 1;
        }
    }
    counts
        .into_iter()
        .filter(|(_, count)| (*count as f64 / total as f64) >= MIN_CONVENTION_SUPPORT)
        .max_by(|(ma, ca), (mb, cb)| ca.cmp(cb).then_with(|| mb.cmp(ma)))
        .map(|(marker, count)| (marker.to_string(), count))
}

fn mine_majority_markers(
    groups: BTreeMap<SiblingGroupKey, Vec<BTreeSet<String>>>,
    kind: &'static str,
    verb: &str,
) -> Vec<SiblingInvariant> {
    groups
        .into_iter()
        .filter_map(|(family, sets)| {
            let total = sets.len();
            let (marker, count) = top_supported_marker(&sets)?;
            let ratio = count as f64 / total as f64;
            Some(SiblingInvariant {
                description: format!(
                    "{:.1}% ({count}/{total}) of {} {}s in `{}` {verb} `{marker}`",
                    ratio * 100.0,
                    family.lang,
                    family.family.as_str(),
                    family.dir_prefix
                ),
                family,
                kind,
                marker,
                support_ratio: ratio,
                sample_count: total,
            })
        })
        .collect()
}

struct RegistryIndex<'a> {
    norm_path: String,
    lang: &'static str,
    dir_prefix: String,
    is_registry: bool,
    content: &'a str,
    word_counts: HashMap<&'a str, usize>,
}

impl<'a> RegistryIndex<'a> {
    fn from_file(
        norm_path: String,
        lang: &'static str,
        is_registry: bool,
        content: &'a str,
    ) -> Self {
        let dir_prefix = parent_dir_prefix(&norm_path);
        let word_counts = count_ident_words(content);
        Self {
            norm_path,
            lang,
            dir_prefix,
            is_registry,
            content,
            word_counts,
        }
    }

    fn symbol_count(&self, sym: &str) -> usize {
        if sym.is_empty() {
            return 0;
        }
        if sym.bytes().all(is_ident_byte) {
            self.word_counts.get(sym).copied().unwrap_or(0)
        } else {
            word_occurrences(self.content, sym)
        }
    }
}

fn count_ident_words(text: &str) -> HashMap<&str, usize> {
    let bytes = text.as_bytes();
    let mut counts: HashMap<&str, usize> = HashMap::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if is_ident_byte(bytes[i]) {
            let start = i;
            i += 1;
            while i < bytes.len() && is_ident_byte(bytes[i]) {
                i += 1;
            }
            *counts.entry(&text[start..i]).or_insert(0) += 1;
        } else {
            i += 1;
        }
    }
    counts
}

fn build_registry_index(files: &[(String, String)]) -> Vec<RegistryIndex<'_>> {
    files
        .iter()
        .filter_map(|(raw_path, content)| {
            let norm = normalize_rel_path(raw_path);
            let lang = lang_for_path(&norm)?;
            let is_registry = is_registry_filename(&norm);
            (is_registry || is_rust_bin_root(&norm))
                .then(|| RegistryIndex::from_file(norm, lang, is_registry, content))
        })
        .collect()
}

fn score_registry_candidate(
    family: &SiblingGroupKey,
    members: &[(String, String)],
    entry: &RegistryIndex<'_>,
) -> Option<(String, usize, (u8, usize))> {
    let matched = members
        .iter()
        .filter(|(f, sym)| entry.symbol_count(sym) >= if f == &entry.norm_path { 2 } else { 1 })
        .count();
    ((matched as f64 / members.len() as f64) >= MIN_CONVENTION_SUPPORT).then(|| {
        let rank = (
            u8::from(entry.dir_prefix != family.dir_prefix),
            entry.norm_path.len(),
        );
        (entry.norm_path.clone(), matched, rank)
    })
}

fn score_self_registry(
    family: &SiblingGroupKey,
    members: &[(String, String)],
    files: &[(String, String)],
) -> Option<(String, usize, (u8, usize))> {
    let first_file = &members.first()?.0;
    if is_registry_filename(first_file) || !members.iter().all(|(f, _)| f == first_file) {
        return None;
    }
    let (_, content) = files
        .iter()
        .find(|(raw, _)| normalize_rel_path(raw) == *first_file)?;
    let single = RegistryIndex::from_file(first_file.clone(), family.lang, false, content);
    score_registry_candidate(family, members, &single)
}

fn best_registry_match(
    family: &SiblingGroupKey,
    members: &[(String, String)],
    files: &[(String, String)],
    registry_index: &[RegistryIndex<'_>],
) -> Option<(String, usize)> {
    let allow_same = family.family != SiblingFamilyKind::ModuleFile;
    let indexed_best = registry_index
        .iter()
        .filter(|entry| {
            entry.lang == family.lang
                && entry.is_registry
                && (allow_same || !members.iter().any(|(f, _)| f == &entry.norm_path))
        })
        .filter_map(|entry| score_registry_candidate(family, members, entry))
        .max_by(|(_, ma, da), (_, mb, db)| ma.cmp(mb).then_with(|| db.cmp(da)));
    let self_best = allow_same
        .then(|| score_self_registry(family, members, files))
        .flatten();
    [indexed_best, self_best]
        .into_iter()
        .flatten()
        .max_by(|(_, ma, da), (_, mb, db)| ma.cmp(mb).then_with(|| db.cmp(da)))
        .map(|(reg, matched, _)| (reg, matched))
}

fn checkable_module_stem(norm_path: &str, allowlist: &SiblingAllowlist) -> Option<String> {
    let stem = file_stem_str(norm_path);
    (!is_registry_filename(norm_path)
        && !allowlist.is_path_allowed(norm_path)
        && !allowlist.is_symbol_allowed(&stem))
    .then_some(stem)
}

#[derive(Default)]
struct CollectedGroups {
    auth_routes: BTreeMap<SiblingGroupKey, Vec<BTreeSet<String>>>,
    registrations: BTreeMap<SiblingGroupKey, Vec<(String, String)>>,
    config_wiring: BTreeMap<SiblingGroupKey, Vec<BTreeSet<String>>>,
}

impl CollectedGroups {
    fn ingest_routes(
        &mut self,
        entry: (&str, &str),
        lang: &'static str,
        allowlist: &SiblingAllowlist,
    ) {
        let valid = extract_routes(entry.0, lang, entry.1)
            .into_iter()
            .filter(|r| !r.is_exempt(allowlist));
        for route in valid {
            let key = SiblingGroupKey {
                dir_prefix: route.dir_prefix,
                lang,
                family: SiblingFamilyKind::RouteHandler,
            };
            self.auth_routes
                .entry(key)
                .or_default()
                .push(route.auth_markers);
        }
    }

    fn ingest_registrations(
        &mut self,
        entry: (&str, &str),
        lang: &'static str,
        allowlist: &SiblingAllowlist,
    ) {
        let has_cmd_hint = entry.1.contains("cmd_")
            || entry.1.contains("cmd")
            || entry.1.contains("Cmd")
            || entry.1.contains("Command")
            || entry.1.contains("_command");
        let has_class_hint =
            entry.1.contains("struct") || entry.1.contains("class") || entry.1.contains("type");
        for (family, re, should_scan) in [
            (
                SiblingFamilyKind::CommandHandler,
                CMD_DEF_RE.as_ref(),
                has_cmd_hint,
            ),
            (
                SiblingFamilyKind::ClassDefinition,
                CLASS_DEF_RE.as_ref(),
                has_class_hint,
            ),
        ] {
            if !should_scan {
                continue;
            }
            for unit in extract_named_units(entry.0, entry.1, re, false)
                .into_iter()
                .filter(|u| {
                    !allowlist.is_path_allowed(&u.file) && !allowlist.is_symbol_allowed(&u.symbol)
                })
            {
                self.registrations
                    .entry(SiblingGroupKey {
                        dir_prefix: unit.dir_prefix,
                        lang,
                        family,
                    })
                    .or_default()
                    .push((unit.file, unit.symbol));
            }
        }
        if let Some(stem) = checkable_module_stem(entry.0, allowlist) {
            let key = SiblingGroupKey {
                dir_prefix: parent_dir_prefix(entry.0),
                lang,
                family: SiblingFamilyKind::ModuleFile,
            };
            self.registrations
                .entry(key.clone())
                .or_default()
                .push((entry.0.to_string(), stem));
            self.config_wiring
                .entry(key)
                .or_default()
                .push(extract_config_wiring_markers(entry.1));
        }
    }

    fn ingest_services(
        &mut self,
        entry: (&str, &str),
        lang: &'static str,
        allowlist: &SiblingAllowlist,
    ) {
        if !is_service_dir(&parent_dir_prefix(entry.0))
            || (!entry.1.contains("handle_")
                && !entry.1.contains("process_")
                && !entry.1.contains("execute_"))
        {
            return;
        }
        let svcs = extract_named_units(entry.0, entry.1, SERVICE_DEF_RE.as_ref(), true)
            .into_iter()
            .filter(|s| {
                !allowlist.is_path_allowed(&s.file) && !allowlist.is_symbol_allowed(&s.symbol)
            });
        for svc in svcs {
            let key = SiblingGroupKey {
                dir_prefix: svc.dir_prefix,
                lang,
                family: SiblingFamilyKind::ServiceHandler,
            };
            self.config_wiring.entry(key).or_default().push(svc.markers);
        }
    }
}

/// Mines high-support (`>= 95%`, `>= 8` samples) sibling invariants using default allowlist exclusions.
pub fn mine_sibling_invariants(files: &[(String, String)]) -> Vec<SiblingInvariant> {
    mine_sibling_invariants_with_allowlist(files, &SiblingAllowlist::with_defaults())
}

/// Mines high-support (`>= 95%`, `>= 8` samples) sibling invariants across `(dir_prefix, lang, family)` groups.
pub fn mine_sibling_invariants_with_allowlist(
    files: &[(String, String)],
    allowlist: &SiblingAllowlist,
) -> Vec<SiblingInvariant> {
    let mut groups = CollectedGroups::default();
    for (raw_path, content) in files.iter().take(MAX_CONVENTION_FILES) {
        let path = normalize_rel_path(raw_path);
        if crate::testgate::is_test_path(&path) {
            continue;
        }
        let Some(lang) = lang_for_path(&path) else {
            continue;
        };
        groups.ingest_routes((&path, content), lang, allowlist);
        groups.ingest_registrations((&path, content), lang, allowlist);
        groups.ingest_services((&path, content), lang, allowlist);
    }
    let mut invariants = Vec::new();
    invariants.extend(mine_majority_markers(
        groups.auth_routes,
        KIND_AUTH_GUARD,
        "guard with",
    ));
    invariants.extend(mine_majority_markers(
        groups.config_wiring,
        KIND_CONFIG_WIRING,
        "wire",
    ));
    let registry_index = build_registry_index(files);
    for (family, members) in groups.registrations {
        if members.len() < MIN_CONVENTION_SAMPLES {
            continue;
        }
        let Some((reg_path, matched)) =
            best_registry_match(&family, &members, files, &registry_index)
        else {
            continue;
        };
        let total = members.len();
        let ratio = matched as f64 / total as f64;
        invariants.push(SiblingInvariant {
            description: format!(
                "{:.1}% ({matched}/{total}) of {} {}s in `{}` are registered in `{reg_path}`",
                ratio * 100.0,
                family.lang,
                family.family.as_str(),
                family.dir_prefix
            ),
            family,
            kind: KIND_REGISTRATION,
            marker: reg_path,
            support_ratio: ratio,
            sample_count: total,
        });
    }
    invariants.sort_by(|a, b| {
        a.family
            .cmp(&b.family)
            .then_with(|| a.kind.cmp(b.kind))
            .then_with(|| a.marker.cmp(&b.marker))
    });
    invariants
}

struct CheckCtx<'a> {
    path: &'a str,
    content: &'a str,
    all_files: &'a [(String, String)],
    allowlist: &'a SiblingAllowlist,
}

impl CheckCtx<'_> {
    fn file_text(&self, target: &str) -> Option<&str> {
        let norm = normalize_rel_path(target);
        self.all_files
            .iter()
            .find(|(p, _)| normalize_rel_path(p) == norm)
            .map(|(_, content)| content.as_str())
    }

    fn check_route(&self, inv: &SiblingInvariant) -> Vec<String> {
        extract_routes(self.path, inv.family.lang, self.content)
            .into_iter()
            .filter(|r| !r.is_exempt(self.allowlist) && !r.auth_markers.contains(&inv.marker))
            .map(|r| {
                format!(
                    "{}:{}: loki/sibling-deviation: route `{}` (`{}`) is missing sibling auth guard `{}` \
                     ({:.0}% of {} siblings in `{}` require it) \
                     | Fix: add `{}` to `{}` or mark the handler with `@public_route`/`@allow_anonymous` or `.loki/loki.json` allowlist.",
                    self.path, r.line, r.route_path, r.symbol, inv.marker, inv.support_ratio * 100.0,
                    inv.sample_count, inv.family.dir_prefix, inv.marker, r.symbol
                )
            })
            .collect()
    }

    fn check_named_reg(
        &self,
        inv: &SiblingInvariant,
        reported: &mut HashSet<String>,
    ) -> Vec<String> {
        let re = if inv.family.family == SiblingFamilyKind::CommandHandler {
            CMD_DEF_RE.as_ref()
        } else {
            CLASS_DEF_RE.as_ref()
        };
        let Some(reg_content) = self.file_text(&inv.marker) else {
            return Vec::new();
        };
        let needed = if normalize_rel_path(&inv.marker) == self.path {
            2
        } else {
            1
        };
        extract_named_units(self.path, self.content, re, false)
            .into_iter()
            .filter(|u| {
                !self.allowlist.is_symbol_allowed(&u.symbol)
                    && word_occurrences(reg_content, &u.symbol) < needed
            })
            .map(|u| {
                reported.insert(inv.marker.clone());
                format!(
                    "{}:{}: loki/sibling-deviation: {} `{}` is not registered in `{}` \
                     ({:.0}% of {} siblings in `{}` are registered there) \
                     | Fix: register `{}` in `{}` or allowlist it in `.loki/loki.json`.",
                    self.path,
                    u.line,
                    inv.family.family.as_str(),
                    u.symbol,
                    inv.marker,
                    inv.support_ratio * 100.0,
                    inv.sample_count,
                    inv.family.dir_prefix,
                    u.symbol,
                    inv.marker
                )
            })
            .collect()
    }

    fn check_module(&self, inv: &SiblingInvariant, reported: &HashSet<String>) -> Vec<String> {
        let Some(stem) = checkable_module_stem(self.path, self.allowlist) else {
            return Vec::new();
        };
        if inv.kind == KIND_REGISTRATION {
            let skip = reported.contains(&inv.marker)
                || normalize_rel_path(&inv.marker) == self.path
                || self
                    .file_text(&inv.marker)
                    .is_none_or(|c| word_occurrences(c, &stem) > 0)
                || self.all_files.iter().any(|(raw_path, content)| {
                    let norm = normalize_rel_path(raw_path);
                    norm != self.path
                        && is_alternate_module_registry(&inv.family, &norm)
                        && word_occurrences(content, &stem) > 0
                });
            if skip {
                return Vec::new();
            }
            return vec![format!(
                "{}:1: loki/sibling-deviation: module `{stem}` is not registered in `{}` \
                 ({:.0}% of {} siblings in `{}` are registered there) \
                 | Fix: register `{stem}` in `{}` or allowlist it in `.loki/loki.json`.",
                self.path,
                inv.marker,
                inv.support_ratio * 100.0,
                inv.sample_count,
                inv.family.dir_prefix,
                inv.marker
            )];
        }
        if inv.kind == KIND_CONFIG_WIRING
            && !extract_config_wiring_markers(self.content).contains(&inv.marker)
        {
            return vec![format!(
                "{}:1: loki/sibling-deviation: module `{stem}` is missing sibling config/init wiring `{}` \
                 ({:.0}% of {} siblings in `{}` wire it) \
                 | Fix: wire `{}` in `{}` or allowlist it in `.loki/loki.json`.",
                self.path,
                inv.marker,
                inv.support_ratio * 100.0,
                inv.sample_count,
                inv.family.dir_prefix,
                inv.marker,
                self.path
            )];
        }
        Vec::new()
    }

    fn check_service(&self, inv: &SiblingInvariant) -> Vec<String> {
        if !is_service_dir(&inv.family.dir_prefix) {
            return Vec::new();
        }
        extract_named_units(self.path, self.content, SERVICE_DEF_RE.as_ref(), true)
            .into_iter()
            .filter(|s| !self.allowlist.is_symbol_allowed(&s.symbol) && !s.markers.contains(&inv.marker))
            .map(|s| {
                format!(
                    "{}:{}: loki/sibling-deviation: service handler `{}` is missing sibling wiring `{}` \
                     ({:.0}% of {} siblings in `{}` wire it) \
                     | Fix: wire `{}` or allowlist `{}` in `.loki/loki.json`.",
                    self.path, s.line, s.symbol, inv.marker, inv.support_ratio * 100.0,
                    inv.sample_count, inv.family.dir_prefix, inv.marker, s.symbol
                )
            })
            .collect()
    }
}

/// Checks `path` against mined sibling invariants matching its exact `SiblingGroupKey`.
pub fn check_sibling_deviations(
    path: &str,
    content: &str,
    all_files: &[(String, String)],
    invariants: &[SiblingInvariant],
    allowlist: &SiblingAllowlist,
) -> Vec<String> {
    let norm_path = normalize_rel_path(path);
    if invariants.is_empty()
        || crate::testgate::is_test_path(&norm_path)
        || allowlist.is_path_allowed(&norm_path)
    {
        return Vec::new();
    }
    let Some(lang) = lang_for_path(&norm_path) else {
        return Vec::new();
    };
    let dir_prefix = parent_dir_prefix(&norm_path);
    let ctx = CheckCtx {
        path: &norm_path,
        content,
        all_files,
        allowlist,
    };
    let mut reported = HashSet::new();
    let mut findings = Vec::new();
    for inv in invariants
        .iter()
        .filter(|inv| inv.family.dir_prefix == dir_prefix && inv.family.lang == lang)
    {
        let hits = match (inv.family.family, inv.kind) {
            (SiblingFamilyKind::RouteHandler, KIND_AUTH_GUARD) => ctx.check_route(inv),
            (
                SiblingFamilyKind::CommandHandler | SiblingFamilyKind::ClassDefinition,
                KIND_REGISTRATION,
            ) => ctx.check_named_reg(inv, &mut reported),
            (SiblingFamilyKind::ModuleFile, _) => ctx.check_module(inv, &reported),
            (SiblingFamilyKind::ServiceHandler, KIND_CONFIG_WIRING) => ctx.check_service(inv),
            _ => Vec::new(),
        };
        findings.extend(hits);
    }
    findings
}

/// Formats TARMAQ rules, error conventions, and mined sibling invariants as text or JSON.
pub fn format_report_with_siblings(
    rules: &[CochangeRule],
    conventions: &[RepoConvention],
    siblings: &[SiblingInvariant],
    as_json: bool,
) -> String {
    if as_json {
        let sib_json: Vec<Value> = siblings
            .iter()
            .map(|inv| {
                json!({
                    "dir_prefix": inv.family.dir_prefix,
                    "lang": inv.family.lang,
                    "family": inv.family.family.as_str(),
                    "kind": inv.kind,
                    "marker": inv.marker,
                    "description": inv.description,
                    "support_ratio": (inv.support_ratio * 1000.0).round() / 1000.0,
                    "sample_count": inv.sample_count,
                })
            })
            .collect();
        let mut parsed: Value = serde_json::from_str(&format_report(rules, conventions, true))
            .unwrap_or_else(|_| json!({}));
        if let Some(obj) = parsed.as_object_mut() {
            obj.insert("sibling_invariants".to_string(), Value::Array(sib_json));
        }
        return serde_json::to_string_pretty(&parsed).unwrap_or_else(|_| "{}".to_string());
    }

    let mut lines = Vec::new();
    if !rules.is_empty() || !conventions.is_empty() {
        lines.push(format_report(rules, conventions, false));
    }
    if !siblings.is_empty() {
        lines.push("Sibling invariants (>=95% support):".to_string());
        for inv in siblings {
            lines.push(format!(
                "  - [{} | {} {} {}] {}",
                inv.kind,
                inv.family.dir_prefix,
                inv.family.lang,
                inv.family.family.as_str(),
                inv.description
            ));
        }
    }
    if lines.is_empty() {
        return "No high-confidence co-change rules or repo conventions found.".to_string();
    }
    lines.join("\n")
}

/// Loads tracked source files at git revision `rev` (falls back to working-tree tracked files).
pub fn load_sources_at_rev(root: &Path, rev: &str) -> Vec<(String, String)> {
    let deadline = Deadline::after(4.0);
    let Ok(raw) = git_output(root, &["ls-tree", "-r", "--name-only", rev], deadline, None) else {
        return load_tracked_sources(root);
    };
    let paths: Vec<String> = String::from_utf8_lossy(&raw)
        .lines()
        .filter(|rel| lang_for_path(rel).is_some())
        .take(MAX_CONVENTION_FILES)
        .map(String::from)
        .collect();
    if paths.is_empty() {
        return Vec::new();
    }
    let rel_refs: Vec<&str> = paths.iter().map(String::as_str).collect();
    let Ok(blobs) = crate::git::texts_at(root, rev, &rel_refs, deadline) else {
        return load_tracked_sources(root);
    };
    blobs
        .into_iter()
        .collect::<BTreeMap<_, _>>()
        .into_iter()
        .collect()
}

/// Loads committed `HEAD` tracked sources so working-tree edits cannot dilute `>= 95%` support.
pub fn load_head_tracked_sources(root: &Path) -> Vec<(String, String)> {
    load_sources_at_rev(root, "HEAD")
}

fn record_porcelain_line(
    line: &str,
    dirty_head: &mut BTreeSet<String>,
    removed_from_head: &mut BTreeSet<String>,
) {
    let Some((status, raw_rest)) = line.as_bytes().get(..2).zip(line.get(3..)) else {
        return;
    };
    let rest = raw_rest.trim().trim_matches('"');
    if matches!(status[0], b'R' | b'C') || matches!(status[1], b'R' | b'C') {
        if let Some((old_p, new_p)) = rest.split_once(" -> ") {
            let old_norm = normalize_rel_path(old_p.trim_matches('"'));
            let new_norm = normalize_rel_path(new_p.trim_matches('"'));
            if lang_for_path(&old_norm).is_some() {
                dirty_head.insert(old_norm);
            }
            if lang_for_path(&new_norm).is_some() {
                removed_from_head.insert(new_norm);
            }
        }
        return;
    }
    let norm = normalize_rel_path(rest);
    if lang_for_path(&norm).is_none() {
        return;
    }
    if status[0] == b'A' {
        removed_from_head.insert(norm);
    } else {
        dirty_head.insert(norm);
    }
}

/// Loads `HEAD` tracked sources while reusing already-read working-tree files for clean paths.
pub fn load_head_sources_reusing_working(
    root: &Path,
    working: &[(String, String)],
) -> Vec<(String, String)> {
    let deadline = Deadline::after(4.0);
    let Ok(raw) = git_output(
        root,
        &["status", "--porcelain", "--untracked-files=no"],
        deadline,
        None,
    ) else {
        return load_head_tracked_sources(root);
    };
    let mut dirty_head = BTreeSet::new();
    let mut removed_from_head = BTreeSet::new();
    for line in String::from_utf8_lossy(&raw).lines() {
        record_porcelain_line(line, &mut dirty_head, &mut removed_from_head);
    }
    if dirty_head.is_empty() && removed_from_head.is_empty() {
        return working.to_vec();
    }
    let mut by_path: BTreeMap<String, String> = working
        .iter()
        .map(|(p, c)| (normalize_rel_path(p), c.clone()))
        .collect();
    for added in &removed_from_head {
        by_path.remove(added);
    }
    if !dirty_head.is_empty() {
        let refs: Vec<&str> = dirty_head.iter().map(String::as_str).collect();
        let Ok(mut blobs) = crate::git::texts_at(root, "HEAD", &refs, deadline) else {
            return load_head_tracked_sources(root);
        };
        for path in dirty_head {
            if let Some(content) = blobs.remove(&path) {
                by_path.insert(path, content);
            } else {
                by_path.remove(&path);
            }
        }
    }
    by_path.into_iter().collect()
}

fn is_scoped_rev_path(
    rel: &str,
    touched_dirs: &HashSet<(String, &'static str)>,
    touched_langs: &HashSet<&'static str>,
) -> bool {
    let norm = normalize_rel_path(rel);
    let Some(lang) = lang_for_path(&norm) else {
        return false;
    };
    if touched_dirs.contains(&(parent_dir_prefix(&norm), lang)) {
        return true;
    }
    if !touched_langs.contains(lang) {
        return false;
    }
    let name = Path::new(&norm)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    is_registry_filename(&norm)
        || is_rust_bin_root(&norm)
        || matches!(name, "__main__.py" | "main.go")
}

/// Loads tracked source files at `rev` scoped to directories touched by `changed_files` plus registries.
pub fn load_sources_at_rev_for_touched(
    root: &Path,
    rev: &str,
    changed_files: &[String],
) -> Vec<(String, String)> {
    let touched_dirs: HashSet<(String, &'static str)> = changed_files
        .iter()
        .filter_map(|rel| {
            let norm = normalize_rel_path(rel);
            (!crate::testgate::is_test_path(&norm))
                .then(|| lang_for_path(&norm).map(|lang| (parent_dir_prefix(&norm), lang)))
                .flatten()
        })
        .collect();
    if touched_dirs.is_empty() {
        return Vec::new();
    }
    let touched_langs: HashSet<&'static str> = touched_dirs.iter().map(|(_, lang)| *lang).collect();
    let deadline = Deadline::after(4.0);
    let Ok(raw) = git_output(root, &["ls-tree", "-r", "--name-only", rev], deadline, None) else {
        return load_tracked_sources(root)
            .into_iter()
            .filter(|(p, _)| is_scoped_rev_path(p, &touched_dirs, &touched_langs))
            .collect();
    };
    let paths: Vec<String> = String::from_utf8_lossy(&raw)
        .lines()
        .filter(|rel| is_scoped_rev_path(rel, &touched_dirs, &touched_langs))
        .take(MAX_CONVENTION_FILES)
        .map(String::from)
        .collect();
    let rel_refs: Vec<&str> = paths.iter().map(String::as_str).collect();
    if rel_refs.is_empty() {
        return Vec::new();
    }
    crate::git::texts_at(root, rev, &rel_refs, deadline)
        .map(|blobs| {
            blobs
                .into_iter()
                .collect::<BTreeMap<_, _>>()
                .into_iter()
                .collect()
        })
        .unwrap_or_default()
}

/// Overlays current working-tree file contents onto `base_sources` for changed/added files.
pub fn overlay_working_tree_sources(
    root: &Path,
    base_sources: &[(String, String)],
    changed_files: &[String],
) -> Vec<(String, String)> {
    let mut by_path: BTreeMap<String, String> = base_sources
        .iter()
        .map(|(p, c)| (normalize_rel_path(p), c.clone()))
        .collect();
    for rel in changed_files {
        let norm = normalize_rel_path(rel);
        if lang_for_path(&norm).is_some()
            && let Ok(content) = std::fs::read_to_string(root.join(&norm))
        {
            by_path.insert(norm, content);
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

    #[test]
    fn mines_multilang_auth_guard_and_config_wiring_invariants() {
        let ts_files: Vec<(String, String)> = (1..=8)
            .map(|i| {
                (
                    format!("web/api/r{i}.ts"),
                    format!("router.get(\"/items/{i}\", requireAuth, listItem{i});\n"),
                )
            })
            .collect();
        let ts_inv = mine_sibling_invariants(&ts_files);
        assert!(
            ts_inv.iter().any(|inv| {
                inv.kind == KIND_AUTH_GUARD
                    && inv.family.lang == LANG_TYPESCRIPT
                    && inv.marker == "requireAuth"
            }),
            "expected TS auth-guard invariant, got {ts_inv:?}"
        );
        let ts_hits = check_sibling_deviations(
            "web/api/r9.ts",
            "router.post(\"/items/9\", createItem9);\n",
            &ts_files,
            &ts_inv,
            &SiblingAllowlist::with_defaults(),
        );
        assert_eq!(ts_hits.len(), 1, "expected 1 TS deviation: {ts_hits:?}");
        assert!(ts_hits[0].contains("loki/sibling-deviation"));

        let go_files: Vec<(String, String)> = (1..=8)
            .map(|i| {
                (
                    format!("pkg/api/r{i}.go"),
                    format!(
                        "package api\nfunc reg{i}() {{ r.GET(\"/v1/r{i}\", requireAuth, handle{i}) }}\n"
                    ),
                )
            })
            .collect();
        let go_inv = mine_sibling_invariants(&go_files);
        assert!(
            go_inv
                .iter()
                .any(|inv| inv.kind == KIND_AUTH_GUARD && inv.family.lang == LANG_GO),
            "expected Go auth-guard invariant, got {go_inv:?}"
        );

        let worker_files: Vec<(String, String)> = (1..=8)
            .map(|i| {
                (
                    format!("src/workers/w{i}.py"),
                    format!("def run_{i}():\n    cfg = validate_config()\n    return cfg\n"),
                )
            })
            .collect();
        let worker_inv = mine_sibling_invariants(&worker_files);
        assert!(
            worker_inv
                .iter()
                .any(|inv| inv.kind == KIND_CONFIG_WIRING && inv.marker == "validate_config"),
            "expected config-wiring invariant, got {worker_inv:?}"
        );
        let worker_hits = check_sibling_deviations(
            "src/workers/w9.py",
            "def run_9():\n    return 42\n",
            &worker_files,
            &worker_inv,
            &SiblingAllowlist::with_defaults(),
        );
        assert_eq!(
            worker_hits.len(),
            1,
            "expected 1 config-wiring hit: {worker_hits:?}"
        );
    }
}
