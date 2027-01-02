//! Deterministic pre-PR gate (`loki pre-pr`):
//! - PR size & scope budget (warn >1,000 LOC, block >3,000 LOC / >50 files)
//! - Env-var, HTTP route-doc, hashed-requirements & Cloud Run deploy-spec wiring checks
//! - Changed-line/branch diff coverage + zero-exec diff-to-test pairing
//! - Local CI-parity runner & 3x shuffled new-test stress (via [`crate::ci_parity`])
//! - Tree-hash pass cache (`.loki/pre-pr-pass.json`) for shell-guard `git push` / `gh pr create` gating.

pub use crate::ci_parity::{WorkflowStep, discover_workflow_steps, parse_workflow_yaml};
use crate::ci_parity::{run_ci_parity_steps, run_stress_tests};
use crate::diffcov;
use crate::git::git_output;
use crate::proc::Deadline;
use regex::Regex;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::Path;
use std::sync::LazyLock;

pub const DEFAULT_WARN_LOC: usize = 1_000;
pub const DEFAULT_BLOCK_LOC: usize = 3_000;
pub const DEFAULT_BLOCK_FILES: usize = 50;

fn pass_cache_path(root: &Path) -> std::path::PathBuf {
    let identity = crate::compat::sha256_hex(crate::resolve(root).as_os_str().as_encoded_bytes())
        [..16]
        .to_string();
    let home = std::env::var_os("HOME")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    home.join(".cache/loki/pre-pr")
        .join(format!("{identity}.json"))
}

static ENV_READ_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r#"(?:os\.getenv|os\.environ\.get|std::env::var)\(\s*["']([A-Z][A-Z0-9_]{2,})["']|os\.environ\[["']([A-Z][A-Z0-9_]{2,})["']\]|process\.env\.([A-Z][A-Z0-9_]{2,})"#,
    )
    .ok()
});
static ROUTE_DEF_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"(?:@app|@router|router)\.(?:get|post|put|patch|delete)\(\s*["']([^"']+)["']"#)
        .ok()
});
static CONST_ASSIGN_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(concat!(
        r"^(?:pub(?:\([^)]*\))?\s+)?(?:(?:export\s+)?const\s+)?",
        r"([A-Z][A-Z0-9_]{2,})(?:\s*:\s*[^=]+)?\s*=\s*([^#;/\n]+)",
    ))
    .ok()
});

static BREAKING_STATUS_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?:status_code\s*=\s*(?:400|409|422)\b|\bHTTP_(?:400|409|422)\b|",
        r"StatusCode::(?:BAD_REQUEST|CONFLICT|UNPROCESSABLE_ENTITY))",
    ))
    .ok()
});

static MOCK_CALL_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:MagicMock|Mock\(|monkeypatch\b|patch(?:\.object|\.dict)?\(|jest\.fn|vi\.fn|sinon\.stub)",
    )
    .ok()
});

static ASSERTION_CALL_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\b(?:assert(?:_eq|_ne)?!\(|debug_assert(?:_eq|_ne)?!\(|assert\b|",
        r"self\.assert[A-Z]\w*\(|pytest\.raises\(|expect\(|require\.\w+\(|",
        r"t\.(?:Error|Errorf|Fatal|Fatalf)\()",
    ))
    .ok()
});

const SCATTERED_MIN_FILES: usize = 6;
const SCATTERED_MIN_DIRS: usize = 3;
const SCATTERED_MAX_MEDIAN_LINES: f64 = 15.0;
const MOCK_INFLATION_MIN_CALLS: usize = 6;
pub(crate) const SMALL_PATCH_EXEMPT_SLOC: usize = 20;
const MAX_TEST_REF_FILES: usize = 512;
const MAX_TEST_REF_FILE_BYTES: u64 = 256 * 1024;
const MAX_TEST_REF_IDENTIFIERS: usize = 50_000;
const SKIP_TEST_REF_DIRS: &[&str] = &[
    "target",
    "node_modules",
    "vendor",
    "dist",
    "build",
    "__pycache__",
];

const BUDGET_EXCLUDED_DIRS: &[&str] = &[".loki", ".claude", ".cursor", ".pi", ".ultron", "vendor"];
const BUDGET_EXCLUDED_LOCKFILES: &[&str] = &[
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "uv.lock",
    "poetry.lock",
];

fn is_budget_excluded_path(path: &str) -> bool {
    let clean = path.trim_start_matches("./");
    let mut segments = clean.split('/');
    let file_name = segments.next_back().unwrap_or(clean);
    if file_name.ends_with(".lock") || BUDGET_EXCLUDED_LOCKFILES.contains(&file_name) {
        return true;
    }
    segments.any(|dir| BUDGET_EXCLUDED_DIRS.contains(&dir))
}

/// Configuration for one `loki pre-pr` run.
#[derive(Debug, Clone)]
pub struct PrePrOptions {
    pub base: String,
    pub warn_loc: usize,
    pub block_loc: usize,
    pub block_files: usize,
    pub run_ci: bool,
    pub stress_tests: bool,
}

const DOC_FILE_EXTS: &[&str] = &[".md", ".mdx", ".rst", ".txt", ".adoc", ".org"];
const DOC_BASENAME_PREFIXES: &[&str] = &["readme", "changelog", "license", "contributing"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChurnCategory {
    Prod,
    Test,
    Doc,
    Other,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChurnBreakdown {
    pub prod_files: usize,
    pub prod_loc: usize,
    pub test_files: usize,
    pub test_loc: usize,
    pub doc_files: usize,
    pub doc_loc: usize,
    pub other_files: usize,
    pub other_loc: usize,
}

impl ChurnBreakdown {
    pub fn total_files(&self) -> usize {
        self.prod_files + self.test_files + self.doc_files + self.other_files
    }

    pub fn total_loc(&self) -> usize {
        self.prod_loc + self.test_loc + self.doc_loc + self.other_loc
    }

    pub fn format_summary(&self) -> String {
        let mut summary = format!(
            "prod {} LOC ({} files), test {} LOC ({} files), doc {} LOC ({} files)",
            self.prod_loc,
            self.prod_files,
            self.test_loc,
            self.test_files,
            self.doc_loc,
            self.doc_files,
        );
        if self.other_files > 0 {
            summary.push_str(&format!(
                ", other {} LOC ({} files)",
                self.other_loc, self.other_files
            ));
        }
        summary
    }

    fn record(&mut self, category: ChurnCategory, loc: usize) {
        match category {
            ChurnCategory::Prod => {
                self.prod_files += 1;
                self.prod_loc += loc;
            }
            ChurnCategory::Test => {
                self.test_files += 1;
                self.test_loc += loc;
            }
            ChurnCategory::Doc => {
                self.doc_files += 1;
                self.doc_loc += loc;
            }
            ChurnCategory::Other => {
                self.other_files += 1;
                self.other_loc += loc;
            }
        }
    }
}

pub fn classify_churn_path(path: &str) -> ChurnCategory {
    let clean = path.trim_start_matches("./");
    if crate::testgate::is_test_path(clean) {
        return ChurnCategory::Test;
    }
    let lower = clean.to_ascii_lowercase();
    let basename = lower.rsplit('/').next().unwrap_or(&lower);
    if DOC_FILE_EXTS.iter().any(|ext| lower.ends_with(ext))
        || lower.starts_with("docs/")
        || lower.starts_with("doc/")
        || DOC_BASENAME_PREFIXES
            .iter()
            .any(|prefix| basename.starts_with(prefix))
    {
        return ChurnCategory::Doc;
    }
    if crate::testgate::is_source_path(clean) {
        return ChurnCategory::Prod;
    }
    ChurnCategory::Other
}

fn record_numstat_into(
    numstat: &str,
    breakdown: &mut ChurnBreakdown,
    mut seen: Option<&mut BTreeSet<String>>,
) {
    for line in numstat.lines() {
        let mut parts = line.split('\t');
        let Some(add_s) = parts.next() else { continue };
        let Some(del_s) = parts.next() else { continue };
        let Some(path) = parts.next() else { continue };
        let normalized = normalize_numstat_path(path);
        if is_budget_excluded_path(&normalized) {
            continue;
        }
        let loc = add_s.parse::<usize>().unwrap_or(0) + del_s.parse::<usize>().unwrap_or(0);
        breakdown.record(classify_churn_path(&normalized), loc);
        if let Some(set) = seen.as_deref_mut() {
            set.insert(normalized);
        }
    }
}

pub fn compute_churn_breakdown(numstat: &str) -> ChurnBreakdown {
    let mut breakdown = ChurnBreakdown::default();
    record_numstat_into(numstat, &mut breakdown, None);
    breakdown
}

pub fn compute_churn_breakdown_with_untracked(
    root: &Path,
    numstat: &str,
    changed_files: &BTreeSet<String>,
) -> ChurnBreakdown {
    let mut breakdown = ChurnBreakdown::default();
    let mut seen = BTreeSet::new();
    record_numstat_into(numstat, &mut breakdown, Some(&mut seen));
    for rel in changed_files {
        let normalized = rel.trim_start_matches("./");
        if seen.contains(normalized) || is_budget_excluded_path(normalized) {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(root.join(normalized)) else {
            continue;
        };
        breakdown.record(classify_churn_path(normalized), text.lines().count());
    }
    breakdown
}

pub(crate) fn evaluate_pr_size_budget(
    breakdown: &ChurnBreakdown,
    warn_loc: usize,
    block_loc: usize,
    block_files: usize,
) -> (Vec<String>, Vec<String>) {
    let mut blocking = Vec::new();
    let mut warnings = Vec::new();
    let summary = breakdown.format_summary();
    if breakdown.prod_loc > block_loc || breakdown.prod_files > block_files {
        blocking.push(format!(
            "loki/pr-too-large: prod diff is {} LOC across {} files ({summary}; \
             budget: <={block_loc} prod LOC, <={block_files} prod files) \
             | Fix: split into smaller focused PRs before requesting review.",
            breakdown.prod_loc, breakdown.prod_files,
        ));
    } else if breakdown.prod_loc > warn_loc {
        warnings.push(format!(
            "loki/pr-size-warn: prod diff is {} LOC across {} files ({summary}; \
             warn threshold: {warn_loc} prod LOC)",
            breakdown.prod_loc, breakdown.prod_files,
        ));
    }
    (blocking, warnings)
}

/// Complete report produced by `loki pre-pr`.
#[derive(Debug, Clone, Default)]
pub struct PrePrReport {
    pub blocking: Vec<String>,
    pub warnings: Vec<String>,
    pub not_checked: Vec<String>,
    pub changed_files: usize,
    pub total_loc: usize,
    pub churn: ChurnBreakdown,
    pub tree_sha256: String,
}

impl PrePrReport {
    pub fn passed(&self) -> bool {
        self.blocking.is_empty()
    }
}

/// Parses `git diff --numstat` and evaluates PR size & file-count budgets against production churn.
pub fn check_pr_size_budget(
    numstat: &str,
    warn_loc: usize,
    block_loc: usize,
    block_files: usize,
) -> (usize, usize, Vec<String>, Vec<String>) {
    let breakdown = compute_churn_breakdown(numstat);
    let (blocking, warnings) =
        evaluate_pr_size_budget(&breakdown, warn_loc, block_loc, block_files);
    (
        breakdown.total_files(),
        breakdown.total_loc(),
        blocking,
        warnings,
    )
}

fn extract_added_env_vars(diff_u0: &str) -> BTreeSet<String> {
    let mut vars = BTreeSet::new();
    let Some(re) = ENV_READ_RE.as_ref() else {
        return vars;
    };
    for line in diff_u0.lines() {
        let Some(added) = line.strip_prefix('+') else {
            continue;
        };
        if line.starts_with("+++") {
            continue;
        }
        for cap in re.captures_iter(added) {
            for idx in 1..=3 {
                if let Some(m) = cap.get(idx)
                    && !m.as_str().starts_with("LOKI_")
                {
                    vars.insert(m.as_str().to_string());
                }
            }
        }
    }
    vars
}

fn extract_added_routes(diff_u0: &str) -> BTreeSet<String> {
    let mut routes = BTreeSet::new();
    let Some(re) = ROUTE_DEF_RE.as_ref() else {
        return routes;
    };
    for line in diff_u0.lines() {
        if let Some(added) = line.strip_prefix('+')
            && !line.starts_with("+++")
        {
            for cap in re.captures_iter(added) {
                if let Some(m) = cap.get(1) {
                    routes.insert(m.as_str().to_string());
                }
            }
        }
    }
    routes
}

const MAX_DOCS_CORPUS_FILES: usize = 60;
const MAX_DOC_FILE_BYTES: u64 = 256 * 1024;

fn is_priority_doc_name(path: &Path) -> bool {
    let lower = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    [
        "config",
        "setting",
        "option",
        "env",
        "deploy",
        "reference",
        "index",
        "changelog",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

fn push_dir_doc_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let ok_ext = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| {
                matches!(
                    ext.to_ascii_lowercase().as_str(),
                    "rst" | "md" | "mdx" | "txt"
                )
            });
        if path.is_file()
            && ok_ext
            && entry
                .metadata()
                .is_ok_and(|m| m.len() <= MAX_DOC_FILE_BYTES)
        {
            out.push(path);
        }
    }
}

fn collect_bounded_docs_paths(root: &Path) -> Vec<std::path::PathBuf> {
    let docs_dir = root.join("docs");
    let Ok(entries) = std::fs::read_dir(&docs_dir) else {
        return Vec::new();
    };
    let mut paths = Vec::new();
    push_dir_doc_files(&docs_dir, &mut paths);
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let dir_name = name.to_string_lossy();
        if path.is_dir()
            && !dir_name.starts_with('.')
            && dir_name != "_build"
            && dir_name != "build"
        {
            push_dir_doc_files(&path, &mut paths);
        }
    }
    paths.sort_by(|a, b| {
        u8::from(!is_priority_doc_name(a))
            .cmp(&u8::from(!is_priority_doc_name(b)))
            .then_with(|| a.cmp(b))
    });
    paths.truncate(MAX_DOCS_CORPUS_FILES);
    paths
}

fn read_doc_and_deploy_corpus(root: &Path) -> String {
    let mut corpus = String::new();
    for rel in [
        "README.md",
        "README.rst",
        ".env.example",
        "docs/CHANGELOG-API.md",
        "docker-compose.yml",
        "docker-compose.yaml",
    ] {
        if let Ok(text) = std::fs::read_to_string(root.join(rel)) {
            corpus.push_str(&text);
            corpus.push('\n');
        }
    }
    for path in collect_bounded_docs_paths(root) {
        if path.file_name().and_then(|n| n.to_str()) == Some("CHANGELOG-API.md") {
            continue;
        }
        if let Ok(text) = std::fs::read_to_string(path) {
            corpus.push_str(&text);
            corpus.push('\n');
        }
    }
    for dir_name in ["infra", "deploy", "scanner", ".github/workflows"] {
        let Ok(entries) = std::fs::read_dir(root.join(dir_name)) else {
            continue;
        };
        for entry in entries.flatten().take(30) {
            if let Ok(text) = std::fs::read_to_string(entry.path()) {
                corpus.push_str(&text);
                corpus.push('\n');
            }
        }
    }
    corpus
}

fn repo_uses_hashed_requirements(root: &Path) -> bool {
    ["requirements.txt", "backend/requirements.txt"]
        .iter()
        .any(|rel| {
            std::fs::read_to_string(root.join(rel))
                .is_ok_and(|text| text.contains("--hash=sha256:"))
        })
}

fn check_manifest_parity(
    root: &Path,
    changed_files: &[String],
    doc_corpus: &str,
    blocking: &mut Vec<String>,
    warnings: &mut Vec<String>,
) {
    if repo_uses_hashed_requirements(root) {
        for rel in changed_files {
            if rel.ends_with("requirements.txt")
                && let Ok(text) = std::fs::read_to_string(root.join(rel))
                && !text.contains("--hash=sha256:")
            {
                blocking.push(format!(
                    "{rel}:1: loki/unhashed-requirements: repo pins `--hash=sha256:` in requirements.txt \
                     but `{rel}` has no hashes | Fix: compile with `pip-compile --generate-hashes`."
                ));
            }
        }
    }
    let touched_cloudrun = changed_files.iter().any(|p| p.contains("cloudrun-service"));
    let image_only_update = doc_corpus.contains("services update --image")
        || (doc_corpus.contains("'services'")
            && doc_corpus.contains("'update'")
            && doc_corpus.contains("'--image'"));
    if touched_cloudrun && image_only_update {
        warnings.push(
            "loki/deploy-spec-unapplied: modified cloudrun-service YAML while deploy trigger uses \
             `services update --image` | Fix: use `gcloud run services replace` so service spec changes apply."
                .to_string(),
        );
    }
}

fn clean_const_literal(raw: &str) -> String {
    raw.trim()
        .trim_end_matches([';', ','])
        .trim()
        .trim_matches(['"', '\''])
        .to_string()
}

fn is_trivial_const_literal(val: &str) -> bool {
    val.is_empty()
        || matches!(
            val,
            "0" | "1" | "true" | "false" | "True" | "False" | "None" | "null"
        )
}

fn extract_changed_constants(diff_u0: &str) -> Vec<(String, String, String)> {
    let Some(re) = CONST_ASSIGN_RE.as_ref() else {
        return Vec::new();
    };
    let mut current_file = String::new();
    let mut removed: BTreeMap<(String, String), String> = BTreeMap::new();
    let mut added: BTreeMap<(String, String), String> = BTreeMap::new();

    for line in diff_u0.lines() {
        if let Some(path) = line.strip_prefix("+++ b/") {
            current_file = path.to_string();
            continue;
        }
        if current_file.ends_with(".md")
            || current_file.ends_with(".lock")
            || crate::testgate::is_test_path(&current_file)
        {
            continue;
        }
        let (is_add, body) = if let Some(rest) = line.strip_prefix('+')
            && !line.starts_with("+++")
        {
            (true, rest)
        } else if let Some(rest) = line.strip_prefix('-')
            && !line.starts_with("---")
        {
            (false, rest)
        } else {
            continue;
        };
        let Some(cap) = re.captures(body.trim()) else {
            continue;
        };
        let name = cap[1].to_string();
        let val = clean_const_literal(&cap[2]);
        if is_add {
            added.insert((current_file.clone(), name), val);
        } else {
            removed.insert((current_file.clone(), name), val);
        }
    }

    let mut changed = Vec::new();
    for ((file, name), old_val) in removed {
        let Some(new_val) = added.get(&(file, name.clone())) else {
            continue;
        };
        if old_val != *new_val && !is_trivial_const_literal(&old_val) {
            changed.push((name, old_val, new_val.clone()));
        }
    }
    changed
}

fn collect_untouched_docs(root: &Path, changed_files: &[String]) -> Vec<(String, String)> {
    let mut candidates: Vec<String> = vec![
        "README.md".into(),
        ".env.example".into(),
        "CHANGELOG.md".into(),
        "CHANGELOG-API.md".into(),
    ];
    if let Ok(entries) = std::fs::read_dir(root.join("docs")) {
        for entry in entries.flatten().take(40) {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("md")
                && let Some(name) = path.file_name().and_then(|n| n.to_str())
            {
                candidates.push(format!("docs/{name}"));
            }
        }
    }
    let mut out = Vec::new();
    for rel in candidates {
        if changed_files.iter().any(|c| c == &rel) {
            continue;
        }
        if let Ok(text) = std::fs::read_to_string(root.join(&rel)) {
            out.push((rel, text));
        }
    }
    out
}

fn check_stale_constant_docs(
    root: &Path,
    changed_files: &[String],
    changed_constants: &[(String, String, String)],
) -> Vec<String> {
    if changed_constants.is_empty() {
        return Vec::new();
    }
    let untouched_docs = collect_untouched_docs(root, changed_files);
    let mut warnings = Vec::new();
    for (name, old_val, new_val) in changed_constants {
        for (doc_rel, doc_text) in &untouched_docs {
            if !doc_text.contains(name.as_str()) || doc_text.contains(new_val.as_str()) {
                continue;
            }
            let msg = format!(
                concat!(
                    "loki/stale-constant-doc: constant `{}` changed ",
                    "(`{}` -> `{}`) but `{}` still references it ",
                    "| Fix: update `{}` if the documented value changed.",
                ),
                name, old_val, new_val, doc_rel, doc_rel,
            );
            warnings.push(msg);
        }
    }
    warnings
}

fn parse_numeric_const(val: &str) -> Option<f64> {
    val.replace('_', "").parse::<f64>().ok()
}

fn check_changelog_breaking_mismatch(
    diff_u0: &str,
    changed_constants: &[(String, String, String)],
) -> Option<String> {
    let mut current_file = String::new();
    let mut tagged_non_breaking = false;
    let mut added_client_error = false;
    let status_re = BREAKING_STATUS_RE.as_ref()?;

    for line in diff_u0.lines() {
        if let Some(path) = line.strip_prefix("+++ b/") {
            current_file = path.to_string();
            continue;
        }
        let Some(added) = line.strip_prefix('+') else {
            continue;
        };
        if line.starts_with("+++") {
            continue;
        }
        if current_file.contains("CHANGELOG") && added.to_ascii_lowercase().contains("non-breaking")
        {
            tagged_non_breaking = true;
        }
        if !current_file.ends_with(".md")
            && !crate::testgate::is_test_path(&current_file)
            && status_re.is_match(added)
        {
            added_client_error = true;
        }
    }
    if !tagged_non_breaking {
        return None;
    }
    let tightened_limit = changed_constants.iter().any(|(name, old_v, new_v)| {
        let is_limit = ["TTL", "LIFE", "LIMIT", "MAX_", "TIMEOUT"]
            .iter()
            .any(|tok| name.contains(tok));
        is_limit
            && parse_numeric_const(old_v)
                .zip(parse_numeric_const(new_v))
                .is_some_and(|(old_n, new_n)| new_n < old_n)
    });
    if !added_client_error && !tightened_limit {
        return None;
    }
    Some(
        "loki/changelog-breaking-mismatch: CHANGELOG tags this change as `Non-breaking` \
         while the diff adds a 400/409/422 error or tightens a TTL/limit constant \
         | Fix: re-evaluate compatibility tag."
            .to_string(),
    )
}

const SIBLING_DEVIATION_RULE: &str = "loki/sibling-deviation";
const UNEXERCISED_SURFACE_RULE: &str = "loki/unexercised-surface";

const CONFIG_SCHEMA_FILES: [&str; 16] = [
    "config.toml",
    "config.yaml",
    "config.yml",
    "config.json",
    "settings.py",
    "config.py",
    "src/config.py",
    "app/config.py",
    "app/settings.py",
    "config/default.json",
    "config/default.yaml",
    "config/default.yml",
    "config/default.toml",
    "config/settings.py",
    ".env.example",
    "README.md",
];

fn is_config_schema_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let name = Path::new(&lower)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    matches!(
        name,
        "config.rs"
            | "config.py"
            | "settings.py"
            | "config.ts"
            | "config.js"
            | "settings.ts"
            | "settings.js"
    ) || lower.ends_with(".toml")
        || lower.ends_with(".yaml")
        || lower.ends_with(".yml")
        || lower.ends_with(".json")
        || lower.ends_with(".md")
        || lower.ends_with(".rst")
        || lower.ends_with(".mdx")
        || lower.ends_with(".adoc")
        || lower.ends_with(".lock")
}

fn read_config_schema_corpus(root: &Path, doc_corpus: &str) -> Option<String> {
    let mut found = root.join("README.rst").is_file()
        || collect_bounded_docs_paths(root).iter().any(|p| {
            p.extension().and_then(|e| e.to_str()).is_some_and(|ext| {
                matches!(ext.to_ascii_lowercase().as_str(), "rst" | "md" | "mdx")
            })
        });
    let mut corpus = doc_corpus.to_string();
    for rel in CONFIG_SCHEMA_FILES {
        if let Ok(text) = std::fs::read_to_string(root.join(rel)) {
            found = true;
            corpus.push('\n');
            corpus.push_str(&text);
        }
    }
    for dir in [root.to_path_buf(), root.join("config")] {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten().take(40) {
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            let is_example =
                name.starts_with("config.example.") || name.starts_with("settings.example.");
            if is_example && let Ok(text) = std::fs::read_to_string(entry.path()) {
                found = true;
                corpus.push('\n');
                corpus.push_str(&text);
            }
        }
    }
    found.then_some(corpus)
}

fn extract_net_new_config_keys(
    diff_u0: &str,
    allowlist: &crate::conventions::SiblingAllowlist,
) -> BTreeSet<String> {
    let mut current_file = String::new();
    let mut added = BTreeSet::new();
    let mut removed = BTreeSet::new();
    for line in diff_u0.lines() {
        if let Some(path) = line.strip_prefix("+++ b/") {
            current_file = path.to_string();
            continue;
        }
        if is_config_schema_path(&current_file)
            || crate::testgate::is_test_path(&current_file)
            || allowlist.is_path_allowed(&current_file)
        {
            continue;
        }
        if let Some(body) = line.strip_prefix('+')
            && !line.starts_with("+++")
        {
            added.extend(crate::conventions::extract_config_keys(body));
        } else if let Some(body) = line.strip_prefix('-')
            && !line.starts_with("---")
        {
            removed.extend(crate::conventions::extract_config_keys(body));
        }
    }
    added
        .into_iter()
        .filter(|k| !removed.contains(k) && !allowlist.is_symbol_allowed(k))
        .collect()
}

fn check_unwired_config_keys(root: &Path, diff_u0: &str, doc_corpus: &str) -> Option<String> {
    let schema_corpus = read_config_schema_corpus(root, doc_corpus)?;
    let cfg = crate::config::load_config(root).unwrap_or_default();
    let allowlist = crate::config::sibling_allowlist(&cfg)
        .unwrap_or_else(|_| crate::conventions::SiblingAllowlist::with_defaults());
    let missing: Vec<String> = extract_net_new_config_keys(diff_u0, &allowlist)
        .into_iter()
        .filter(|key| !schema_corpus.contains(key.as_str()))
        .collect();
    if missing.is_empty() {
        return None;
    }
    Some(format!(
        "{SIBLING_DEVIATION_RULE}: new config key(s) not declared in config schema/defaults/docs: {} \
         | Fix: declare each new config key in config schema/defaults (e.g., config.example.*, settings.py, config.toml, README.md) or allowlist it in `.loki/loki.json`.",
        missing.join(", ")
    ))
}

/// Checks env-var documentation/deploy wiring, API changelog updates, hashed requirements parity,
/// changed-constant stale docs, breaking-change tags, and Cloud Run deploy-spec application.
pub fn check_wiring_and_manifests(
    root: &Path,
    changed_files: &[String],
    diff_u0: &str,
) -> (Vec<String>, Vec<String>) {
    let mut blocking = Vec::new();
    let mut warnings = Vec::new();
    let doc_corpus = read_doc_and_deploy_corpus(root);

    let missing_envs: Vec<String> = extract_added_env_vars(diff_u0)
        .into_iter()
        .filter(|var| !doc_corpus.contains(var.as_str()))
        .collect();
    if !missing_envs.is_empty() {
        warnings.push(format!(
            "loki/unwired-env: new env var(s) not referenced in README/.env.example/infra: {} \
             | Fix: document and wire each new env var in README and deploy config.",
            missing_envs.join(", ")
        ));
    }
    if let Some(cfg_warn) = check_unwired_config_keys(root, diff_u0, &doc_corpus) {
        warnings.push(cfg_warn);
    }

    let added_routes = extract_added_routes(diff_u0);
    let changelog_exists = root.join("docs/CHANGELOG-API.md").is_file();
    let changelog_touched = changed_files.iter().any(|p| p.contains("CHANGELOG"));
    if !added_routes.is_empty() && changelog_exists && !changelog_touched {
        let sample: Vec<&str> = added_routes.iter().take(3).map(String::as_str).collect();
        warnings.push(format!(
            "loki/undocumented-api: added route(s) ({}) without updating docs/CHANGELOG-API.md \
             | Fix: document new endpoints and response keys in docs/CHANGELOG-API.md.",
            sample.join(", ")
        ));
    }

    let changed_constants = extract_changed_constants(diff_u0);
    warnings.extend(check_stale_constant_docs(
        root,
        changed_files,
        &changed_constants,
    ));
    warnings.extend(check_changelog_breaking_mismatch(
        diff_u0,
        &changed_constants,
    ));

    check_manifest_parity(
        root,
        changed_files,
        &doc_corpus,
        &mut blocking,
        &mut warnings,
    );
    (blocking, warnings)
}

/// Computes a deterministic hash of `HEAD` + working-tree diff for pass-cache validation.
pub fn current_tree_sha256(root: &Path) -> String {
    let (_, digest) = crate::attest::git_subject_digest(root);
    digest
}

/// Records a passing `loki pre-pr` tree hash outside the workspace in `~/.cache/loki/pre-pr/`.
pub fn record_pass(root: &Path, tree_sha256: &str) -> std::io::Result<()> {
    let path = pass_cache_path(root);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let body = serde_json::to_string_pretty(&json!({ "tree_sha256": tree_sha256 }))
        .map_err(std::io::Error::other)?;
    std::fs::write(path, body.as_bytes())
}

/// Returns true when any segment of `command` invokes `git push` or `gh pr create`.
pub fn command_invokes_push_or_pr(command: &str) -> bool {
    for segment in command.split(['|', ';', '&', '\n']) {
        let tokens: Vec<&str> = segment
            .split_whitespace()
            .filter(|w| !(w.contains('=') && !w.starts_with('-')))
            .filter(|w| !matches!(*w, "env" | "sudo" | "nohup"))
            .collect();
        let Some(&first) = tokens.first() else {
            continue;
        };
        let bin = first.rsplit('/').next().unwrap_or(first);
        if bin == "git" && tokens.iter().skip(1).any(|&t| t == "push") {
            return true;
        }
        if bin == "gh"
            && tokens
                .windows(2)
                .any(|pair| pair[0] == "pr" && pair[1] == "create")
        {
            return true;
        }
    }
    false
}

/// Checks whether `git push` or `gh pr create` is gated by `LOKI_PRE_PR_GATE=1` and whether
/// `.loki/pre-pr-pass.json` matches the current working-tree hash.
pub fn check_push_gate(root: &Path, command: &str) -> Option<String> {
    if std::env::var("LOKI_PRE_PR_GATE").as_deref() != Ok("1")
        || !command_invokes_push_or_pr(command)
    {
        return None;
    }
    let current = current_tree_sha256(root);
    let passed_sha = std::fs::read_to_string(pass_cache_path(root))
        .ok()
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .and_then(|v| {
            v.get("tree_sha256")
                .and_then(Value::as_str)
                .map(String::from)
        });
    if passed_sha.as_deref() == Some(current.as_str()) {
        return None;
    }
    Some(
        "loki/pre-pr-required: `LOKI_PRE_PR_GATE=1` requires a passing `loki pre-pr` on the current tree \
         before `git push` / `gh pr create` | Fix: run `loki pre-pr --run-ci` first."
            .to_string(),
    )
}

fn load_coverage_if_present(root: &Path) -> Option<diffcov::CoverageData> {
    if let Ok(raw) = std::fs::read_to_string(root.join("coverage.xml")) {
        return Some(diffcov::parse_cobertura_xml(&raw));
    }
    if let Ok(raw) = std::fs::read_to_string(root.join("lcov.info")) {
        return Some(diffcov::parse_lcov(&raw));
    }
    None
}

const MAX_UNTRACKED_FILES_PER_DIR: usize = 100;

fn collect_git_diff_inputs(
    root: &Path,
    base: &str,
    deadline: Deadline,
) -> (String, String, Vec<String>, Vec<String>) {
    let numstat = git_output(root, &["diff", "--numstat", base], deadline, None)
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default();
    let diff_u0 = git_output(
        root,
        &[
            "-c",
            "diff.mnemonicprefix=false",
            "-c",
            "diff.noprefix=false",
            "diff",
            "-U0",
            base,
        ],
        deadline,
        None,
    )
    .map(|b| String::from_utf8_lossy(&b).into_owned())
    .unwrap_or_default();
    let mut changed: Vec<String> = git_output(root, &["diff", "--name-only", base], deadline, None)
        .map(|b| {
            String::from_utf8_lossy(&b)
                .lines()
                .filter(|l| !l.is_empty())
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    let mut seen: BTreeSet<String> = changed.iter().cloned().collect();
    let mut skipped_notes = Vec::new();
    if let Ok(raw) = git_output(
        root,
        &["ls-files", "--others", "--exclude-standard"],
        deadline,
        None,
    ) {
        let mut by_top: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for rel in String::from_utf8_lossy(&raw).lines() {
            if rel.is_empty() || is_budget_excluded_path(rel) || seen.contains(rel) {
                continue;
            }
            let top = rel.split_once('/').map_or(".", |(d, _)| d).to_string();
            by_top.entry(top).or_default().push(rel.to_string());
        }
        for (top, paths) in by_top {
            if top != "." && paths.len() > MAX_UNTRACKED_FILES_PER_DIR {
                skipped_notes.push(format!(
                    "NOT CHECKED untracked-tree: skipped {} untracked files under `{top}/` (exceeds {MAX_UNTRACKED_FILES_PER_DIR}-file bulk cap)",
                    paths.len()
                ));
                continue;
            }
            for rel in paths {
                if seen.insert(rel.clone()) {
                    changed.push(rel);
                }
            }
        }
    }
    (numstat, diff_u0, changed, skipped_notes)
}

fn normalize_numstat_path(raw: &str) -> String {
    if let (Some(open), Some(close)) = (raw.find('{'), raw.find('}'))
        && open < close
        && let Some((_, dst)) = raw[open + 1..close].split_once(" => ")
    {
        return format!("{}{}{}", &raw[..open], dst, &raw[close + 1..]);
    }
    if let Some((_, dst)) = raw.split_once(" => ") {
        return dst.to_string();
    }
    raw.to_string()
}

const SOURCE_FILE_EXTS: &[&str] = &[
    ".py", ".rs", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".go", ".ex", ".exs", ".java",
    ".kt", ".rb", ".c", ".cc", ".cpp", ".h", ".hpp", ".cs", ".swift", ".php", ".scala",
];

fn is_non_test_source_path(path: &str) -> bool {
    if is_budget_excluded_path(path) || crate::testgate::is_test_path(path) {
        return false;
    }
    let lower = path.to_ascii_lowercase();
    SOURCE_FILE_EXTS.iter().any(|ext| lower.ends_with(ext))
}

fn top_level_dir(path: &str) -> &str {
    let clean = path.trim_start_matches("./");
    match clean.split_once('/') {
        Some((dir, _)) => dir,
        None => ".",
    }
}

/// Advises when a diff spreads tiny edits across many non-test source files and top-level directories.
pub fn check_diff_scatteredness(numstat: &str) -> Option<String> {
    let mut counts: Vec<usize> = Vec::new();
    let mut top_dirs: BTreeSet<String> = BTreeSet::new();
    for line in numstat.lines() {
        let mut parts = line.split('\t');
        let (Some(add_s), Some(del_s), Some(raw_path)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let (Ok(add), Ok(del)) = (add_s.parse::<usize>(), del_s.parse::<usize>()) else {
            continue;
        };
        let path = normalize_numstat_path(raw_path);
        if !is_non_test_source_path(&path) {
            continue;
        }
        counts.push(add + del);
        top_dirs.insert(top_level_dir(&path).to_string());
    }
    if counts.len() < SCATTERED_MIN_FILES || top_dirs.len() < SCATTERED_MIN_DIRS {
        return None;
    }
    counts.sort_unstable();
    let mid = counts.len() / 2;
    let median = if counts.len() % 2 == 1 {
        counts[mid] as f64
    } else {
        (counts[mid - 1] + counts[mid]) as f64 / 2.0
    };
    if median > SCATTERED_MAX_MEDIAN_LINES {
        return None;
    }
    Some(format!(
        "loki/pre-pr-scatteredness: diff touches {} non-test source files across {} top-level directories \
         with median {:.1} changed lines/file | Fix: consolidate scattered micro-edits or split unrelated changes.",
        counts.len(),
        top_dirs.len(),
        median,
    ))
}

const SKIP_TEST_LINE_PREFIXES: &[&str] = &["#", "//", "/*", "*", "import ", "from ", "use "];

fn is_skipped_test_diff_line(trimmed: &str) -> bool {
    if trimmed.is_empty()
        || SKIP_TEST_LINE_PREFIXES
            .iter()
            .any(|p| trimmed.starts_with(p))
    {
        return true;
    }
    trimmed.ends_with(':') && (trimmed.starts_with("def ") || trimmed.starts_with("async def "))
}

fn parse_diff_plus_header(line: &str) -> Option<&str> {
    let raw = line.strip_prefix("+++ ")?;
    for prefix in ["b/", "w/", "i/", "c/", "o/"] {
        if let Some(rest) = raw.strip_prefix(prefix) {
            return Some(rest);
        }
    }
    Some(raw)
}

/// Advises when added lines in test files rely heavily on mocks/stubs relative to assertions.
pub fn check_test_mock_inflation(diff_u0: &str) -> Option<String> {
    let mock_re = MOCK_CALL_RE.as_ref()?;
    let assert_re = ASSERTION_CALL_RE.as_ref()?;
    let mut current_file = String::new();
    let mut mock_calls = 0usize;
    let mut assertion_calls = 0usize;

    for line in diff_u0.lines() {
        if let Some(path) = parse_diff_plus_header(line) {
            current_file = path.to_string();
            continue;
        }
        let Some(added) = line.strip_prefix('+') else {
            continue;
        };
        if line.starts_with("+++") || !crate::testgate::is_test_path(&current_file) {
            continue;
        }
        let trimmed = added.trim();
        if is_skipped_test_diff_line(trimmed) {
            continue;
        }
        mock_calls += mock_re.find_iter(trimmed).count();
        assertion_calls += assert_re.find_iter(trimmed).count();
    }
    if mock_calls < MOCK_INFLATION_MIN_CALLS || mock_calls <= assertion_calls * 3 / 2 {
        return None;
    }
    Some(format!(
        "loki/pre-pr-mock-inflation: added test lines contain {mock_calls} mock/stub/patch invocations \
         vs {assertion_calls} assertions | Fix: prefer real collaborators or state-based assertions over mock-heavy setups."
    ))
}

const NOT_CHECKED_TAG: &str = "NOT CHECKED";

fn parse_leading_usize(text: &str) -> Option<usize> {
    text.split(|c: char| !c.is_ascii_digit())
        .next()
        .filter(|s| !s.is_empty())
        .and_then(|s| s.parse::<usize>().ok())
}

fn extract_identifiers(text: &str, out: &mut BTreeSet<String>, limit: usize) {
    for token in text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
        if out.len() >= limit {
            break;
        }
        let Some(&first) = token.as_bytes().first() else {
            continue;
        };
        if token.len() >= 2 && (first.is_ascii_alphabetic() || first == b'_') {
            out.insert(token.to_string());
        }
    }
}

fn is_skippable_dir(name: &std::ffi::OsStr) -> bool {
    let s = name.to_string_lossy();
    s.starts_with('.') || SKIP_TEST_REF_DIRS.contains(&s.as_ref())
}

fn is_candidate_test_file(root: &Path, file: &Path) -> bool {
    let Ok(rel_path) = file.strip_prefix(root) else {
        return false;
    };
    let rel = rel_path.to_string_lossy().replace('\\', "/");
    if !crate::testgate::is_test_path(&rel) || !crate::testgate::is_source_path(&rel) {
        return false;
    }
    std::fs::metadata(file).is_ok_and(|m| m.len() <= MAX_TEST_REF_FILE_BYTES)
}

fn scan_test_dir(
    root: &Path,
    dir: &Path,
    stack: &mut Vec<std::path::PathBuf>,
    refs: &mut BTreeSet<String>,
    scanned: &mut usize,
) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if *scanned >= MAX_TEST_REF_FILES || refs.len() >= MAX_TEST_REF_IDENTIFIERS {
            return;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        let path = entry.path();
        if ft.is_dir() && !is_skippable_dir(&entry.file_name()) {
            stack.push(path);
            continue;
        }
        if !ft.is_file() || !is_candidate_test_file(root, &path) {
            continue;
        }
        if let Ok(text) = std::fs::read_to_string(&path) {
            *scanned += 1;
            extract_identifiers(&text, refs, MAX_TEST_REF_IDENTIFIERS);
        }
    }
}

/// Collects identifier tokens from repository test files so `check_file_fragmentation`
/// exempts helpers invoked by tests. Bounded for speed and skips hidden/build directories.
pub(crate) fn collect_test_refs(root: &Path) -> BTreeSet<String> {
    let mut refs = BTreeSet::new();
    let mut stack = vec![root.to_path_buf()];
    let mut scanned = 0usize;
    while let Some(dir) = stack.pop() {
        if scanned >= MAX_TEST_REF_FILES || refs.len() >= MAX_TEST_REF_IDENTIFIERS {
            break;
        }
        scan_test_dir(root, &dir, &mut stack, &mut refs, &mut scanned);
    }
    refs
}

fn structural_severity(note: &str) -> Option<(usize, usize)> {
    if note.contains(": loki/cc-gauge:") {
        return note
            .split_once("CC* ")
            .and_then(|(_, tail)| parse_leading_usize(tail))
            .map(|cc| (cc, 0));
    }
    if note.contains(": loki/bumpy-road:") {
        let bumps = note
            .split_once(" has ")
            .and_then(|(_, tail)| parse_leading_usize(tail))
            .unwrap_or(0);
        let depth = note
            .split_once("(max depth ")
            .and_then(|(_, tail)| parse_leading_usize(tail))
            .unwrap_or(0);
        return Some((bumps, depth));
    }
    if note.contains(": loki/cognitive-load:") {
        let cog = note
            .split_once("cognitive complexity ")
            .and_then(|(_, tail)| parse_leading_usize(tail))
            .unwrap_or(0);
        let live = note
            .split_once("peak live locals ")
            .and_then(|(_, tail)| parse_leading_usize(tail))
            .unwrap_or(0);
        return Some((cog, live));
    }
    for (rule, marker) in [
        (": loki/file-grab-bag:", "mixes "),
        (": loki/shallow-module:", "exposes "),
        (": loki/template-clone:", "duplicated "),
    ] {
        if note.contains(rule) {
            return note
                .split_once(marker)
                .and_then(|(_, tail)| parse_leading_usize(tail))
                .map(|n| (n, 0));
        }
    }
    None
}

pub const LEGACY_COMPLEXITY_RATCHET_DELTA: usize = 3;

fn structural_ratchet_delta(note: &str) -> usize {
    if note.contains(": loki/cognitive-load:")
        || note.contains(": loki/cc-gauge:")
        || note.contains(": loki/template-clone:")
    {
        LEGACY_COMPLEXITY_RATCHET_DELTA
    } else {
        1
    }
}

fn filter_net_new_structural(after_notes: Vec<String>, before_notes: Vec<String>) -> Vec<String> {
    if before_notes.is_empty() {
        return after_notes;
    }
    let mut baseline: BTreeMap<String, (Option<(usize, usize)>, usize)> = BTreeMap::new();
    for note in &before_notes {
        let sev = structural_severity(note);
        baseline
            .entry(crate::hygiene::refusal_key(note))
            .and_modify(|(prev_sev, count)| {
                *count += 1;
                if let Some((a, b)) = sev {
                    *prev_sev = Some(prev_sev.map_or((a, b), |(pa, pb)| (pa.max(a), pb.max(b))));
                }
            })
            .or_insert((sev, 1));
    }
    after_notes
        .into_iter()
        .filter(|note| {
            let Some((prev_sev, remaining)) = baseline.get_mut(&crate::hygiene::refusal_key(note))
            else {
                return true;
            };
            let delta = structural_ratchet_delta(note);
            if matches!(
                (structural_severity(note), *prev_sev),
                (Some((ca, cb)), Some((pa, pb))) if ca >= pa + delta || cb >= pb + delta
            ) || *remaining == 0
            {
                return true;
            }
            *remaining -= 1;
            false
        })
        .collect()
}

pub fn net_new_structural<F>(
    before: Option<&str>,
    after_notes: Vec<String>,
    run_before: F,
) -> Vec<String>
where
    F: FnOnce(&str) -> Vec<String>,
{
    if after_notes.is_empty() {
        return after_notes;
    }
    let Some(before_text) = before.filter(|s| !s.is_empty()) else {
        return after_notes;
    };
    filter_net_new_structural(after_notes, run_before(before_text))
}

pub(crate) fn has_inline_candidate_fn(before: Option<&str>, after: &str) -> bool {
    let unchanged: HashSet<(String, String)> = before
        .map(|prev| {
            let lines = crate::py::splitlines(prev, false);
            crate::shape::extract_function_bodies(&lines)
                .into_iter()
                .map(|(shape, body)| (shape.name, body.join("\n")))
                .collect()
        })
        .unwrap_or_default();
    let after_lines = crate::py::splitlines(after, false);
    crate::shape::extract_function_bodies(&after_lines)
        .into_iter()
        .any(|(shape, body)| {
            body.len() >= crate::hdc_clone::INLINE_WINDOW_MIN_LINES
                && !unchanged.contains(&(shape.name, body.join("\n")))
        })
}

pub(crate) fn net_new_inline_reinventions(
    rel: &str,
    before: Option<&str>,
    after: &str,
    helpers: &[crate::hdc_clone::HelperSketch],
) -> Vec<String> {
    if helpers.is_empty() {
        return Vec::new();
    }
    let after_hits =
        crate::hdc_clone::find_inline_reinventions_for_diff(rel, before, after, helpers);
    if after_hits.is_empty() {
        return Vec::new();
    }
    let after_notes = crate::hdc_clone::format_inline_reinvention_advisories(rel, &after_hits);
    let Some(prev) = before else {
        return after_notes;
    };
    let before_notes = crate::hdc_clone::format_inline_reinvention_advisories(
        rel,
        &crate::hdc_clone::find_inline_reinventions(rel, prev, helpers),
    );
    filter_net_new_structural(after_notes, before_notes)
}

pub(crate) fn changed_loc_by_file(numstat: &str) -> BTreeMap<String, usize> {
    let mut by_file = BTreeMap::new();
    for line in numstat.lines() {
        let mut parts = line.split('\t');
        let (Some(add_s), Some(del_s), Some(raw_path)) = (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        let loc = add_s.parse::<usize>().unwrap_or(0) + del_s.parse::<usize>().unwrap_or(0);
        *by_file.entry(normalize_numstat_path(raw_path)).or_insert(0) += loc;
    }
    by_file
}

fn is_file_ratio_cognitive_rule(note: &str) -> bool {
    note.contains(": loki/shallow-module:")
}

fn is_blocking_cognitive_rule(note: &str) -> bool {
    note.contains(": loki/cognitive-load:")
        || note.contains(": loki/shallow-module:")
        || note.contains(": loki/file-grab-bag:")
}

fn check_hygiene_gate(
    root: &Path,
    base: &str,
    cfg: &crate::config::Config,
    report: &mut PrePrReport,
) {
    let env_level = std::env::var(crate::hygiene::HYGIENE_ENV).ok();
    let level = crate::hygiene::level(env_level.as_deref(), cfg);
    if level == crate::hygiene::Level::Off {
        return;
    }
    for note in crate::hygiene::changed(root, base, level) {
        if note.starts_with(NOT_CHECKED_TAG) {
            report.not_checked.push(note);
            continue;
        }
        let Some(path) = crate::telemetry::extract_note_path(&note) else {
            continue;
        };
        if !is_non_test_source_path(path) {
            continue;
        }
        if note.contains(": loki/hygiene-swallowed-error:") {
            report.blocking.push(note);
        } else {
            report.warnings.push(note);
        }
    }
}

pub(crate) fn check_wave3_file_levers(
    rel: &str,
    before: Option<&str>,
    after: &str,
    file_changed_loc: usize,
    test_refs: &BTreeSet<String>,
    out: &mut Vec<String>,
) {
    out.extend(net_new_structural(
        before,
        crate::cc_gauge::check_bumpy_road(rel, after),
        |prev| crate::cc_gauge::check_bumpy_road(rel, prev),
    ));
    out.extend(net_new_structural(
        before,
        crate::integrity::check_integrity(rel, after),
        |prev| crate::integrity::check_integrity(rel, prev),
    ));
    if file_changed_loc < SMALL_PATCH_EXEMPT_SLOC {
        return;
    }
    out.extend(net_new_structural(
        before,
        crate::cognitive::check_file_fragmentation(rel, after, test_refs)
            .into_iter()
            .collect(),
        |prev| {
            crate::cognitive::check_file_fragmentation(rel, prev, test_refs)
                .into_iter()
                .collect()
        },
    ));
    out.extend(net_new_structural(
        before,
        crate::cohesion::check_intra_file_cohesion(rel, after)
            .into_iter()
            .collect(),
        |prev| {
            crate::cohesion::check_intra_file_cohesion(rel, prev)
                .into_iter()
                .collect()
        },
    ));
}

struct FileStructuralContext<'a> {
    root: &'a Path,
    test_refs: &'a BTreeSet<String>,
    unexercised_warn: bool,
    head_helpers: &'a [crate::hdc_clone::HelperSketch],
}

fn check_single_file_structural(
    ctx: &FileStructuralContext<'_>,
    rel: &str,
    before: Option<&str>,
    changed_loc: Option<usize>,
    report: &mut PrePrReport,
) {
    let Ok(after) = std::fs::read_to_string(ctx.root.join(rel)) else {
        return;
    };
    report.blocking.extend(net_new_structural(
        before,
        crate::cc_gauge::check_cc_gauge_in_package(
            ctx.root,
            rel,
            &after,
            crate::cc_gauge::DEFAULT_GAUGE_CC_LIMIT,
        ),
        |prev| {
            crate::cc_gauge::check_cc_gauge_in_package(
                ctx.root,
                rel,
                prev,
                crate::cc_gauge::DEFAULT_GAUGE_CC_LIMIT,
            )
        },
    ));
    let unexercised_dest = if ctx.unexercised_warn {
        &mut report.warnings
    } else {
        &mut report.blocking
    };
    unexercised_dest.extend(net_new_structural(
        before,
        crate::cc_gauge::check_unexercised_surface_in_package(ctx.root, rel, &after),
        |prev| crate::cc_gauge::check_unexercised_surface_in_package(ctx.root, rel, prev),
    ));
    report.warnings.extend(net_new_inline_reinventions(
        rel,
        before,
        &after,
        ctx.head_helpers,
    ));
    report.warnings.extend(net_new_structural(
        before,
        crate::crash_prefix::check_unprotected_persistence(rel, &after),
        |prev| crate::crash_prefix::check_unprotected_persistence(rel, prev),
    ));
    let (ds_block, ds_warn) = crate::design_slop::check_design_slop(ctx.root, rel, before, &after);
    report.blocking.extend(ds_block);
    report.warnings.extend(ds_warn);
    let (df_block, df_warn) = crate::dataflow::check_dataflow(rel, before, &after);
    report.blocking.extend(df_block);
    report.warnings.extend(df_warn);
    if let Ok(cfg) = crate::config::load_config(ctx.root) {
        for f in crate::arch::check_architecture_with_root(
            ctx.root,
            &cfg,
            rel,
            before.unwrap_or(""),
            &after,
        ) {
            report
                .blocking
                .push(format!("{rel}:{}: {}: {}", f.line, f.rule, f.message));
        }
    }
    let before_s = before.unwrap_or("");
    for f in crate::datamodel::check_loose_ts_types(rel, before_s, &after)
        .into_iter()
        .chain(crate::datamodel::check_loose_go_types(rel, before_s, &after))
    {
        report
            .blocking
            .push(format!("{rel}:{}: {}: {}", f.line, f.rule, f.message));
    }

    let file_changed_loc =
        changed_loc.unwrap_or_else(|| after.lines().filter(|line| !line.trim().is_empty()).count());
    check_wave3_file_levers(
        rel,
        before,
        &after,
        file_changed_loc,
        ctx.test_refs,
        &mut report.blocking,
    );
    let cog_notes = net_new_structural(
        before,
        crate::cognitive::check_cognitive_load(rel, &after),
        |prev| crate::cognitive::check_cognitive_load(rel, prev),
    );
    for note in cog_notes {
        if file_changed_loc < SMALL_PATCH_EXEMPT_SLOC && is_file_ratio_cognitive_rule(&note) {
            continue;
        }
        if is_blocking_cognitive_rule(&note) {
            report.blocking.push(note);
        } else {
            report.warnings.push(note);
        }
    }
    if file_changed_loc >= SMALL_PATCH_EXEMPT_SLOC {
        report.blocking.extend(net_new_structural(
            before,
            crate::cognitive::check_file_grab_bag(rel, &after)
                .into_iter()
                .collect(),
            |prev| {
                crate::cognitive::check_file_grab_bag(rel, prev)
                    .into_iter()
                    .collect()
            },
        ));
    }
}

fn check_slop_gate(
    root: &Path,
    cfg: &crate::config::Config,
    prod_sources: &[String],
    deadline: Deadline,
    report: &mut PrePrReport,
) {
    let excludes = crate::config::slop_excludes(cfg).unwrap_or_default();
    let block_slop = crate::config::slop_block(cfg).unwrap_or(false);
    let targets: Vec<std::path::PathBuf> = prod_sources.iter().map(|rel| root.join(rel)).collect();
    match crate::slop::written_slop_with(root, &targets, &excludes, deadline) {
        Ok(slop_notes) => {
            for note in slop_notes {
                if note.contains(NOT_CHECKED_TAG) {
                    report.not_checked.push(note);
                } else if block_slop {
                    report.blocking.push(note);
                } else {
                    report.warnings.push(note);
                }
            }
        }
        Err(err) => {
            report
                .not_checked
                .push(format!("{NOT_CHECKED_TAG} slop: {}", err.message()));
        }
    }
}

fn is_rule_demoted(cfg: &crate::config::Config, rule: &str) -> bool {
    crate::config::rules_warn(cfg)
        .unwrap_or_default()
        .iter()
        .any(|r| r == rule)
}

pub(crate) fn sibling_deviation_demoted(cfg: &crate::config::Config) -> bool {
    is_rule_demoted(cfg, SIBLING_DEVIATION_RULE)
}

pub(crate) fn unexercised_surface_demoted(cfg: &crate::config::Config) -> bool {
    is_rule_demoted(cfg, UNEXERCISED_SURFACE_RULE)
}

pub(crate) fn collect_sibling_deviations(
    root: &Path,
    base: &str,
    cfg: &crate::config::Config,
    changed_files: &[String],
) -> Vec<String> {
    let allowlist = crate::config::sibling_allowlist(cfg)
        .unwrap_or_else(|_| crate::conventions::SiblingAllowlist::with_defaults());
    let base_sources =
        crate::conventions::load_sources_at_rev_for_touched(root, base, changed_files);
    if base_sources.is_empty() {
        return Vec::new();
    }
    let invariants =
        crate::conventions::mine_sibling_invariants_with_allowlist(&base_sources, &allowlist);
    if invariants.is_empty() {
        return Vec::new();
    }
    let current =
        crate::conventions::overlay_working_tree_sources(root, &base_sources, changed_files);
    let mut out = Vec::new();
    for rel in changed_files {
        if !is_non_test_source_path(rel) {
            continue;
        }
        let Ok(after) = std::fs::read_to_string(root.join(rel)) else {
            continue;
        };
        let before = base_sources
            .iter()
            .find(|(p, _)| p == rel)
            .map(|(_, c)| c.as_str())
            .filter(|s| !s.is_empty());
        out.extend(net_new_structural(
            before,
            crate::conventions::check_sibling_deviations(
                rel,
                &after,
                &current,
                &invariants,
                &allowlist,
            ),
            |prev| {
                crate::conventions::check_sibling_deviations(
                    rel,
                    prev,
                    &base_sources,
                    &invariants,
                    &allowlist,
                )
            },
        ));
    }
    out
}

fn check_structural_and_hygiene_gates(
    root: &Path,
    base: &str,
    numstat: &str,
    changed_files: &[String],
    deadline: Deadline,
    report: &mut PrePrReport,
) {
    let prod_sources: Vec<String> = changed_files
        .iter()
        .filter(|rel| is_non_test_source_path(rel) && root.join(rel).is_file())
        .cloned()
        .collect();
    if prod_sources.is_empty() {
        return;
    }

    let cfg = crate::config::load_config(root).unwrap_or_default();
    check_hygiene_gate(root, base, &cfg, report);

    {
        let rel_refs: Vec<&str> = prod_sources.iter().map(String::as_str).collect();
        let base_texts = crate::git::texts_at(root, base, &rel_refs, deadline).unwrap_or_default();
        let loc_map = changed_loc_by_file(numstat);
        let test_refs = collect_test_refs(root);
        let needed_langs: Vec<crate::event_lex::Lang> = prod_sources
            .iter()
            .filter_map(|rel| {
                let lang = crate::event_lex::Lang::from_path(rel)?;
                let after = std::fs::read_to_string(root.join(rel)).ok()?;
                let before = base_texts
                    .get(rel)
                    .map(String::as_str)
                    .filter(|s| !s.is_empty());
                has_inline_candidate_fn(before, &after).then_some(lang)
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let head_helpers = if needed_langs.is_empty() {
            Vec::new()
        } else {
            crate::hdc_clone::load_head_helper_sketches_for_langs(root, "", &needed_langs)
        };
        let ctx = FileStructuralContext {
            root,
            test_refs: &test_refs,
            unexercised_warn: unexercised_surface_demoted(&cfg),
            head_helpers: &head_helpers,
        };
        for rel in &prod_sources {
            let before = base_texts
                .get(rel)
                .map(String::as_str)
                .filter(|s| !s.is_empty());
            check_single_file_structural(&ctx, rel, before, loc_map.get(rel).copied(), report);
        }
        let sib_hits = collect_sibling_deviations(root, base, &cfg, changed_files);
        if sibling_deviation_demoted(&cfg) {
            report.warnings.extend(sib_hits);
        } else {
            report.blocking.extend(sib_hits);
        }
    }

    check_slop_gate(root, &cfg, &prod_sources, deadline, report);
}

/// Runs the full deterministic `loki pre-pr` suite against `opts.base`.
pub fn run_pre_pr(root: &Path, opts: &PrePrOptions) -> PrePrReport {
    let deadline = Deadline::after(90.0);
    let (numstat, diff_u0, changed_files, skipped_untracked) =
        collect_git_diff_inputs(root, &opts.base, deadline);
    let churn = {
        let changed_set: BTreeSet<String> = changed_files.iter().cloned().collect();
        compute_churn_breakdown_with_untracked(root, &numstat, &changed_set)
    };
    let (mut blocking, mut warnings) =
        evaluate_pr_size_budget(&churn, opts.warn_loc, opts.block_loc, opts.block_files);
    let mut not_checked = skipped_untracked;

    let scope_state = crate::scope_guard::state_dir_for(root);
    if crate::scope_guard::load_scope(&scope_state).is_some() {
        for rel in &changed_files {
            let (sb, sw) = crate::scope_guard::check_scope_creep(root, &scope_state, rel);
            blocking.extend(sb);
            warnings.extend(sw);
        }
    }

    blocking.extend(diffcov::check_diff_to_test_pairing(
        &changed_files,
        &diff_u0,
    ));

    let added_lines = diffcov::parse_diff_added_lines(&diff_u0);
    if let Some(cov) = load_coverage_if_present(root) {
        let cov_rep = diffcov::evaluate_diff_coverage(&added_lines, &cov);
        blocking.extend(diffcov::diff_coverage_violations(
            &cov_rep,
            diffcov::DEFAULT_MIN_DIFF_LINE_PCT,
            diffcov::DEFAULT_MIN_DIFF_BRANCH_PCT,
        ));
    } else if !added_lines.is_empty() {
        not_checked.push("NOT CHECKED diff-coverage: no coverage.xml or lcov.info found".into());
    }

    let (wire_block, wire_warn) = check_wiring_and_manifests(root, &changed_files, &diff_u0);
    blocking.extend(wire_block);
    warnings.extend(wire_warn);
    if let Some(warn) = check_diff_scatteredness(&numstat) {
        warnings.push(warn);
    }
    if let Some(warn) = check_test_mock_inflation(&diff_u0) {
        warnings.push(warn);
    }
    if let Some(warn) = crate::scope_guard::check_overengineering_test_ratio(&churn) {
        warnings.push(warn);
    }

    let branch = git_output(root, &["rev-parse", "--abbrev-ref", "HEAD"], deadline, None)
        .map(|b| String::from_utf8_lossy(&b).trim().to_string())
        .unwrap_or_default();
    blocking.extend(crate::infra_rules::check_branch_name(root, &branch));
    blocking.extend(crate::infra_rules::check_dockerfile_missing_copy(
        root,
        &changed_files,
    ));

    let contract_files: Vec<String> = changed_files
        .iter()
        .filter(|rel| {
            let p = root.join(rel);
            if !p.is_file() {
                return false;
            }
            if crate::api_contract::is_proto_path(rel) {
                return true;
            }
            std::fs::read_to_string(&p)
                .ok()
                .is_some_and(|t| crate::api_contract::is_openapi_candidate(rel, &t))
        })
        .cloned()
        .collect();
    if !contract_files.is_empty() {
        let refs: Vec<&str> = contract_files.iter().map(String::as_str).collect();
        let base_map = crate::git::texts_at(root, &opts.base, &refs, deadline).unwrap_or_default();
        for rel in &contract_files {
            if let Ok(after) = std::fs::read_to_string(root.join(rel)) {
                let before = base_map.get(rel).map(String::as_str).filter(|s| !s.is_empty());
                let (cb, cw) = crate::api_contract::check_api_contracts(rel, before, &after);
                blocking.extend(cb);
                warnings.extend(cw);
            }
        }
    }

    if opts.run_ci {
        run_ci_parity_steps(root, deadline, &mut blocking, &mut not_checked);
    }
    if opts.stress_tests {
        run_stress_tests(
            root,
            &changed_files,
            deadline,
            &mut blocking,
            &mut not_checked,
        );
    }

    let mut report = PrePrReport {
        blocking,
        warnings,
        not_checked,
        changed_files: churn.total_files(),
        total_loc: churn.total_loc(),
        churn,
        tree_sha256: String::new(),
    };

    check_structural_and_hygiene_gates(
        root,
        &opts.base,
        &numstat,
        &changed_files,
        deadline,
        &mut report,
    );

    report.tree_sha256 = current_tree_sha256(root);
    if report.blocking.is_empty() {
        drop(record_pass(root, &report.tree_sha256));
    }

    report
}

#[cfg(test)]
mod tests {
    use super::*;

    fn template_clone_delta(sibling: &str, before: &str, after: &str) -> Vec<String> {
        let dir = tempfile::tempdir().expect("tempdir");
        let tpl = dir.path().join("templates");
        std::fs::create_dir_all(&tpl).expect("mkdir");
        std::fs::write(tpl.join("query_edit.html"), sibling).expect("write");
        let rel = "templates/query_create.html";
        std::fs::write(dir.path().join(rel), after).expect("write");
        net_new_structural(
            Some(before),
            crate::wl_hash::find_template_clones(dir.path(), rel, after),
            |prev| crate::wl_hash::find_template_clones(dir.path(), rel, prev),
        )
    }

    fn tpl_lines(tag: &str, n: usize) -> String {
        (0..n).map(|i| format!("<p>{tag}{i}</p>\n")).collect()
    }

    #[test]
    fn template_clone_second_disjoint_block_is_net_new() {
        let (a, b) = (tpl_lines("a", 15), tpl_lines("b", 12));
        let sibling = format!("{a}<h1>edit</h1>\n{b}");
        let before = format!("{a}<h1>create</h1>\n");
        let after = format!("{a}<h1>create</h1>\n{b}");
        let found = template_clone_delta(&sibling, &before, &after);
        assert_eq!(found.len(), 1, "only the new block: {found:?}");
        assert!(found[0].contains("duplicated 12-line block"), "{found:?}");
    }

    #[test]
    fn template_clone_grown_block_is_net_new() {
        let grown = tpl_lines("a", 25);
        let sibling = format!("{grown}<h1>edit</h1>\n");
        let before = format!("{}<h1>create</h1>\n", tpl_lines("a", 15));
        let after = format!("{grown}<h1>create</h1>\n");
        let found = template_clone_delta(&sibling, &before, &after);
        assert_eq!(found.len(), 1, "grown block reported: {found:?}");
        assert!(found[0].contains("duplicated 25-line block"), "{found:?}");
    }

    #[test]
    fn template_clone_unrelated_edit_is_filtered() {
        let a = tpl_lines("a", 15);
        let sibling = format!("{a}<h1>edit</h1>\n");
        let before = format!("{a}<h1>create</h1>\n");
        let after = format!("{a}<h1>create new query</h1>\n<p>hint</p>\n");
        let found = template_clone_delta(&sibling, &before, &after);
        assert!(found.is_empty(), "pre-existing clone filtered: {found:?}");
    }

    #[test]
    fn template_clone_severity_parses_block_length() {
        let note = "t/a.html:3: loki/template-clone: duplicated 59-line block also in `t/b.html:4` | Fix: x";
        assert_eq!(structural_severity(note), Some((59, 0)));
        assert_eq!(
            structural_ratchet_delta(note),
            LEGACY_COMPLEXITY_RATCHET_DELTA
        );
    }

    #[test]
    fn enforces_pr_size_budget_and_ignores_lockfiles() {
        let numstat = "2500\t700\tsrc/huge.py\n9000\t1000\tCargo.lock\n";
        let (files, loc, blocking, _) = check_pr_size_budget(numstat, 1000, 3000, 50);
        assert_eq!(files, 1);
        assert_eq!(loc, 3200);
        assert!(blocking.iter().any(|b| b.contains("loki/pr-too-large")));
    }

    #[test]
    fn flags_unwired_env_undocumented_route_and_unhashed_reqs() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("docs")).expect("mkdir docs");
        std::fs::create_dir_all(dir.path().join("scanner")).expect("mkdir scanner");
        std::fs::write(dir.path().join("README.md"), "# App\n").expect("write readme");
        std::fs::write(dir.path().join("docs/CHANGELOG-API.md"), "# API\n").expect("write log");
        std::fs::write(
            dir.path().join("requirements.txt"),
            "fastapi==0.133.0 --hash=sha256:abc\n",
        )
        .expect("write reqs");
        std::fs::write(
            dir.path().join("scanner/requirements.txt"),
            "fastapi==0.115.0\n",
        )
        .expect("write scanner reqs");

        let diff = "\
+++ b/backend/app/main.py
+BUCKET = os.getenv(\"QUARANTINE_BUCKET\")
+@app.delete(\"/api/batches/{batch_id}\")
";
        let changed = vec![
            "backend/app/main.py".to_string(),
            "scanner/requirements.txt".to_string(),
        ];
        let (blocking, warnings) = check_wiring_and_manifests(dir.path(), &changed, diff);
        assert!(
            blocking
                .iter()
                .any(|b| b.contains("loki/unhashed-requirements"))
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("loki/unwired-env") && w.contains("QUARANTINE_BUCKET"))
        );
        assert!(warnings.iter().any(|w| w.contains("loki/undocumented-api")));
    }

    #[test]
    fn classifies_workflow_steps_into_local_safe_vs_remote() {
        let yaml = "\
jobs:
  unit:
    steps:
      - run: pytest -q
      - run: ruff check .
      - run: gcloud run deploy aqua --image gcr.io/x
";
        let steps = parse_workflow_yaml("ci.yml", yaml);
        assert_eq!(steps.len(), 3);
        assert!(steps[0].local_safe);
        assert!(steps[1].local_safe);
        assert!(!steps[2].local_safe);
    }

    #[test]
    fn stale_const_and_breaking_tag() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("docs")).expect("mkdir docs");
        std::fs::write(
            dir.path().join("README.md"),
            "UPLOAD_URL_LIFE defaults to 900 seconds.\n",
        )
        .expect("write readme");
        std::fs::write(
            dir.path().join("docs/CHANGELOG-API.md"),
            "## 2026-12-05 (Non-breaking)\n",
        )
        .expect("write changelog");

        let diff = "\
+++ b/aqua/main.py
-UPLOAD_URL_LIFE = 900
+UPLOAD_URL_LIFE = 300
+raise HTTPException(status_code=409, detail='conflict')
+++ b/docs/CHANGELOG-API.md
+## 2026-12-05 (Non-breaking)
";
        let changed = vec![
            "aqua/main.py".to_string(),
            "docs/CHANGELOG-API.md".to_string(),
        ];
        let (_blocking, warnings) = check_wiring_and_manifests(dir.path(), &changed, diff);
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("loki/stale-constant-doc") && w.contains("UPLOAD_URL_LIFE")),
            "expected stale-constant-doc warning, got {warnings:?}"
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("loki/changelog-breaking-mismatch")),
            "expected changelog-breaking-mismatch warning, got {warnings:?}"
        );
    }
}
