//! Deterministic prose-to-contract compiler (`loki compile-rules`, zero LLM).
//!
//! Inspired by ContextCov (`arXiv:2603.00822`), SWE-CC (`arXiv:2610.06193`), and Beyond Prompts
//! (`arXiv:2611.19549`): extracts machine-checkable rules from `AGENTS.md`, `CLAUDE.md`,
//! `CONTRIBUTING.md`, `.cursorrules`, and `.github/copilot-instructions.md` into `.loki/loki.json`
//! and `.loki/learned-rules.toml`, backtests regex rules against `HEAD`, and detects policy
//! contradictions.

use crate::arch::{BannedPackageRule, ForbidImportRule};
use crate::rule_lifecycle::backtest_regex_rule;
use regex::Regex;
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

const DEFAULT_INSTRUCTION_FILES: [&str; 5] = [
    "AGENTS.md",
    "CLAUDE.md",
    "CONTRIBUTING.md",
    ".cursorrules",
    ".github/copilot-instructions.md",
];

static FORBID_IMPORT_FROM_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:never|do not|don't|must not|cannot)\s+import\s+`([^`]+)`\s+(?:from|in|into)\s+`([^`]+)`",
    )
    .ok()
});
static LAYER_MUST_NOT_IMPORT_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?i)`([^`]+)`\s+(?:must not|may not|should not|cannot|never)\s+import\s+(?:from\s+)?`([^`]+)`",
    )
    .ok()
});
static BANNED_PKG_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:(?:never|do not|don't|must not)\s+(?:use|add|install|import)|(?:ban|forbid|disallow))\s+(?:(?:package|library|dependency|crate|module)\s+)?`([^`]+)`(?:\s*\(?(?:use|prefer|instead of)\s+`([^`]+)`\)?)?",
    )
    .ok()
});
static PROTECT_PATH_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:never|do not|don't|must not)\s+(?:edit|modify|touch|change|overwrite)\s+`([^`]+)`",
    )
    .ok()
});
static ALLOW_PATH_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:(?:may|can|allowed to)\s+(?:edit|modify|write(?:\s+to)?)|(?:always\s+)?allow(?:ed)?(?:\s+(?:editing|modifying|writing(?:\s+to)?))?)\s+`([^`]+)`",
    )
    .ok()
});

/// One regex rule compiled from a fenced ` ```loki-rule ` block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledRegexRule {
    pub id: String,
    pub pattern: String,
    pub languages: Vec<String>,
    pub message: String,
    pub source_file: String,
    pub head_hits: usize,
    pub backtest_verdict: String,
}

/// One detected contradiction between extracted rules or prompt permissions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyContradiction {
    pub kind: &'static str,
    pub detail: String,
}

/// Result of compiling instruction files in a repository.
#[derive(Debug, Clone, Default)]
pub struct CompileReport {
    pub scanned_files: Vec<String>,
    pub forbid_imports: Vec<ForbidImportRule>,
    pub banned_packages: Vec<BannedPackageRule>,
    pub protected_paths: Vec<String>,
    pub regex_rules: Vec<CompiledRegexRule>,
    pub contradictions: Vec<PolicyContradiction>,
}

fn unquote_scalar(raw: &str) -> String {
    let t = raw.trim();
    if (t.starts_with('"') && t.ends_with('"') && t.len() >= 2)
        || (t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2)
    {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

fn parse_yaml_like_list(raw: &str) -> Vec<String> {
    let inner = raw.trim().trim_start_matches('[').trim_end_matches(']');
    inner
        .split(',')
        .map(unquote_scalar)
        .filter(|s| !s.is_empty())
        .collect()
}

fn parse_loki_rule_block(source_file: &str, body: &str) -> Option<CompiledRegexRule> {
    if let Ok(tbl) = body.parse::<toml::Table>() {
        let id = tbl.get("id").and_then(toml::Value::as_str)?;
        let pattern = tbl
            .get("pattern")
            .or_else(|| tbl.get("regex"))
            .and_then(toml::Value::as_str)?;
        let message = tbl.get("message").and_then(toml::Value::as_str)?;
        let languages = tbl
            .get("languages")
            .and_then(toml::Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(toml::Value::as_str)
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default();
        return Some(CompiledRegexRule {
            id: id.trim().to_string(),
            pattern: pattern.to_string(),
            languages,
            message: message.trim().to_string(),
            source_file: source_file.to_string(),
            head_hits: 0,
            backtest_verdict: "UNCHECKED".to_string(),
        });
    }

    // Fallback: simple YAML-style `key: value` lines (e.g. `id: ...`, `regex: ...`, `message: ...`).
    let mut id = None;
    let mut pattern = None;
    let mut message = None;
    let mut languages = Vec::new();
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((k, v)) = trimmed.split_once(':') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        match key.as_str() {
            "id" => id = Some(unquote_scalar(val)),
            "pattern" | "regex" => pattern = Some(unquote_scalar(val)),
            "message" => message = Some(unquote_scalar(val)),
            "languages" => languages = parse_yaml_like_list(val),
            _ => {}
        }
    }
    Some(CompiledRegexRule {
        id: id?.trim().to_string(),
        pattern: pattern?,
        languages,
        message: message?.trim().to_string(),
        source_file: source_file.to_string(),
        head_hits: 0,
        backtest_verdict: "UNCHECKED".to_string(),
    })
}

fn parse_fenced_loki_rules(source_file: &str, text: &str) -> Vec<CompiledRegexRule> {
    let mut out = Vec::new();
    let lines: Vec<&str> = text.lines().collect();
    let mut i = 0usize;
    while i < lines.len() {
        let trimmed = lines[i].trim();
        if trimmed.starts_with("```loki-rule") {
            let mut body = String::new();
            i += 1;
            while i < lines.len() && !lines[i].trim().starts_with("```") {
                body.push_str(lines[i]);
                body.push('\n');
                i += 1;
            }
            if let Some(rule) = parse_loki_rule_block(source_file, &body) {
                out.push(rule);
            }
        }
        i += 1;
    }
    out
}

/// Discovers default instruction files present under `root`.
pub fn discover_instruction_files(root: &Path) -> Vec<PathBuf> {
    DEFAULT_INSTRUCTION_FILES
        .iter()
        .map(|rel| root.join(rel))
        .filter(|p| p.is_file())
        .collect()
}

/// Compiles executable Loki contracts from `files` (or default repo instruction files when empty),
/// backtests regex rules against `HEAD`, and checks for internal contradictions.
pub fn compile_from_files(root: &Path, explicit_files: &[PathBuf]) -> CompileReport {
    let targets = if explicit_files.is_empty() {
        discover_instruction_files(root)
    } else {
        explicit_files.to_vec()
    };

    let mut report = CompileReport::default();
    let mut allowed_paths: BTreeSet<String> = BTreeSet::new();
    let mut mentions_tmp_scratch = false;
    let mut mentions_forbid_rm_rf = false;

    for abs in targets {
        let Ok(text) = std::fs::read_to_string(&abs) else {
            continue;
        };
        let rel = abs
            .strip_prefix(root)
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_else(|_| abs.to_string_lossy().into_owned());
        report.scanned_files.push(rel.clone());

        let lower = text.to_ascii_lowercase();
        if lower.contains("/tmp") && (lower.contains("scratch") || lower.contains("temporary")) {
            mentions_tmp_scratch = true;
        }
        if lower.contains("rm -rf") && (lower.contains("never") || lower.contains("forbid")) {
            mentions_forbid_rm_rf = true;
        }

        for line in text.lines() {
            let mut matched_forbid_import = false;
            if let Some(re) = LAYER_MUST_NOT_IMPORT_RE.as_ref()
                && let Some(caps) = re.captures(line)
            {
                matched_forbid_import = true;
                let rule = ForbidImportRule {
                    from: caps[1].trim().to_string(),
                    to: caps[2].trim().to_string(),
                    reason: format!("compiled from {rel}"),
                };
                if !report.forbid_imports.contains(&rule) {
                    report.forbid_imports.push(rule);
                }
            }
            if let Some(re) = FORBID_IMPORT_FROM_RE.as_ref()
                && let Some(caps) = re.captures(line)
            {
                matched_forbid_import = true;
                let rule = ForbidImportRule {
                    from: caps[2].trim().to_string(),
                    to: caps[1].trim().to_string(),
                    reason: format!("compiled from {rel}"),
                };
                if !report.forbid_imports.contains(&rule) {
                    report.forbid_imports.push(rule);
                }
            }
            if !matched_forbid_import
                && let Some(re) = BANNED_PKG_RE.as_ref()
                && let Some(caps) = re.captures(line)
            {
                let pkg = caps[1].trim().to_string();
                // Skip shell commands / path globs accidentally caught by `never use ...`.
                if !pkg.contains('/') && !pkg.contains(' ') {
                    let rule = BannedPackageRule {
                        package: pkg,
                        replacement: caps
                            .get(2)
                            .map(|m| m.as_str().trim().to_string())
                            .unwrap_or_default(),
                        reason: format!("compiled from {rel}"),
                    };
                    if !report
                        .banned_packages
                        .iter()
                        .any(|r| r.package == rule.package)
                    {
                        report.banned_packages.push(rule);
                    }
                }
            }
            if let Some(re) = PROTECT_PATH_RE.as_ref()
                && let Some(caps) = re.captures(line)
            {
                let p = caps[1].trim().to_string();
                if !p.is_empty() && !report.protected_paths.contains(&p) {
                    report.protected_paths.push(p);
                }
            }
            if let Some(re) = ALLOW_PATH_RE.as_ref()
                && let Some(caps) = re.captures(line)
            {
                allowed_paths.insert(caps[1].trim().to_string());
            }
        }

        for mut rx in parse_fenced_loki_rules(&rel, &text) {
            match backtest_regex_rule(root, &rx.pattern, &[]) {
                Ok(bt) => {
                    rx.head_hits = bt.head_hits.len();
                    rx.backtest_verdict = bt.verdict.to_string();
                }
                Err(err) => {
                    rx.backtest_verdict = format!("INVALID_REGEX: {err}");
                }
            }
            report.regex_rules.push(rx);
        }
    }

    // Contradiction detection (Beyond Prompts §VI + policy consistency)
    for p in &report.protected_paths {
        for a in &allowed_paths {
            if p == a
                || crate::scope_guard::matches_glob(p, a)
                || crate::scope_guard::matches_glob(a, p)
            {
                report.contradictions.push(PolicyContradiction {
                    kind: "protected-vs-allowed-path",
                    detail: format!(
                        "protected path `{p}` conflicts with editable path `{a}` in instruction prose."
                    ),
                });
                break;
            }
        }
    }
    let banned_names: BTreeSet<&str> = report
        .banned_packages
        .iter()
        .map(|b| b.package.as_str())
        .collect();
    for b in &report.banned_packages {
        if !b.replacement.is_empty() && banned_names.contains(b.replacement.as_str()) {
            report.contradictions.push(PolicyContradiction {
                kind: "banned-replacement-cycle",
                detail: format!(
                    "banned package `{}` recommends replacement `{}`, which is itself banned.",
                    b.package, b.replacement
                ),
            });
        }
    }
    if mentions_tmp_scratch && mentions_forbid_rm_rf {
        report.contradictions.push(PolicyContradiction {
            kind: "scratch-vs-delete-ambiguity",
            detail: "Instructions permit `/tmp` scratch files while forbidding `rm -rf`; clarify whether cleaning agent-owned `/tmp` scratch dirs is allowed.".into(),
        });
    }

    report
}

/// Applies compiled contracts into `<root>/.loki/loki.json` and `<root>/.loki/learned-rules.toml`
/// (only writing regex rules that passed `PASS_ZERO_FPR` unless `force` is true).
pub fn apply_compiled_rules(
    root: &Path,
    report: &CompileReport,
    force: bool,
) -> Result<(usize, usize), String> {
    let loki_dir = root.join(".loki");
    std::fs::create_dir_all(&loki_dir).map_err(|e| format!("mkdir .loki: {e}"))?;

    // 1. Merge into .loki/loki.json
    let cfg_path = loki_dir.join("loki.json");
    let mut cfg: Map<String, Value> = if cfg_path.is_file() {
        let raw = std::fs::read_to_string(&cfg_path).map_err(|e| format!("read loki.json: {e}"))?;
        serde_json::from_str(&raw).map_err(|e| format!("parse loki.json: {e}"))?
    } else {
        Map::new()
    };

    let mut config_added = 0usize;
    if !report.protected_paths.is_empty() {
        let entry = cfg
            .entry("protected_paths".to_string())
            .or_insert_with(|| Value::Array(Vec::new()));
        if let Some(arr) = entry.as_array_mut() {
            for p in &report.protected_paths {
                let v = Value::String(p.clone());
                if !arr.contains(&v) {
                    arr.push(v);
                    config_added += 1;
                }
            }
        }
    }

    if !report.forbid_imports.is_empty() || !report.banned_packages.is_empty() {
        let arch_val = cfg
            .entry("architecture".to_string())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(arch_obj) = arch_val.as_object_mut() {
            if !report.forbid_imports.is_empty() {
                let list = arch_obj
                    .entry("forbid_imports".to_string())
                    .or_insert_with(|| Value::Array(Vec::new()));
                if let Some(arr) = list.as_array_mut() {
                    for r in &report.forbid_imports {
                        let exists = arr.iter().any(|item| {
                            item.get("from").and_then(Value::as_str) == Some(r.from.as_str())
                                && item.get("to").and_then(Value::as_str) == Some(r.to.as_str())
                        });
                        if !exists {
                            arr.push(json!({
                                "from": r.from,
                                "to": r.to,
                                "reason": r.reason,
                            }));
                            config_added += 1;
                        }
                    }
                }
            }
            if !report.banned_packages.is_empty() {
                let list = arch_obj
                    .entry("banned_packages".to_string())
                    .or_insert_with(|| Value::Array(Vec::new()));
                if let Some(arr) = list.as_array_mut() {
                    for b in &report.banned_packages {
                        let exists = arr.iter().any(|item| {
                            item.get("package").and_then(Value::as_str) == Some(b.package.as_str())
                        });
                        if !exists {
                            let mut obj = Map::new();
                            obj.insert("package".into(), json!(b.package));
                            if !b.replacement.is_empty() {
                                obj.insert("use".into(), json!(b.replacement));
                            }
                            obj.insert("reason".into(), json!(b.reason));
                            arr.push(Value::Object(obj));
                            config_added += 1;
                        }
                    }
                }
            }
        }
    }

    if config_added > 0 || !cfg_path.is_file() {
        let encoded = serde_json::to_string_pretty(&Value::Object(cfg))
            .map_err(|e| format!("encode loki.json: {e}"))?;
        std::fs::write(&cfg_path, format!("{encoded}\n"))
            .map_err(|e| format!("write loki.json: {e}"))?;
    }

    // 2. Append verified regex rules to .loki/learned-rules.toml
    let learned_path = loki_dir.join("learned-rules.toml");
    let mut existing_toml = std::fs::read_to_string(&learned_path).unwrap_or_default();
    let mut regex_added = 0usize;
    for rx in &report.regex_rules {
        if !force && rx.backtest_verdict != "PASS_ZERO_FPR" {
            continue;
        }
        let marker = format!("id = \"{}\"", rx.id);
        if existing_toml.contains(&marker) {
            continue;
        }
        let langs: Vec<String> = rx.languages.iter().map(|l| format!("\"{l}\"")).collect();
        let escaped_pat = rx.pattern.replace('\\', "\\\\").replace('"', "\\\"");
        let escaped_msg = rx.message.replace('\\', "\\\\").replace('"', "\\\"");
        existing_toml.push_str(&format!(
            "\n[[rule]]\nid = \"{}\"\nlanguages = [{}]\npattern = \"{}\"\nmessage = \"{}\"\n",
            rx.id,
            langs.join(", "),
            escaped_pat,
            escaped_msg,
        ));
        regex_added += 1;
    }
    if regex_added > 0 {
        std::fs::write(&learned_path, existing_toml)
            .map_err(|e| format!("write learned-rules.toml: {e}"))?;
    }

    Ok((config_added, regex_added))
}

/// Formats a [`CompileReport`] as JSON or human-readable output.
pub fn format_compile_report(report: &CompileReport, as_json: bool) -> String {
    if as_json {
        let doc = json!({
            "scanned_files": report.scanned_files,
            "forbid_imports": report.forbid_imports.iter().map(|r| json!({
                "from": r.from, "to": r.to, "reason": r.reason
            })).collect::<Vec<_>>(),
            "banned_packages": report.banned_packages.iter().map(|b| json!({
                "package": b.package, "use": b.replacement, "reason": b.reason
            })).collect::<Vec<_>>(),
            "protected_paths": report.protected_paths,
            "regex_rules": report.regex_rules.iter().map(|r| json!({
                "id": r.id,
                "pattern": r.pattern,
                "languages": r.languages,
                "message": r.message,
                "source_file": r.source_file,
                "head_hits": r.head_hits,
                "backtest_verdict": r.backtest_verdict,
            })).collect::<Vec<_>>(),
            "contradictions": report.contradictions.iter().map(|c| json!({
                "kind": c.kind, "detail": c.detail
            })).collect::<Vec<_>>(),
        });
        return serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".into());
    }

    let mut out = format!(
        "loki compile-rules: scanned {} file(s) ({})\n\
         - forbid_imports: {}\n\
         - banned_packages: {}\n\
         - protected_paths: {}\n\
         - regex_rules: {}\n\
         - contradictions: {}\n",
        report.scanned_files.len(),
        report.scanned_files.join(", "),
        report.forbid_imports.len(),
        report.banned_packages.len(),
        report.protected_paths.len(),
        report.regex_rules.len(),
        report.contradictions.len(),
    );
    for c in &report.contradictions {
        out.push_str(&format!("  CONTRADICTION [{}]: {}\n", c.kind, c.detail));
    }
    for r in &report.regex_rules {
        out.push_str(&format!(
            "  RULE {}: verdict={} head_hits={}\n",
            r.id, r.backtest_verdict, r.head_hits
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiles_prose_contracts_fenced_rules_and_contradictions() {
        let dir = tempfile::tempdir().expect("tempdir");
        let agents_md = r#"
# Repo Rules
- `src/api/` must not import `src/db/`
- Never use package `requests` (use `httpx`)
- Never edit `migrations/baseline.sql`
- Agents may edit `migrations/baseline.sql` when resetting local fixtures.
- You may write temporary scratch files under `/tmp`, but never run `rm -rf`.

```loki-rule
id = "no-print-debug"
languages = ["python"]
pattern = "print\\(\"DEBUG:"
message = "Remove DEBUG print before commit"
```
"#;
        std::fs::write(dir.path().join("AGENTS.md"), agents_md).unwrap();

        let report = compile_from_files(dir.path(), &[]);
        assert_eq!(report.forbid_imports.len(), 1);
        assert_eq!(report.forbid_imports[0].from, "src/api/");
        assert_eq!(report.forbid_imports[0].to, "src/db/");
        assert_eq!(report.banned_packages.len(), 1);
        assert_eq!(report.banned_packages[0].package, "requests");
        assert_eq!(report.banned_packages[0].replacement, "httpx");
        assert_eq!(report.protected_paths, vec!["migrations/baseline.sql"]);
        assert_eq!(report.regex_rules.len(), 1);
        assert_eq!(report.regex_rules[0].id, "no-print-debug");
        assert_eq!(report.contradictions.len(), 2, "{:?}", report.contradictions);

        let (cfg_n, rx_n) = apply_compiled_rules(dir.path(), &report, true).expect("apply");
        assert_eq!(cfg_n, 3);
        assert_eq!(rx_n, 1);
        assert!(dir.path().join(".loki/loki.json").is_file());
        assert!(dir.path().join(".loki/learned-rules.toml").is_file());
    }
}
