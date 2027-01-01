//! `.loki/loki.json`: loading and validation, with loki.py's messages.

use crate::py;
use serde_json::{Map, Value};
use std::path::Path;

pub type Config = Map<String, Value>;

const KEYS: [&str; 16] = [
    "approved_dependencies",
    "architecture",
    "commands",
    "conventions",
    "languages",
    "latency_budget_ms",
    "pre_write",
    "private_packages",
    "protected_extra",
    "typescript_check",
    "typescript_timeout_secs",
    "rule_packs",
    "rules",
    "elixir_security",
    "shell_commands",
    "slop",
];

/// Tier-0 immutable rules that must always block and can never be demoted via `rules.warn`.
pub const IMMUTABLE_RULES: [&str; 15] = [
    "loki/secret",
    "loki/conflict-marker",
    "loki/gh-actions-injection",
    "loki/protected-path",
    "loki/arch-boundary",
    "loki/banned-package",
    "loki/shell-command",
    "loki/git-safety",
    "loki/supply-chain",
    "loki/sobelow-high",
    "loki/security",
    "loki/path-escape",
    "loki/trojan-unicode",
    "loki/cuckoo-config",
    "loki/slopsquatting",
];

const IMMUTABLE_PREFIXES: [&str; 9] = [
    "loki/secret",
    "loki/security",
    "loki/protected",
    "loki/arch-",
    "loki/shell-",
    "loki/banned-package",
    "loki/sobelow-high",
    "loki/gh-actions-",
    "loki/conflict-marker",
];

/// Returns true when `rule` belongs to Tier 0 and cannot be demoted to warning-only mode.
pub fn is_immutable_rule(rule: &str) -> bool {
    let r = rule.trim().trim_end_matches(':');
    IMMUTABLE_RULES.contains(&r) || IMMUTABLE_PREFIXES.iter().any(|p| r.starts_with(p))
}
pub const RULE_PACKS: [&str; 5] = ["core", "python", "typescript", "phoenix", "shell"];
const SECURITY_LEVELS: [&str; 4] = ["none", "low", "medium", "high"];
const COMMAND_GROUPS: [&str; 4] = ["contract", "property", "differential", "mutation"];
const LANGUAGES: [&str; 5] = ["python", "typescript", "go", "rust", "elixir"];
pub const PROTECTED_PATHS: [&str; 21] = [
    ".loki/**",
    ".agents/hooks.json",
    ".claude/settings.json",
    ".codex/hooks.json",
    ".codex/config.toml",
    ".cursor/hooks.json",
    ".windsurf/hooks.json",
    ".opencode/hooks.json",
    ".factory/hooks.json",
    ".pi/extensions/loki.ts",
    ".omp/extensions/loki.ts",
    ".github/workflows/loki.yml",
    ".oxlintrc.json",
    ".ruff.toml",
    ".credo.exs",
    "**/.credo.exs",
    ".golangci.yml",
    "buf.yaml",
    "buf.work.yaml",
    "oasdiff.yaml",
    "atlas.hcl",
];

/// Resolves the main git worktree root when `root` is a linked git worktree whose `.git` file
/// points to `<main>/.git/worktrees/<name>`.
pub fn main_worktree_root(root: &Path) -> Option<std::path::PathBuf> {
    let dot_git = root.join(".git");
    if !dot_git.is_file() {
        return None;
    }
    let content = std::fs::read_to_string(&dot_git).ok()?;
    let gitdir_raw = content.trim().strip_prefix("gitdir:")?.trim();
    let gitdir = if Path::new(gitdir_raw).is_absolute() {
        std::path::PathBuf::from(gitdir_raw)
    } else {
        root.join(gitdir_raw)
    };
    let mut cursor = gitdir.as_path();
    while let Some(parent) = cursor.parent() {
        if cursor.file_name().and_then(|n| n.to_str()) == Some(".git") {
            return Some(parent.to_path_buf());
        }
        cursor = parent;
    }
    None
}

/// Resolves the main git worktree's `.loki/loki.json` when `root` is a linked git worktree.
pub fn worktree_fallback_config(root: &Path) -> Option<std::path::PathBuf> {
    let candidate = main_worktree_root(root)?.join(".loki").join("loki.json");
    candidate.is_file().then_some(candidate)
}

/// How loading failed: loki.py reports `ValueError` and other errors differently.
#[derive(Debug, PartialEq)]
pub enum ConfigError {
    Invalid(String),
    Guard(String, String),
}

pub fn load_config(root: &Path) -> Result<Config, ConfigError> {
    let local = root.join(".loki").join("loki.json");
    let path = if local.is_file() {
        local
    } else if let Some(inherited) = worktree_fallback_config(root) {
        inherited
    } else {
        crate::evidence::policy("candidate", ".loki/loki.json", None, None);
        return Ok(Map::new());
    };
    let raw = std::fs::read(&path).map_err(|e| {
        let error = crate::py::os_error(&e, path.to_str());
        ConfigError::Invalid(format!("{}: invalid loki config: {error}", path.display()))
    })?;
    crate::evidence::policy("candidate", ".loki/loki.json", Some(&raw), None);
    // A UnicodeDecodeError is a ValueError, reported as invalid input.
    let text = crate::proc::decode(&raw).map_err(ConfigError::Invalid)?;
    let value: Value = serde_json::from_str(&text).map_err(|e| {
        ConfigError::Invalid(format!(
            "{}: invalid loki config: {}",
            path.display(),
            crate::pyjson::error_text(&text, &e)
        ))
    })?;
    validate_config(&value).map_err(ConfigError::Invalid)
}

fn is_nonempty_string(item: &Value) -> bool {
    item.as_str()
        .is_some_and(|s| !s.is_empty() && !s.contains('\0'))
}

fn string_list(value: &Value) -> bool {
    value
        .as_array()
        .is_some_and(|items| items.iter().all(is_nonempty_string))
}

pub fn protected_patterns(config: &Config) -> Result<Vec<String>, String> {
    let extra = config
        .get("protected_extra")
        .cloned()
        .unwrap_or(Value::Array(vec![]));
    if !string_list(&extra) {
        return Err("protected_extra must be a list of nonempty strings".into());
    }
    let mut patterns: Vec<String> = PROTECTED_PATHS.iter().map(|s| s.to_string()).collect();
    patterns.extend(
        extra
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(String::from)),
    );
    Ok(patterns)
}

pub fn rule_packs(config: &Config) -> Result<Vec<String>, String> {
    let error = || "loki: rule_packs must contain known rule-pack names".to_string();
    let Some(value) = config.get("rule_packs") else {
        return Ok(RULE_PACKS.iter().map(|s| s.to_string()).collect());
    };
    let items = value.as_array().ok_or_else(error)?;
    let mut packs: Vec<String> = Vec::new();
    for item in items {
        let name = item
            .as_str()
            .filter(|s| RULE_PACKS.contains(s))
            .ok_or_else(error)?;
        if !packs.iter().any(|p| p == name) {
            packs.push(name.to_string());
        }
    }
    Ok(packs)
}

pub fn security_policy(config: &Config) -> Result<(String, String), String> {
    let empty = Value::Object(Map::new());
    let value = config.get("elixir_security").unwrap_or(&empty);
    let value = value
        .as_object()
        .ok_or("loki: elixir_security must be an object")?;
    if value.keys().any(|k| k != "sobelow") {
        return Err("loki: unknown elixir_security option".into());
    }
    let sobelow = value.get("sobelow").unwrap_or(&empty);
    let sobelow = sobelow
        .as_object()
        .ok_or("loki: elixir_security.sobelow must be an object")?;
    if sobelow.keys().any(|k| k != "block" && k != "warn") {
        return Err("loki: unknown Sobelow option".into());
    }
    let level = |key: &str, default: &str| -> Option<usize> {
        match sobelow.get(key) {
            None => SECURITY_LEVELS.iter().position(|l| *l == default),
            Some(v) => v
                .as_str()
                .and_then(|s| SECURITY_LEVELS.iter().position(|l| *l == s)),
        }
    };
    let (Some(block), Some(warn)) = (level("block", "high"), level("warn", "medium")) else {
        return Err("loki: Sobelow levels must be none, low, medium or high".into());
    };
    if block != 0 && warn != 0 && warn > block {
        return Err("loki: Sobelow warn level cannot be stricter than block level".into());
    }
    Ok((SECURITY_LEVELS[block].into(), SECURITY_LEVELS[warn].into()))
}

fn validate_shell_text(command: &str) -> Result<(), String> {
    if command.chars().count() > 4096 || command.chars().any(|c| (c as u32) < 32 || c as u32 == 127)
    {
        return Err("shell command is too long or contains control characters".into());
    }
    if command.chars().any(|c| "><`$;|&()*?[]{}~#!".contains(c)) {
        return Err("loki: shell syntax unsupported: redirects, substitutions and compound commands or expansions require review".into());
    }
    Ok(())
}

/// `simple_shell_words`: a plain command without shell syntax.
pub fn simple_shell_words(command: &Value) -> Result<Vec<String>, String> {
    let command = match command.as_str() {
        Some(s) if !py::strip(s).is_empty() && !s.contains('\0') => s,
        _ => return Err("shell command must be a nonempty string".into()),
    };
    validate_shell_text(command)?;
    let words = py::shlex_split(command)?;
    match words.first() {
        Some(first) if !first.contains('=') && !first.contains('/') => Ok(words),
        _ => Err("shell command requires a plain executable name".into()),
    }
}

fn canonical_relative(name: &Value) -> bool {
    let Some(name) = name.as_str() else {
        return false;
    };
    if name.is_empty() || name.contains('\0') || name.contains('\\') || name.starts_with('/') {
        return false;
    }
    let parts: Vec<&str> = name
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    let posix = if parts.is_empty() {
        ".".to_string()
    } else {
        parts.join("/")
    };
    !parts.contains(&"..") && posix == name
}

fn validate_grant_inputs(cwd: &Value, inputs: &Value) -> Result<(), String> {
    let inputs = match inputs.as_array() {
        Some(i) if (1..=64).contains(&i.len()) && i.iter().all(Value::is_string) => i,
        _ => return Err("shell permission inputs must list 1 to 64 files".into()),
    };
    if !std::iter::once(cwd).chain(inputs).all(canonical_relative) {
        return Err("shell permission paths must be canonical and relative".into());
    }
    if inputs.iter().any(|i| i == ".") {
        return Err("shell permission inputs must be files".into());
    }
    Ok(())
}

fn validate_shell_grant(grant: &Value) -> Result<(&Value, &Value), String> {
    let grant = match grant.as_object() {
        Some(g)
            if g.len() == 3
                && ["command", "cwd", "inputs"]
                    .iter()
                    .all(|k| g.contains_key(*k)) =>
        {
            g
        }
        _ => return Err("shell permissions require command, cwd and inputs".into()),
    };
    let words = simple_shell_words(&grant["command"])?;
    if words[0] == "git" {
        return Err("shell permissions cannot override Git restrictions".into());
    }
    validate_grant_inputs(&grant["cwd"], &grant["inputs"])?;
    Ok((&grant["command"], &grant["cwd"]))
}

pub fn shell_permissions(config: &Config) -> Result<(), String> {
    let empty = Value::Array(vec![]);
    let grants = config.get("shell_commands").unwrap_or(&empty);
    let grants = match grants.as_array() {
        Some(g) if g.len() <= 64 => g,
        _ => return Err("shell_commands must be a list of at most 64 permissions".into()),
    };
    let mut seen: Vec<(&Value, &Value)> = Vec::new();
    for grant in grants {
        let key = validate_shell_grant(grant)?;
        if seen.contains(&key) {
            return Err("duplicate shell permission".into());
        }
        seen.push(key);
    }
    Ok(())
}

/// Returns true when `LOKI_PRE_WRITE=security` or `"pre_write": "security"` is set, or when the
/// harness defaults to security-only pre-write (`omp`, `factory`) with no explicit override.
/// In security-only pre-write mode, `PreToolUse` blocks only Tier-0 security, secrets,
/// protected paths, and shell-writes, while Ruff, hygiene, typing, and complexity run
/// in `PostToolUse` + `Stop` (`loki verify`) so large `Write` calls are never discarded.
pub fn pre_write_security_only_for(config: &Config, harness: &str) -> bool {
    if let Ok(env_val) = std::env::var("LOKI_PRE_WRITE") {
        return env_val.trim().eq_ignore_ascii_case("security");
    }
    if let Some(configured) = config.get("pre_write").and_then(Value::as_str) {
        return configured.trim().eq_ignore_ascii_case("security");
    }
    matches!(harness, "omp" | "factory")
}

/// Returns true when `LOKI_PRE_WRITE=security` or `"pre_write": "security"` is set.
pub fn pre_write_security_only(config: &Config) -> bool {
    pre_write_security_only_for(config, "")
}

pub fn slop_block(config: &Config) -> Result<bool, String> {
    let empty = Value::Object(Map::new());
    let policy = config.get("slop").unwrap_or(&empty);
    let policy = match policy.as_object() {
        Some(p)
            if p.keys().all(|k| {
                ["block", "max_index", "max_index_increase", "exclude"].contains(&k.as_str())
            }) =>
        {
            p
        }
        _ => {
            return Err(
                "slop must be an object with block, max_index, max_index_increase, exclude".into(),
            );
        }
    };
    let block = match policy.get("block") {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err("slop.block must be a boolean".into()),
    };
    for key in ["max_index", "max_index_increase"] {
        if let Some(v) = policy.get(key)
            && !v.as_i64().is_some_and(|n| (0..=100).contains(&n))
        {
            return Err(format!("slop.{key} must be an integer from 0 to 100"));
        }
    }
    if let Some(exclude) = policy.get("exclude")
        && !string_list(exclude)
    {
        return Err("slop.exclude must be a list of nonempty strings".into());
    }
    Ok(block)
}

pub fn slop_excludes(config: &Config) -> Result<Vec<String>, String> {
    slop_block(config)?;
    Ok(config
        .get("slop")
        .and_then(|v| v.get("exclude"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(String::from))
        .collect())
}

fn is_nonempty_string_array(v: &Value) -> bool {
    v.as_array().is_some_and(|parts| {
        !parts.is_empty()
            && parts
                .iter()
                .all(|p| p.as_str().is_some_and(|s| !s.is_empty()))
    })
}

fn validate_commands(commands: &Value) -> Result<(), String> {
    let commands = commands
        .as_object()
        .ok_or("loki: commands must be a JSON object")?;
    if let Some(group) = commands
        .keys()
        .find(|g| !COMMAND_GROUPS.contains(&g.as_str()))
    {
        return Err(format!("loki: unknown command group: {group}"));
    }
    for group in COMMAND_GROUPS {
        let valid = commands.get(group).is_none_or(|values| {
            values
                .as_array()
                .is_some_and(|items| items.iter().all(is_nonempty_string_array))
        });
        if !valid {
            return Err(format!(
                "loki: commands.{group} must be a list of non-empty string arrays"
            ));
        }
    }
    Ok(())
}

fn validate_optional_fields(config: &Config) -> Result<(), String> {
    if config
        .get("typescript_check")
        .is_some_and(|v| !v.is_boolean())
    {
        return Err("typescript_check must be a boolean".into());
    }
    match config.get("approved_dependencies") {
        None | Some(Value::Null) => {}
        Some(items) if string_list(items) => {}
        Some(_) => {
            return Err("loki: approved_dependencies must be a list of nonempty strings".into());
        }
    }
    if config
        .get("private_packages")
        .is_some_and(|v| !string_list(v))
    {
        return Err("loki: private_packages must be a list of nonempty strings".into());
    }
    if let Some(languages) = config.get("languages")
        && !languages.as_object().is_some_and(|m| {
            m.iter()
                .all(|(k, v)| LANGUAGES.contains(&k.as_str()) && v.is_boolean())
        })
    {
        return Err("loki: languages must map known language names to booleans".into());
    }
    if let Some(budget) = config.get("latency_budget_ms")
        && !budget.as_u64().is_some_and(|ms| ms > 0)
    {
        return Err("loki: latency_budget_ms must be a positive integer".into());
    }
    if let Some(arch) = config.get("architecture")
        && !arch.is_object()
    {
        return Err("loki: architecture must be a JSON object".into());
    }
    Ok(())
}

/// `typescript_timeout_secs`: seconds the TypeScript check may run, from 1 to 600.
pub fn typescript_timeout_secs(config: &Config) -> Option<f64> {
    config
        .get("typescript_timeout_secs")
        .and_then(Value::as_f64)
        .filter(|s| (1.0..=600.0).contains(s))
}

fn validate_typescript_timeout(config: &Config) -> Result<(), String> {
    match config.get("typescript_timeout_secs") {
        Some(_) if typescript_timeout_secs(config).is_none() => {
            Err("loki: typescript_timeout_secs must be a number of seconds from 1 to 600".into())
        }
        _ => Ok(()),
    }
}

pub fn latency_budget_ms(config: &Config) -> u64 {
    config
        .get("latency_budget_ms")
        .and_then(Value::as_u64)
        .filter(|&ms| ms > 0)
        .unwrap_or(3000)
}

/// Returns rules explicitly demoted to warning-only mode via `rules.warn`, rejecting Tier-0 rules.
pub fn rules_warn(config: &Config) -> Result<Vec<String>, String> {
    let Some(raw) = config.get("rules") else {
        return Ok(Vec::new());
    };
    let obj = raw
        .as_object()
        .filter(|m| m.keys().all(|k| k == "warn"))
        .ok_or_else(|| "loki: rules must be an object with optional `warn` list".to_string())?;
    let Some(warn) = obj.get("warn") else {
        return Ok(Vec::new());
    };
    if !string_list(warn) {
        return Err("loki: rules.warn must be a list of nonempty strings".into());
    }
    let mut out = Vec::new();
    for item in warn.as_array().into_iter().flatten() {
        if let Some(rule) = item.as_str() {
            if is_immutable_rule(rule) {
                return Err(format!(
                    "loki: Tier-0 immutable rule cannot be demoted in rules.warn: {rule}"
                ));
            }
            out.push(rule.to_string());
        }
    }
    Ok(out)
}

const CONVENTIONS_KEYS: [&str; 1] = ["sibling_allowlist"];
const ALLOWLIST_KEYS: [&str; 3] = ["routes", "paths", "symbols"];

fn parse_allowlist_list(obj: &Map<String, Value>, key: &str) -> Result<Vec<String>, String> {
    let Some(val) = obj.get(key) else {
        return Ok(Vec::new());
    };
    if !string_list(val) {
        return Err(format!(
            "loki: conventions.sibling_allowlist.{key} must be a list of nonempty strings"
        ));
    }
    Ok(val
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(String::from))
        .collect())
}

/// Parses `.loki/loki.json`'s `conventions.sibling_allowlist` merged with default probe routes.
pub fn sibling_allowlist(config: &Config) -> Result<crate::conventions::SiblingAllowlist, String> {
    let Some(raw) = config.get("conventions") else {
        return Ok(crate::conventions::SiblingAllowlist::with_defaults());
    };
    let conv = raw
        .as_object()
        .ok_or_else(|| "loki: conventions must be an object".to_string())?;
    if conv.keys().any(|k| !CONVENTIONS_KEYS.contains(&k.as_str())) {
        return Err("loki: unknown conventions option".into());
    }
    let Some(allow_raw) = conv.get(CONVENTIONS_KEYS[0]) else {
        return Ok(crate::conventions::SiblingAllowlist::with_defaults());
    };
    let allow = allow_raw
        .as_object()
        .ok_or_else(|| "loki: conventions.sibling_allowlist must be an object".to_string())?;
    if allow.keys().any(|k| !ALLOWLIST_KEYS.contains(&k.as_str())) {
        return Err("loki: unknown conventions.sibling_allowlist option".into());
    }
    let user = crate::conventions::SiblingAllowlist {
        route_patterns: parse_allowlist_list(allow, ALLOWLIST_KEYS[0])?,
        path_patterns: parse_allowlist_list(allow, ALLOWLIST_KEYS[1])?,
        symbol_patterns: parse_allowlist_list(allow, ALLOWLIST_KEYS[2])?,
    };
    Ok(user.merged_with_defaults())
}

fn validate_policies(config: &Config) -> Result<(), String> {
    protected_patterns(config)?;
    rule_packs(config)?;
    rules_warn(config)?;
    security_policy(config)?;
    shell_permissions(config)?;
    sibling_allowlist(config)?;
    slop_block(config)?;
    validate_typescript_timeout(config)?;
    Ok(())
}

pub fn validate_config(value: &Value) -> Result<Config, String> {
    let config = value
        .as_object()
        .ok_or("loki config must be a JSON object")?;
    let mut unknown: Vec<&String> = config
        .keys()
        .filter(|k| !KEYS.contains(&k.as_str()))
        .collect();
    unknown.sort();
    if let Some(key) = unknown.first() {
        return Err(format!("loki: unknown configuration key: {key}"));
    }
    validate_policies(config)?;
    validate_optional_fields(config)?;
    if let Some(commands) = config.get("commands") {
        validate_commands(commands)?;
    }
    Ok(config.clone())
}

pub fn language_enabled(config: &Config, language: &str) -> bool {
    match config.get("languages") {
        Some(Value::Object(m)) => m.get(language) != Some(&Value::Bool(false)),
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worktree_inherits_main_config() {
        let dir = tempfile::tempdir().unwrap();
        let main_root = dir.path().join("main-repo");
        let worktree = dir.path().join("wt-feat");
        std::fs::create_dir_all(main_root.join(".git/worktrees/wt-feat")).unwrap();
        std::fs::create_dir_all(main_root.join(".loki")).unwrap();
        std::fs::create_dir_all(&worktree).unwrap();
        std::fs::write(
            main_root.join(".loki/loki.json"),
            r#"{"slop":{"block":true},"latency_budget_ms":2500}"#,
        )
        .unwrap();
        std::fs::write(
            worktree.join(".git"),
            format!(
                "gitdir: {}\n",
                main_root.join(".git/worktrees/wt-feat").display()
            ),
        )
        .unwrap();

        let cfg = load_config(&worktree).unwrap();
        assert_eq!(latency_budget_ms(&cfg), 2500);
        assert!(slop_block(&cfg).unwrap());
    }

    #[test]
    fn parses_and_validates_conventions_sibling_allowlist() {
        let valid = serde_json::json!({
            "conventions": {
                "sibling_allowlist": {
                    "routes": ["/public/ping"],
                    "paths": ["src/api/legacy/**"],
                    "symbols": ["legacy_handler"]
                }
            }
        });
        let cfg = validate_config(&valid).expect("valid config");
        let allow = sibling_allowlist(&cfg).expect("allowlist");
        assert!(allow.is_route_allowed("/health"));
        assert!(allow.is_route_allowed("/public/ping"));
        assert!(allow.is_path_allowed("src/api/legacy/old.py"));
        assert!(allow.is_symbol_allowed("legacy_handler"));

        let bad_key = serde_json::json!({ "conventions": { "unknown": true } });
        assert!(validate_config(&bad_key).is_err());
        let bad_sub =
            serde_json::json!({ "conventions": { "sibling_allowlist": { "extra": [] } } });
        assert!(validate_config(&bad_sub).is_err());
    }
}
