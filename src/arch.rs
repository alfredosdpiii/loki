//! Declarative architecture layer boundaries (`loki/arch-boundary`) and banned
//! package policies (`loki/banned-package`) configured in `.loki/loki.json`.

use crate::config::Config;
use crate::py;
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForbidImportRule {
    pub from: String,
    pub to: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BannedPackageRule {
    pub package: String,
    pub replacement: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchFinding {
    pub line: usize,
    pub rule: &'static str,
    pub message: String,
}

fn parse_forbid_rule(item: &Value) -> Option<ForbidImportRule> {
    let obj = item.as_object()?;
    let from = obj.get("from")?.as_str()?.to_string();
    let to = obj.get("to")?.as_str()?.to_string();
    let reason = obj
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or("forbidden architectural dependency")
        .to_string();
    Some(ForbidImportRule { from, to, reason })
}

fn parse_banned_rule(item: &Value) -> Option<BannedPackageRule> {
    let obj = item.as_object()?;
    let package = obj.get("package")?.as_str()?.to_string();
    let replacement = obj
        .get("use")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let reason = obj
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or("banned package")
        .to_string();
    Some(BannedPackageRule {
        package,
        replacement,
        reason,
    })
}

/// Parses `architecture.forbid_imports` rules from `.loki/loki.json`.
pub fn forbid_import_rules(config: &Config) -> Vec<ForbidImportRule> {
    config
        .get("architecture")
        .and_then(|a| a.get("forbid_imports"))
        .and_then(Value::as_array)
        .map(|items| items.iter().filter_map(parse_forbid_rule).collect())
        .unwrap_or_default()
}

/// Parses `architecture.banned_packages` rules from `.loki/loki.json`.
pub fn banned_package_rules(config: &Config) -> Vec<BannedPackageRule> {
    config
        .get("architecture")
        .and_then(|a| a.get("banned_packages"))
        .and_then(Value::as_array)
        .map(|items| items.iter().filter_map(parse_banned_rule).collect())
        .unwrap_or_default()
}

fn extract_quoted(text: &str) -> Option<&str> {
    for quote in ['"', '\''] {
        if let Some((_, rest)) = text.split_once(quote)
            && let Some((inner, _)) = rest.split_once(quote)
        {
            return Some(inner);
        }
    }
    None
}

fn extract_import_target(trimmed: &str) -> Option<String> {
    if let Some(rest) = trimmed.strip_prefix("from ")
        && let Some((module, _)) = rest.split_once(" import ")
    {
        return Some(module.trim().to_string());
    }
    if let Some(rest) = trimmed.strip_prefix("import ") {
        if let Some(quoted) = extract_quoted(rest) {
            return Some(quoted.to_string());
        }
        let first = rest.split([',', ' ']).next()?.trim();
        return (!first.is_empty()).then(|| first.to_string());
    }
    if trimmed.contains("require(")
        && let Some((_, rest)) = trimmed.split_once("require(")
        && let Some(quoted) = extract_quoted(rest)
    {
        return Some(quoted.to_string());
    }
    if let Some(rest) = trimmed.strip_prefix("use ") {
        let module = rest.trim_end_matches(';').split("::{").next()?.trim();
        return Some(module.replace("::", "/"));
    }
    let rest = trimmed.strip_prefix("alias ")?;
    let module = rest.split([',', ' ']).next()?.trim();
    (!module.is_empty()).then(|| module.to_string())
}

fn resolve_relative_import(relative: &str, import_target: &str) -> String {
    if !import_target.starts_with("./") && !import_target.starts_with("../") {
        return import_target.to_string();
    }
    let mut parts: Vec<&str> = relative.split('/').collect();
    parts.pop();
    for seg in import_target.split('/') {
        if seg == "." || seg.is_empty() {
            continue;
        }
        if seg == ".." {
            parts.pop();
        } else {
            parts.push(seg);
        }
    }
    parts.join("/")
}

fn matches_target(relative: &str, import_target: &str, pattern: &str) -> bool {
    let resolved = resolve_relative_import(relative, import_target);
    let norm_import = resolved.replace('.', "/").replace("::", "/");
    let norm_pattern = pattern.trim_matches('*').trim_matches('/');
    py::fnmatch(&resolved, pattern)
        || py::fnmatch(&norm_import, pattern)
        || (!norm_pattern.is_empty() && norm_import.contains(norm_pattern))
}

fn matches_package(import_target: &str, pkg: &str) -> bool {
    import_target == pkg
        || import_target.starts_with(&format!("{pkg}."))
        || import_target.starts_with(&format!("{pkg}/"))
        || import_target.starts_with(&format!("{pkg}::"))
}

fn check_import_rules(
    relative: &str,
    target: &str,
    line: usize,
    forbid: &[ForbidImportRule],
    banned: &[BannedPackageRule],
    out: &mut Vec<ArchFinding>,
) {
    for rule in forbid {
        if !py::fnmatch(relative, &rule.from) || !matches_target(relative, target, &rule.to) {
            continue;
        }
        let msg = format!("`{relative}` cannot import `{target}` ({})", rule.reason);
        out.push(ArchFinding {
            line,
            rule: "loki/arch-boundary",
            message: msg,
        });
    }

    for rule in banned {
        if !matches_package(target, &rule.package) {
            continue;
        }
        let fix = if rule.replacement.is_empty() {
            "remove this dependency".to_string()
        } else {
            format!("replace with `{}`", rule.replacement)
        };
        let msg = format!("banned package `{}` ({}); {fix}", rule.package, rule.reason);
        out.push(ArchFinding {
            line,
            rule: "loki/banned-package",
            message: msg,
        });
    }
}

/// Checks newly added import lines against `architecture.forbid_imports` and `banned_packages`.
pub fn check_architecture(
    config: &Config,
    relative: &str,
    before: &str,
    after: &str,
) -> Vec<ArchFinding> {
    let forbid = forbid_import_rules(config);
    let banned = banned_package_rules(config);
    if forbid.is_empty() && banned.is_empty() {
        return Vec::new();
    }

    let old_lines: std::collections::BTreeSet<&str> = py::splitlines(before, false)
        .into_iter()
        .map(str::trim)
        .collect();
    let mut findings = Vec::new();

    for (idx, raw) in py::splitlines(after, false).into_iter().enumerate() {
        let trimmed = raw.trim();
        if old_lines.contains(trimmed) {
            continue;
        }
        let Some(target) = extract_import_target(trimmed) else {
            continue;
        };
        check_import_rules(relative, &target, idx + 1, &forbid, &banned, &mut findings);
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn enforces_arch_rules() {
        let cfg: Config = serde_json::from_value(json!({
            "architecture": {
                "forbid_imports": [
                    {"from": "src/ui/**", "to": "src/db/**", "reason": "UI must call services"}
                ],
                "banned_packages": [
                    {"package": "requests", "use": "httpx", "reason": "use async client"}
                ]
            }
        }))
        .unwrap();

        let ts = "import { pool } from '../db/client';\n";
        let hits = check_architecture(&cfg, "src/ui/Billing.tsx", "", ts);
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert_eq!(hits[0].rule, "loki/arch-boundary");
        assert!(hits[0].message.contains("UI must call services"));

        let py_src = "import requests\n";
        let py_hits = check_architecture(&cfg, "src/api/fetch.py", "", py_src);
        assert_eq!(py_hits.len(), 1, "{py_hits:?}");
        assert_eq!(py_hits[0].rule, "loki/banned-package");
        assert!(py_hits[0].message.contains("replace with `httpx`"));
    }
}
