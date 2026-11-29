//! Declarative project-local learned rules loaded from `.loki/learned-rules.toml`.
//! Lets repos and `ultron-review` failure registers promote recurring review mistakes into
//! sub-millisecond deterministic guardrails with optional auto-fix replacements.

use regex::Regex;
use std::path::Path;

/// One declarative learned rule parsed from `.loki/learned-rules.toml`.
#[derive(Debug, Clone)]
pub struct LearnedRule {
    pub id: String,
    pub languages: Vec<String>,
    pub pattern: Regex,
    pub message: String,
    pub fix_find: Option<String>,
    pub fix_replace: Option<String>,
}

/// One finding produced by a learned rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LearnedFinding {
    pub line: usize,
    pub rule: String,
    pub message: String,
}

fn parse_one_rule(table: &toml::Table) -> Option<LearnedRule> {
    let id = table.get("id")?.as_str()?.trim().to_string();
    let raw_pat = table.get("pattern")?.as_str()?;
    let pattern = Regex::new(raw_pat).ok()?;
    let message = table.get("message")?.as_str()?.trim().to_string();
    let languages = table
        .get("languages")
        .and_then(toml::Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(toml::Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase())
                .collect()
        })
        .unwrap_or_default();
    let fix_find = table
        .get("fix_find")
        .and_then(toml::Value::as_str)
        .map(String::from);
    let fix_replace = table
        .get("fix_replace")
        .and_then(toml::Value::as_str)
        .map(String::from);
    Some(LearnedRule {
        id,
        languages,
        pattern,
        message,
        fix_find,
        fix_replace,
    })
}

/// Loads all valid `[[rule]]` entries from `<root>/.loki/learned-rules.toml`.
pub fn load_rules(root: &Path) -> Vec<LearnedRule> {
    let path = root.join(".loki").join("learned-rules.toml");
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return Vec::new();
    };
    parse_rules_str(&raw)
}

/// Parses `[[rule]]` entries from a TOML string.
pub fn parse_rules_str(raw: &str) -> Vec<LearnedRule> {
    let Ok(parsed) = raw.parse::<toml::Table>() else {
        return Vec::new();
    };
    let Some(items) = parsed.get("rule").and_then(toml::Value::as_array) else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(toml::Value::as_table)
        .filter_map(parse_one_rule)
        .collect()
}

fn lang_tag(relative: &str) -> &'static str {
    match crate::rules::suffix(relative).as_deref() {
        Some(".py") => "python",
        Some(".rs") => "rust",
        Some(".go") => "go",
        Some(".ts" | ".tsx") => "typescript",
        Some(".js" | ".jsx" | ".mjs" | ".cjs") => "javascript",
        Some(".ex" | ".exs") => "elixir",
        _ => "other",
    }
}

fn rule_applies(rule: &LearnedRule, relative: &str) -> bool {
    if rule.languages.is_empty() {
        return true;
    }
    let tag = lang_tag(relative);
    rule.languages.iter().any(|l| l == tag || l == "*")
}

/// Evaluates all matching `rules` against `text` for `relative`, returning 1-based line findings.
pub fn check_text(rules: &[LearnedRule], relative: &str, text: &str) -> Vec<LearnedFinding> {
    let mut out = Vec::new();
    for rule in rules {
        if !rule_applies(rule, relative) {
            continue;
        }
        for m in rule.pattern.find_iter(text) {
            let line = text[..m.start()].bytes().filter(|&b| b == b'\n').count() + 1;
            let id = if rule.id.starts_with("loki/") {
                rule.id.clone()
            } else {
                format!("loki/{}", rule.id)
            };
            out.push(LearnedFinding {
                line,
                rule: id,
                message: rule.message.clone(),
            });
        }
    }
    out.sort_by_key(|f| f.line);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_matches_learned_rules() {
        let toml_src = r#"
[[rule]]
id = "review-r7"
languages = ["python"]
pattern = 'print\('
message = "Don't call `print(` in library code"
fix_find = "print("
fix_replace = "logger.info("
"#;
        let rules = parse_rules_str(toml_src);
        assert_eq!(rules.len(), 1);
        let py_hits = check_text(&rules, "src/lib.py", "def f():\n    print(1)\n");
        assert_eq!(py_hits.len(), 1);
        assert_eq!(py_hits[0].rule, "loki/review-r7");
        assert_eq!(py_hits[0].line, 2);
        assert!(check_text(&rules, "src/lib.rs", "print(1)\n").is_empty());
    }
}
