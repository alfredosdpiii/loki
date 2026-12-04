//! Deterministic machine-applicable auto-fixes for unambiguous Loki rules and
//! `.loki/learned-rules.toml` fix hints (`loki fix`).

use crate::learned::LearnedRule;
use regex::Regex;
use serde_json::{Value, json};
use std::path::Path;
use std::sync::LazyLock;

/// One deterministic replacement patch on a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixPatch {
    pub file: String,
    pub line: usize,
    pub rule: String,
    pub before: String,
    pub after: String,
}

static GO_ERRORF_FIX: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"(fmt\.Errorf\s*\(\s*"[^"]*)%(?:v|s)([^"]*"\s*,\s*[^)]*\berr\b)"#).ok()
});
static EX_LEN_ZERO_FIX: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\blength\s*\(\s*([a-z_]\w*)\s*\)\s*==\s*0\b").ok());
static RUST_ALLOC_CMP_FIX: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"\b([a-zA-Z_]\w*)\.(?:to_string|to_owned)\(\)\s*(==|!=)\s*("[^"]*")"#).ok()
});

fn apply_regex_fix(
    file: &str,
    rule: &str,
    re: Option<&Regex>,
    replacement: &str,
    content: &mut String,
    patches: &mut Vec<FixPatch>,
) {
    let Some(re) = re else {
        return;
    };
    let mut updated = String::with_capacity(content.len());
    let mut last = 0usize;
    let mut changed = false;
    for caps in re.captures_iter(content) {
        let Some(m) = caps.get(0) else { continue };
        let mut expanded = String::new();
        caps.expand(replacement, &mut expanded);
        if expanded == m.as_str() {
            continue;
        }
        let line = content[..m.start()].bytes().filter(|&b| b == b'\n').count() + 1;
        patches.push(FixPatch {
            file: file.to_string(),
            line,
            rule: rule.to_string(),
            before: m.as_str().to_string(),
            after: expanded.clone(),
        });
        updated.push_str(&content[last..m.start()]);
        updated.push_str(&expanded);
        last = m.end();
        changed = true;
    }
    if changed {
        updated.push_str(&content[last..]);
        *content = updated;
    }
}

fn apply_learned_fixes(
    file: &str,
    rules: &[LearnedRule],
    content: &mut String,
    patches: &mut Vec<FixPatch>,
) {
    for rule in rules {
        let (Some(find), Some(replace)) = (&rule.fix_find, &rule.fix_replace) else {
            continue;
        };
        if find.is_empty() || !content.contains(find.as_str()) {
            continue;
        }
        let line = content.find(find.as_str()).map_or(1, |idx| {
            content[..idx].bytes().filter(|&b| b == b'\n').count() + 1
        });
        let id = if rule.id.starts_with("loki/") {
            rule.id.clone()
        } else {
            format!("loki/{}", rule.id)
        };
        patches.push(FixPatch {
            file: file.to_string(),
            line,
            rule: id,
            before: find.clone(),
            after: replace.clone(),
        });
        *content = content.replace(find.as_str(), replace.as_str());
    }
}

/// Computes deterministic auto-fixes for `text` at `relative`, returning `(new_text, patches)`.
pub fn fix_text(relative: &str, text: &str, learned: &[LearnedRule]) -> (String, Vec<FixPatch>) {
    let mut content = text.to_string();
    let mut patches = Vec::new();
    match crate::rules::suffix(relative).as_deref() {
        Some(".go") => apply_regex_fix(
            relative,
            "loki/go-errorf-without-wrap",
            GO_ERRORF_FIX.as_ref(),
            "${1}%w${2}",
            &mut content,
            &mut patches,
        ),
        Some(".ex" | ".exs") => apply_regex_fix(
            relative,
            "loki/elixir-list-slop",
            EX_LEN_ZERO_FIX.as_ref(),
            "$1 == []",
            &mut content,
            &mut patches,
        ),
        Some(".rs") => apply_regex_fix(
            relative,
            "loki/rust-alloc-compare",
            RUST_ALLOC_CMP_FIX.as_ref(),
            "$1 $2 $3",
            &mut content,
            &mut patches,
        ),
        _ => {}
    }
    apply_learned_fixes(relative, learned, &mut content, &mut patches);
    (content, patches)
}

/// Runs `loki fix` on `files` under `root`. When `apply` is true, writes updated files to disk.
pub fn run_fix(root: &Path, files: &[String], apply: bool) -> Vec<FixPatch> {
    let learned = crate::learned::load_rules(root);
    let mut all = Vec::new();
    for rel in files {
        let full = root.join(rel);
        let Ok(text) = std::fs::read_to_string(&full) else {
            continue;
        };
        let (updated, patches) = fix_text(rel, &text, &learned);
        if !patches.is_empty() {
            if apply {
                let _ = std::fs::write(&full, updated);
            }
            all.extend(patches);
        }
    }
    all
}

/// Formats `patches` as text or JSON.
pub fn format_patches(patches: &[FixPatch], apply: bool, as_json: bool) -> String {
    if as_json {
        let rows: Vec<Value> = patches
            .iter()
            .map(|p| {
                json!({
                    "file": p.file,
                    "line": p.line,
                    "rule": p.rule,
                    "before": p.before,
                    "after": p.after,
                })
            })
            .collect();
        return serde_json::to_string_pretty(&json!({ "applied": apply, "fixes": rows }))
            .unwrap_or_default();
    }
    if patches.is_empty() {
        return "No deterministic auto-fixes available.".into();
    }
    let verb = if apply { "fixed" } else { "would fix" };
    let mut out = String::new();
    for p in patches {
        out.push_str(&format!(
            "{}:{}: [{}] {verb}: `{}` -> `{}`\n",
            p.file, p.line, p.rule, p.before, p.after
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn applies_safe_deterministic_fixes() {
        let (go_out, go_p) = fix_text("main.go", r#"return fmt.Errorf("failed: %v", err)"#, &[]);
        assert_eq!(go_out, r#"return fmt.Errorf("failed: %w", err)"#);
        assert_eq!(go_p.len(), 1);

        let (ex_out, ex_p) = fix_text("lib/a.ex", "if length(items) == 0, do: :empty", &[]);
        assert_eq!(ex_out, "if items == [], do: :empty");
        assert_eq!(ex_p.len(), 1);

        let (rs_out, rs_p) = fix_text("src/a.rs", r#"if s.to_string() == "ok" {}"#, &[]);
        assert_eq!(rs_out, r#"if s == "ok" {}"#);
        assert_eq!(rs_p.len(), 1);
    }
}
