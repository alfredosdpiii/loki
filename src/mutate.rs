//! Diff-scoped micro-mutation stop-gate (`loki verify`).
//!
//! Generates up to `K = 4` high-signal branch mutants strictly on git-diff added/changed lines,
//! runs affected tests fail-fast inside an RAII `/tmp/loki-mut-*` symlink shadow workspace, and
//! blocks only when a changed file has a 0% kill rate (catching rubber-stamp tests).

use crate::config::Config;
use crate::git::{git_output, head_text};
use crate::proc::{self, Deadline, RunError};
use crate::py;
use crate::testgate;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub const MAX_MUTANTS: usize = 4;
type CommandSpec = (Vec<String>, Vec<(String, String)>);
const TOTAL_BUDGET_SECS: f64 = 15.0;
const PER_MUTANT_TIMEOUT_SECS: f64 = 4.0;
const RUST_COLD_MIN_BUDGET_SECS: f64 = 8.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    Python,
    TsJs,
    Rust,
    Elixir,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operator {
    BranchPolarity,
    EqualityFlip,
    BoundaryFlip,
    LogicalFlip,
    BoolReturnFlip,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mutant {
    pub file: String,
    pub line: usize,
    pub operator: Operator,
    pub before_line: String,
    pub after_line: String,
    pub priority: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MutantOutcome {
    Killed,
    Survived,
    Skipped,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MutationSummary {
    pub blocking: Vec<String>,
    pub warnings: Vec<String>,
    pub killed: usize,
    pub survived: usize,
    pub skipped: usize,
}

pub fn detect_lang(path: &str) -> Option<Lang> {
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".py") {
        return Some(Lang::Python);
    }
    if [".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"]
        .iter()
        .any(|ext| lower.ends_with(ext))
    {
        return Some(Lang::TsJs);
    }
    if lower.ends_with(".rs") {
        return Some(Lang::Rust);
    }
    if lower.ends_with(".ex") || lower.ends_with(".exs") {
        return Some(Lang::Elixir);
    }
    None
}

/// Collects 1-indexed added or replaced line numbers in `current` relative to `HEAD`.
/// For new/untracked files (`before.is_empty()`), all non-blank lines qualify.
pub fn diff_added_lines(
    root: &Path,
    rel: &str,
    current: &str,
    deadline: Deadline,
) -> BTreeSet<usize> {
    let before = head_text(root, rel, deadline).unwrap_or_default();
    let new_lines = py::splitlines(current, false);
    if before.is_empty() {
        return new_lines
            .iter()
            .enumerate()
            .filter(|(_, line)| !line.trim().is_empty())
            .map(|(i, _)| i + 1)
            .collect();
    }
    let old_lines = py::splitlines(&before, false);
    let mut added = BTreeSet::new();
    for (tag, _, _, j1, j2) in py::opcodes(&old_lines, &new_lines) {
        if tag == "insert" || tag == "replace" {
            for idx in j1..j2 {
                added.insert(idx + 1);
            }
        }
    }
    added
}

fn should_skip_line(line: &str, lang: Lang) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.contains("loki: no-mutate") {
        return true;
    }
    let comment_prefixes: &[&str] = match lang {
        Lang::Python => &["#", concat!('"', '"', '"'), "'''"],
        Lang::Elixir => &["#", "@doc", "@moduledoc"],
        Lang::TsJs | Lang::Rust => &["//", "/*", "*"],
    };
    const DECL_PREFIXES: [&str; 22] = [
        "import ",
        "from ",
        "use ",
        "alias ",
        "require ",
        "export type ",
        "type ",
        "interface ",
        "struct ",
        "enum ",
        "pub struct ",
        "pub enum ",
        "pub type ",
        "pub const ",
        "defstruct ",
        "defmodule ",
        "while ",
        "while(",
        "for ",
        "for(",
        "if let ",
        "while let ",
    ];
    const SKIP_MARKERS: [&str; 12] = [
        "log.",
        "logger.",
        "tracing::",
        "println!",
        "eprintln!",
        "console.",
        "Logger.",
        "assert",
        "debug_assert!",
        "dbg!",
        "cfg!(",
        "__main__",
    ];
    (lang == Lang::Rust && trimmed.starts_with("const "))
        || comment_prefixes.iter().any(|p| trimmed.starts_with(p))
        || DECL_PREFIXES.iter().any(|p| trimmed.starts_with(p))
        || SKIP_MARKERS.iter().any(|m| trimmed.contains(m))
}

/// Returns a per-byte mask marking executable code (`true`) outside string literals and comments.
fn code_mask(line: &str, lang: Lang) -> Vec<bool> {
    let bytes = line.as_bytes();
    let mut mask = vec![false; bytes.len()];
    let mut quote: Option<u8> = None;
    let mut escaped = false;

    for (i, &b) in bytes.iter().enumerate() {
        if let Some(q) = quote {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == q {
                quote = None;
            }
            continue;
        }
        let comment = match lang {
            Lang::Python | Lang::Elixir => b == b'#',
            Lang::TsJs | Lang::Rust => b == b'/' && bytes.get(i + 1) == Some(&b'/'),
        };
        if comment {
            break;
        }
        if b == b'"' || b == b'\'' || (lang == Lang::TsJs && b == b'`') {
            quote = Some(b);
            continue;
        }
        mask[i] = true;
    }
    mask
}

fn find_code_token(line: &str, mask: &[bool], token: &str) -> Option<usize> {
    let bytes = line.as_bytes();
    let tok = token.as_bytes();
    if tok.is_empty() || bytes.len() < tok.len() {
        return None;
    }
    (0..=bytes.len() - tok.len())
        .find(|&i| &bytes[i..i + tok.len()] == tok && (i..i + tok.len()).all(|k| mask[k]))
}

fn find_code_word(line: &str, mask: &[bool], word: &str) -> Option<usize> {
    let bytes = line.as_bytes();
    let w = word.as_bytes();
    if w.is_empty() || bytes.len() < w.len() {
        return None;
    }
    (0..=bytes.len() - w.len()).find(|&i| {
        let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
        &bytes[i..i + w.len()] == w
            && (i..i + w.len()).all(|k| mask[k])
            && (i == 0 || !is_ident(bytes[i - 1]))
            && (i + w.len() == bytes.len() || !is_ident(bytes[i + w.len()]))
    })
}

fn replace_span(line: &str, start: usize, len: usize, replacement: &str) -> String {
    let mut out = String::with_capacity(line.len() + replacement.len());
    out.push_str(&line[..start]);
    out.push_str(replacement);
    out.push_str(&line[start + len..]);
    out
}

fn mutate_python_branch(line: &str, mask: &[bool]) -> Option<String> {
    let indent_len = line.len() - line.trim_start().len();
    let rest = &line[indent_len..];
    let kw = if rest.starts_with("if ") {
        "if "
    } else if rest.starts_with("elif ") {
        "elif "
    } else {
        return None;
    };
    let code_end = mask.iter().rposition(|&m| m).map_or(0, |i| i + 1);
    let colon_pos = line.get(..code_end)?.trim_end().rfind(':')?;
    let cond_start = indent_len + kw.len();
    let cond = line.get(cond_start..colon_pos)?.trim();
    if cond.is_empty() {
        return None;
    }
    Some(format!(
        "{}{}not ({}){}",
        &line[..indent_len],
        kw,
        cond,
        &line[colon_pos..]
    ))
}

fn mutate_ts_branch(line: &str, mask: &[bool]) -> Option<String> {
    let bytes = line.as_bytes();
    let if_pos = find_code_word(line, mask, "if")?;
    let open = (if_pos + 2..bytes.len()).find(|&i| !bytes[i].is_ascii_whitespace())?;
    if bytes.get(open) != Some(&b'(') || !mask.get(open).copied().unwrap_or(false) {
        return None;
    }
    let mut depth = 0usize;
    let mut close_pos = None;
    for i in open..bytes.len() {
        if !mask[i] {
            continue;
        }
        if bytes[i] == b'(' {
            depth += 1;
        } else if bytes[i] == b')' {
            depth -= 1;
            if depth == 0 {
                close_pos = Some(i);
                break;
            }
        }
    }
    let close_pos = close_pos?;
    let cond = line.get(open + 1..close_pos)?.trim();
    if cond.is_empty() {
        return None;
    }
    Some(format!(
        "{}!({}){}",
        &line[..open + 1],
        cond,
        &line[close_pos..]
    ))
}

fn mutate_rust_branch(line: &str, mask: &[bool]) -> Option<String> {
    let if_pos = find_code_word(line, mask, "if")?;
    let after_if = &line[if_pos + 2..];
    if after_if.trim_start().starts_with("let ") {
        return None;
    }
    let brace_pos = if_pos + 2 + after_if.find('{')?;
    if !mask.get(brace_pos).copied().unwrap_or(false) {
        return None;
    }
    let cond = line[if_pos + 2..brace_pos].trim();
    if cond.is_empty() {
        return None;
    }
    Some(format!(
        "{}if !({}) {}",
        &line[..if_pos],
        cond,
        &line[brace_pos..]
    ))
}

fn mutate_branch_polarity(line: &str, mask: &[bool], lang: Lang) -> Option<String> {
    match lang {
        Lang::Python => mutate_python_branch(line, mask),
        Lang::TsJs => mutate_ts_branch(line, mask),
        Lang::Rust => mutate_rust_branch(line, mask),
        Lang::Elixir => {
            if let Some(pos) = find_code_word(line, mask, "if") {
                Some(replace_span(line, pos, 2, "unless"))
            } else {
                find_code_word(line, mask, "unless").map(|pos| replace_span(line, pos, 6, "if"))
            }
        }
    }
}

fn mutate_equality(line: &str, mask: &[bool], lang: Lang) -> Option<String> {
    if lang == Lang::TsJs {
        for (tok, rep) in [("===", "!=="), ("!==", "===")] {
            if let Some(pos) = find_code_token(line, mask, tok) {
                return Some(replace_span(line, pos, 3, rep));
            }
        }
    }
    let bytes = line.as_bytes();
    for (tok, rep) in [("==", "!="), ("!=", "==")] {
        if let Some(pos) = find_code_token(line, mask, tok) {
            let adjacent_eq =
                (pos > 0 && bytes[pos - 1] == b'=') || bytes.get(pos + 2) == Some(&b'=');
            if !adjacent_eq {
                return Some(replace_span(line, pos, 2, rep));
            }
        }
    }
    None
}

fn mutate_boundary(line: &str, mask: &[bool]) -> Option<String> {
    for (tok, rep) in [(">=", ">"), ("<=", "<")] {
        if let Some(pos) = find_code_token(line, mask, tok) {
            return Some(replace_span(line, pos, 2, rep));
        }
    }
    let bytes = line.as_bytes();
    for i in 1..bytes.len().saturating_sub(1) {
        if !mask[i] || (bytes[i] != b'>' && bytes[i] != b'<') {
            continue;
        }
        if bytes[i - 1] == b' ' && bytes[i + 1] == b' ' {
            let rep = if bytes[i] == b'>' { ">=" } else { "<=" };
            return Some(replace_span(line, i, 1, rep));
        }
    }
    None
}

fn mutate_logical(line: &str, mask: &[bool], lang: Lang) -> Option<String> {
    if matches!(lang, Lang::TsJs | Lang::Rust | Lang::Elixir) {
        for (tok, rep) in [("&&", "||"), ("||", "&&")] {
            if let Some(pos) = find_code_token(line, mask, tok) {
                return Some(replace_span(line, pos, 2, rep));
            }
        }
    }
    if matches!(lang, Lang::Python | Lang::Elixir) {
        for (word, rep) in [("and", "or"), ("or", "and")] {
            if let Some(pos) = find_code_word(line, mask, word) {
                return Some(replace_span(line, pos, word.len(), rep));
            }
        }
    }
    None
}

fn mutate_bool_return(line: &str, mask: &[bool], lang: Lang) -> Option<String> {
    let trimmed = line.trim();
    let in_return_ctx = match lang {
        Lang::Python | Lang::TsJs => trimmed.starts_with("return "),
        Lang::Rust => {
            trimmed.starts_with("return ")
                || matches!(
                    trimmed,
                    "true" | "false" | "Ok(true)" | "Ok(false)" | "Some(true)" | "Some(false)"
                )
        }
        Lang::Elixir => trimmed == "true" || trimmed == "false" || trimmed.contains("-> "),
    };
    if !in_return_ctx {
        return None;
    }
    let pairs: &[(&str, &str)] = match lang {
        Lang::Python => &[("True", "False"), ("False", "True")],
        Lang::TsJs | Lang::Rust | Lang::Elixir => &[("true", "false"), ("false", "true")],
    };
    let bytes = line.as_bytes();
    for &(from, to) in pairs {
        if let Some(pos) = find_code_word(line, mask, from) {
            let prefix = line[..pos].trim_end();
            let is_kv = prefix.ends_with(':')
                || (prefix.ends_with('=') && !prefix.ends_with("=="))
                || bytes.get(pos + from.len()) == Some(&b':');
            if !is_kv {
                return Some(replace_span(line, pos, from.len(), to));
            }
        }
    }
    None
}

fn first_line_mutant(file: &str, line_no: usize, raw: &str, lang: Lang) -> Option<Mutant> {
    if should_skip_line(raw, lang) {
        return None;
    }
    let mask = code_mask(raw, lang);
    let candidates: [(Operator, u8, Option<String>); 5] = [
        (
            Operator::BranchPolarity,
            1,
            mutate_branch_polarity(raw, &mask, lang),
        ),
        (Operator::EqualityFlip, 2, mutate_equality(raw, &mask, lang)),
        (Operator::BoundaryFlip, 3, mutate_boundary(raw, &mask)),
        (Operator::LogicalFlip, 4, mutate_logical(raw, &mask, lang)),
        (
            Operator::BoolReturnFlip,
            5,
            mutate_bool_return(raw, &mask, lang),
        ),
    ];
    let (operator, priority, after_line) = candidates
        .into_iter()
        .find_map(|(op, prio, res)| res.map(|after| (op, prio, after)))?;
    Some(Mutant {
        file: file.to_string(),
        line: line_no,
        operator,
        before_line: raw.to_string(),
        after_line,
        priority,
    })
}

/// Generates candidate mutants for the given 1-indexed `target_lines` of `file`.
pub fn generate_mutants_for_file(
    file: &str,
    text: &str,
    target_lines: &BTreeSet<usize>,
) -> Vec<Mutant> {
    let Some(lang) = detect_lang(file) else {
        return Vec::new();
    };
    let lines = py::splitlines(text, false);
    target_lines
        .iter()
        .filter_map(|&line_no| {
            let raw = line_no.checked_sub(1).and_then(|i| lines.get(i))?;
            first_line_mutant(file, line_no, raw, lang)
        })
        .collect()
}

/// Deterministically selects up to `cap` mutants round-robin across sorted files,
/// prioritizing higher-signal operators (branch headers first).
pub fn select_mutants(mut by_file: BTreeMap<String, Vec<Mutant>>, cap: usize) -> Vec<Mutant> {
    for list in by_file.values_mut() {
        list.sort_by(|a, b| {
            a.priority
                .cmp(&b.priority)
                .then_with(|| a.line.cmp(&b.line))
        });
    }
    let mut selected = Vec::new();
    let mut cursor: BTreeMap<String, usize> = by_file.keys().map(|k| (k.clone(), 0)).collect();
    while selected.len() < cap {
        let mut progressed = false;
        for (file, list) in &by_file {
            if selected.len() >= cap {
                break;
            }
            let idx = cursor.get(file).copied().unwrap_or(0);
            if let Some(mutant) = list.get(idx) {
                selected.push(mutant.clone());
                cursor.insert(file.clone(), idx + 1);
                progressed = true;
            }
        }
        if !progressed {
            break;
        }
    }
    selected
}

fn apply_mutant_text(text: &str, mutant: &Mutant) -> Option<String> {
    let mut lines: Vec<String> = py::splitlines(text, true)
        .into_iter()
        .map(String::from)
        .collect();
    let idx = mutant.line.checked_sub(1)?;
    let existing = lines.get(idx)?;
    let ending = if existing.ends_with("\r\n") {
        "\r\n"
    } else if existing.ends_with('\n') {
        "\n"
    } else {
        ""
    };
    lines[idx] = format!("{}{ending}", mutant.after_line);
    Some(lines.concat())
}

/// RAII `/tmp/loki-mut-*` symlink-mirror shadow workspace.
/// Materializes only the ancestor directories of the mutated file and symlinks all sibling entries.
pub struct ShadowWorkspace {
    _tempdir: tempfile::TempDir,
    root: PathBuf,
}

impl ShadowWorkspace {
    pub fn new(repo_root: &Path, rel_file: &str, mutated_text: &str) -> std::io::Result<Self> {
        let tempdir = tempfile::Builder::new().prefix("loki-mut-").tempdir()?;
        let shadow_root = tempdir.path().to_path_buf();
        let parts: Vec<&str> = rel_file.split('/').filter(|p| !p.is_empty()).collect();
        if parts.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "empty relative path",
            ));
        }
        materialize_chain(repo_root, &shadow_root, &parts, mutated_text)?;
        Ok(Self {
            _tempdir: tempdir,
            root: shadow_root,
        })
    }

    pub fn path(&self) -> &Path {
        &self.root
    }
}

fn materialize_chain(
    src_dir: &Path,
    dst_dir: &Path,
    remaining: &[&str],
    mutated_text: &str,
) -> std::io::Result<()> {
    std::fs::create_dir_all(dst_dir)?;
    let Some((&target, rest)) = remaining.split_first() else {
        return Ok(());
    };

    for entry in std::fs::read_dir(src_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if name.to_string_lossy() == target {
            continue;
        }
        let link_target = std::fs::canonicalize(entry.path()).unwrap_or_else(|_| entry.path());
        std::os::unix::fs::symlink(link_target, dst_dir.join(&name))?;
    }

    if rest.is_empty() {
        std::fs::write(dst_dir.join(target), mutated_text)?;
        Ok(())
    } else {
        materialize_chain(
            &src_dir.join(target),
            &dst_dir.join(target),
            rest,
            mutated_text,
        )
    }
}

fn file_stem_lower(path: &str) -> String {
    Path::new(path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
}

fn map_test_files(
    root: &Path,
    rel_file: &str,
    lang: Lang,
    changed: &[String],
    deadline: Deadline,
) -> Vec<String> {
    let stem = file_stem_lower(rel_file);
    let mut pool: BTreeSet<String> = changed
        .iter()
        .filter(|p| testgate::is_test_path(p) && detect_lang(p) == Some(lang))
        .cloned()
        .collect();

    if let Ok(raw) = git_output(root, &["ls-files"], deadline, None) {
        for line in String::from_utf8_lossy(&raw).lines() {
            let trimmed = line.trim();
            if testgate::is_test_path(trimmed) && detect_lang(trimmed) == Some(lang) {
                pool.insert(trimmed.to_string());
            }
        }
    }

    let matched: Vec<String> = pool
        .iter()
        .filter(|t| !stem.is_empty() && file_stem_lower(t).contains(&stem))
        .cloned()
        .collect();
    if !matched.is_empty() {
        return matched;
    }

    let changed_tests: Vec<String> = changed
        .iter()
        .filter(|p| testgate::is_test_path(p) && detect_lang(p) == Some(lang))
        .cloned()
        .collect();
    if !changed_tests.is_empty() {
        return changed_tests;
    }

    if pool.len() <= 5 {
        return pool.into_iter().collect();
    }
    Vec::new()
}

fn git_dir_path(root: &Path, deadline: Deadline) -> Option<PathBuf> {
    let raw = git_output(root, &["rev-parse", "--absolute-git-dir"], deadline, None).ok()?;
    let trimmed = String::from_utf8_lossy(&raw).trim().to_string();
    (!trimmed.is_empty()).then(|| PathBuf::from(trimmed))
}

fn pytest_supports_no_cov(root: &Path, cmd: &[String], deadline: Deadline) -> bool {
    let mut probe = cmd.to_vec();
    probe.push("--help".into());
    let Ok(timeout) = deadline.capped(3.0).timeout() else {
        return false;
    };
    proc::run(&probe, root, None, &[], timeout)
        .is_ok_and(|out| proc::text(&out.stdout).contains("--no-cov"))
}

fn build_python_command(
    root: &Path,
    shadow_root: &Path,
    tests: &[String],
    deadline: Deadline,
) -> Result<CommandSpec, String> {
    let mut cmd = testgate::python_pytest_cmd(root)
        .ok_or_else(|| "NOT CHECKED mutation: pytest unavailable".to_string())?;
    let base_len = cmd.len();
    let cache_dir = shadow_root.join(".loki-pytest-cache");
    cmd.extend([
        "-q".into(),
        "-x".into(),
        "-o".into(),
        format!("cache_dir={}", cache_dir.display()),
    ]);
    if pytest_supports_no_cov(root, &cmd[..base_len], deadline) {
        cmd.push("--no-cov".into());
    }
    cmd.extend(tests.iter().cloned());
    Ok((cmd, vec![("PYTHONDONTWRITEBYTECODE".into(), "1".into())]))
}

fn build_rust_command(
    root: &Path,
    shadow_root: &Path,
    rel_file: &str,
    deadline: Deadline,
) -> Result<CommandSpec, String> {
    if !root.join("Cargo.toml").is_file() || proc::which("cargo").is_none() {
        return Err("NOT CHECKED mutation: cargo unavailable".into());
    }
    let target_dir = git_dir_path(root, deadline)
        .unwrap_or_else(|| shadow_root.join(".loki-mut-target"))
        .join("loki-mut-target");
    let remaining = deadline.timeout().unwrap_or(0.0);
    if !target_dir.exists() && remaining < RUST_COLD_MIN_BUDGET_SECS {
        return Err("NOT CHECKED mutation: Rust mutation cache is cold".into());
    }
    let stem = file_stem_lower(rel_file);
    let mut cmd = vec!["cargo".into(), "test".into(), "--lib".into()];
    if !stem.is_empty() && stem != "lib" && stem != "main" {
        cmd.push(format!("{stem}::"));
    }
    Ok((
        cmd,
        vec![(
            "CARGO_TARGET_DIR".into(),
            target_dir.to_string_lossy().into_owned(),
        )],
    ))
}

fn build_mutant_command(
    root: &Path,
    shadow_root: &Path,
    rel_file: &str,
    lang: Lang,
    tests: &[String],
    deadline: Deadline,
) -> Result<CommandSpec, String> {
    match lang {
        Lang::Python => build_python_command(root, shadow_root, tests, deadline),
        Lang::TsJs => {
            let mut cmd = testgate::js_test_cmd(root)
                .ok_or_else(|| "NOT CHECKED mutation: JS/TS test runner unavailable".to_string())?;
            if cmd.first().is_some_and(|c| c.contains("vitest")) {
                cmd.extend(["--bail".into(), "1".into()]);
            } else if cmd
                .first()
                .is_some_and(|c| c.contains("jest") || c == "bun")
            {
                cmd.push("--bail".into());
            }
            cmd.extend(tests.iter().cloned());
            Ok((cmd, Vec::new()))
        }
        Lang::Rust => build_rust_command(root, shadow_root, rel_file, deadline),
        Lang::Elixir => {
            if !root.join("mix.exs").is_file() || proc::which("mix").is_none() {
                return Err("NOT CHECKED mutation: mix unavailable".into());
            }
            let build_dir = git_dir_path(root, deadline)
                .unwrap_or_else(|| shadow_root.join(".loki-mut-build"))
                .join("loki-mut-build");
            let mut cmd = vec![
                "mix".into(),
                "test".into(),
                "--max-failures".into(),
                "1".into(),
            ];
            cmd.extend(tests.iter().cloned());
            Ok((
                cmd,
                vec![(
                    "MIX_BUILD_PATH".into(),
                    build_dir.to_string_lossy().into_owned(),
                )],
            ))
        }
    }
}

fn run_single_mutant(
    root: &Path,
    mutant: &Mutant,
    mutated_text: &str,
    tests: &[String],
    deadline: Deadline,
) -> (MutantOutcome, Option<String>) {
    let Some(lang) = detect_lang(&mutant.file) else {
        return (MutantOutcome::Skipped, None);
    };
    let shadow = match ShadowWorkspace::new(root, &mutant.file, mutated_text) {
        Ok(ws) => ws,
        Err(err) => {
            return (
                MutantOutcome::Skipped,
                Some(format!(
                    "NOT CHECKED mutation: shadow workspace failed: {err}"
                )),
            );
        }
    };
    let (cmd, env_owned) =
        match build_mutant_command(root, shadow.path(), &mutant.file, lang, tests, deadline) {
            Ok(pair) => pair,
            Err(warn) => return (MutantOutcome::Skipped, Some(warn)),
        };
    let Ok(timeout) = deadline.capped(PER_MUTANT_TIMEOUT_SECS).timeout() else {
        return (
            MutantOutcome::Skipped,
            Some("NOT CHECKED mutation: budget exhausted".into()),
        );
    };
    let env_refs: Vec<(&str, &str)> = env_owned
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    match proc::run(&cmd, shadow.path(), None, &env_refs, timeout) {
        Ok(out) if out.code == 0 => (MutantOutcome::Survived, None),
        Ok(_) | Err(RunError::Timeout { .. }) => (MutantOutcome::Killed, None),
        Err(err) => (
            MutantOutcome::Skipped,
            Some(format!("NOT CHECKED mutation: {err}")),
        ),
    }
}

fn mutation_enabled(config: &Config) -> bool {
    if std::env::var("LOKI_NO_MUTATION").as_deref() == Ok("1") {
        return false;
    }
    config
        .get("mutation")
        .and_then(|m| m.get("enabled"))
        .and_then(Value::as_bool)
        .unwrap_or(true)
}

/// Runs diff-scoped micro-mutation testing on `prod_changed` files after baseline tests pass.
pub fn verify_diff_mutations(
    root: &Path,
    config: &Config,
    changed: &[String],
    prod_changed: &BTreeSet<String>,
    deadline: Deadline,
) -> MutationSummary {
    let mut summary = MutationSummary::default();
    if !mutation_enabled(config) || prod_changed.is_empty() {
        return summary;
    }

    let budget = deadline.capped(TOTAL_BUDGET_SECS);
    let mut originals = BTreeMap::new();
    let mut by_file = BTreeMap::new();
    for rel in prod_changed {
        let Ok(text) = std::fs::read_to_string(root.join(rel)) else {
            continue;
        };
        let target_lines = diff_added_lines(root, rel, &text, budget);
        if target_lines.is_empty() {
            continue;
        }
        let mutants = generate_mutants_for_file(rel, &text, &target_lines);
        if !mutants.is_empty() {
            originals.insert(rel.clone(), text);
            by_file.insert(rel.clone(), mutants);
        }
    }

    let selected = select_mutants(by_file, MAX_MUTANTS);
    if selected.is_empty() {
        return summary;
    }

    let mut per_file: BTreeMap<String, (usize, Vec<usize>)> = BTreeMap::new();
    let mut seen_warnings: BTreeSet<String> = BTreeSet::new();

    for mutant in &selected {
        if budget.timeout().is_err() {
            let msg = "NOT CHECKED mutation: 15s budget exhausted".to_string();
            if seen_warnings.insert(msg.clone()) {
                summary.warnings.push(msg);
            }
            summary.skipped += 1;
            continue;
        }
        let Some(lang) = detect_lang(&mutant.file) else {
            summary.skipped += 1;
            continue;
        };
        let tests = map_test_files(root, &mutant.file, lang, changed, budget);
        if tests.is_empty() && lang != Lang::Rust {
            let msg = format!(
                "NOT CHECKED mutation: no mapped test file for {}",
                mutant.file
            );
            if seen_warnings.insert(msg.clone()) {
                summary.warnings.push(msg);
            }
            summary.skipped += 1;
            continue;
        }
        let Some(mutated_text) = originals
            .get(&mutant.file)
            .and_then(|orig| apply_mutant_text(orig, mutant))
        else {
            summary.skipped += 1;
            continue;
        };

        let (outcome, warn) = run_single_mutant(root, mutant, &mutated_text, &tests, budget);
        if let Some(w) = warn
            && seen_warnings.insert(w.clone())
        {
            summary.warnings.push(w);
        }
        match outcome {
            MutantOutcome::Killed => {
                summary.killed += 1;
                per_file.entry(mutant.file.clone()).or_default().0 += 1;
            }
            MutantOutcome::Survived => {
                summary.survived += 1;
                per_file
                    .entry(mutant.file.clone())
                    .or_default()
                    .1
                    .push(mutant.line);
            }
            MutantOutcome::Skipped => summary.skipped += 1,
        }
    }

    for (file, (killed, survived_lines)) in per_file {
        if survived_lines.is_empty() {
            continue;
        }
        let total = killed + survived_lines.len();
        let line_list = survived_lines
            .iter()
            .map(usize::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        let msg = format!(
            "loki/weak-test-mutation: {file}: {}/{total} diff mutants survived (lines {line_list}) — strengthen assertions on changed branches",
            survived_lines.len()
        );
        if killed == 0 {
            summary.blocking.push(msg);
        } else {
            summary.warnings.push(msg);
        }
    }

    summary
}
