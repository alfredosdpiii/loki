//! Live slop ratchet and cross-file copy-paste detector:
//! - Flags functions whose structural cyclomatic complexity regresses past threshold in a diff.
//! - Flags newly added 8+ non-blank line blocks that duplicate an existing block in another file.

use crate::py;
use std::collections::{HashMap, HashSet};

const CC_WARN_THRESHOLD: usize = 12;
const CC_MIN_DELTA: usize = 3;
const CLONE_SHINGLE_LINES: usize = 8;
const GOD_FN_SLOC: usize = 80;
const GOD_FILE_SLOC: usize = 500;

/// One ratchet finding on a modified/added file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RatchetFinding {
    pub line: usize,
    pub rule: &'static str,
    pub message: String,
}

#[derive(Debug, Clone)]
struct FuncMetric {
    name: String,
    line: usize,
    cc: usize,
    sloc: usize,
}

fn fn_header_name(trimmed: &str) -> Option<String> {
    const PREFIXES: [&str; 11] = [
        "pub async fn ",
        "pub(crate) fn ",
        "pub fn ",
        "async fn ",
        "fn ",
        "async def ",
        "def ",
        "defp ",
        "func ",
        "export function ",
        "function ",
    ];
    let rest = PREFIXES.iter().find_map(|p| trimmed.strip_prefix(p))?;
    let name = rest.split(['(', '<', ' ', ':']).next()?.trim();
    let valid = !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    valid.then(|| name.to_string())
}

fn line_branch_points(trimmed: &str) -> usize {
    if trimmed.starts_with("//") || trimmed.starts_with('#') {
        return 0;
    }
    const KWS: [&str; 8] = [
        "if ", "elif ", "else if ", "for ", "while ", "match ", "case ", "catch ",
    ];
    let kw_hits = KWS.iter().filter(|&&kw| trimmed.contains(kw)).count();
    let and_hits = trimmed.matches("\x26\x26").count();
    let or_hits = trimmed.matches("\x7c\x7c").count();
    kw_hits + and_hits + or_hits
}

fn extract_functions(text: &str) -> Vec<FuncMetric> {
    let lines = py::splitlines(text, false);
    let mut out = Vec::new();
    let mut current: Option<FuncMetric> = None;
    for (idx, raw) in lines.iter().enumerate() {
        let trimmed = raw.trim();
        if trimmed == "#[cfg(test)]" {
            break;
        }
        if let Some(name) = fn_header_name(trimmed) {
            if let Some(prev) = current.take() {
                out.push(prev);
            }
            current = Some(FuncMetric {
                name,
                line: idx + 1,
                cc: 1,
                sloc: 1,
            });
        } else if let Some(ref mut cur) = current {
            if !trimmed.is_empty() {
                cur.sloc += 1;
            }
            cur.cc += line_branch_points(trimmed);
            if *raw == "}"
                && let Some(done) = current.take()
            {
                out.push(done);
            }
        }
    }
    if let Some(prev) = current {
        out.push(prev);
    }
    out
}

/// Checks if any function in `after` crossed the cyclomatic complexity ratchet vs `before`.
pub fn check_cc_regression(before: &str, after: &str) -> Vec<RatchetFinding> {
    let old_map: HashMap<String, usize> = extract_functions(before)
        .into_iter()
        .map(|f| (f.name, f.cc))
        .collect();
    let mut out = Vec::new();
    for f in extract_functions(after) {
        let prev_cc = old_map.get(&f.name).copied().unwrap_or(0);
        if f.cc > CC_WARN_THRESHOLD && f.cc >= prev_cc + CC_MIN_DELTA {
            out.push(RatchetFinding {
                line: f.line,
                rule: "loki/slop-cc-regression",
                message: format!(
                    "function `{}` cyclomatic complexity grew ({prev_cc} -> {}, threshold {CC_WARN_THRESHOLD}); extract a focused helper",
                    f.name, f.cc
                ),
            });
        }
    }
    out
}

/// Checks if a diff grows any function past `GOD_FN_SLOC` (80) or the file past `GOD_FILE_SLOC` (500).
pub fn check_god_growth(before: &str, after: &str) -> Vec<RatchetFinding> {
    let mut out = Vec::new();
    let old_file_sloc = py::splitlines(before, false)
        .iter()
        .filter(|l| !l.trim().is_empty())
        .count();
    let new_file_sloc = py::splitlines(after, false)
        .iter()
        .filter(|l| !l.trim().is_empty())
        .count();
    if new_file_sloc > GOD_FILE_SLOC && new_file_sloc >= old_file_sloc + 20 {
        out.push(RatchetFinding {
            line: 1,
            rule: "loki/god-file-growth",
            message: format!(
                "file grew to {new_file_sloc} SLOC (was {old_file_sloc}, threshold {GOD_FILE_SLOC}); split into cohesive modules"
            ),
        });
    }
    let old_slocs: HashMap<String, usize> = extract_functions(before)
        .into_iter()
        .map(|f| (f.name, f.sloc))
        .collect();
    for f in extract_functions(after) {
        let prev = old_slocs.get(&f.name).copied().unwrap_or(0);
        if f.sloc > GOD_FN_SLOC && f.sloc >= prev + 10 {
            out.push(RatchetFinding {
                line: f.line,
                rule: "loki/god-function-growth",
                message: format!(
                    "function `{}` grew to {} SLOC (was {prev}, threshold {GOD_FN_SLOC}); extract cohesive helpers",
                    f.name, f.sloc
                ),
            });
        }
    }
    out
}

fn normalized_code_lines(text: &str) -> Vec<(usize, String)> {
    py::splitlines(text, false)
        .into_iter()
        .enumerate()
        .filter_map(|(i, raw)| {
            let t = raw.trim();
            if t.is_empty()
                || t.starts_with("//")
                || t.starts_with('#')
                || t == "{"
                || t == "}"
                || t == ");"
            {
                return None;
            }
            let compact: String = t.split_whitespace().collect::<Vec<_>>().join(" ");
            (compact.len() >= 3).then_some((i + 1, compact))
        })
        .collect()
}

fn shingle_hash(window: &[(usize, String)]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for (_, line) in window {
        for b in line.as_bytes() {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        h ^= 0xff;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// Checks newly added lines in `relative` against other repo files `(other_path, other_text)`
/// for verbatim 8+ line copy-pasted blocks.
pub fn check_cross_file_duplicates(
    relative: &str,
    after: &str,
    added_lines: &HashSet<usize>,
    other_files: &[(&str, &str)],
) -> Vec<RatchetFinding> {
    if added_lines.len() < CLONE_SHINGLE_LINES || other_files.is_empty() {
        return Vec::new();
    }
    let mut index: HashMap<u64, (&str, usize)> = HashMap::new();
    for &(other_path, other_text) in other_files {
        if other_path == relative {
            continue;
        }
        let norm = normalized_code_lines(other_text);
        for win in norm.windows(CLONE_SHINGLE_LINES) {
            index
                .entry(shingle_hash(win))
                .or_insert((other_path, win[0].0));
        }
    }
    let cur = normalized_code_lines(after);
    let mut out = Vec::new();
    let mut last_flagged_line: Option<usize> = None;
    for win in cur.windows(CLONE_SHINGLE_LINES) {
        let start_line = win[0].0;
        if last_flagged_line.is_some_and(|prev| start_line < prev + CLONE_SHINGLE_LINES) {
            continue;
        }
        if !win.iter().all(|(ln, _)| added_lines.contains(ln)) {
            continue;
        }
        if let Some(&(other_path, other_line)) = index.get(&shingle_hash(win)) {
            out.push(RatchetFinding {
                line: start_line,
                rule: "loki/cross-file-duplicate",
                message: format!(
                    "newly added block duplicates `{other_path}:{other_line}`; reuse or extract the existing helper instead of copy-pasting"
                ),
            });
            last_flagged_line = Some(start_line);
        }
    }
    out
}

const SKELETON_KEYWORDS: [&str; 22] = [
    "if", "else", "elif", "for", "while", "match", "switch", "case", "return", "break", "continue",
    "try", "except", "catch", "def", "fn", "func", "function", "let", "const", "var", "async",
];

fn skip_quoted_chars(chars: &mut std::iter::Peekable<std::str::Chars<'_>>, quote: char) {
    while let Some(nc) = chars.next() {
        if nc == '\\' {
            let _ = chars.next();
        } else if nc == quote {
            break;
        }
    }
}

fn push_ident_skeleton(
    first: char,
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    out: &mut String,
) {
    let mut ident = String::from(first);
    while chars
        .peek()
        .is_some_and(|ch| ch.is_ascii_alphanumeric() || *ch == '_')
    {
        if let Some(ch) = chars.next() {
            ident.push(ch);
        }
    }
    let is_call = chars.peek() == Some(&'(');
    if is_call || SKELETON_KEYWORDS.contains(&ident.as_str()) {
        out.push_str(&ident);
    } else {
        out.push('$');
    }
}

fn skeleton_line(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '"' || c == '\'' {
            out.push('#');
            skip_quoted_chars(&mut chars, c);
        } else if c.is_ascii_alphabetic() || c == '_' {
            push_ident_skeleton(c, &mut chars, &mut out);
        } else if c.is_ascii_digit() {
            while chars
                .peek()
                .is_some_and(|ch| ch.is_ascii_digit() || *ch == '.')
            {
                let _ = chars.next();
            }
            out.push('#');
        } else if !c.is_whitespace() {
            out.push(c);
        }
    }
    out
}

/// Detects newly added 8-line blocks that duplicate (even with renamed variables/literals) an
/// earlier non-overlapping block in the same file.
pub fn check_intra_file_clones(after: &str, added_lines: &HashSet<usize>) -> Vec<RatchetFinding> {
    const INTRA_LINES: usize = 8;
    if added_lines.len() < INTRA_LINES {
        return Vec::new();
    }
    let skels: Vec<(usize, String)> = normalized_code_lines(after)
        .into_iter()
        .map(|(ln, line)| (ln, skeleton_line(&line)))
        .collect();
    let mut seen: HashMap<u64, usize> = HashMap::new();
    let mut out = Vec::new();
    let mut last_flagged: Option<usize> = None;
    for win in skels.windows(INTRA_LINES) {
        let distinct: HashSet<&str> = win.iter().map(|(_, s)| s.as_str()).collect();
        let total_chars: usize = win.iter().map(|(_, s)| s.len()).sum();
        if distinct.len() < 6 || total_chars < 100 {
            continue;
        }
        let h = shingle_hash(win);
        let start_line = win[0].0;
        let Some(&orig_line) = seen.get(&h) else {
            seen.insert(h, start_line);
            continue;
        };
        if start_line < orig_line + INTRA_LINES
            || last_flagged.is_some_and(|prev| start_line < prev + INTRA_LINES)
            || !win.iter().all(|(ln, _)| added_lines.contains(ln))
        {
            continue;
        }
        out.push(RatchetFinding {
            line: start_line,
            rule: "loki/intra-file-duplicate",
            message: format!(
                "newly added block is a near-duplicate of line {orig_line} in the same file; extract a parameterized helper"
            ),
        });
        last_flagged = Some(start_line);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catches_cc_regression_and_cross_file_duplicate() {
        let before = "fn work(x: i32) -> i32 { x + 1 }\n";
        let after = "\
fn work(x: i32) -> i32 {
    if a && b || c { return 1; }
    if d && e || f { return 2; }
    if g && h || i { return 3; }
    if j && k || l { return 4; }
    if m { return 5; }
    0
}
";
        let hits = check_cc_regression(before, after);
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert_eq!(hits[0].rule, "loki/slop-cc-regression");

        let shared = "\
fn parse_header(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in raw.split(';') {
        let cleaned = part.trim().to_ascii_lowercase();
        if !cleaned.is_empty() && cleaned.contains('=') {
            out.push(cleaned);
        }
    }
    out.sort();
    out.dedup();
    out
}
";
        let added: HashSet<usize> = (1..=12).collect();
        let dupes =
            check_cross_file_duplicates("src/new.rs", shared, &added, &[("src/utils.rs", shared)]);
        assert_eq!(dupes.len(), 1, "{dupes:?}");
        assert_eq!(dupes[0].rule, "loki/cross-file-duplicate");
        assert!(dupes[0].message.contains("src/utils.rs:1"));

        let renamed = shared
            .replace("parse_header", "parse_footer")
            .replace("cleaned", "trimmed")
            .replace("out", "items");
        let combined = format!("{shared}\n{renamed}");
        let added_second: HashSet<usize> = (13..=26).collect();
        let intra = check_intra_file_clones(&combined, &added_second);
        assert_eq!(intra.len(), 1, "{intra:?}");
        assert_eq!(intra[0].rule, "loki/intra-file-duplicate");
    }
}
