//! Hashed 1-WL (`h=2, B=64`) structural subtree histograms for pure-Rust, `<0.1 ms`
//! rename- and formatter-invariant code-shape fingerprinting and intra-file clone detection.

use crate::py;
use crate::shape::extract_function_bodies;
use std::path::{Path, PathBuf};

pub const WL_BUCKETS: usize = 64;
const MIN_CLONE_SLOC: usize = 10;
const CLONE_COSINE_THRESHOLD: f32 = 0.94;
const MAX_PACKAGE_SIBLINGS: usize = 25;
const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0100_0000_01b3;

#[derive(Clone)]
struct StmtNode {
    label: u64,
    children: Vec<usize>,
}

fn fnv_mix(seed: u64, value: u64) -> u64 {
    let mut hash = seed;
    for byte in value.to_le_bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

fn stmt_kind_tag(trimmed: &str) -> u64 {
    if trimmed.starts_with("if ") || trimmed.starts_with("if(") {
        1
    } else if trimmed.starts_with("elif ") || trimmed.starts_with("else if ") {
        2
    } else if trimmed.starts_with("else") {
        3
    } else if trimmed.starts_with("for ") || trimmed.starts_with("for(") {
        4
    } else if trimmed.starts_with("while ") || trimmed.starts_with("loop") {
        5
    } else if trimmed.starts_with("match ") || trimmed.starts_with("switch ") {
        6
    } else if trimmed.starts_with("try") {
        7
    } else if trimmed.starts_with("catch") || trimmed.starts_with("except") {
        8
    } else if trimmed.starts_with("return")
        || trimmed.starts_with("break")
        || trimmed.starts_with("continue")
    {
        9
    } else if trimmed.starts_with("let ")
        || trimmed.starts_with("const ")
        || trimmed.starts_with("var ")
        || trimmed.contains(" = ")
    {
        10
    } else if trimmed.contains('(') {
        11
    } else {
        12
    }
}

fn indent_width(raw: &str) -> usize {
    raw.chars()
        .take_while(|ch| *ch == ' ' || *ch == '\t')
        .map(|ch| if ch == '\t' { 4 } else { 1 })
        .sum()
}

fn is_ignorable(trimmed: &str) -> bool {
    trimmed.is_empty()
        || trimmed == "{"
        || trimmed == "}"
        || trimmed == "};"
        || trimmed == ")"
        || trimmed.starts_with("//")
        || trimmed.starts_with('#')
        || trimmed.starts_with("/*")
        || trimmed.starts_with('*')
}

fn build_stmt_tree(body: &[&str]) -> Vec<StmtNode> {
    let mut nodes = vec![StmtNode {
        label: 0,
        children: Vec::new(),
    }];
    let mut stack: Vec<(usize, usize)> = vec![(0, 0)];

    for &raw in body.iter().skip(1) {
        let trimmed = raw.trim();
        if is_ignorable(trimmed) {
            continue;
        }
        let indent = indent_width(raw) + 1;
        while stack.len() > 1 && stack.last().is_some_and(|&(prev, _)| prev >= indent) {
            stack.pop();
        }
        let parent_idx = stack.last().map_or(0, |&(_, idx)| idx);
        let node_idx = nodes.len();
        nodes.push(StmtNode {
            label: stmt_kind_tag(trimmed),
            children: Vec::new(),
        });
        nodes[parent_idx].children.push(node_idx);
        stack.push((indent, node_idx));
    }
    nodes
}

/// Computes an L2-normalized `log1p` 1-WL (`h=2, B=64`) structural subtree histogram.
pub fn wl_histogram(body: &[&str]) -> [f32; WL_BUCKETS] {
    let mut nodes = build_stmt_tree(body);
    let mut counts = [0.0f32; WL_BUCKETS];
    if nodes.len() <= 1 {
        return counts;
    }

    for iter in 0..=2u64 {
        for node in nodes.iter().skip(1) {
            let bucket = (fnv_mix(FNV_OFFSET ^ iter, node.label) as usize) % WL_BUCKETS;
            counts[bucket] += 1.0;
        }
        if iter == 2 {
            break;
        }
        let mut next_labels = vec![0u64; nodes.len()];
        for (idx, node) in nodes.iter().enumerate() {
            let mut child_tags: Vec<u64> = node.children.iter().map(|&c| nodes[c].label).collect();
            child_tags.sort_unstable();
            let mut acc = fnv_mix(FNV_OFFSET, node.label);
            for tag in child_tags {
                acc = fnv_mix(acc, tag);
            }
            next_labels[idx] = acc;
        }
        for (node, label) in nodes.iter_mut().zip(next_labels) {
            node.label = label;
        }
    }

    let mut norm_sq = 0.0f32;
    for slot in &mut counts {
        *slot = (*slot).ln_1p();
        norm_sq += *slot * *slot;
    }
    let norm = norm_sq.sqrt();
    if norm > 1e-6 {
        for slot in &mut counts {
            *slot /= norm;
        }
    }
    counts
}

pub fn cosine_similarity(left: &[f32; WL_BUCKETS], right: &[f32; WL_BUCKETS]) -> f32 {
    left.iter().zip(right).map(|(a, b)| a * b).sum()
}

struct WlFunc {
    name: String,
    line: usize,
    sloc: usize,
    hist: [f32; WL_BUCKETS],
}

fn is_skipped_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    crate::testgate::is_test_path(path)
        || lower.contains("test")
        || lower.contains("spec")
        || lower.contains("bench")
}

fn extract_wl_functions(text: &str) -> Vec<WlFunc> {
    let lines = py::splitlines(text, false);
    extract_function_bodies(&lines)
        .into_iter()
        .filter(|(shape, _)| shape.sloc >= MIN_CLONE_SLOC)
        .map(|(shape, body)| WlFunc {
            name: shape.name,
            line: shape.line,
            sloc: shape.sloc,
            hist: wl_histogram(body),
        })
        .collect()
}

fn sloc_compatible(left: usize, right: usize) -> bool {
    left.abs_diff(right) <= left.max(right) / 3
}

/// Detects structurally cloned production functions (`>= 10` SLOC, 1-WL cosine `>= 0.94`)
/// within the same file, invariant to variable renaming and formatting.
pub fn find_intra_file_clones(rel_path: &str, text: &str) -> Vec<String> {
    if is_skipped_path(rel_path) {
        return Vec::new();
    }
    let funcs = extract_wl_functions(text);

    let mut best_pair: Option<(f32, String)> = None;
    for left_idx in 0..funcs.len() {
        for right_idx in (left_idx + 1)..funcs.len() {
            let left = &funcs[left_idx];
            let right = &funcs[right_idx];
            if !sloc_compatible(left.sloc, right.sloc) {
                continue;
            }
            let sim = cosine_similarity(&left.hist, &right.hist);
            if sim >= CLONE_COSINE_THRESHOLD
                && best_pair.as_ref().is_none_or(|(best, _)| sim > *best)
            {
                let stats = format!("line {}, 1-WL cosine={sim:.2}", left.line);
                let head = format!("{rel_path}:{}: loki/wl-structural-clone:", right.line);
                let note = format!("{head} `{}` mirrors `{}` ({stats})", right.name, left.name);
                best_pair = Some((sim, note));
            }
        }
    }
    best_pair.into_iter().map(|(_, note)| note).collect()
}

fn is_matching_sibling(sib: &Path, target: &Path, target_ext: &str) -> bool {
    if !sib.is_file() || sib == target || sib.file_name() == target.file_name() {
        return false;
    }
    let Some(name) = sib.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if is_skipped_path(name) {
        return false;
    }
    sib.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case(target_ext))
}

fn collect_same_ext_siblings(target: &Path, target_ext: &str) -> Vec<PathBuf> {
    let Some(entries) = target.parent().and_then(|dir| std::fs::read_dir(dir).ok()) else {
        return Vec::new();
    };
    let mut candidates: Vec<PathBuf> = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|sib| is_matching_sibling(sib, target, target_ext))
        .collect();
    candidates.sort();
    candidates.truncate(MAX_PACKAGE_SIBLINGS);
    candidates
}

fn load_sibling_functions(root: &Path, target: &Path, target_ext: &str) -> Vec<(String, WlFunc)> {
    let mut out = Vec::new();
    for sib in collect_same_ext_siblings(target, target_ext) {
        let Ok(sib_text) = std::fs::read_to_string(&sib) else {
            continue;
        };
        let label = sib
            .strip_prefix(root)
            .ok()
            .and_then(|p| p.to_str())
            .or_else(|| sib.file_name().and_then(|n| n.to_str()))
            .unwrap_or_default()
            .to_string();
        for func in extract_wl_functions(&sib_text) {
            out.push((label.clone(), func));
        }
    }
    out
}

fn best_package_match(
    rel_path: &str,
    func: &WlFunc,
    siblings: &[(String, WlFunc)],
) -> Option<String> {
    let mut best: Option<(f32, String)> = None;
    for (sib_rel, sib_fn) in siblings {
        if !sloc_compatible(func.sloc, sib_fn.sloc) {
            continue;
        }
        let sim = cosine_similarity(&func.hist, &sib_fn.hist);
        if sim >= CLONE_COSINE_THRESHOLD && best.as_ref().is_none_or(|(b, _)| sim > *b) {
            let note = format!(
                "{rel_path}:{}: loki/package-clone: `{}` mirrors `{}` in `{sib_rel}:{}` (1-WL cosine={sim:.2})",
                func.line, func.name, sib_fn.name, sib_fn.line,
            );
            best = Some((sim, note));
        }
    }
    best.map(|(_, note)| note)
}

/// Compares production functions (`>= 10` SLOC) in `rel_path` against up to 25 same-extension
/// sibling files in the same directory and emits `loki/package-clone` hints at cosine `>= 0.94`.
pub fn find_package_clones(root: &Path, rel_path: &str, text: &str) -> Vec<String> {
    if is_skipped_path(rel_path) {
        return Vec::new();
    }
    let target = root.join(rel_path);
    let Some(target_ext) = target.extension().and_then(|e| e.to_str()) else {
        return Vec::new();
    };
    let target_funcs = extract_wl_functions(text);
    if target_funcs.is_empty() {
        return Vec::new();
    }
    let siblings = load_sibling_functions(root, &target, target_ext);
    target_funcs
        .iter()
        .filter_map(|func| best_package_match(rel_path, func, &siblings))
        .collect()
}
