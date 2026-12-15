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

const TEMPLATE_EXTS: [&str; 6] = ["html", "htm", "jinja", "jinja2", "css", "scss"];
const TEMPLATE_TRIVIAL: [&str; 13] = [
    "</div>",
    "</p>",
    "</span>",
    "</li>",
    "</ul>",
    "</tr>",
    "</td>",
    "</form>",
    "</section>",
    "{% endif %}",
    "{% endfor %}",
    "{% endblock %}",
    "}",
];
const MIN_TEMPLATE_CLONE_LINES: usize = 10;
const MAX_TEMPLATE_CLONE_FINDINGS: usize = 5;
const MAX_TEMPLATE_SIBLINGS: usize = 60;
const MAX_TEMPLATE_BYTES: u64 = 128 * 1024;

fn normalized_template_lines(text: &str) -> Vec<(usize, String)> {
    text.lines()
        .enumerate()
        .filter_map(|(idx, raw)| {
            let norm = raw.split_ascii_whitespace().collect::<Vec<_>>().join(" ");
            let trivial =
                norm.is_empty() || norm == "-->" || TEMPLATE_TRIVIAL.contains(&norm.as_str());
            (!trivial).then_some((idx + 1, norm))
        })
        .collect()
}

/// Returns `(target_idx, sibling_idx, len)` of every maximal shared run `>= MIN_TEMPLATE_CLONE_LINES`.
fn shared_runs(
    target: &[(usize, String)],
    sibling: &[(usize, String)],
) -> Vec<(usize, usize, usize)> {
    let mut index: std::collections::HashMap<&str, Vec<usize>> = std::collections::HashMap::new();
    for (j, (_, line)) in sibling.iter().enumerate() {
        index.entry(line.as_str()).or_default().push(j);
    }
    let mut runs = Vec::new();
    for (i, (_, line)) in target.iter().enumerate() {
        let Some(starts) = index.get(line.as_str()) else {
            continue;
        };
        for &j in starts {
            if i > 0 && j > 0 && target[i - 1].1 == sibling[j - 1].1 {
                continue;
            }
            let len = target[i..]
                .iter()
                .zip(&sibling[j..])
                .take_while(|(a, b)| a.1 == b.1)
                .count();
            if len >= MIN_TEMPLATE_CLONE_LINES {
                runs.push((i, j, len));
            }
        }
    }
    runs
}

fn template_siblings(target: &Path, ext: &str) -> Vec<PathBuf> {
    let Some(Ok(entries)) = target.parent().map(std::fs::read_dir) else {
        return Vec::new();
    };
    let mut siblings: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p != target && p.extension().and_then(|e| e.to_str()) == Some(ext))
        .filter(|p| {
            std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.len() <= MAX_TEMPLATE_BYTES)
        })
        .collect();
    siblings.sort();
    siblings.truncate(MAX_TEMPLATE_SIBLINGS);
    siblings
}

/// `(len, target_idx, sibling_line, sibling_rel)` for every shared run with every sibling.
fn template_clone_candidates(
    root: &Path,
    target_lines: &[(usize, String)],
    siblings: Vec<PathBuf>,
) -> Vec<(usize, usize, usize, String)> {
    let mut candidates = Vec::new();
    for sib in siblings {
        let Ok(sib_text) = std::fs::read_to_string(&sib) else {
            continue;
        };
        let sib_lines = normalized_template_lines(&sib_text);
        let sib_rel = sib
            .strip_prefix(root)
            .unwrap_or(&sib)
            .to_string_lossy()
            .replace('\\', "/");
        candidates.extend(
            shared_runs(target_lines, &sib_lines)
                .into_iter()
                .map(|(i, j, len)| (len, i, sib_lines[j].0, sib_rel.clone())),
        );
    }
    candidates
}

/// Detects `>= 10`-line blocks duplicated verbatim between sibling template/HTML/CSS files,
/// one finding per disjoint block in the target, longest first.
pub fn find_template_clones(root: &Path, rel_path: &str, text: &str) -> Vec<String> {
    let Some(ext) = Path::new(rel_path).extension().and_then(|e| e.to_str()) else {
        return Vec::new();
    };
    if !TEMPLATE_EXTS.contains(&ext) || is_skipped_path(rel_path) {
        return Vec::new();
    }
    let target_lines = normalized_template_lines(text);
    if target_lines.len() < MIN_TEMPLATE_CLONE_LINES {
        return Vec::new();
    }
    let siblings = template_siblings(&root.join(rel_path), ext);
    let mut candidates = template_clone_candidates(root, &target_lines, siblings);
    candidates.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)).then(a.3.cmp(&b.3)));
    let mut used = vec![false; target_lines.len()];
    candidates
        .into_iter()
        .filter(|&(len, i, _, _)| {
            let span = &mut used[i..i + len];
            let free = !span.contains(&true);
            if free {
                span.fill(true);
            }
            free
        })
        .take(MAX_TEMPLATE_CLONE_FINDINGS)
        .map(|(len, i, sib_line, sib_rel)| {
            let line = target_lines[i].0;
            format!("{rel_path}:{line}: loki/template-clone: duplicated {len}-line block also in `{sib_rel}:{sib_line}` | Fix: extract a shared partial/include instead of copy-pasting.")
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::find_template_clones;

    fn form_block(n: usize) -> String {
        (0..n)
            .map(|i| format!("  <label for=\"f{i}\">Field {i}</label>\n  <input id=\"f{i}\" name=\"f{i}\">\n  </div>\n"))
            .collect()
    }

    #[test]
    fn sibling_templates_sharing_form_block_emit_template_clone() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tpl = dir.path().join("templates");
        std::fs::create_dir_all(&tpl).expect("mkdir");
        let edit = format!(
            "{{% block title %}}Edit{{% endblock %}}\n<form method=post>\n{}</form>\n",
            form_block(6)
        );
        let create = format!(
            "{{% block title %}}Create{{% endblock %}}\n<h1>New query</h1>\n<form>\n{}</form>\n",
            form_block(6)
        );
        std::fs::write(tpl.join("query_edit.html"), &edit).expect("write");
        std::fs::write(tpl.join("query_create.html"), &create).expect("write");
        let found = find_template_clones(dir.path(), "templates/query_create.html", &create);
        assert_eq!(found.len(), 1, "expected one finding: {found:?}");
        assert!(
            found[0].contains("loki/template-clone: duplicated 12-line block also in `templates/query_edit.html:3`"),
            "unexpected finding: {found:?}"
        );
    }

    #[test]
    fn short_or_closing_tag_overlap_is_ignored() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tpl = dir.path().join("templates");
        std::fs::create_dir_all(&tpl).expect("mkdir");
        let shared5: String = (0..5).map(|i| format!("<p>shared {i}</p>\n")).collect();
        let closers = "</div>\n</p>\n}\n{% endif %}\n".repeat(5);
        let edit = format!("{shared5}{closers}<p>edit only</p>\n");
        let create = format!("<h1>create</h1>\n{shared5}{closers}<p>create only</p>\n");
        std::fs::write(tpl.join("query_edit.html"), &edit).expect("write");
        std::fs::write(tpl.join("query_create.html"), &create).expect("write");
        let found = find_template_clones(dir.path(), "templates/query_create.html", &create);
        assert!(found.is_empty(), "expected no findings: {found:?}");
    }

    #[test]
    fn reports_every_disjoint_shared_block() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tpl = dir.path().join("templates");
        std::fs::create_dir_all(&tpl).expect("mkdir");
        let a: String = (0..15).map(|i| format!("<p>a{i}</p>\n")).collect();
        let b: String = (0..12).map(|i| format!("<p>b{i}</p>\n")).collect();
        let edit = format!("{a}<h1>edit</h1>\n{b}");
        let create = format!("{a}<h1>create</h1>\n{b}");
        std::fs::write(tpl.join("query_edit.html"), &edit).expect("write");
        std::fs::write(tpl.join("query_create.html"), &create).expect("write");
        let found = find_template_clones(dir.path(), "templates/query_create.html", &create);
        assert_eq!(found.len(), 2, "both blocks reported: {found:?}");
        assert!(
            found[0].contains("duplicated 15-line block also in `templates/query_edit.html:1`"),
            "{found:?}"
        );
        assert!(
            found[1].contains("duplicated 12-line block also in `templates/query_edit.html:17`"),
            "{found:?}"
        );
    }
}
