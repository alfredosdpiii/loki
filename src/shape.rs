//! System-1 Code-Shape Judge: pure-Rust, zero-text-overfitting structural topology scorer.
//! Encodes each function into a 10-D canonical shape vector (nesting, branch density, SLOC,
//! early-return ratio, params, long lines) and computes both absolute clean-manifold energy
//! and context-relative JEPA-style delta energy against the surrounding file's clean functions.

use crate::py;
use serde_json::{Value, json};

pub const FEATURE_DIM: usize = 18;
pub const CONTEXT_DIM: usize = 72;

/// Thresholds calibrated so clean idiomatic functions sit at energy ~0..2 and anomalous
/// AI-slop shapes (bolted-on God functions, deep defensive nesting, dense branching) spike > 3.2.
const ANOMALY_ENERGY_THRESHOLD: f64 = 3.2;
const CONTEXT_DELTA_THRESHOLD: f64 = 1.6;

/// Canonical 18-D identifier-blind structural + control-flow shape vector for a function
/// (used by both Code-JEPA v2 training and pure-Rust inference).
pub fn shape_vector(s: &FunctionShape) -> [f32; FEATURE_DIM] {
    let sloc = s.sloc.max(1) as f32;
    let cc = s.cc.max(1) as f32;
    let nest = s.max_nesting.max(1) as f32;
    [
        (1.0 + s.sloc as f32).ln(),
        (1.0 + s.cc as f32).ln(),
        cc / sloc,
        s.max_nesting as f32,
        s.mean_nesting as f32,
        s.early_returns as f32 / cc,
        s.param_count as f32,
        s.comment_ratio as f32,
        s.long_line_ratio as f32,
        cc / nest,
        s.guard_density as f32,
        s.loop_density as f32,
        s.nested_loop_ratio as f32,
        s.try_catch_density as f32,
        s.assign_density as f32,
        s.call_chain_density as f32,
        s.indent_jaggedness as f32,
        s.deep_block_ratio as f32,
    ]
}

fn sibling_stats(
    vecs: &[[f32; FEATURE_DIM]],
    skip: usize,
) -> ([f32; FEATURE_DIM], [f32; FEATURE_DIM]) {
    let n = vecs.len().saturating_sub(1).max(1) as f32;
    let mut mean = [0.0f32; FEATURE_DIM];
    for (_, v) in vecs.iter().enumerate().filter(|(i, _)| *i != skip) {
        for (m, &x) in mean.iter_mut().zip(v) {
            *m += x / n;
        }
    }
    let mut std = [0.0f32; FEATURE_DIM];
    for (_, v) in vecs.iter().enumerate().filter(|(i, _)| *i != skip) {
        for ((s, &x), &m) in std.iter_mut().zip(v).zip(&mean) {
            *s += (x - m).powi(2) / n;
        }
    }
    for s in &mut std {
        *s = s.sqrt();
    }
    (mean, std)
}

/// Builds the 72-D surrounding-file context vector `[sibling_mean, sibling_std, prev_fn, next_fn]`
/// for function `idx` inside `shapes`.
pub fn context_vector(shapes: &[FunctionShape], idx: usize) -> [f32; CONTEXT_DIM] {
    let vecs: Vec<[f32; FEATURE_DIM]> = shapes.iter().map(shape_vector).collect();
    let (mean, std) = sibling_stats(&vecs, idx);
    let prev = idx
        .checked_sub(1)
        .and_then(|i| vecs.get(i))
        .copied()
        .unwrap_or(mean);
    let next = vecs.get(idx + 1).copied().unwrap_or(mean);
    let mut out = [0.0f32; CONTEXT_DIM];
    out[0..18].copy_from_slice(&mean);
    out[18..36].copy_from_slice(&std);
    out[36..54].copy_from_slice(&prev);
    out[54..72].copy_from_slice(&next);
    out
}

/// Canonical structural + control-flow shape metrics for a single function (identifier-blind).
#[derive(Debug, Clone, PartialEq)]
pub struct FunctionShape {
    pub name: String,
    pub line: usize,
    pub sloc: usize,
    pub cc: usize,
    pub max_nesting: usize,
    pub mean_nesting: f64,
    pub early_returns: usize,
    pub param_count: usize,
    pub comment_ratio: f64,
    pub long_line_ratio: f64,
    pub guard_density: f64,
    pub loop_density: f64,
    pub nested_loop_ratio: f64,
    pub try_catch_density: f64,
    pub assign_density: f64,
    pub call_chain_density: f64,
    pub indent_jaggedness: f64,
    pub deep_block_ratio: f64,
    pub color: crate::color::ColorMetrics,
}

/// System-1 energy judgment for one function.
#[derive(Debug, Clone)]
pub struct ShapeJudgment {
    pub shape: FunctionShape,
    pub energy: f64,
    pub jepa_z: f64,
    pub context_delta: f64,
    pub top_axes: Vec<String>,
}

fn fn_header(trimmed: &str) -> Option<(String, usize)> {
    const PREFIXES: [&str; 15] = [
        "pub async fn ",
        "pub(crate) fn ",
        "pub fn ",
        "async fn ",
        "fn ",
        "async def ",
        "def ",
        "defp ",
        "func ",
        "export default async function ",
        "export default function ",
        "export async function ",
        "export function ",
        "async function ",
        "function ",
    ];
    let rest = PREFIXES.iter().find_map(|p| trimmed.strip_prefix(p))?;
    let name = rest.split(['(', '<', ' ', ':']).next()?.trim();
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return None;
    }
    let params_slice = rest
        .split_once('(')
        .and_then(|(_, after)| after.split_once(')').map(|(p, _)| p))
        .unwrap_or("")
        .trim();
    let param_count = if params_slice.is_empty() {
        0
    } else {
        params_slice
            .split(',')
            .filter(|p| !p.trim().is_empty())
            .count()
    };
    Some((name.to_string(), param_count))
}

fn strip_string_literals(trimmed: &str) -> String {
    let bytes = trimmed.as_bytes();
    let mut out = String::with_capacity(trimmed.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\''
            && let Some(end) = crate::color::rust_lifetime_end(bytes, i)
        {
            out.push_str(&trimmed[i..end]);
            i = end;
            continue;
        }
        if b == b'"' || b == b'\'' {
            out.push(b as char);
            i += 1;
            while i < bytes.len() && bytes[i] != b {
                i += if bytes[i] == b'\\' { 2 } else { 1 };
            }
            if i < bytes.len() {
                out.push(b as char);
                i += 1;
            }
        } else {
            out.push(b as char);
            i += 1;
        }
    }
    out
}

fn branch_count(trimmed: &str) -> usize {
    const KWS: [&str; 8] = [
        "if ", "elif ", "else if ", "for ", "while ", "match ", "case ", "catch ",
    ];
    let masked = strip_string_literals(trimmed);
    KWS.iter().filter(|&&kw| masked.contains(kw)).count()
        + masked.matches("\x26\x26").count()
        + masked.matches("\x7c\x7c").count()
}

fn is_comment(trimmed: &str) -> bool {
    trimmed.starts_with("//") || trimmed.starts_with('#') || trimmed.starts_with("/*")
}

const DEFAULT_INDENT_UNIT: usize = 4;
const MIN_INDENT_UNIT: usize = 2;
const MAX_INDENT_UNIT: usize = 8;

fn indent_spaces(raw: &str) -> usize {
    raw.chars()
        .take_while(|c| *c == ' ' || *c == '\t')
        .map(|c| if c == '\t' { DEFAULT_INDENT_UNIT } else { 1 })
        .sum()
}

fn detect_indent_unit(body: &[&str]) -> usize {
    let mut delta_counts = [0usize; MAX_INDENT_UNIT + 1];
    let mut prev_spaces: Option<usize> = None;
    for &raw in body {
        let trimmed = raw.trim();
        if trimmed.is_empty() || is_comment(trimmed) {
            continue;
        }
        let spaces = indent_spaces(raw);
        if let Some(prev) = prev_spaces {
            let delta = spaces.saturating_sub(prev);
            if (MIN_INDENT_UNIT..=MAX_INDENT_UNIT).contains(&delta) {
                delta_counts[delta] += 1;
            }
        }
        prev_spaces = Some(spaces);
    }
    let mut best_unit = DEFAULT_INDENT_UNIT;
    let mut best_count = 0usize;
    for (unit, &count) in delta_counts.iter().enumerate().skip(MIN_INDENT_UNIT) {
        if count > best_count {
            best_count = count;
            best_unit = unit;
        }
    }
    best_unit
}

#[derive(Default)]
struct FlowCounts {
    loops: usize,
    nested_loops: usize,
    try_catch: usize,
    assigns: usize,
    call_chains: usize,
    indent_changes: usize,
    deep_lines: usize,
    guards: usize,
}

fn tally_flow(trimmed: &str, depth: usize, prev_depth: usize, f: &mut FlowCounts) {
    const LOOPS: [&str; 3] = ["for ", "while ", "loop {"];
    const CATCHES: [&str; 4] = ["try", "catch ", "except", "rescue"];
    const ASSIGNS: [&str; 3] = ["let ", "const ", "var "];
    f.indent_changes += usize::from(depth != prev_depth);
    f.deep_lines += usize::from(depth >= 3);
    if LOOPS.iter().any(|p| trimmed.starts_with(p)) {
        f.loops += 1;
        f.nested_loops += usize::from(depth >= 2);
    }
    f.try_catch += usize::from(CATCHES.iter().any(|p| trimmed.contains(p)));
    f.assigns += usize::from(ASSIGNS.iter().any(|p| trimmed.starts_with(p)));
    f.call_chains +=
        usize::from(trimmed.matches('.').count() >= 2 || trimmed.matches('(').count() >= 2);
    f.guards += usize::from(depth == 1 && trimmed.starts_with("return "));
}

fn finalize_shape(name: String, line: usize, param_count: usize, body: &[&str]) -> FunctionShape {
    let base_spaces = body.first().map_or(0, |l| indent_spaces(l));
    let indent_unit = detect_indent_unit(body);
    let (mut sloc, mut cc, mut max_nest, mut nest_sum) = (0usize, 1usize, 0usize, 0usize);
    let (mut early_ret, mut comments, mut long_lines, mut prev_depth) =
        (0usize, 0usize, 0usize, 0usize);
    let mut flow = FlowCounts::default();

    for &raw in body {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if is_comment(trimmed) {
            comments += 1;
            continue;
        }
        sloc += 1;
        if raw.len() > 100 {
            long_lines += 1;
        }
        let depth = indent_spaces(raw).saturating_sub(base_spaces) / indent_unit;
        max_nest = max_nest.max(depth);
        nest_sum += depth;
        let masked = strip_string_literals(trimmed);
        cc += branch_count(trimmed);
        if trimmed.starts_with("return ") && depth >= 1 {
            early_ret += 1;
        }
        tally_flow(&masked, depth, prev_depth, &mut flow);
        prev_depth = depth;
    }
    let denom = sloc.max(1) as f64;
    FunctionShape {
        name,
        line,
        sloc,
        cc,
        max_nesting: max_nest,
        mean_nesting: nest_sum as f64 / denom,
        early_returns: early_ret,
        param_count,
        comment_ratio: comments as f64 / (sloc + comments).max(1) as f64,
        long_line_ratio: long_lines as f64 / denom,
        guard_density: flow.guards as f64 / denom,
        loop_density: flow.loops as f64 / denom,
        nested_loop_ratio: flow.nested_loops as f64 / flow.loops.max(1) as f64,
        try_catch_density: flow.try_catch as f64 / denom,
        assign_density: flow.assigns as f64 / denom,
        call_chain_density: flow.call_chains as f64 / denom,
        indent_jaggedness: flow.indent_changes as f64 / denom,
        deep_block_ratio: flow.deep_lines as f64 / denom,
        color: crate::color::measure_color(body),
    }
}

fn extract_shape_spans(lines: &[&str]) -> Vec<(FunctionShape, usize, usize)> {
    let mut headers: Vec<(usize, String, usize)> = Vec::new();
    let mut stop = lines.len();
    for (i, raw) in lines.iter().enumerate() {
        let trimmed = raw.trim();
        if trimmed == "#[cfg(test)]" {
            stop = i;
            break;
        }
        if let Some((name, params)) = fn_header(trimmed) {
            headers.push((i, name, params));
        }
    }
    let mut out = Vec::new();
    for (idx, (start, name, params)) in headers.iter().enumerate() {
        let limit = headers.get(idx + 1).map_or(stop, |(next, _, _)| *next);
        let mut end = limit;
        for (offset, raw) in lines[*start + 1..limit].iter().enumerate() {
            if *raw == "}" {
                end = *start + 1 + offset + 1;
                break;
            }
        }
        out.push((
            finalize_shape(name.clone(), start + 1, *params, &lines[*start..end]),
            *start,
            end,
        ));
    }
    out
}

/// Extracts identifier-blind structural shape vectors for all production functions in `text`.
pub fn extract_shapes(text: &str) -> Vec<FunctionShape> {
    let lines = py::splitlines(text, false);
    extract_shape_spans(&lines)
        .into_iter()
        .map(|(shape, _, _)| shape)
        .collect()
}

/// Extracts each production function's shape along with its raw body line slice.
pub fn extract_function_bodies<'a>(lines: &'a [&'a str]) -> Vec<(FunctionShape, &'a [&'a str])> {
    extract_shape_spans(lines)
        .into_iter()
        .map(|(shape, start, end)| (shape, &lines[start..end]))
        .collect()
}

fn score_shape_with_color(s: &FunctionShape, include_color: bool) -> (f64, Vec<String>) {
    if s.sloc < 10 {
        return (0.0, Vec::new());
    }
    let cc_density = s.cc as f64 / s.sloc.max(1) as f64;
    let axes: [(&str, f64, f64, f64, String); 6] = [
        (
            "sloc",
            s.sloc as f64,
            30.0,
            25.0,
            format!("sloc={}", s.sloc),
        ),
        ("cc", s.cc as f64, 6.0, 4.0, format!("cc={}", s.cc)),
        (
            "nesting",
            s.max_nesting as f64,
            3.0,
            1.5,
            format!("nesting={}", s.max_nesting),
        ),
        (
            "params",
            s.param_count as f64,
            4.0,
            2.0,
            format!("params={}", s.param_count),
        ),
        (
            "branch_density",
            cc_density,
            0.25,
            0.15,
            format!("branch_density={cc_density:.2}"),
        ),
        (
            "long_lines",
            s.long_line_ratio,
            0.25,
            0.20,
            format!("long_lines={:.0}%", s.long_line_ratio * 100.0),
        ),
    ];
    let mut z_list: Vec<(f64, String)> = axes
        .into_iter()
        .map(|(_, val, mu, sigma, label)| (((val - mu) / sigma).max(0.0), label))
        .collect();
    if include_color && let Some(color_hit) = crate::color::color_energy(s.sloc, &s.color) {
        z_list.push(color_hit);
    }
    let sum_sq: f64 = z_list.iter().map(|(z, _)| z * z).sum();
    let energy = sum_sq.sqrt();
    z_list.sort_by(|a, b| b.0.total_cmp(&a.0));
    let top_axes = z_list
        .into_iter()
        .filter(|(z, _)| *z >= 1.0)
        .take(3)
        .map(|(_, label)| label)
        .collect();
    (energy, top_axes)
}

/// Computes one-sided clean-manifold energy and top contributing shape axes.
/// Simpler functions than the clean baseline always have 0 excess energy (zero false positives).
pub fn score_shape(s: &FunctionShape) -> (f64, Vec<String>) {
    score_shape_with_color(s, true)
}

fn median(values: &mut [f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    values.sort_by(f64::total_cmp);
    values[values.len() / 2]
}

fn judge_bodies(
    bodies: &[(FunctionShape, &[&str])],
    lang: crate::role_knn::LangFamily,
    include_color: bool,
) -> Vec<ShapeJudgment> {
    let scored: Vec<(FunctionShape, f64, f64, Vec<String>)> = bodies
        .iter()
        .map(|(s, body)| {
            let (base_e, axes) = score_shape_with_color(s, include_color);
            let jepa_z = if s.sloc >= 10 {
                crate::squint_jepa::squint_excess_z(lang, body)
            } else {
                0.0
            };
            let energy = if base_e > 0.0 {
                base_e + 0.5 * jepa_z
            } else {
                0.0
            };
            (s.clone(), energy, jepa_z, axes)
        })
        .collect();
    let mut energies: Vec<f64> = scored.iter().map(|(_, e, _, _)| *e).collect();
    let file_median = median(&mut energies);
    scored
        .into_iter()
        .map(|(shape, energy, jepa_z, top_axes)| ShapeJudgment {
            shape,
            energy,
            jepa_z,
            context_delta: (energy - file_median).max(0.0),
            top_axes,
        })
        .collect()
}

/// Scores every function in `text` with one-sided clean-manifold structural energy against the
/// file's median function shape.
pub fn judge_file(text: &str) -> Vec<ShapeJudgment> {
    let lines = py::splitlines(text, false);
    let bodies = extract_function_bodies(&lines);
    judge_bodies(&bodies, crate::role_knn::LangFamily::Other, true)
}

/// Scores every function in `text` with Squint-JEPA line-profile surprise + one-sided
/// clean-manifold structural energy, exempting test files from the Sandi Metz `color` axis.
pub fn judge_file_for_path(relative: &str, text: &str) -> Vec<ShapeJudgment> {
    let lines = py::splitlines(text, false);
    let bodies = extract_function_bodies(&lines);
    let lang = crate::role_knn::LangFamily::from_path(relative);
    judge_bodies(&bodies, lang, !crate::hook::is_test_path(relative))
}

fn find_branch_cluster(body: &[&str], start_line: usize) -> Option<(usize, usize, usize)> {
    let per_line: Vec<usize> = body
        .iter()
        .map(|raw| {
            let trimmed = raw.trim();
            if trimmed.is_empty() || is_comment(trimmed) {
                0
            } else {
                branch_count(trimmed)
            }
        })
        .collect();
    let mut best: Option<(usize, usize, usize)> = None;
    let mut i = 0usize;
    while i < per_line.len() {
        if per_line[i] == 0 {
            i += 1;
            continue;
        }
        let run_start = i;
        let mut run_end = i;
        let mut total = 0usize;
        let mut gap = 0usize;
        while i < per_line.len() && gap <= 4 {
            if per_line[i] > 0 {
                total += per_line[i];
                run_end = i;
                gap = 0;
            } else {
                gap += 1;
            }
            i += 1;
        }
        let cand = (start_line + run_start, start_line + run_end, total);
        if best.is_none_or(|b| cand.2 > b.2) {
            best = Some(cand);
        }
    }
    best.filter(|b| b.2 >= 2)
}

fn enclosing_control_keyword(
    body: &[&str],
    depths: &[usize],
    idx: usize,
    target_depth: usize,
) -> &'static str {
    const KWS: [(&str, &str); 9] = [
        ("else if ", "else if"),
        ("elif ", "elif"),
        ("if ", "if"),
        ("for ", "for"),
        ("while ", "while"),
        ("match ", "match"),
        ("switch ", "switch"),
        ("try", "try"),
        ("with ", "with"),
    ];
    for i in (0..idx).rev() {
        if depths[i] < target_depth {
            let trimmed = body[i].trim();
            for (prefix, label) in KWS {
                if trimmed.starts_with(prefix) {
                    return label;
                }
            }
        }
    }
    "block"
}

fn find_deepest_nesting(
    body: &[&str],
    start_line: usize,
) -> Option<(usize, usize, usize, &'static str)> {
    let base_spaces = body.first().map_or(0, |l| indent_spaces(l));
    let indent_unit = detect_indent_unit(body);
    let depths: Vec<usize> = body
        .iter()
        .map(|raw| {
            let trimmed = raw.trim();
            if trimmed.is_empty() || is_comment(trimmed) {
                0
            } else {
                indent_spaces(raw).saturating_sub(base_spaces) / indent_unit
            }
        })
        .collect();
    let max_nest = depths.iter().copied().max().unwrap_or(0);
    if max_nest < 3 {
        return None;
    }
    let mut best: Option<(usize, usize)> = None;
    let mut i = 0usize;
    while i < depths.len() {
        if depths[i] < max_nest {
            i += 1;
            continue;
        }
        let run_start = i;
        while i < depths.len() && depths[i] >= max_nest {
            i += 1;
        }
        let run_end = i - 1;
        if best.is_none_or(|(bs, be)| (run_end - run_start) > (be - bs)) {
            best = Some((run_start, run_end));
        }
    }
    let (s, e) = best?;
    let kw = enclosing_control_keyword(body, &depths, s, max_nest);
    Some((start_line + s, start_line + e, max_nest, kw))
}

fn normalize_code_line(raw: &str) -> String {
    let masked = strip_string_literals(raw.trim());
    masked.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn find_repeated_subblock(
    body: &[&str],
    start_line: usize,
) -> Option<(usize, usize, usize, usize)> {
    let norm: Vec<(usize, String)> = body
        .iter()
        .enumerate()
        .filter_map(|(i, raw)| {
            let trimmed = raw.trim();
            if trimmed.is_empty()
                || is_comment(trimmed)
                || matches!(trimmed, "{" | "}" | ");" | "),")
            {
                return None;
            }
            Some((start_line + i, normalize_code_line(trimmed)))
        })
        .collect();
    if norm.len() < 6 {
        return None;
    }
    let mut seen: std::collections::HashMap<(String, String, String), (usize, usize, usize)> =
        std::collections::HashMap::new();
    for i in 0..=norm.len() - 3 {
        let key = (
            norm[i].1.clone(),
            norm[i + 1].1.clone(),
            norm[i + 2].1.clone(),
        );
        if let Some(&(first_idx, r1, r2)) = seen.get(&key) {
            if i >= first_idx + 3 {
                return Some((r1, r2, norm[i].0, norm[i + 2].0));
            }
        } else {
            seen.insert(key, (i, norm[i].0, norm[i + 2].0));
        }
    }
    None
}

/// Computes a concrete AST/structural refactor hint for a flagged function body.
pub fn refactor_hotspot_hint(
    body: &[&str],
    start_line: usize,
    dominant_axis: Option<&str>,
) -> String {
    let axis = dominant_axis
        .and_then(|raw| raw.split('=').next())
        .map(str::trim)
        .unwrap_or("");
    let branches = find_branch_cluster(body, start_line);
    let nesting = find_deepest_nesting(body, start_line);
    let repeated = find_repeated_subblock(body, start_line);
    let sloc = body
        .iter()
        .filter(|raw| {
            let t = raw.trim();
            !t.is_empty() && !is_comment(t)
        })
        .count();
    let span_start = start_line
        .saturating_add(1)
        .min(start_line + body.len().saturating_sub(1));
    let span_end = start_line + body.len().saturating_sub(1);

    match axis {
        "nesting" => {
            if let Some((d1, d2, n, kw)) = nesting {
                return format!("invert guard or extract L{d1}-L{d2} (depth {n} in `{kw}`)");
            }
        }
        "cc" | "branch_density" => {
            if let Some((b1, b2, k)) = branches {
                return format!(
                    "extract branch chain L{b1}-L{b2} ({k} branches) into helper/table"
                );
            }
        }
        "sloc" => {
            if let Some((r1, r2, r3, r4)) = repeated {
                return format!("extract repeated block L{r1}-L{r2} & L{r3}-L{r4} into a helper");
            }
            return format!("extract L{span_start}-L{span_end} ({sloc} SLOC) into a helper");
        }
        "params" => {
            let p = body
                .first()
                .and_then(|l| fn_header(l.trim()))
                .map_or(0, |(_, c)| c);
            if p > 0 {
                return format!("group {p} params into a struct/options arg");
            }
            return "group parameters into a struct/options arg".into();
        }
        "long_lines" => {
            if let Some((idx, _)) = body
                .iter()
                .enumerate()
                .filter(|(_, raw)| !is_comment(raw.trim()))
                .max_by_key(|(_, raw)| raw.len())
            {
                return format!("break chained expression at L{}", start_line + idx);
            }
        }
        "mixed_abstraction" => {
            return format!(
                "extract literal config/table from L{span_start}-L{span_end} into constants"
            );
        }
        _ => {}
    }

    if let Some((b1, b2, k)) = branches.filter(|b| b.2 >= 4) {
        format!("extract branch chain L{b1}-L{b2} ({k} branches) into helper/table")
    } else if let Some((d1, d2, n, kw)) = nesting {
        format!("invert guard or extract L{d1}-L{d2} (depth {n} in `{kw}`)")
    } else if let Some((r1, r2, r3, r4)) = repeated {
        format!("extract repeated block L{r1}-L{r2} & L{r3}-L{r4} into a helper")
    } else if let Some((b1, b2, k)) = branches {
        format!("extract branch chain L{b1}-L{b2} ({k} branches) into helper/table")
    } else {
        "simplify nesting/branching or split helper".into()
    }
}

/// Returns net-new System-1 code-shape anomaly notes for a `before -> after` diff.
pub fn check_shape_anomalies(relative: &str, before: &str, after: &str) -> Vec<String> {
    let old_energies: std::collections::HashMap<String, f64> =
        judge_file_for_path(relative, before)
            .into_iter()
            .map(|j| (j.shape.name, j.energy))
            .collect();
    let after_lines = py::splitlines(after, false);
    let spans = extract_shape_spans(&after_lines);
    let bodies: Vec<(FunctionShape, &[&str])> = spans
        .iter()
        .map(|(s, start, end)| (s.clone(), &after_lines[*start..*end]))
        .collect();
    let lang = crate::role_knn::LangFamily::from_path(relative);
    let include_color = !crate::hook::is_test_path(relative);
    let mut notes = Vec::new();
    for (j, (_, start, end)) in judge_bodies(&bodies, lang, include_color)
        .into_iter()
        .zip(&spans)
    {
        let prev = old_energies.get(&j.shape.name).copied().unwrap_or(0.0);
        let regressed = j.energy >= ANOMALY_ENERGY_THRESHOLD
            && j.energy >= prev + 1.0
            && (j.context_delta >= CONTEXT_DELTA_THRESHOLD
                || j.energy >= ANOMALY_ENERGY_THRESHOLD + 1.2);
        if regressed {
            let axes = j.top_axes.join(", ");
            let hint = refactor_hotspot_hint(
                &after_lines[*start..*end],
                j.shape.line,
                j.top_axes.first().map(String::as_str),
            );
            notes.push(format!(
                "{relative}:{}: loki/shape-anomaly: System-1 code-shape energy {:.2} (jepa {:.2}σ, file delta +{:.2}) on `{}` [{axes}]; {hint}",
                j.shape.line, j.energy, j.jepa_z, j.context_delta, j.shape.name
            ));
        }
    }
    notes
}

/// File-level structural distribution (two-sided counterpart to per-function shape scoring).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct FileShapeDistribution {
    pub fn_count: usize,
    pub tiny_fn_count: usize,
    pub tiny_fn_ratio: f64,
    pub median_sloc: f64,
    pub mean_params: f64,
    pub type_defs: usize,
}

fn is_type_def_line(trimmed: &str) -> bool {
    const PREFIXES: [&str; 10] = [
        "class ",
        "struct ",
        "pub struct ",
        "pub(crate) struct ",
        "enum ",
        "pub enum ",
        "interface ",
        "export interface ",
        "export type ",
        "type ",
    ];
    PREFIXES.iter().any(|p| trimmed.starts_with(p))
}

/// Computes file-level function-size and type-density distribution for `text`.
pub fn file_distribution(text: &str) -> FileShapeDistribution {
    let shapes = extract_shapes(text);
    let type_defs = py::splitlines(text, false)
        .into_iter()
        .take_while(|raw| raw.trim() != "#[cfg(test)]")
        .filter(|raw| is_type_def_line(raw.trim()))
        .count();
    let fn_count = shapes.len();
    if fn_count == 0 {
        return FileShapeDistribution {
            type_defs,
            ..Default::default()
        };
    }
    let tiny_fn_count = shapes.iter().filter(|s| s.sloc <= 5).count();
    let mut slocs: Vec<f64> = shapes.iter().map(|s| s.sloc as f64).collect();
    let median_sloc = median(&mut slocs);
    let mean_params = shapes.iter().map(|s| s.param_count as f64).sum::<f64>() / fn_count as f64;
    FileShapeDistribution {
        fn_count,
        tiny_fn_count,
        tiny_fn_ratio: tiny_fn_count as f64 / fn_count as f64,
        median_sloc,
        mean_params,
        type_defs,
    }
}

/// Canonical 6-D file-level feature vector for file-level JEPA training and inference.
pub fn file_shape_vector(d: &FileShapeDistribution) -> [f32; 6] {
    let fn_denom = d.fn_count.max(1) as f32;
    [
        (1.0 + d.fn_count as f32).ln(),
        d.tiny_fn_ratio as f32,
        (1.0 + d.median_sloc as f32).ln(),
        d.mean_params as f32,
        d.type_defs as f32 / fn_denom,
        (1.0 + d.type_defs as f32).ln(),
    ]
}

fn is_fragmented(d: &FileShapeDistribution) -> bool {
    d.fn_count >= 12 && d.tiny_fn_ratio >= 0.65 && d.median_sloc <= 5.0 && d.type_defs <= 2
}

fn is_shape_test_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.contains("/test")
        || lower.starts_with("test_")
        || lower.contains("_test.")
        || lower.contains(".test.")
        || lower.contains(".spec.")
}

/// Detects newly micro-fragmented files (many tiny `<=5` SLOC shims with almost no domain types).
pub fn check_file_fragmentation(relative: &str, before: &str, after: &str) -> Option<String> {
    if is_shape_test_path(relative) {
        return None;
    }
    let old = file_distribution(before);
    let new = file_distribution(after);
    if !is_fragmented(&new) || is_fragmented(&old) {
        return None;
    }
    let ratio = (new.tiny_fn_ratio * 100.0).round() as usize;
    let tiny = new.tiny_fn_count;
    let total = new.fn_count;
    let med = new.median_sloc;
    let msg = format!(
        "{relative}:1: loki/file-fragmentation: {tiny}/{total} fns ({ratio}%) <=5 SLOC (med {med:.0})"
    );
    Some(msg)
}

/// Formats `loki shape` output for one or more `(file, judgments)` pairs.
pub fn format_judgments(items: &[(String, Vec<ShapeJudgment>)], as_json: bool) -> String {
    if as_json {
        let rows: Vec<Value> = items
            .iter()
            .flat_map(|(file, list)| {
                list.iter().map(move |j| {
                    json!({
                        "file": file,
                        "line": j.shape.line,
                        "function": j.shape.name,
                        "energy": (j.energy * 100.0).round() / 100.0,
                        "jepa_z": (j.jepa_z * 100.0).round() / 100.0,
                        "context_delta": (j.context_delta * 100.0).round() / 100.0,
                        "anomalous": j.energy >= ANOMALY_ENERGY_THRESHOLD,
                        "axes": j.top_axes,
                    })
                })
            })
            .collect();
        return serde_json::to_string_pretty(&json!({ "functions": rows })).unwrap_or_default();
    }
    let mut out = String::new();
    for (file, list) in items {
        for j in list {
            if j.energy >= 2.0 {
                let tag = if j.energy >= ANOMALY_ENERGY_THRESHOLD {
                    "ANOMALY"
                } else {
                    "elevated"
                };
                out.push_str(&format!(
                    "{file}:{}: [{tag} E={:.2} JEPA={:.2}σ Δ=+{:.2}] `{}` ({})\n",
                    j.shape.line,
                    j.energy,
                    j.jepa_z,
                    j.context_delta,
                    j.shape.name,
                    j.top_axes.join(", ")
                ));
            }
        }
    }
    if out.is_empty() {
        return "All scanned functions sit on the clean code-shape manifold (E < 2.0).".into();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_bolted_on_slop_function_and_ignores_clean_code() {
        let clean = "\
fn add(a: i32, b: i32) -> i32 {
    a + b
}

fn sub(a: i32, b: i32) -> i32 {
    a - b
}
";
        let slop = format!(
            "{clean}\n{}",
            r#"fn monster(a: i32, b: i32, c: i32, d: i32, e: i32, f: i32, g: i32) -> i32 {
    if a > 0 {
        if b > 0 {
            if c > 0 {
                if d > 0 {
                    if e > 0 {
                        if f > 0 && g > 0 {
                            if a + b > c && d + e > f {
                                return a + b + c;
                            }
                        }
                    }
                }
            }
        }
    }
    0
}
"#
        );
        assert!(check_shape_anomalies("src/lib.rs", "", clean).is_empty());
        let notes = check_shape_anomalies("src/lib.rs", clean, &slop);
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].contains("loki/shape-anomaly"), "{notes:?}");
        assert!(notes[0].contains("monster"), "{notes:?}");
    }

    #[test]
    fn two_space_matches_four_space_nesting() {
        let build = |unit: &str| {
            let mut out =
                String::from("fn nested(a: i32, b: i32, c: i32, d: i32, e: i32) -> i32 {\n");
            for (depth, var) in ["a", "b", "c", "d", "e"].iter().enumerate() {
                out.push_str(&unit.repeat(depth + 1));
                out.push_str(&format!("if {var} > 0 {{\n"));
            }
            out.push_str(&unit.repeat(6));
            out.push_str("return a + b + c + d + e;\n");
            for depth in (1..=5).rev() {
                out.push_str(&unit.repeat(depth));
                out.push_str("}\n");
            }
            out.push_str(unit);
            out.push_str("0\n}\n");
            out
        };
        let four_shapes = extract_shapes(&build("    "));
        let two_shapes = extract_shapes(&build("  "));
        assert_eq!(four_shapes.len(), 1);
        assert_eq!(two_shapes.len(), 1);
        assert_eq!(
            two_shapes[0].max_nesting, four_shapes[0].max_nesting,
            "2-space max_nesting should equal 4-space"
        );
        let (four_energy, four_axes) = score_shape(&four_shapes[0]);
        let (two_energy, two_axes) = score_shape(&two_shapes[0]);
        assert!(
            (two_energy - four_energy).abs() < 1e-9,
            "2-space energy {two_energy} should match 4-space energy {four_energy}"
        );
        assert_eq!(two_axes, four_axes);
        assert!(
            two_axes.iter().any(|axis| axis.starts_with("nesting=")),
            "nesting should be reported in axes: {two_axes:?}"
        );
    }

    #[test]
    fn lifetimes_preserve_shape_score() {
        let with_lifetimes = r#"fn parse<'a>(input: &'a str, fallback: &'a str) -> &'a str {
    let head: &'a str = input.trim();
    let alt: &'a str = fallback.trim();
    if head.is_empty() {
        return alt;
    }
    'outer: for part in head.split(',') {
        let item: &'a str = part.trim();
        if item.is_empty() {
            continue 'outer;
        }
        let found: &'a str = item;
        return found;
    }
    alt
}
"#;
        let without_lifetimes = with_lifetimes
            .replace("<'a>", "")
            .replace("&'a ", "&")
            .replace("'outer: ", "")
            .replace(" 'outer", "");
        let shapes_with = extract_shapes(with_lifetimes);
        let shapes_without = extract_shapes(&without_lifetimes);
        assert_eq!(shapes_with.len(), 1);
        assert_eq!(shapes_without.len(), 1);
        assert_eq!(shapes_with[0].color.magic_in_logic, 0);
        assert_eq!(shapes_with[0].cc, shapes_without[0].cc);
        let (energy_with, _) = score_shape(&shapes_with[0]);
        let (energy_without, _) = score_shape(&shapes_without[0]);
        assert!(
            (energy_with - energy_without).abs() < 1e-9,
            "lifetimes should not alter score: with={energy_with}, without={energy_without}"
        );
    }

    #[test]
    fn flags_micro_fragmented_file() {
        let mut shims = String::new();
        for i in 0..14 {
            shims.push_str(&format!("def step_{i}(x):\n    return x + {i}\n\n"));
        }
        let hit = check_file_fragmentation("shattered.py", "", &shims);
        assert!(
            hit.as_deref()
                .is_some_and(|m| m.contains("loki/file-fragmentation")),
            "{hit:?}"
        );
        assert!(check_file_fragmentation("shattered.py", &shims, &shims).is_none());

        let cohesive = "\
class Node:
    pass

def evaluate(node):
    if node is None:
        return None
    left = node.left
    right = node.right
    total = left + right
    return total
";
        assert!(check_file_fragmentation("clean.py", "", cohesive).is_none());
    }
}
