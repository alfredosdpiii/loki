//! System-1 Code-Shape Judge: pure-Rust, zero-text-overfitting structural topology scorer.
//! Encodes each function into a 10-D canonical shape vector (nesting, branch density, SLOC,
//! early-return ratio, params, long lines) and computes both absolute clean-manifold energy
//! and context-relative JEPA-style delta energy against the surrounding file's clean functions.

use crate::py;
use serde_json::{Value, json};

/// Thresholds calibrated so clean idiomatic functions sit at energy ~0..2 and anomalous
/// AI-slop shapes (bolted-on God functions, deep defensive nesting, dense branching) spike > 3.2.
const ANOMALY_ENERGY_THRESHOLD: f64 = 3.2;
const CONTEXT_DELTA_THRESHOLD: f64 = 1.6;

/// Canonical structural shape metrics for a single function (identifier-blind).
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
}

/// System-1 energy judgment for one function.
#[derive(Debug, Clone)]
pub struct ShapeJudgment {
    pub shape: FunctionShape,
    pub energy: f64,
    pub context_delta: f64,
    pub top_axes: Vec<String>,
}

fn fn_header(trimmed: &str) -> Option<(String, usize)> {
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
        params_slice.split(',').filter(|p| !p.trim().is_empty()).count()
    };
    Some((name.to_string(), param_count))
}

fn branch_count(trimmed: &str) -> usize {
    const KWS: [&str; 8] = ["if ", "elif ", "else if ", "for ", "while ", "match ", "case ", "catch "];
    KWS.iter().filter(|&&kw| trimmed.contains(kw)).count()
        + trimmed.matches("\x26\x26").count()
        + trimmed.matches("\x7c\x7c").count()
}

fn is_comment(trimmed: &str) -> bool {
    trimmed.starts_with("//") || trimmed.starts_with('#') || trimmed.starts_with("/*")
}

fn indent_level(raw: &str) -> usize {
    let spaces: usize = raw
        .chars()
        .take_while(|c| *c == ' ' || *c == '\t')
        .map(|c| if c == '\t' { 4 } else { 1 })
        .sum();
    spaces / 4
}

fn finalize_shape(name: String, line: usize, param_count: usize, body: &[&str]) -> FunctionShape {
    let base_indent = body.first().map_or(0, |l| indent_level(l));
    let (mut sloc, mut cc, mut max_nest, mut nest_sum) = (0usize, 1usize, 0usize, 0usize);
    let (mut early_ret, mut comments, mut long_lines) = (0usize, 0usize, 0usize);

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
        let depth = indent_level(raw).saturating_sub(base_indent);
        max_nest = max_nest.max(depth);
        nest_sum += depth;
        cc += branch_count(trimmed);
        if trimmed.starts_with("return ") && depth >= 1 {
            early_ret += 1;
        }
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
    }
}

/// Extracts identifier-blind structural shape vectors for all production functions in `text`.
pub fn extract_shapes(text: &str) -> Vec<FunctionShape> {
    let lines = py::splitlines(text, false);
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
        out.push(finalize_shape(name.clone(), start + 1, *params, &lines[*start..end]));
    }
    out
}

/// Computes one-sided clean-manifold energy and top contributing shape axes.
/// Simpler functions than the clean baseline always have 0 excess energy (zero false positives).
pub fn score_shape(s: &FunctionShape) -> (f64, Vec<String>) {
    if s.sloc < 10 {
        return (0.0, Vec::new());
    }
    let cc_density = s.cc as f64 / s.sloc.max(1) as f64;
    let axes: [(&str, f64, f64, f64, String); 6] = [
        ("sloc", s.sloc as f64, 30.0, 25.0, format!("sloc={}", s.sloc)),
        ("cc", s.cc as f64, 6.0, 4.0, format!("cc={}", s.cc)),
        ("nesting", s.max_nesting as f64, 3.0, 1.5, format!("nesting={}", s.max_nesting)),
        ("params", s.param_count as f64, 4.0, 2.0, format!("params={}", s.param_count)),
        ("branch_density", cc_density, 0.25, 0.15, format!("branch_density={cc_density:.2}")),
        ("long_lines", s.long_line_ratio, 0.25, 0.20, format!("long_lines={:.0}%", s.long_line_ratio * 100.0)),
    ];
    let mut z_list: Vec<(f64, String)> = axes
        .into_iter()
        .map(|(_, val, mu, sigma, label)| (((val - mu) / sigma).max(0.0), label))
        .collect();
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

fn median(values: &mut [f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    values.sort_by(f64::total_cmp);
    values[values.len() / 2]
}

/// Scores every function in `text` with both absolute clean-manifold energy and JEPA-style
/// context-relative energy against the file's median function shape.
pub fn judge_file(text: &str) -> Vec<ShapeJudgment> {
    let shapes = extract_shapes(text);
    let scored: Vec<(FunctionShape, f64, Vec<String>)> = shapes
        .into_iter()
        .map(|s| {
            let (e, axes) = score_shape(&s);
            (s, e, axes)
        })
        .collect();
    let mut energies: Vec<f64> = scored.iter().map(|(_, e, _)| *e).collect();
    let file_median = median(&mut energies);
    scored
        .into_iter()
        .map(|(shape, energy, top_axes)| ShapeJudgment {
            shape,
            energy,
            context_delta: (energy - file_median).max(0.0),
            top_axes,
        })
        .collect()
}

/// Returns net-new System-1 code-shape anomaly notes for a `before -> after` diff.
pub fn check_shape_anomalies(relative: &str, before: &str, after: &str) -> Vec<String> {
    let old_energies: std::collections::HashMap<String, f64> = judge_file(before)
        .into_iter()
        .map(|j| (j.shape.name, j.energy))
        .collect();
    let mut notes = Vec::new();
    for j in judge_file(after) {
        let prev = old_energies.get(&j.shape.name).copied().unwrap_or(0.0);
        let regressed = j.energy >= ANOMALY_ENERGY_THRESHOLD
            && j.energy >= prev + 1.0
            && (j.context_delta >= CONTEXT_DELTA_THRESHOLD || j.energy >= ANOMALY_ENERGY_THRESHOLD + 1.2);
        if regressed {
            let axes = j.top_axes.join(", ");
            notes.push(format!(
                "{relative}:{}: loki/shape-anomaly: System-1 code-shape energy {:.2} (file delta +{:.2}) on `{}` [{axes}]; simplify nesting/branching or split helper",
                j.shape.line, j.energy, j.context_delta, j.shape.name
            ));
        }
    }
    notes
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
                let tag = if j.energy >= ANOMALY_ENERGY_THRESHOLD { "ANOMALY" } else { "elevated" };
                out.push_str(&format!(
                    "{file}:{}: [{tag} E={:.2} Δ=+{:.2}] `{}` ({})\n",
                    j.shape.line,
                    j.energy,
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
}
