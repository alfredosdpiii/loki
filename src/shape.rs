//! System-1 Code-Shape Judge: pure-Rust, zero-text-overfitting structural topology scorer.
//! Encodes each function into a 10-D canonical shape vector (nesting, branch density, SLOC,
//! early-return ratio, params, long lines) and computes both absolute clean-manifold energy
//! and context-relative JEPA-style delta energy against the surrounding file's clean functions.

use crate::py;
use serde_json::{Value, json};
use std::sync::LazyLock;

pub const FEATURE_DIM: usize = 10;
pub const CONTEXT_DIM: usize = 40;

/// Thresholds calibrated so clean idiomatic functions sit at energy ~0..2 and anomalous
/// AI-slop shapes (bolted-on God functions, deep defensive nesting, dense branching) spike > 3.2.
const ANOMALY_ENERGY_THRESHOLD: f64 = 3.2;
const CONTEXT_DELTA_THRESHOLD: f64 = 1.6;

/// Canonical 10-D identifier-blind structural shape vector for a function (used by both
/// Code-JEPA training and pure-Rust inference).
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
    ]
}

fn sibling_stats(vecs: &[[f32; FEATURE_DIM]], skip: usize) -> ([f32; FEATURE_DIM], [f32; FEATURE_DIM]) {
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

/// Builds the 40-D surrounding-file context vector `[sibling_mean, sibling_std, prev_fn, next_fn]`
/// for function `idx` inside `shapes`.
pub fn context_vector(shapes: &[FunctionShape], idx: usize) -> [f32; CONTEXT_DIM] {
    let vecs: Vec<[f32; FEATURE_DIM]> = shapes.iter().map(shape_vector).collect();
    let (mean, std) = sibling_stats(&vecs, idx);
    let prev = idx.checked_sub(1).and_then(|i| vecs.get(i)).copied().unwrap_or(mean);
    let next = vecs.get(idx + 1).copied().unwrap_or(mean);
    let mut out = [0.0f32; CONTEXT_DIM];
    out[0..10].copy_from_slice(&mean);
    out[10..20].copy_from_slice(&std);
    out[20..30].copy_from_slice(&prev);
    out[30..40].copy_from_slice(&next);
    out
}

struct DenseLayer {
    in_dim: usize,
    out_dim: usize,
    w: Vec<f32>,
    b: Vec<f32>,
}

impl DenseLayer {
    fn from_json(v: &Value) -> Option<Self> {
        let in_dim = v.get("in")?.as_u64()? as usize;
        let out_dim = v.get("out")?.as_u64()? as usize;
        let w: Vec<f32> = v.get("w")?.as_array()?.iter().filter_map(|x| x.as_f64().map(|f| f as f32)).collect();
        let b: Vec<f32> = v.get("b")?.as_array()?.iter().filter_map(|x| x.as_f64().map(|f| f as f32)).collect();
        (w.len() == in_dim * out_dim && b.len() == out_dim).then_some(Self { in_dim, out_dim, w, b })
    }

    fn forward(&self, x: &[f32]) -> Vec<f32> {
        let mut y = self.b.clone();
        for o in 0..self.out_dim {
            let row = &self.w[o * self.in_dim..(o + 1) * self.in_dim];
            let mut sum = y[o];
            for i in 0..self.in_dim {
                sum += row[i] * x[i];
            }
            y[o] = sum;
        }
        y
    }
}

struct JepaModel {
    ctx_mean: Vec<f32>,
    ctx_std: Vec<f32>,
    tgt_mean: Vec<f32>,
    tgt_std: Vec<f32>,
    ctx_l1: DenseLayer,
    ctx_l2: DenseLayer,
    ema_l1: DenseLayer,
    ema_l2: DenseLayer,
    pred_l1: DenseLayer,
    pred_l2: DenseLayer,
    val_mean: f32,
    val_std: f32,
}

impl JepaModel {
    fn from_str(raw: &str) -> Option<Self> {
        let v: Value = serde_json::from_str(raw).ok()?;
        let arr = |k: &str| -> Option<Vec<f32>> {
            Some(v.get(k)?.as_array()?.iter().filter_map(|x| x.as_f64().map(|f| f as f32)).collect())
        };
        Some(Self {
            ctx_mean: arr("ctx_mean")?,
            ctx_std: arr("ctx_std")?,
            tgt_mean: arr("tgt_mean")?,
            tgt_std: arr("tgt_std")?,
            ctx_l1: DenseLayer::from_json(v.get("ctx_l1")?)?,
            ctx_l2: DenseLayer::from_json(v.get("ctx_l2")?)?,
            ema_l1: DenseLayer::from_json(v.get("ema_l1")?)?,
            ema_l2: DenseLayer::from_json(v.get("ema_l2")?)?,
            pred_l1: DenseLayer::from_json(v.get("pred_l1")?)?,
            pred_l2: DenseLayer::from_json(v.get("pred_l2")?)?,
            val_mean: v.get("val_mean")?.as_f64()? as f32,
            val_std: v.get("val_std")?.as_f64()?.max(1e-4) as f32,
        })
    }

    fn silu(x: &[f32]) -> Vec<f32> {
        x.iter().map(|&v| v / (1.0 + (-v).exp())).collect()
    }

    fn l2_norm(x: &[f32]) -> Vec<f32> {
        let n = x.iter().map(|v| v * v).sum::<f32>().sqrt().max(1e-6);
        x.iter().map(|v| v / n).collect()
    }

    fn energy_z(&self, ctx: &[f32; CONTEXT_DIM], tgt: &[f32; FEATURE_DIM]) -> f64 {
        let c: Vec<f32> = (0..CONTEXT_DIM)
            .map(|i| ((ctx[i] - self.ctx_mean[i]) / self.ctx_std[i]).clamp(-6.0, 6.0))
            .collect();
        let t: Vec<f32> = (0..FEATURE_DIM)
            .map(|i| ((tgt[i] - self.tgt_mean[i]) / self.tgt_std[i]).clamp(-6.0, 6.0))
            .collect();
        let zc = Self::l2_norm(&self.ctx_l2.forward(&Self::silu(&self.ctx_l1.forward(&c))));
        let zp = Self::l2_norm(&self.pred_l2.forward(&Self::silu(&self.pred_l1.forward(&zc))));
        let ze = Self::l2_norm(&self.ema_l2.forward(&Self::silu(&self.ema_l1.forward(&t))));
        let dist = zp.iter().zip(&ze).map(|(a, b)| (a - b).powi(2)).sum::<f32>().sqrt();
        f64::from(((dist - self.val_mean) / self.val_std).max(0.0))
    }
}

static JEPA_WEIGHTS_JSON: &str = include_str!("../vendor/shape/jepa_weights.json");
static JEPA: LazyLock<Option<JepaModel>> = LazyLock::new(|| JepaModel::from_str(JEPA_WEIGHTS_JSON));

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
    pub jepa_z: f64,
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

/// Scores every function in `text` with real Code-JEPA latent energy + one-sided clean-manifold
/// structural energy against the file's median function shape.
pub fn judge_file(text: &str) -> Vec<ShapeJudgment> {
    let shapes = extract_shapes(text);
    let model = JEPA.as_ref();
    let scored: Vec<(FunctionShape, f64, f64, Vec<String>)> = shapes
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let (base_e, axes) = score_shape(s);
            let jepa_z = if shapes.len() >= 2 && s.sloc >= 10 {
                model.map_or(0.0, |m| m.energy_z(&context_vector(&shapes, i), &shape_vector(s)))
            } else {
                0.0
            };
            let energy = if base_e > 0.0 { base_e + 0.5 * jepa_z } else { 0.0 };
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
                let tag = if j.energy >= ANOMALY_ENERGY_THRESHOLD { "ANOMALY" } else { "elevated" };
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
}
