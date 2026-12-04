//! Zero-collapse function-level structural outlier detector:
//! Input-Space Masked-Feature Ridge (T-JEPA-lite) + Mondrian Conformal Calibration.
//!
//! Predicts each of the 18 canonical function-shape features from the other 17 features
//! in standardized input space (collapse is mathematically impossible) and calibrates
//! residual thresholds per `(LangFamily, SizeBucket)` stratum with explicit abstention.

use crate::role_knn::LangFamily;
use crate::shape::{FEATURE_DIM, FunctionShape, extract_shapes, shape_vector};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::OnceLock;

const EMBEDDED_FN_RIDGE_JSON: &str = include_str!("../vendor/shape/fn_masked_ridge.json");
const ADVISORY_MAX_P_VALUE: f64 = 0.02;
const MIN_ADVISORY_SLOC: usize = 10;

pub const FN_FEATURE_NAMES: [&str; FEATURE_DIM] = [
    "ln_sloc",
    "ln_cc",
    "cc_density",
    "max_nesting",
    "mean_nesting",
    "early_return_ratio",
    "param_count",
    "comment_ratio",
    "long_line_ratio",
    "cc_per_nest",
    "guard_density",
    "loop_density",
    "nested_loop_ratio",
    "try_catch_density",
    "assign_density",
    "call_chain_density",
    "indent_jaggedness",
    "deep_block_ratio",
];

const MIN_SCALE_IQR: f64 = 0.15;
const DEFAULT_RIDGE_LAMBDA: f64 = 2.0;
const MIN_STRATUM_CAL: usize = 15;
const CLAMP_Z: f64 = 8.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SizeBucket {
    Small,
    Medium,
    Large,
}

impl SizeBucket {
    pub fn from_sloc(sloc: usize) -> Self {
        if sloc <= 25 {
            Self::Small
        } else if sloc <= 60 {
            Self::Medium
        } else {
            Self::Large
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Small => "small",
            Self::Medium => "medium",
            Self::Large => "large",
        }
    }

    fn from_label(label: &str) -> Option<Self> {
        match label {
            "small" => Some(Self::Small),
            "medium" => Some(Self::Medium),
            "large" => Some(Self::Large),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FnStratum {
    pub lang: LangFamily,
    pub size: SizeBucket,
}

#[derive(Debug, Clone)]
pub struct FnSample {
    pub repo: String,
    pub rel_path: String,
    pub name: String,
    pub lang: LangFamily,
    pub size: SizeBucket,
    pub features: [f32; FEATURE_DIM],
}

impl FnSample {
    pub fn from_shape(repo: &str, rel_path: &str, shape: &FunctionShape) -> Self {
        Self {
            repo: repo.to_string(),
            rel_path: rel_path.to_string(),
            name: shape.name.clone(),
            lang: LangFamily::from_path(rel_path),
            size: SizeBucket::from_sloc(shape.sloc),
            features: shape_vector(shape),
        }
    }
}

#[derive(Debug, Clone)]
pub struct FnScore {
    pub residual: f64,
    pub top_deviations: Vec<(String, f64)>,
}

#[derive(Debug, Clone)]
pub enum FnVerdict {
    Covered {
        residual: f64,
        quantile: f64,
        p_value: f64,
    },
    Anomalous {
        residual: f64,
        quantile: f64,
        p_value: f64,
        top_deviations: Vec<(String, f64)>,
    },
    Abstain {
        residual: f64,
        cal_count: usize,
    },
}

/// Pure-Rust leave-one-feature-out Ridge model with Mondrian conformal calibration.
#[derive(Debug, Clone)]
pub struct MaskedRidgeModel {
    medians: [f64; FEATURE_DIM],
    iqrs: [f64; FEATURE_DIM],
    weights: [[f64; FEATURE_DIM]; FEATURE_DIM],
    biases: [f64; FEATURE_DIM],
    cal_scores: BTreeMap<FnStratum, Vec<f64>>,
    alpha: f64,
}

impl MaskedRidgeModel {
    /// Fits robust median/IQR scaling and 18 leave-one-out Ridge predictors on human `train`.
    pub fn fit(train: &[FnSample], ridge_lambda: f64) -> Self {
        let (medians, iqrs) = fit_robust_scaler(train);
        let standardized: Vec<[f64; FEATURE_DIM]> = train
            .iter()
            .map(|sample| standardize_vec(&sample.features, &medians, &iqrs))
            .collect();

        let (weights, biases) = fit_all_masked_ridges(&standardized, ridge_lambda);
        Self {
            medians,
            iqrs,
            weights,
            biases,
            cal_scores: BTreeMap::new(),
            alpha: 0.05,
        }
    }

    pub fn fit_default(train: &[FnSample]) -> Self {
        Self::fit(train, DEFAULT_RIDGE_LAMBDA)
    }

    /// Calibrates Mondrian conformal residual distributions on disjoint human `cal` samples.
    pub fn calibrate_mondrian(&mut self, cal: &[FnSample], alpha: f64) {
        self.alpha = alpha.clamp(0.001, 0.5);
        let mut grouped: BTreeMap<FnStratum, Vec<f64>> = BTreeMap::new();
        for sample in cal {
            let stratum = FnStratum {
                lang: sample.lang,
                size: sample.size,
            };
            let score = self.score(&sample.features);
            grouped.entry(stratum).or_default().push(score.residual);
        }
        for scores in grouped.values_mut() {
            scores.sort_by(f64::total_cmp);
            if scores.len() > 256 {
                *scores = downsample_sorted(scores, 256);
            }
        }
        self.cal_scores = grouped;
    }

    /// Computes RMS masked-feature prediction residual and top unexpected feature axes.
    pub fn score(&self, raw: &[f32; FEATURE_DIM]) -> FnScore {
        let z_vec = standardize_vec(raw, &self.medians, &self.iqrs);
        let mut sq_sum = 0.0;
        let mut signed_errs = Vec::with_capacity(FEATURE_DIM);

        for target_idx in 0..FEATURE_DIM {
            let pred = self.predict_feature(target_idx, &z_vec);
            let diff = z_vec[target_idx] - pred;
            sq_sum += diff * diff;
            signed_errs.push((FN_FEATURE_NAMES[target_idx].to_string(), diff));
        }

        signed_errs.sort_by(|left, right| right.1.abs().total_cmp(&left.1.abs()));
        let top_deviations = signed_errs
            .into_iter()
            .filter(|(_, err)| err.abs() >= 1.5)
            .take(3)
            .collect();

        FnScore {
            residual: (sq_sum / FEATURE_DIM as f64).sqrt(),
            top_deviations,
        }
    }

    fn predict_feature(&self, target_idx: usize, z_vec: &[f64; FEATURE_DIM]) -> f64 {
        let mut pred = self.biases[target_idx];
        for (other_idx, &val) in z_vec.iter().enumerate() {
            if other_idx != target_idx {
                pred += self.weights[target_idx][other_idx] * val;
            }
        }
        pred
    }

    /// Evaluates a function against its `(lang, size)` Mondrian calibration stratum.
    pub fn evaluate(&self, lang: LangFamily, sloc: usize, raw: &[f32; FEATURE_DIM]) -> FnVerdict {
        let scored = self.score(raw);
        let stratum = FnStratum {
            lang,
            size: SizeBucket::from_sloc(sloc),
        };
        let Some(sorted_cal) = self.cal_scores.get(&stratum) else {
            return FnVerdict::Abstain {
                residual: scored.residual,
                cal_count: 0,
            };
        };
        if sorted_cal.len() < MIN_STRATUM_CAL {
            return FnVerdict::Abstain {
                residual: scored.residual,
                cal_count: sorted_cal.len(),
            };
        }

        let cal_len = sorted_cal.len();
        let ge_count = cal_len - sorted_cal.partition_point(|val| *val < scored.residual);
        let p_value = (1.0 + ge_count as f64) / (1.0 + cal_len as f64);
        let q_idx = (((1.0 - self.alpha) * (cal_len + 1) as f64).ceil() as usize)
            .saturating_sub(1)
            .min(cal_len - 1);
        let quantile = sorted_cal[q_idx];

        if scored.residual > quantile {
            FnVerdict::Anomalous {
                residual: scored.residual,
                quantile,
                p_value,
                top_deviations: scored.top_deviations,
            }
        } else {
            FnVerdict::Covered {
                residual: scored.residual,
                quantile,
                p_value,
            }
        }
    }

    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        let mut cal_map = serde_json::Map::new();
        for (stratum, scores) in &self.cal_scores {
            let key = format!("{}:{}", lang_label(stratum.lang), stratum.size.label());
            let rounded: Vec<f64> = scores
                .iter()
                .map(|val| (val * 10_000.0).round() / 10_000.0)
                .collect();
            cal_map.insert(key, json!(rounded));
        }
        let payload = json!({
            "alpha": self.alpha,
            "medians": self.medians,
            "iqrs": self.iqrs,
            "weights": self.weights,
            "biases": self.biases,
            "cal_scores": cal_map,
        });
        serde_json::to_string(&payload)
    }

    pub fn from_json(raw: &str) -> Option<Self> {
        let parsed: Value = serde_json::from_str(raw).ok()?;
        let alpha = parsed.get("alpha")?.as_f64()?;
        let medians = json_array_18(parsed.get("medians")?)?;
        let iqrs = json_array_18(parsed.get("iqrs")?)?;
        let biases = json_array_18(parsed.get("biases")?)?;

        let weight_rows = parsed.get("weights")?.as_array()?;
        if weight_rows.len() != FEATURE_DIM {
            return None;
        }
        let mut weights = [[0.0f64; FEATURE_DIM]; FEATURE_DIM];
        for (row_idx, row_val) in weight_rows.iter().enumerate() {
            weights[row_idx] = json_array_18(row_val)?;
        }

        let mut cal_scores = BTreeMap::new();
        if let Some(cal_obj) = parsed.get("cal_scores").and_then(Value::as_object) {
            for (key, vals) in cal_obj {
                let (lang_str, size_str) = key.split_once(':')?;
                let lang = lang_from_label(lang_str)?;
                let size = SizeBucket::from_label(size_str)?;
                let scores: Vec<f64> = vals.as_array()?.iter().filter_map(Value::as_f64).collect();
                cal_scores.insert(FnStratum { lang, size }, scores);
            }
        }

        Some(Self {
            medians,
            iqrs,
            weights,
            biases,
            cal_scores,
            alpha,
        })
    }
}

fn lang_label(lang: LangFamily) -> &'static str {
    match lang {
        LangFamily::Rust => "rust",
        LangFamily::Python => "python",
        LangFamily::TsJs => "tsjs",
        LangFamily::Other => "other",
    }
}

fn lang_from_label(label: &str) -> Option<LangFamily> {
    match label {
        "rust" => Some(LangFamily::Rust),
        "python" => Some(LangFamily::Python),
        "tsjs" => Some(LangFamily::TsJs),
        "other" => Some(LangFamily::Other),
        _ => None,
    }
}

fn json_array_18(val: &Value) -> Option<[f64; FEATURE_DIM]> {
    let arr = val.as_array()?;
    if arr.len() != FEATURE_DIM {
        return None;
    }
    let mut out = [0.0f64; FEATURE_DIM];
    for (idx, item) in arr.iter().enumerate() {
        out[idx] = item.as_f64()?;
    }
    Some(out)
}

fn fit_robust_scaler(samples: &[FnSample]) -> ([f64; FEATURE_DIM], [f64; FEATURE_DIM]) {
    let mut medians = [0.0f64; FEATURE_DIM];
    let mut iqrs = [1.0f64; FEATURE_DIM];
    if samples.is_empty() {
        return (medians, iqrs);
    }

    for dim in 0..FEATURE_DIM {
        let mut col: Vec<f64> = samples
            .iter()
            .map(|item| f64::from(item.features[dim]))
            .collect();
        col.sort_by(f64::total_cmp);
        let len = col.len();
        medians[dim] = col[len / 2];
        let q25 = col[len / 4];
        let q75 = col[(3 * len) / 4];
        iqrs[dim] = (q75 - q25).max(MIN_SCALE_IQR);
    }
    (medians, iqrs)
}

fn standardize_vec(
    raw: &[f32; FEATURE_DIM],
    medians: &[f64; FEATURE_DIM],
    iqrs: &[f64; FEATURE_DIM],
) -> [f64; FEATURE_DIM] {
    let mut out = [0.0f64; FEATURE_DIM];
    for dim in 0..FEATURE_DIM {
        let scaled = (f64::from(raw[dim]) - medians[dim]) / iqrs[dim];
        out[dim] = scaled.clamp(-CLAMP_Z, CLAMP_Z);
    }
    out
}

fn fit_all_masked_ridges(
    rows: &[[f64; FEATURE_DIM]],
    ridge_lambda: f64,
) -> ([[f64; FEATURE_DIM]; FEATURE_DIM], [f64; FEATURE_DIM]) {
    let mut weights = [[0.0f64; FEATURE_DIM]; FEATURE_DIM];
    let mut biases = [0.0f64; FEATURE_DIM];
    if rows.is_empty() {
        return (weights, biases);
    }

    let sample_count = rows.len() as f64;
    let mut mean = [0.0f64; FEATURE_DIM];
    for row in rows {
        for dim in 0..FEATURE_DIM {
            mean[dim] += row[dim] / sample_count;
        }
    }

    let mut gram = [[0.0f64; FEATURE_DIM]; FEATURE_DIM];
    for row in rows {
        for row_idx in 0..FEATURE_DIM {
            let delta_r = row[row_idx] - mean[row_idx];
            for col_idx in row_idx..FEATURE_DIM {
                let delta_c = row[col_idx] - mean[col_idx];
                gram[row_idx][col_idx] += delta_r * delta_c;
            }
        }
    }
    for row_idx in 0..FEATURE_DIM {
        for col_idx in 0..row_idx {
            gram[row_idx][col_idx] = gram[col_idx][row_idx];
        }
    }

    let sub_dim = FEATURE_DIM - 1;
    for target_idx in 0..FEATURE_DIM {
        let keep: Vec<usize> = (0..FEATURE_DIM).filter(|&idx| idx != target_idx).collect();
        let mut system = vec![vec![0.0f64; sub_dim]; sub_dim];
        let mut rhs = vec![0.0f64; sub_dim];

        for (sub_r, &orig_r) in keep.iter().enumerate() {
            rhs[sub_r] = gram[orig_r][target_idx];
            for (sub_c, &orig_c) in keep.iter().enumerate() {
                system[sub_r][sub_c] = gram[orig_r][orig_c];
            }
            system[sub_r][sub_r] += ridge_lambda * sample_count.max(1.0);
        }

        let solution = solve_spd_cholesky(&system, &rhs);
        let mut bias = mean[target_idx];
        for (sub_idx, &orig_idx) in keep.iter().enumerate() {
            weights[target_idx][orig_idx] = solution[sub_idx];
            bias -= solution[sub_idx] * mean[orig_idx];
        }
        biases[target_idx] = bias;
    }

    (weights, biases)
}

fn solve_spd_cholesky(matrix: &[Vec<f64>], rhs: &[f64]) -> Vec<f64> {
    let dim = rhs.len();
    let mut lower = vec![vec![0.0f64; dim]; dim];
    for row in 0..dim {
        for col in 0..=row {
            let mut sum = matrix[row][col];
            for prev in 0..col {
                sum -= lower[row][prev] * lower[col][prev];
            }
            if row == col {
                lower[row][col] = sum.max(1e-9).sqrt();
            } else {
                lower[row][col] = sum / lower[col][col];
            }
        }
    }

    let mut forward = vec![0.0f64; dim];
    for row in 0..dim {
        let mut sum = rhs[row];
        for col in 0..row {
            sum -= lower[row][col] * forward[col];
        }
        forward[row] = sum / lower[row][row];
    }

    let mut out = vec![0.0f64; dim];
    for row in (0..dim).rev() {
        let mut sum = forward[row];
        for col in (row + 1)..dim {
            sum -= lower[col][row] * out[col];
        }
        out[row] = sum / lower[row][row];
    }
    out
}

fn downsample_sorted(sorted: &[f64], target_len: usize) -> Vec<f64> {
    let len = sorted.len();
    (0..target_len)
        .map(|idx| {
            let pos = idx * (len - 1) / (target_len - 1);
            sorted[pos]
        })
        .collect()
}

/// Returns the embedded human-OSS-calibrated `MaskedRidgeModel` (`vendor/shape/fn_masked_ridge.json`).
pub fn embedded_fn_ridge() -> Option<&'static MaskedRidgeModel> {
    static MODEL: OnceLock<Option<MaskedRidgeModel>> = OnceLock::new();
    MODEL
        .get_or_init(|| MaskedRidgeModel::from_json(EMBEDDED_FN_RIDGE_JSON))
        .as_ref()
}

/// Advisory function-level outlier check: emits at most one `loki/fn-shape-outlier` note per file
/// for the most extreme production function (`p <= 0.02`) against same-language human OSS peers.
pub fn check_fn_shape_outliers(rel_path: &str, text: &str) -> Vec<String> {
    let lower = rel_path.to_ascii_lowercase();
    if lower.contains("test") || lower.contains("spec") || lower.contains("bench") {
        return Vec::new();
    }
    let lang = LangFamily::from_path(rel_path);
    if lang == LangFamily::Other {
        return Vec::new();
    }
    let Some(model) = embedded_fn_ridge() else {
        return Vec::new();
    };

    let mut worst: Option<(f64, String)> = None;
    for shape in extract_shapes(text) {
        if shape.sloc < MIN_ADVISORY_SLOC {
            continue;
        }
        let vec = shape_vector(&shape);
        let FnVerdict::Anomalous {
            residual,
            quantile,
            p_value,
            top_deviations,
        } = model.evaluate(lang, shape.sloc, &vec)
        else {
            continue;
        };
        if p_value > ADVISORY_MAX_P_VALUE {
            continue;
        }
        let axes: Vec<String> = top_deviations
            .iter()
            .take(2)
            .map(|(axis, err)| format!("{axis} ({err:+.1}σ)"))
            .collect();
        let detail = if axes.is_empty() {
            String::new()
        } else {
            format!(" — {}", axes.join(", "))
        };
        let stats = format!("r={residual:.2} > q={quantile:.2}, p={p_value:.3}");
        let note = format!(
            "{rel_path}:{}: loki/fn-shape-outlier: `{}` outlier vs human OSS ({stats}){detail}",
            shape.line, shape.name
        );
        if worst.as_ref().is_none_or(|(best, _)| residual > *best) {
            worst = Some((residual, note));
        }
    }
    worst.into_iter().map(|(_, note)| note).collect()
}
