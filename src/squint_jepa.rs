//! 1D "Squint-Test" Line-Profile `conv1d` Patch-JEPA for function-level code shape.
//!
//! Encodes a function body as an `L x 14` per-line structural silhouette (indent depth,
//! indent delta, line length, blank/comment/branch/loop/return/error/call/assign/literal
//! indicators, brace delta, punctuation density). A lightweight 2-layer `conv1d` encoder
//! with `[mean, max]` PNA-lite pooling predicts a masked contiguous interior span's EMA
//! latent from its visible left and right context.
//!
//! Scoring uses the span predictor residual (never distance to a single origin/centroid),
//! calibrated per language via Mondrian conformal quantiles with explicit abstention.

use crate::fn_shape_model::SizeBucket;
use crate::py;
use crate::role_knn::LangFamily;
use crate::shape::extract_function_bodies;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::OnceLock;

const EMBEDDED_SQUINT_JSON: &str = include_str!("../vendor/shape/squint_jepa_weights.json");
const ADVISORY_MAX_P_VALUE: f64 = 0.035;

pub const LINE_CHANNELS: usize = 14;
pub const HIDDEN_CHANNELS: usize = 16;
pub const LATENT_DIM: usize = 16;
pub const PRED_HIDDEN: usize = 24;
pub const KERNEL_SIZE: usize = 3;
pub const MIN_SPAN_LINES: usize = 12;

const MIN_CAL_SAMPLES: usize = 15;
const DEFAULT_INDENT_UNIT: usize = 4;

fn silu(val: f32) -> f32 {
    val / (1.0 + (-val).exp())
}

fn indent_spaces(raw: &str) -> usize {
    raw.chars()
        .take_while(|ch| *ch == ' ' || *ch == '\t')
        .map(|ch| if ch == '\t' { DEFAULT_INDENT_UNIT } else { 1 })
        .sum()
}

fn detect_indent_unit(body: &[&str]) -> usize {
    let mut counts = [0usize; 9];
    let mut prev_indent: Option<usize> = None;
    for &raw in body {
        let trimmed = raw.trim();
        if trimmed.is_empty() || is_comment_line(trimmed) {
            continue;
        }
        let spaces = indent_spaces(raw);
        if let Some(prev) = prev_indent {
            let diff = spaces.saturating_sub(prev);
            if (2..=8).contains(&diff) {
                counts[diff] += 1;
            }
        }
        prev_indent = Some(spaces);
    }
    let mut best_unit = DEFAULT_INDENT_UNIT;
    let mut best_count = 0usize;
    for (unit, &count) in counts.iter().enumerate().skip(2) {
        if count > best_count {
            best_count = count;
            best_unit = unit;
        }
    }
    best_unit
}

fn is_comment_line(trimmed: &str) -> bool {
    trimmed.starts_with("//")
        || trimmed.starts_with('#')
        || trimmed.starts_with("/*")
        || trimmed.starts_with('*')
}

fn has_keyword(trimmed: &str, words: &[&str]) -> f32 {
    if words.iter().any(|word| trimmed.contains(word)) {
        1.0
    } else {
        0.0
    }
}

fn brace_balance_delta(trimmed: &str) -> f32 {
    let opens = trimmed
        .bytes()
        .filter(|byte| matches!(byte, b'{' | b'(' | b'['))
        .count() as f32;
    let closes = trimmed
        .bytes()
        .filter(|byte| matches!(byte, b'}' | b')' | b']'))
        .count() as f32;
    ((opens - closes) / 2.0).clamp(-1.0, 1.0)
}

fn punct_density(trimmed: &str) -> f32 {
    if trimmed.is_empty() {
        return 0.0;
    }
    let punct = trimmed
        .bytes()
        .filter(|byte| !byte.is_ascii_alphanumeric() && !byte.is_ascii_whitespace())
        .count();
    (punct as f32 / trimmed.len() as f32).min(1.0)
}

/// Extracts an `L x 14` identifier-blind line-profile matrix from a function's raw lines.
pub fn extract_line_profile(body: &[&str]) -> Vec<[f32; LINE_CHANNELS]> {
    const BRANCH_WORDS: [&str; 9] = [
        "if ", "elif ", "else", "match ", "case ", "switch ", "&&", "||", " ? ",
    ];
    const LOOP_WORDS: [&str; 3] = ["for ", "while ", "loop {"];
    const RETURN_WORDS: [&str; 4] = ["return", "break", "continue", "yield"];
    const ERROR_WORDS: [&str; 9] = [
        "try", "catch", "except", "throw", "raise", "Err(", "unwrap", "expect(", "?",
    ];
    const ASSIGN_WORDS: [&str; 4] = ["let ", "const ", "var ", " = "];

    let base_spaces = body.first().map_or(0, |line| indent_spaces(line));
    let indent_unit = detect_indent_unit(body).max(1) as f32;
    let mut prev_depth = 0.0f32;
    let mut out = Vec::with_capacity(body.len());

    for &raw in body {
        let trimmed = raw.trim();
        let is_blank = trimmed.is_empty();
        let is_comment = !is_blank && is_comment_line(trimmed);

        let depth = if is_blank {
            prev_depth
        } else {
            (indent_spaces(raw).saturating_sub(base_spaces) as f32 / (indent_unit * 4.0)).min(2.5)
        };
        let delta = if is_blank {
            0.0
        } else {
            (depth - prev_depth).clamp(-1.0, 1.0)
        };
        if !is_blank {
            prev_depth = depth;
        }

        let has_literal = if trimmed.contains('"')
            || trimmed.contains('\'')
            || trimmed.bytes().any(|byte| byte.is_ascii_digit())
        {
            1.0
        } else {
            0.0
        };
        let call_density = (trimmed.matches('(').count() as f32 / 3.0).min(1.5);

        out.push([
            depth,
            delta,
            (trimmed.len() as f32 / 80.0).min(2.0),
            if is_blank { 1.0 } else { 0.0 },
            if is_comment { 1.0 } else { 0.0 },
            if is_comment {
                0.0
            } else {
                has_keyword(trimmed, &BRANCH_WORDS)
            },
            if is_comment {
                0.0
            } else {
                has_keyword(trimmed, &LOOP_WORDS)
            },
            if is_comment {
                0.0
            } else {
                has_keyword(trimmed, &RETURN_WORDS)
            },
            if is_comment {
                0.0
            } else {
                has_keyword(trimmed, &ERROR_WORDS)
            },
            if is_comment { 0.0 } else { call_density },
            if is_comment {
                0.0
            } else {
                has_keyword(trimmed, &ASSIGN_WORDS)
            },
            if is_comment { 0.0 } else { has_literal },
            if is_comment {
                0.0
            } else {
                brace_balance_delta(trimmed)
            },
            if is_comment {
                0.0
            } else {
                punct_density(trimmed)
            },
        ]);
    }
    out
}

/// 1D convolution layer with kernel size 3 and zero-padding 1.
#[derive(Debug, Clone)]
pub struct Conv1dLayer {
    pub in_ch: usize,
    pub out_ch: usize,
    pub weight: Vec<f32>,
    pub bias: Vec<f32>,
}

impl Conv1dLayer {
    pub fn new_init(in_ch: usize, out_ch: usize, seed: &mut u64) -> Self {
        let scale = (2.0 / (in_ch * KERNEL_SIZE) as f32).sqrt();
        let weight = (0..out_ch * in_ch * KERNEL_SIZE)
            .map(|_| rand_normal(seed) * scale)
            .collect();
        let bias = vec![0.0; out_ch];
        Self {
            in_ch,
            out_ch,
            weight,
            bias,
        }
    }

    pub fn forward(&self, input: &[f32], seq_len: usize) -> Vec<f32> {
        let mut out = vec![0.0f32; seq_len * self.out_ch];
        for pos in 0..seq_len {
            let out_base = pos * self.out_ch;
            for oc in 0..self.out_ch {
                out[out_base + oc] = silu(self.convolve_cell(input, seq_len, pos, oc));
            }
        }
        out
    }

    fn convolve_cell(&self, input: &[f32], seq_len: usize, pos: usize, oc: usize) -> f32 {
        let mut acc = self.bias[oc];
        let w_oc = oc * self.in_ch * KERNEL_SIZE;
        for offset in 0..KERNEL_SIZE {
            let src_pos = pos as isize + offset as isize - 1;
            if src_pos < 0 || src_pos >= seq_len as isize {
                continue;
            }
            let in_base = (src_pos as usize) * self.in_ch;
            let w_base = w_oc + offset * self.in_ch;
            for ic in 0..self.in_ch {
                acc += self.weight[w_base + ic] * input[in_base + ic];
            }
        }
        acc
    }

    fn to_json(&self) -> Value {
        json!({
            "in": self.in_ch,
            "out": self.out_ch,
            "w": round_slice(&self.weight),
            "b": round_slice(&self.bias),
        })
    }

    fn from_json(val: &Value) -> Option<Self> {
        let in_ch = val.get("in")?.as_u64()? as usize;
        let out_ch = val.get("out")?.as_u64()? as usize;
        let weight = json_f32_vec(val.get("w")?)?;
        let bias = json_f32_vec(val.get("b")?)?;
        if weight.len() != out_ch * in_ch * KERNEL_SIZE || bias.len() != out_ch {
            return None;
        }
        Some(Self {
            in_ch,
            out_ch,
            weight,
            bias,
        })
    }
}

#[derive(Debug, Clone)]
pub struct LinearLayer {
    pub in_dim: usize,
    pub out_dim: usize,
    pub weight: Vec<f32>,
    pub bias: Vec<f32>,
}

impl LinearLayer {
    pub fn new_init(in_dim: usize, out_dim: usize, seed: &mut u64) -> Self {
        let scale = (2.0 / in_dim as f32).sqrt();
        let weight = (0..out_dim * in_dim)
            .map(|_| rand_normal(seed) * scale)
            .collect();
        let bias = vec![0.0; out_dim];
        Self {
            in_dim,
            out_dim,
            weight,
            bias,
        }
    }

    pub fn forward(&self, input: &[f32]) -> Vec<f32> {
        let mut out = self.bias.clone();
        for oc in 0..self.out_dim {
            let row = &self.weight[oc * self.in_dim..(oc + 1) * self.in_dim];
            let dot: f32 = row.iter().zip(input).map(|(wt, val)| wt * val).sum();
            out[oc] += dot;
        }
        out
    }

    fn to_json(&self) -> Value {
        json!({
            "in": self.in_dim,
            "out": self.out_dim,
            "w": round_slice(&self.weight),
            "b": round_slice(&self.bias),
        })
    }

    fn from_json(val: &Value) -> Option<Self> {
        let in_dim = val.get("in")?.as_u64()? as usize;
        let out_dim = val.get("out")?.as_u64()? as usize;
        let weight = json_f32_vec(val.get("w")?)?;
        let bias = json_f32_vec(val.get("b")?)?;
        if weight.len() != out_dim * in_dim || bias.len() != out_dim {
            return None;
        }
        Some(Self {
            in_dim,
            out_dim,
            weight,
            bias,
        })
    }
}

/// 2-layer `conv1d` + `[mean, max]` PNA-lite pooling + linear projection to `LATENT_DIM`.
#[derive(Debug, Clone)]
pub struct SquintEncoder {
    pub conv1: Conv1dLayer,
    pub conv2: Conv1dLayer,
    pub proj: LinearLayer,
}

impl SquintEncoder {
    pub fn new_init(seed: &mut u64) -> Self {
        Self {
            conv1: Conv1dLayer::new_init(LINE_CHANNELS, HIDDEN_CHANNELS, seed),
            conv2: Conv1dLayer::new_init(HIDDEN_CHANNELS, HIDDEN_CHANNELS, seed),
            proj: LinearLayer::new_init(HIDDEN_CHANNELS * 2, LATENT_DIM, seed),
        }
    }

    pub fn encode(&self, span: &[[f32; LINE_CHANNELS]]) -> [f32; LATENT_DIM] {
        if span.is_empty() {
            return [0.0; LATENT_DIM];
        }
        let seq_len = span.len();
        let mut flat = Vec::with_capacity(seq_len * LINE_CHANNELS);
        for row in span {
            flat.extend_from_slice(row);
        }
        let h1 = self.conv1.forward(&flat, seq_len);
        let h2 = self.conv2.forward(&h1, seq_len);
        let pooled = pool_mean_max(&h2, seq_len, HIDDEN_CHANNELS);
        let projected = self.proj.forward(&pooled);
        let mut out = [0.0f32; LATENT_DIM];
        out.copy_from_slice(&projected[..LATENT_DIM]);
        out
    }

    pub fn update_ema_from(&mut self, source: &Self, decay: f32) {
        blend_vec(&mut self.conv1.weight, &source.conv1.weight, decay);
        blend_vec(&mut self.conv1.bias, &source.conv1.bias, decay);
        blend_vec(&mut self.conv2.weight, &source.conv2.weight, decay);
        blend_vec(&mut self.conv2.bias, &source.conv2.bias, decay);
        blend_vec(&mut self.proj.weight, &source.proj.weight, decay);
        blend_vec(&mut self.proj.bias, &source.proj.bias, decay);
    }

    fn to_json(&self) -> Value {
        json!({
            "conv1": self.conv1.to_json(),
            "conv2": self.conv2.to_json(),
            "proj": self.proj.to_json(),
        })
    }

    fn from_json(val: &Value) -> Option<Self> {
        Some(Self {
            conv1: Conv1dLayer::from_json(val.get("conv1")?)?,
            conv2: Conv1dLayer::from_json(val.get("conv2")?)?,
            proj: LinearLayer::from_json(val.get("proj")?)?,
        })
    }
}

/// Predictor mapping `[z_left, z_right]` (`32-D`) to masked span latent (`16-D`).
#[derive(Debug, Clone)]
pub struct SquintPredictor {
    pub hidden: LinearLayer,
    pub output: LinearLayer,
}

impl SquintPredictor {
    pub fn new_init(seed: &mut u64) -> Self {
        Self {
            hidden: LinearLayer::new_init(LATENT_DIM * 2, PRED_HIDDEN, seed),
            output: LinearLayer::new_init(PRED_HIDDEN, LATENT_DIM, seed),
        }
    }

    pub fn predict(
        &self,
        z_left: &[f32; LATENT_DIM],
        z_right: &[f32; LATENT_DIM],
    ) -> [f32; LATENT_DIM] {
        let mut concat = [0.0f32; LATENT_DIM * 2];
        concat[..LATENT_DIM].copy_from_slice(z_left);
        concat[LATENT_DIM..].copy_from_slice(z_right);
        let h_raw = self.hidden.forward(&concat);
        let h_act: Vec<f32> = h_raw.into_iter().map(silu).collect();
        let pred = self.output.forward(&h_act);
        let mut out = [0.0f32; LATENT_DIM];
        out.copy_from_slice(&pred[..LATENT_DIM]);
        out
    }

    fn to_json(&self) -> Value {
        json!({
            "hidden": self.hidden.to_json(),
            "output": self.output.to_json(),
        })
    }

    fn from_json(val: &Value) -> Option<Self> {
        Some(Self {
            hidden: LinearLayer::from_json(val.get("hidden")?)?,
            output: LinearLayer::from_json(val.get("output")?)?,
        })
    }
}

#[derive(Debug, Clone)]
pub enum SquintVerdict {
    Covered {
        residual: f64,
        quantile: f64,
        p_value: f64,
    },
    Anomalous {
        residual: f64,
        quantile: f64,
        p_value: f64,
    },
    Abstain {
        residual: Option<f64>,
        cal_count: usize,
    },
}

/// Complete 1D Squint-Test Patch-JEPA model with per-language Mondrian calibration.
#[derive(Debug, Clone)]
pub struct SquintJepaModel {
    pub ctx_encoder: SquintEncoder,
    pub ema_encoder: SquintEncoder,
    pub predictor: SquintPredictor,
    pub cal_scores: BTreeMap<LangFamily, Vec<f64>>,
    pub cal_strata: BTreeMap<(LangFamily, SizeBucket), Vec<f64>>,
    pub alpha: f64,
}

impl SquintJepaModel {
    pub fn new_init(seed: u64) -> Self {
        let mut rng = seed;
        let ctx_encoder = SquintEncoder::new_init(&mut rng);
        let ema_encoder = ctx_encoder.clone();
        let predictor = SquintPredictor::new_init(&mut rng);
        Self {
            ctx_encoder,
            ema_encoder,
            predictor,
            cal_scores: BTreeMap::new(),
            cal_strata: BTreeMap::new(),
            alpha: 0.05,
        }
    }

    /// Computes predictor residual for a single `[start..end)` masked interior span.
    pub fn single_span_residual(
        &self,
        profile: &[[f32; LINE_CHANNELS]],
        start: usize,
        end: usize,
    ) -> f64 {
        let z_left = self.ctx_encoder.encode(&profile[..start]);
        let z_right = self.ctx_encoder.encode(&profile[end..]);
        let z_pred = self.predictor.predict(&z_left, &z_right);
        let z_tgt = self.ema_encoder.encode(&profile[start..end]);
        l2_distance(&z_pred, &z_tgt)
    }

    /// Averages predictor residual across two deterministic interior spans (30%-60% and 45%-75%).
    pub fn span_residual(&self, profile: &[[f32; LINE_CHANNELS]]) -> Option<f64> {
        let len = profile.len();
        if len < MIN_SPAN_LINES {
            return None;
        }
        let spans = deterministic_spans(len);
        let total: f64 = spans
            .iter()
            .map(|&(start, end)| self.single_span_residual(profile, start, end))
            .sum();
        Some(total / spans.len() as f64)
    }

    /// Calibrates Mondrian conformal residual arrays per `(language, size)` and per language.
    pub fn calibrate_mondrian(
        &mut self,
        cal_items: &[(LangFamily, Vec<[f32; LINE_CHANNELS]>)],
        alpha: f64,
    ) {
        self.alpha = alpha.clamp(0.001, 0.5);
        let mut grouped: BTreeMap<LangFamily, Vec<f64>> = BTreeMap::new();
        let mut strata: BTreeMap<(LangFamily, SizeBucket), Vec<f64>> = BTreeMap::new();
        for (lang, profile) in cal_items {
            if let Some(residual) = self.span_residual(profile) {
                grouped.entry(*lang).or_default().push(residual);
                let bucket = SizeBucket::from_sloc(profile.len());
                strata.entry((*lang, bucket)).or_default().push(residual);
            }
        }
        for scores in grouped.values_mut() {
            scores.sort_by(f64::total_cmp);
            if scores.len() > 256 {
                *scores = downsample_sorted(scores, 256);
            }
        }
        for scores in strata.values_mut() {
            scores.sort_by(f64::total_cmp);
            if scores.len() > 256 {
                *scores = downsample_sorted(scores, 256);
            }
        }
        self.cal_scores = grouped;
        self.cal_strata = strata;
    }

    fn lookup_cal_scores(&self, lang: LangFamily, line_count: usize) -> Option<&Vec<f64>> {
        let bucket = SizeBucket::from_sloc(line_count);
        if let Some(fine) = self.cal_strata.get(&(lang, bucket))
            && fine.len() >= MIN_CAL_SAMPLES
        {
            return Some(fine);
        }
        self.cal_scores.get(&lang)
    }

    /// Evaluates a function body against its `(lang, size)` Mondrian calibration stratum.
    pub fn evaluate(&self, lang: LangFamily, body: &[&str]) -> SquintVerdict {
        let profile = extract_line_profile(body);
        let Some(residual) = self.span_residual(&profile) else {
            return SquintVerdict::Abstain {
                residual: None,
                cal_count: 0,
            };
        };
        let Some(sorted_cal) = self.lookup_cal_scores(lang, body.len()) else {
            return SquintVerdict::Abstain {
                residual: Some(residual),
                cal_count: 0,
            };
        };
        if sorted_cal.len() < MIN_CAL_SAMPLES {
            return SquintVerdict::Abstain {
                residual: Some(residual),
                cal_count: sorted_cal.len(),
            };
        }

        let cal_len = sorted_cal.len();
        let ge_count = cal_len - sorted_cal.partition_point(|val| *val < residual);
        let p_value = (1.0 + ge_count as f64) / (1.0 + cal_len as f64);
        let q_idx = (((1.0 - self.alpha) * (cal_len + 1) as f64).ceil() as usize)
            .saturating_sub(1)
            .min(cal_len - 1);
        let quantile = sorted_cal[q_idx];

        if residual > quantile {
            SquintVerdict::Anomalous {
                residual,
                quantile,
                p_value,
            }
        } else {
            SquintVerdict::Covered {
                residual,
                quantile,
                p_value,
            }
        }
    }

    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        let mut cal_map = serde_json::Map::new();
        for (lang, scores) in &self.cal_scores {
            let rounded: Vec<f64> = scores
                .iter()
                .map(|val| (val * 10_000.0).round() / 10_000.0)
                .collect();
            cal_map.insert(lang_key(*lang).to_string(), json!(rounded));
        }
        let mut strata_map = serde_json::Map::new();
        for ((lang, bucket), scores) in &self.cal_strata {
            let rounded: Vec<f64> = scores
                .iter()
                .map(|val| (val * 10_000.0).round() / 10_000.0)
                .collect();
            let key = format!("{}:{}", lang_key(*lang), bucket.label());
            strata_map.insert(key, json!(rounded));
        }
        let payload = json!({
            "alpha": self.alpha,
            "ctx_encoder": self.ctx_encoder.to_json(),
            "ema_encoder": self.ema_encoder.to_json(),
            "predictor": self.predictor.to_json(),
            "cal_scores": cal_map,
            "cal_strata": strata_map,
        });
        serde_json::to_string(&payload)
    }

    pub fn from_json(raw: &str) -> Option<Self> {
        let parsed: Value = serde_json::from_str(raw).ok()?;
        let alpha = parsed.get("alpha")?.as_f64()?;
        let ctx_encoder = SquintEncoder::from_json(parsed.get("ctx_encoder")?)?;
        let ema_encoder = SquintEncoder::from_json(parsed.get("ema_encoder")?)?;
        let predictor = SquintPredictor::from_json(parsed.get("predictor")?)?;
        let mut cal_scores = BTreeMap::new();
        if let Some(cal_obj) = parsed.get("cal_scores").and_then(Value::as_object) {
            for (key, vals) in cal_obj {
                let lang = lang_from_key(key)?;
                let scores: Vec<f64> = vals.as_array()?.iter().filter_map(Value::as_f64).collect();
                cal_scores.insert(lang, scores);
            }
        }
        let mut cal_strata = BTreeMap::new();
        if let Some(strata_obj) = parsed.get("cal_strata").and_then(Value::as_object) {
            for (key, vals) in strata_obj {
                let (lang_str, size_str) = key.split_once(':')?;
                let lang = lang_from_key(lang_str)?;
                let bucket = size_from_key(size_str)?;
                let scores: Vec<f64> = vals.as_array()?.iter().filter_map(Value::as_f64).collect();
                cal_strata.insert((lang, bucket), scores);
            }
        }
        Some(Self {
            ctx_encoder,
            ema_encoder,
            predictor,
            cal_scores,
            cal_strata,
            alpha,
        })
    }
}

/// Computes Shannon effective rank (`exp(H(eigenvalues))`) and mean `|off-diag corr|`
/// of a batch of `LATENT_DIM` embeddings to detect dimensional collapse.
pub fn representation_health(latents: &[[f32; LATENT_DIM]]) -> (f64, f64) {
    if latents.len() < 4 {
        return (0.0, 1.0);
    }
    let count = latents.len() as f64;
    let mut mean = [0.0f64; LATENT_DIM];
    for vec in latents {
        for dim in 0..LATENT_DIM {
            mean[dim] += f64::from(vec[dim]) / count;
        }
    }

    let mut cov = [[0.0f64; LATENT_DIM]; LATENT_DIM];
    for vec in latents {
        for r in 0..LATENT_DIM {
            let dr = f64::from(vec[r]) - mean[r];
            for c in r..LATENT_DIM {
                let dc = f64::from(vec[c]) - mean[c];
                cov[r][c] += dr * dc / (count - 1.0);
            }
        }
    }
    for r in 0..LATENT_DIM {
        for c in 0..r {
            cov[r][c] = cov[c][r];
        }
    }

    let mut off_corr_sum = 0.0;
    let mut off_pairs = 0usize;
    for r in 0..LATENT_DIM {
        let std_r = cov[r][r].max(1e-12).sqrt();
        for c in (r + 1)..LATENT_DIM {
            let std_c = cov[c][c].max(1e-12).sqrt();
            off_corr_sum += (cov[r][c] / (std_r * std_c)).abs();
            off_pairs += 1;
        }
    }
    let mean_off_corr = off_corr_sum / off_pairs.max(1) as f64;

    let eigvals = jacobi_eigenvalues(cov);
    let trace: f64 = eigvals.iter().map(|val| val.max(0.0)).sum();
    if trace <= 1e-12 {
        return (0.0, mean_off_corr);
    }
    let entropy: f64 = eigvals
        .iter()
        .map(|val| {
            let prob = val.max(0.0) / trace;
            if prob > 1e-12 { -prob * prob.ln() } else { 0.0 }
        })
        .sum();
    (entropy.exp(), mean_off_corr)
}

pub fn deterministic_spans(len: usize) -> [(usize, usize); 2] {
    let width = ((len as f32 * 0.30).round() as usize).max(4).min(len - 4);
    let start_a = ((len as f32 * 0.25).round() as usize)
        .max(2)
        .min(len - width - 2);
    let start_b = ((len as f32 * 0.45).round() as usize)
        .max(2)
        .min(len - width - 2);
    [(start_a, start_a + width), (start_b, start_b + width)]
}

pub fn pool_mean_max(activations: &[f32], seq_len: usize, channels: usize) -> Vec<f32> {
    let mut out = vec![0.0f32; channels * 2];
    for ch in 0..channels {
        out[channels + ch] = f32::NEG_INFINITY;
    }
    let inv_len = 1.0 / seq_len.max(1) as f32;
    for pos in 0..seq_len {
        let base = pos * channels;
        for ch in 0..channels {
            let val = activations[base + ch];
            out[ch] += val * inv_len;
            if val > out[channels + ch] {
                out[channels + ch] = val;
            }
        }
    }
    out
}

pub fn l2_distance(left: &[f32; LATENT_DIM], right: &[f32; LATENT_DIM]) -> f64 {
    left.iter()
        .zip(right)
        .map(|(a, b)| {
            let diff = f64::from(*a - *b);
            diff * diff
        })
        .sum::<f64>()
        .sqrt()
}

fn blend_vec(target: &mut [f32], source: &[f32], decay: f32) {
    let one_minus = 1.0 - decay;
    for (dst, &src) in target.iter_mut().zip(source) {
        *dst = decay * *dst + one_minus * src;
    }
}

fn rand_uniform(seed: &mut u64) -> f32 {
    *seed = seed
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
    let bits = ((*seed >> 40) as u32) as f32;
    (bits + 1.0) / ((1u32 << 24) as f32 + 2.0)
}

fn rand_normal(seed: &mut u64) -> f32 {
    let u1 = rand_uniform(seed).max(1e-6);
    let u2 = rand_uniform(seed);
    (-2.0 * u1.ln()).sqrt() * (std::f32::consts::TAU * u2).cos()
}

fn round_slice(values: &[f32]) -> Vec<f64> {
    values
        .iter()
        .map(|val| (f64::from(*val) * 10_000.0).round() / 10_000.0)
        .collect()
}

fn json_f32_vec(val: &Value) -> Option<Vec<f32>> {
    Some(
        val.as_array()?
            .iter()
            .filter_map(|item| item.as_f64().map(|num| num as f32))
            .collect(),
    )
}

fn lang_key(lang: LangFamily) -> &'static str {
    match lang {
        LangFamily::Rust => "rust",
        LangFamily::Python => "python",
        LangFamily::TsJs => "tsjs",
        LangFamily::Other => "other",
    }
}

fn lang_from_key(key: &str) -> Option<LangFamily> {
    match key {
        "rust" => Some(LangFamily::Rust),
        "python" => Some(LangFamily::Python),
        "tsjs" => Some(LangFamily::TsJs),
        "other" => Some(LangFamily::Other),
        _ => None,
    }
}

fn size_from_key(key: &str) -> Option<SizeBucket> {
    match key {
        "small" => Some(SizeBucket::Small),
        "medium" => Some(SizeBucket::Medium),
        "large" => Some(SizeBucket::Large),
        _ => None,
    }
}

fn downsample_sorted(sorted: &[f64], target_len: usize) -> Vec<f64> {
    let len = sorted.len();
    (0..target_len)
        .map(|idx| sorted[idx * (len - 1) / (target_len - 1)])
        .collect()
}

fn find_jacobi_pivot(mat: &[[f64; LATENT_DIM]; LATENT_DIM]) -> (usize, usize, f64) {
    let mut max_val = 0.0;
    let (mut p_idx, mut q_idx) = (0usize, 1usize);
    for (row_idx, row) in mat.iter().enumerate() {
        for (col_idx, &cell) in row.iter().enumerate().skip(row_idx + 1) {
            let mag = cell.abs();
            if mag > max_val {
                max_val = mag;
                p_idx = row_idx;
                q_idx = col_idx;
            }
        }
    }
    (p_idx, q_idx, max_val)
}

fn jacobi_eigenvalues(mut mat: [[f64; LATENT_DIM]; LATENT_DIM]) -> [f64; LATENT_DIM] {
    for _ in 0..80 {
        let (p_idx, q_idx, max_val) = find_jacobi_pivot(&mat);
        if max_val < 1e-10 {
            break;
        }
        let tau = (mat[q_idx][q_idx] - mat[p_idx][p_idx]) / (2.0 * mat[p_idx][q_idx]);
        let tan = if tau >= 0.0 {
            1.0 / (tau + (1.0 + tau * tau).sqrt())
        } else {
            -1.0 / (-tau + (1.0 + tau * tau).sqrt())
        };
        let cos = 1.0 / (1.0 + tan * tan).sqrt();
        let sin = tan * cos;

        for idx in 0..LATENT_DIM {
            if idx != p_idx && idx != q_idx {
                let ap = mat[idx][p_idx];
                let aq = mat[idx][q_idx];
                mat[idx][p_idx] = cos * ap - sin * aq;
                mat[p_idx][idx] = mat[idx][p_idx];
                mat[idx][q_idx] = sin * ap + cos * aq;
                mat[q_idx][idx] = mat[idx][q_idx];
            }
        }
        let app = mat[p_idx][p_idx];
        let aqq = mat[q_idx][q_idx];
        let apq = mat[p_idx][q_idx];
        mat[p_idx][p_idx] = cos * cos * app - 2.0 * sin * cos * apq + sin * sin * aqq;
        mat[q_idx][q_idx] = sin * sin * app + 2.0 * sin * cos * apq + cos * cos * aqq;
        mat[p_idx][q_idx] = 0.0;
        mat[q_idx][p_idx] = 0.0;
    }
    let mut eigvals = [0.0f64; LATENT_DIM];
    for idx in 0..LATENT_DIM {
        eigvals[idx] = mat[idx][idx];
    }
    eigvals
}

/// Returns the embedded 1D Squint-Test `conv1d` Patch-JEPA model
/// (`vendor/shape/squint_jepa_weights.json`).
pub fn embedded_squint_jepa() -> Option<&'static SquintJepaModel> {
    static MODEL: OnceLock<Option<SquintJepaModel>> = OnceLock::new();
    MODEL
        .get_or_init(|| SquintJepaModel::from_json(EMBEDDED_SQUINT_JSON))
        .as_ref()
}

/// Returns non-negative scaled excess above the language's Mondrian conformal quantile
/// (`0.0` when covered, abstained, or shorter than `MIN_SPAN_LINES`).
pub fn squint_excess_z(lang: LangFamily, body: &[&str]) -> f64 {
    if lang == LangFamily::Other || body.len() < MIN_SPAN_LINES {
        return 0.0;
    }
    let Some(model) = embedded_squint_jepa() else {
        return 0.0;
    };
    match model.evaluate(lang, body) {
        SquintVerdict::Anomalous {
            residual, quantile, ..
        } => ((residual - quantile) / quantile.max(0.1)).max(0.0) * 3.0,
        SquintVerdict::Covered { .. } | SquintVerdict::Abstain { .. } => 0.0,
    }
}

/// Advisory line-silhouette anomaly check: emits at most one `loki/squint-anomaly` note per file
/// for the most surprising production function span (`p <= 0.02`) vs same-language human OSS.
pub fn check_squint_anomalies(rel_path: &str, text: &str) -> Vec<String> {
    let lower = rel_path.to_ascii_lowercase();
    if lower.contains("test") || lower.contains("spec") || lower.contains("bench") {
        return Vec::new();
    }
    let lang = LangFamily::from_path(rel_path);
    if lang == LangFamily::Other {
        return Vec::new();
    }
    let Some(model) = embedded_squint_jepa() else {
        return Vec::new();
    };

    let lines = py::splitlines(text, false);
    let mut worst: Option<(f64, String)> = None;
    for (shape, body) in extract_function_bodies(&lines) {
        if body.len() < MIN_SPAN_LINES {
            continue;
        }
        let SquintVerdict::Anomalous {
            residual,
            quantile,
            p_value,
        } = model.evaluate(lang, body)
        else {
            continue;
        };
        if p_value > ADVISORY_MAX_P_VALUE {
            continue;
        }
        let stats = format!("r={residual:.2} > q={quantile:.2}, p={p_value:.3}");
        let note = format!(
            "{rel_path}:{}: loki/squint-anomaly: `{}` line surprise vs human OSS ({stats})",
            shape.line, shape.name
        );
        if worst.as_ref().is_none_or(|(best, _)| residual > *best) {
            worst = Some((residual, note));
        }
    }
    worst.into_iter().map(|(_, note)| note).collect()
}
