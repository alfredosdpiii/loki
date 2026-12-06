//! Formatter-invariant Scope-Stack State-Space Model (`loki/scope-ssm-shadow`, ~79 KB int8, ~22 µs/fn).
//!
//! Predicts each next structural event `x_t` from a parser-supplied scope stack plus three
//! frozen-pole diagonal exponential moving averages (`tau = 8, 32, 128`). Because the target
//! is an observed discrete symbol from [`crate::event_lex`], it has zero dimensional collapse
//! risk and stays invariant under code formatting (`ruff format`, `prettier`, `rustfmt`).

use std::sync::LazyLock;

use crate::event_lex::{Event, Lang, ScopeState, VOCAB_SIZE, ev, lex_events, mix_u64};
use crate::py;
use crate::shape::extract_function_bodies;

const MAGIC: &[u8; 4] = b"LSSM";
const FORMAT_VERSION: u32 = 1;
const KEMA: usize = 3;
const TAUS: [f32; KEMA] = [8.0, 32.0, 128.0];
const MAX_ACTIVE_ROWS: usize = 16;
const MIN_SHADOW_SLOC: usize = 12;

const NB: usize = 256;
const NT: usize = 256;
const NJ: usize = 128;
const NK: usize = 128;

const ROW_A: usize = 0;
const ROW_B: usize = ROW_A + VOCAB_SIZE;
const ROW_D: usize = ROW_B + VOCAB_SIZE;
const ROW_E: usize = ROW_D + NB;
const ROW_G: usize = ROW_E + NT;
const ROW_H: usize = ROW_G + VOCAB_SIZE;
const ROW_I: usize = ROW_H + VOCAB_SIZE;
const ROW_I2: usize = ROW_I + VOCAB_SIZE;
const ROW_J: usize = ROW_I2 + VOCAB_SIZE;
const ROW_K: usize = ROW_J + NJ;
const ROW_L: usize = ROW_K + NK;
const ROW_M: usize = ROW_L + 16;
const ROW_EMA: usize = ROW_M + VOCAB_SIZE;
const TOTAL_ROWS: usize = ROW_EMA + KEMA * VOCAB_SIZE;

static EMBEDDED_BYTES: &[u8] = include_bytes!("scope_ssm_weights.bin");
static EMBEDDED_MODEL: LazyLock<Option<ScopeSsm>> =
    LazyLock::new(|| ScopeSsm::from_bytes(EMBEDDED_BYTES));

/// Per-function surprisal summary from [`ScopeSsm`].
#[derive(Debug, Clone, Copy)]
pub struct SurprisalScore {
    pub mean_bits: f32,
    pub exit_bits: Option<f32>,
    pub event_count: usize,
}

/// Quantized int8 Scope-Stack SSM with two-sided conformal bands per `(lang, size_bucket)`.
pub struct ScopeSsm {
    bands: [[[f32; 2]; 3]; 3],
    bias: [f32; VOCAB_SIZE],
    scales: Vec<f32>,
    weights: Vec<i8>,
}

fn read_u32_le(bytes: &[u8], offset: &mut usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    let slice: [u8; 4] = bytes.get(*offset..end)?.try_into().ok()?;
    *offset = end;
    Some(u32::from_le_bytes(slice))
}

fn read_f32_le(bytes: &[u8], offset: &mut usize) -> Option<f32> {
    read_u32_le(bytes, offset).map(f32::from_bits)
}

fn read_ordered_band(bytes: &[u8], offset: &mut usize) -> Option<[f32; 2]> {
    let low = read_f32_le(bytes, offset)?;
    let high = read_f32_le(bytes, offset)?;
    if !low.is_finite() || !high.is_finite() || low > high {
        return None;
    }
    Some([low, high])
}

#[inline]
fn hash_pair(left: u64, right: u64) -> u64 {
    mix_u64(
        left.wrapping_mul(0x9E37_79B9).wrapping_add(right),
        0x51ED_270B,
    )
}

fn size_bucket(sloc: usize) -> usize {
    if sloc <= 25 {
        0
    } else if sloc <= 60 {
        1
    } else {
        2
    }
}

fn lang_index(lang: Lang) -> usize {
    match lang {
        Lang::Py => 0,
        Lang::Ts => 1,
        Lang::Rs => 2,
    }
}

impl ScopeSsm {
    /// Decodes a quantized `LSSM` binary blob.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.get(0..4) != Some(MAGIC.as_slice()) {
            return None;
        }
        let mut offset = 4usize;
        let version = read_u32_le(bytes, &mut offset)?;
        let rows = read_u32_le(bytes, &mut offset)? as usize;
        let vocab = read_u32_le(bytes, &mut offset)? as usize;
        if version != FORMAT_VERSION || rows != TOTAL_ROWS || vocab != VOCAB_SIZE {
            return None;
        }

        let mut bands = [[[0.6f32, 3.2f32]; 3]; 3];
        for lang_bands in &mut bands {
            for bucket in lang_bands {
                *bucket = read_ordered_band(bytes, &mut offset)?;
            }
        }

        let mut bias = [0.0f32; VOCAB_SIZE];
        for slot in &mut bias {
            let val = read_f32_le(bytes, &mut offset)?;
            if !val.is_finite() {
                return None;
            }
            *slot = val;
        }

        let mut scales = Vec::with_capacity(rows);
        for _ in 0..rows {
            let val = read_f32_le(bytes, &mut offset)?;
            if !val.is_finite() || val < 0.0 {
                return None;
            }
            scales.push(val);
        }

        let weight_count = rows.checked_mul(vocab)?;
        let raw = bytes.get(offset..offset.checked_add(weight_count)?)?;
        let weights: Vec<i8> = raw.iter().map(|&byte| byte as i8).collect();

        Some(Self {
            bands,
            bias,
            scales,
            weights,
        })
    }

    fn active_rows(state: &ScopeState, out: &mut [u32; MAX_ACTIVE_ROWS]) -> usize {
        let prev = state.prev;
        let mut count = 0usize;
        let mut push = |row: usize| {
            out[count] = row as u32;
            count += 1;
        };

        push(ROW_A + prev[0] as usize);
        push(ROW_B + prev[1] as usize);

        let key2 = u64::from(prev[0]) | (u64::from(prev[1]) << 8);
        let key3 = key2 | (u64::from(prev[2]) << 16);
        push(ROW_D + (hash_pair(key2, 2) % NB as u64) as usize);
        push(ROW_E + (hash_pair(key3, 3) % NT as u64) as usize);

        let depth = state.hdr.len();
        let h0 = state.hdr[depth - 1];
        let h1 = if depth >= 2 { state.hdr[depth - 2] } else { 0 };
        let last_closed = state.last_closed[depth - 1];

        push(ROW_G + h0 as usize);
        push(ROW_H + h1 as usize);
        push(ROW_I + last_closed as usize);
        if state.after_close {
            push(ROW_I2 + last_closed as usize);
        }

        let pair_key = u64::from(prev[0]) | (u64::from(h0) << 8);
        push(ROW_J + (hash_pair(pair_key, 5) % NJ as u64) as usize);

        let ctx_key = if state.after_close {
            1u64 | (u64::from(last_closed) << 8) | (u64::from(h0) << 16)
        } else {
            (u64::from(state.line_first) << 8) | (u64::from(h0) << 16) | (u64::from(prev[0]) << 24)
        };
        push(ROW_K + (hash_pair(ctx_key, 6) % NK as u64) as usize);

        push(ROW_L + depth.min(8) - 1);
        let since = state.since[depth - 1];
        let bucket = (32 - (since + 1).leading_zeros()).min(8) as usize - 1;
        push(ROW_L + 8 + bucket.min(7));
        push(ROW_M + state.line_first as usize);
        count
    }

    #[inline]
    fn accumulate_row(&self, row: usize, scale_mult: f32, logits: &mut [f32; VOCAB_SIZE]) {
        let scale = self.scales[row] * scale_mult;
        if scale == 0.0 {
            return;
        }
        let base = row * VOCAB_SIZE;
        let row_q = &self.weights[base..base + VOCAB_SIZE];
        for (slot, &quant) in logits.iter_mut().zip(row_q) {
            *slot += f32::from(quant) * scale;
        }
    }

    /// Computes mean bits/event and mean post-`CLOSE` bits for a structural event stream.
    pub fn score_events(&self, events: &[Event], lang: Lang) -> Option<SurprisalScore> {
        if events.is_empty() {
            return None;
        }
        let mut state = ScopeState::new(lang);
        let mut ema_logits = [[0.0f32; VOCAB_SIZE]; KEMA];
        let mut rows = [0u32; MAX_ACTIVE_ROWS];
        let mut total_bits = 0.0f64;
        let mut exit_bits = 0.0f64;
        let mut exit_count = 0usize;

        for (idx, event) in events.iter().enumerate() {
            let tok = event.ty as usize;
            if tok >= VOCAB_SIZE {
                return None;
            }
            let mut logits = self.bias;
            let active = Self::active_rows(&state, &mut rows);
            for &row in &rows[..active] {
                self.accumulate_row(row as usize, 1.0, &mut logits);
            }
            for bank in &ema_logits {
                for (slot, &val) in logits.iter_mut().zip(bank) {
                    *slot += val;
                }
            }

            let max_z = logits.iter().copied().fold(f32::NEG_INFINITY, f32::max);
            let sum_exp: f32 = logits.iter().map(|&z| (z - max_z).exp()).sum();
            let log_prob = logits[tok] - max_z - sum_exp.ln();
            let bits = f64::from(-log_prob / std::f32::consts::LN_2);
            total_bits += bits;

            if idx > 0 && events[idx - 1].ty == ev::CLOSE {
                exit_bits += bits;
                exit_count += 1;
            }

            state.step(event);
            self.step_ema(tok, &mut ema_logits);
        }

        let mean_bits = (total_bits / events.len() as f64) as f32;
        let mean_exit = (exit_count > 0).then_some((exit_bits / exit_count as f64) as f32);
        Some(SurprisalScore {
            mean_bits,
            exit_bits: mean_exit,
            event_count: events.len(),
        })
    }

    #[inline]
    fn step_ema(&self, token_idx: usize, ema_logits: &mut [[f32; VOCAB_SIZE]; KEMA]) {
        for (bank_idx, bank) in ema_logits.iter_mut().enumerate() {
            let lam = 1.0 - 1.0 / TAUS[bank_idx];
            let row = ROW_EMA + bank_idx * VOCAB_SIZE + token_idx;
            let step_scale = (1.0 - lam) * self.scales[row];
            let base = row * VOCAB_SIZE;
            let row_q = &self.weights[base..base + VOCAB_SIZE];
            for (slot, &quant) in bank.iter_mut().zip(row_q) {
                *slot = lam * *slot + f32::from(quant) * step_scale;
            }
        }
    }

    /// Returns the calibrated `[p01_low, p99_high]` conformal band for `(lang, sloc)`.
    pub fn conformal_band(&self, lang: Lang, sloc: usize) -> [f32; 2] {
        self.bands[lang_index(lang)][size_bucket(sloc)]
    }
}

/// Returns the embedded Scope-Stack SSM singleton.
pub fn embedded_scope_ssm() -> Option<&'static ScopeSsm> {
    EMBEDDED_MODEL.as_ref()
}

/// Advisory shadow signal flagging Python functions outside the calibrated conformal band.
///
/// Rust and Python mid-size bucket (`26..=60` SLOC) abstain until language-aware span extraction
/// recalibrates those bands cleanly.
pub fn check_scope_ssm_shadow(path: &str, text: &str) -> Vec<String> {
    let Some(lang) = Lang::from_path(path) else {
        return Vec::new();
    };
    if lang != Lang::Py {
        return Vec::new();
    }
    let Some(model) = embedded_scope_ssm() else {
        return Vec::new();
    };

    let lines = py::splitlines(text, false);
    let mut notes = Vec::new();
    for (shape, body_lines) in extract_function_bodies(&lines) {
        if shape.sloc < MIN_SHADOW_SLOC || (26..=60).contains(&shape.sloc) {
            continue;
        }
        let body = body_lines.join("\n");
        let events = lex_events(&body, lang);
        let Some(score) = model.score_events(&events, lang) else {
            continue;
        };
        let [low, high] = model.conformal_band(lang, shape.sloc);
        let label = if score.mean_bits > high {
            "high structural"
        } else if score.mean_bits < low {
            "boilerplate-low"
        } else {
            continue;
        };
        let msg = format!(
            concat!(
                "{}:{}: loki/scope-ssm-shadow: `{}` has {} surprisal ",
                "{:.2} bits/ev (band [{:.2}, {:.2}])",
            ),
            path, shape.line, shape.name, label, score.mean_bits, low, high,
        );
        notes.push(msg);
    }
    notes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formatter_invariant_scoring() {
        let model = embedded_scope_ssm().expect("embedded LSSM weights should load");
        let compact = concat!(
            "def add_safe(items):\n",
            "    total=0\n",
            "    for x in items:\n",
            "        if x>0:\n",
            "            total+=x\n",
            "    return total\n",
        );
        let spaced = concat!(
            "def add_safe(items):\n",
            "    total = 0\n",
            "    for x in items:\n",
            "        if x > 0:\n",
            "            total += x\n",
            "    return total\n",
        );

        let s1 = model
            .score_events(&lex_events(compact, Lang::Py), Lang::Py)
            .expect("compact score");
        let s2 = model
            .score_events(&lex_events(spaced, Lang::Py), Lang::Py)
            .expect("spaced score");
        assert!(
            (s1.mean_bits - s2.mean_bits).abs() < 1e-6,
            "Scope-Stack SSM must be strictly whitespace/formatter invariant: {s1:?} vs {s2:?}"
        );
        assert!(
            s1.mean_bits > 0.3 && s1.mean_bits < 4.0,
            "expected realistic bits/event, got {}",
            s1.mean_bits
        );
    }
}
