//! Pure-Rust inference for the embedded self-supervised Code-JEPA v2 model.

use crate::shape::{CONTEXT_DIM, FEATURE_DIM};
use serde_json::Value;
use std::sync::LazyLock;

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
        let w: Vec<f32> = v
            .get("w")?
            .as_array()?
            .iter()
            .filter_map(|x| x.as_f64().map(|f| f as f32))
            .collect();
        let b: Vec<f32> = v
            .get("b")?
            .as_array()?
            .iter()
            .filter_map(|x| x.as_f64().map(|f| f as f32))
            .collect();
        (w.len() == in_dim * out_dim && b.len() == out_dim).then_some(Self {
            in_dim,
            out_dim,
            w,
            b,
        })
    }

    fn forward(&self, x: &[f32]) -> Vec<f32> {
        let mut y = self.b.clone();
        for o in 0..self.out_dim {
            let row = &self.w[o * self.in_dim..(o + 1) * self.in_dim];
            y[o] += row.iter().zip(x).map(|(w, x)| w * x).sum::<f32>();
        }
        y
    }
}

pub(crate) struct JepaModel {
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
    clean_centroid: Vec<f32>,
    val_mean: f32,
    val_std: f32,
    prior_mean: f32,
    prior_std: f32,
}

impl JepaModel {
    fn from_str(raw: &str) -> Option<Self> {
        let v: Value = serde_json::from_str(raw).ok()?;
        let arr = |k: &str| -> Option<Vec<f32>> {
            Some(
                v.get(k)?
                    .as_array()?
                    .iter()
                    .filter_map(|x| x.as_f64().map(|f| f as f32))
                    .collect(),
            )
        };
        let ctx_mean = arr("ctx_mean")?;
        if ctx_mean.len() != CONTEXT_DIM {
            return None;
        }
        Some(Self {
            ctx_mean,
            ctx_std: arr("ctx_std")?,
            tgt_mean: arr("tgt_mean")?,
            tgt_std: arr("tgt_std")?,
            ctx_l1: DenseLayer::from_json(v.get("ctx_l1")?)?,
            ctx_l2: DenseLayer::from_json(v.get("ctx_l2")?)?,
            ema_l1: DenseLayer::from_json(v.get("ema_l1")?)?,
            ema_l2: DenseLayer::from_json(v.get("ema_l2")?)?,
            pred_l1: DenseLayer::from_json(v.get("pred_l1")?)?,
            pred_l2: DenseLayer::from_json(v.get("pred_l2")?)?,
            clean_centroid: arr("clean_centroid")?,
            val_mean: v.get("val_mean")?.as_f64()? as f32,
            val_std: v.get("val_std")?.as_f64()?.max(1e-4) as f32,
            prior_mean: v.get("prior_mean")?.as_f64()? as f32,
            prior_std: v.get("prior_std")?.as_f64()?.max(1e-4) as f32,
        })
    }

    fn silu(x: &[f32]) -> Vec<f32> {
        x.iter().map(|&v| v / (1.0 + (-v).exp())).collect()
    }

    pub(crate) fn energy_z(&self, ctx: &[f32; CONTEXT_DIM], tgt: &[f32; FEATURE_DIM]) -> f64 {
        let c: Vec<f32> = (0..CONTEXT_DIM)
            .map(|i| ((ctx[i] - self.ctx_mean[i]) / self.ctx_std[i]).clamp(-8.0, 8.0))
            .collect();
        let t: Vec<f32> = (0..FEATURE_DIM)
            .map(|i| ((tgt[i] - self.tgt_mean[i]) / self.tgt_std[i]).clamp(-8.0, 8.0))
            .collect();
        let zc = self.ctx_l2.forward(&Self::silu(&self.ctx_l1.forward(&c)));
        let zp = self
            .pred_l2
            .forward(&Self::silu(&self.pred_l1.forward(&zc)));
        let ze = self.ema_l2.forward(&Self::silu(&self.ema_l1.forward(&t)));
        let ctx_dist = zp
            .iter()
            .zip(&ze)
            .map(|(a, b)| (a - b).powi(2))
            .sum::<f32>()
            .sqrt();
        let prior_dist = ze
            .iter()
            .zip(&self.clean_centroid)
            .map(|(a, b)| (a - b).powi(2))
            .sum::<f32>()
            .sqrt();
        let ctx_z = ((ctx_dist - self.val_mean) / self.val_std).max(0.0);
        let prior_z = ((prior_dist - self.prior_mean) / self.prior_std).max(0.0);
        f64::from(ctx_z.max(prior_z))
    }
}

static JEPA_WEIGHTS_JSON: &str = include_str!("../vendor/shape/jepa_weights.json");
static JEPA: LazyLock<Option<JepaModel>> = LazyLock::new(|| JepaModel::from_str(JEPA_WEIGHTS_JSON));

pub(crate) fn score_jepa(ctx: &[f32; CONTEXT_DIM], tgt: &[f32; FEATURE_DIM]) -> f64 {
    JEPA.as_ref().map_or(0.0, |m| m.energy_z(ctx, tgt))
}
