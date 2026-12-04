//! Self-supervised Code-JEPA v2 trainer (pure Rust, unbounded VICReg-regularized latent space).
//!
//! Trains on clean functions (`sloc in 3..=80, cc <= 15`):
//! - Context encoder E_theta: R^72 -> R^48 -> R^16 (SiLU, unbounded)
//! - Target encoder E_target: R^18 -> R^32 -> R^16 (SiLU, EMA-updated)
//! - Predictor P_phi:         R^16 -> R^32 -> R^16 (SiLU, unbounded)
//!
//! Loss = JEPA prediction MSE ||P(E_ctx(c)) - sg(E_ema(y))||^2
//!      + VICReg variance + off-diagonal covariance regularization on E_online_target
//!
//! Exports both context prediction calibration (`val_mean`, `val_std`) and clean-prior centroid
//! calibration (`clean_centroid`, `prior_mean`, `prior_std`) to `vendor/shape/jepa_weights.json`.

use loki::shape::{
    CONTEXT_DIM, FEATURE_DIM, FunctionShape, context_vector, extract_shapes, shape_vector,
};
use serde_json::json;
use std::path::Path;

const HIDDEN_CTX: usize = 48;
const HIDDEN_TGT: usize = 32;
const LATENT_DIM: usize = 16;
const EPOCHS: usize = 40;
const BATCH_SIZE: usize = 64;
const LR: f32 = 2.5e-3;
const EMA_DECAY: f32 = 0.992;

struct Rng(u64);
impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0
    }
    fn uniform(&mut self) -> f32 {
        ((self.next_u64() >> 40) as f32) / ((1u64 << 24) as f32)
    }
    fn randn(&mut self) -> f32 {
        let u1 = self.uniform().max(1e-7);
        let u2 = self.uniform();
        (-2.0 * u1.ln()).sqrt() * (2.0 * std::f32::consts::PI * u2).cos()
    }
}

#[derive(Clone)]
struct Linear {
    in_dim: usize,
    out_dim: usize,
    w: Vec<f32>,
    b: Vec<f32>,
    gw: Vec<f32>,
    gb: Vec<f32>,
    mw: Vec<f32>,
    vw: Vec<f32>,
    mb: Vec<f32>,
    vb: Vec<f32>,
}

impl Linear {
    fn new(in_dim: usize, out_dim: usize, rng: &mut Rng) -> Self {
        let scale = (2.0 / (in_dim + out_dim) as f32).sqrt();
        Self {
            in_dim,
            out_dim,
            w: (0..in_dim * out_dim).map(|_| rng.randn() * scale).collect(),
            b: vec![0.0; out_dim],
            gw: vec![0.0; in_dim * out_dim],
            gb: vec![0.0; out_dim],
            mw: vec![0.0; in_dim * out_dim],
            vw: vec![0.0; in_dim * out_dim],
            mb: vec![0.0; out_dim],
            vb: vec![0.0; out_dim],
        }
    }

    fn forward(&self, x: &[f32]) -> Vec<f32> {
        let mut y = self.b.clone();
        for o in 0..self.out_dim {
            let row = &self.w[o * self.in_dim..(o + 1) * self.in_dim];
            y[o] += row.iter().zip(x).map(|(w, x)| w * x).sum::<f32>();
        }
        y
    }

    fn backward(&mut self, x: &[f32], dy: &[f32]) -> Vec<f32> {
        let mut dx = vec![0.0; self.in_dim];
        for o in 0..self.out_dim {
            let g = dy[o];
            self.gb[o] += g;
            let base = o * self.in_dim;
            for i in 0..self.in_dim {
                self.gw[base + i] += g * x[i];
                dx[i] += self.w[base + i] * g;
            }
        }
        dx
    }

    fn zero_grad(&mut self) {
        self.gw.fill(0.0);
        self.gb.fill(0.0);
    }

    fn adam_step(&mut self, lr: f32, step: usize, scale: f32) {
        let (b1, b2, eps) = (0.9f32, 0.999f32, 1e-8f32);
        let (bc1, bc2) = (1.0 - b1.powi(step as i32), 1.0 - b2.powi(step as i32));
        for i in 0..self.w.len() {
            let g = (self.gw[i] * scale).clamp(-5.0, 5.0) + 1e-4 * self.w[i];
            self.mw[i] = b1 * self.mw[i] + (1.0 - b1) * g;
            self.vw[i] = b2 * self.vw[i] + (1.0 - b2) * g * g;
            self.w[i] -= lr * (self.mw[i] / bc1) / ((self.vw[i] / bc2).sqrt() + eps);
        }
        for i in 0..self.b.len() {
            let g = (self.gb[i] * scale).clamp(-5.0, 5.0);
            self.mb[i] = b1 * self.mb[i] + (1.0 - b1) * g;
            self.vb[i] = b2 * self.vb[i] + (1.0 - b2) * g * g;
            self.b[i] -= lr * (self.mb[i] / bc1) / ((self.vb[i] / bc2).sqrt() + eps);
        }
    }

    fn ema_update(&mut self, src: &Self, decay: f32) {
        for (d, s) in self.w.iter_mut().zip(&src.w) {
            *d = decay * *d + (1.0 - decay) * *s;
        }
        for (d, s) in self.b.iter_mut().zip(&src.b) {
            *d = decay * *d + (1.0 - decay) * *s;
        }
    }
}

fn silu(x: &[f32]) -> Vec<f32> {
    x.iter().map(|&v| v / (1.0 + (-v).exp())).collect()
}

fn silu_backward(x: &[f32], dy: &[f32]) -> Vec<f32> {
    x.iter()
        .zip(dy)
        .map(|(&v, &g)| {
            let sig = 1.0 / (1.0 + (-v).exp());
            g * (sig * (1.0 + v * (1.0 - sig)))
        })
        .collect()
}

fn collect_clean_samples(dir: &Path, out: &mut Vec<([f32; CONTEXT_DIM], [f32; FEATURE_DIM])>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if matches!(
            name,
            "target" | "node_modules" | ".git" | "vendor" | "fixtures" | "tests"
        ) {
            continue;
        }
        if path.is_dir() {
            collect_clean_samples(&path, out);
            continue;
        }
        let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
        if !matches!(ext, "rs" | "py" | "ts" | "tsx" | "js" | "go" | "ex" | "exs") {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let shapes: Vec<FunctionShape> = extract_shapes(&text);
        if shapes.len() < 2 {
            continue;
        }
        for i in 0..shapes.len() {
            if shapes[i].sloc >= 3 && shapes[i].sloc <= 80 && shapes[i].cc <= 15 {
                out.push((context_vector(&shapes, i), shape_vector(&shapes[i])));
            }
        }
    }
}

fn compute_stats<const D: usize>(data: &[[f32; D]]) -> ([f32; D], [f32; D]) {
    let n = data.len().max(1) as f32;
    let mut mean = [0.0f32; D];
    for row in data {
        for j in 0..D {
            mean[j] += row[j] / n;
        }
    }
    let mut std = [0.0f32; D];
    for row in data {
        for j in 0..D {
            std[j] += (row[j] - mean[j]).powi(2) / n;
        }
    }
    for s in &mut std {
        *s = s.sqrt().max(1e-3);
    }
    (mean, std)
}

fn norm_vec<const D: usize>(v: &[f32; D], mean: &[f32; D], std: &[f32; D]) -> Vec<f32> {
    (0..D)
        .map(|i| ((v[i] - mean[i]) / std[i]).clamp(-8.0, 8.0))
        .collect()
}

struct JepaNet {
    ctx_l1: Linear,
    ctx_l2: Linear,
    tgt_l1: Linear,
    tgt_l2: Linear,
    ema_l1: Linear,
    ema_l2: Linear,
    pred_l1: Linear,
    pred_l2: Linear,
}

impl JepaNet {
    fn new(rng: &mut Rng) -> Self {
        let tgt_l1 = Linear::new(FEATURE_DIM, HIDDEN_TGT, rng);
        let tgt_l2 = Linear::new(HIDDEN_TGT, LATENT_DIM, rng);
        Self {
            ctx_l1: Linear::new(CONTEXT_DIM, HIDDEN_CTX, rng),
            ctx_l2: Linear::new(HIDDEN_CTX, LATENT_DIM, rng),
            ema_l1: tgt_l1.clone(),
            ema_l2: tgt_l2.clone(),
            tgt_l1,
            tgt_l2,
            pred_l1: Linear::new(LATENT_DIM, HIDDEN_TGT, rng),
            pred_l2: Linear::new(HIDDEN_TGT, LATENT_DIM, rng),
        }
    }

    fn zero_grad(&mut self) {
        self.ctx_l1.zero_grad();
        self.ctx_l2.zero_grad();
        self.tgt_l1.zero_grad();
        self.tgt_l2.zero_grad();
        self.pred_l1.zero_grad();
        self.pred_l2.zero_grad();
    }

    fn step_all(&mut self, lr: f32, step: usize, inv_b: f32) {
        self.ctx_l1.adam_step(lr, step, inv_b);
        self.ctx_l2.adam_step(lr, step, inv_b);
        self.tgt_l1.adam_step(lr, step, inv_b);
        self.tgt_l2.adam_step(lr, step, inv_b);
        self.pred_l1.adam_step(lr, step, inv_b);
        self.pred_l2.adam_step(lr, step, inv_b);
        self.ema_l1.ema_update(&self.tgt_l1, EMA_DECAY);
        self.ema_l2.ema_update(&self.tgt_l2, EMA_DECAY);
    }

    fn encode_target(&self, t: &[f32]) -> Vec<f32> {
        self.ema_l2.forward(&silu(&self.ema_l1.forward(t)))
    }

    fn predict(&self, c: &[f32]) -> Vec<f32> {
        let zc = self.ctx_l2.forward(&silu(&self.ctx_l1.forward(c)));
        self.pred_l2.forward(&silu(&self.pred_l1.forward(&zc)))
    }
}

type OnlineCache = (Vec<f32>, Vec<f32>, Vec<f32>, Vec<f32>);

fn apply_vicreg(net: &mut JepaNet, cache: &[OnlineCache]) {
    let bs = cache.len().max(1) as f32;
    let mut mean = [0.0f32; LATENT_DIM];
    for item in cache {
        for (m, &z) in mean.iter_mut().zip(&item.3) {
            *m += z / bs;
        }
    }
    let mut std = [0.0f32; LATENT_DIM];
    for item in cache {
        for ((s, &z), &m) in std.iter_mut().zip(&item.3).zip(&mean) {
            *s += (z - m).powi(2) / bs;
        }
    }
    for s in &mut std {
        *s = (*s + 1e-4).sqrt();
    }
    for (t, th1, ta1, z_on) in cache {
        let d_z: Vec<f32> = (0..LATENT_DIM)
            .map(|k| {
                let centered = z_on[k] - mean[k];
                let var_g = if std[k] < 1.0 {
                    -0.5 * centered / std[k]
                } else {
                    0.0
                };
                let bound_g = 0.05 * z_on[k];
                var_g + bound_g
            })
            .collect();
        let d_ta1 = net.tgt_l2.backward(ta1, &d_z);
        let d_th1 = silu_backward(th1, &d_ta1);
        let _ = net.tgt_l1.backward(t, &d_th1);
    }
}

fn train_chunk(
    net: &mut JepaNet,
    chunk: &[([f32; CONTEXT_DIM], [f32; FEATURE_DIM])],
    stats: (
        &[f32; CONTEXT_DIM],
        &[f32; CONTEXT_DIM],
        &[f32; FEATURE_DIM],
        &[f32; FEATURE_DIM],
    ),
    lr: f32,
    step: usize,
) -> f32 {
    net.zero_grad();
    let mut loss = 0.0f32;
    let mut cache = Vec::with_capacity(chunk.len());
    for (c_raw, t_raw) in chunk {
        let c = norm_vec(c_raw, stats.0, stats.1);
        let t = norm_vec(t_raw, stats.2, stats.3);
        let ch1 = net.ctx_l1.forward(&c);
        let ca1 = silu(&ch1);
        let zc = net.ctx_l2.forward(&ca1);
        let ph1 = net.pred_l1.forward(&zc);
        let pa1 = silu(&ph1);
        let z_pred = net.pred_l2.forward(&pa1);
        let z_ema = net.encode_target(&t);
        let th1 = net.tgt_l1.forward(&t);
        let ta1 = silu(&th1);
        let z_on = net.tgt_l2.forward(&ta1);
        cache.push((t, th1, ta1, z_on));
        let d_zp: Vec<f32> = z_pred
            .iter()
            .zip(&z_ema)
            .map(|(p, e)| 2.0 * (p - e))
            .collect();
        loss += z_pred
            .iter()
            .zip(&z_ema)
            .map(|(p, e)| (p - e).powi(2))
            .sum::<f32>();
        let d_pa1 = net.pred_l2.backward(&pa1, &d_zp);
        let d_ph1 = silu_backward(&ph1, &d_pa1);
        let d_zc = net.pred_l1.backward(&zc, &d_ph1);
        let d_ca1 = net.ctx_l2.backward(&ca1, &d_zc);
        let d_ch1 = silu_backward(&ch1, &d_ca1);
        let _ = net.ctx_l1.backward(&c, &d_ch1);
    }
    apply_vicreg(net, &cache);
    net.step_all(lr, step, 1.0 / chunk.len().max(1) as f32);
    loss
}

fn dist_stats(mut vals: Vec<f32>) -> (f32, f32, f32, f32) {
    vals.sort_by(f32::total_cmp);
    let n = vals.len().max(1);
    let mean = vals.iter().sum::<f32>() / n as f32;
    let std = (vals.iter().map(|e| (e - mean).powi(2)).sum::<f32>() / n as f32)
        .sqrt()
        .max(1e-4);
    (
        mean,
        std,
        vals[(n * 95 / 100).min(n - 1)],
        vals[(n * 99 / 100).min(n - 1)],
    )
}

fn save_weights(
    net: &JepaNet,
    stats: (
        &[f32; CONTEXT_DIM],
        &[f32; CONTEXT_DIM],
        &[f32; FEATURE_DIM],
        &[f32; FEATURE_DIM],
    ),
    centroid: &[f32],
    ctx_m: (f32, f32, f32, f32),
    prior_m: (f32, f32, f32, f32),
) {
    let layer = |l: &Linear| json!({ "in": l.in_dim, "out": l.out_dim, "w": l.w, "b": l.b });
    let payload = json!({
        "version": 2,
        "ctx_mean": stats.0.to_vec(), "ctx_std": stats.1.to_vec(),
        "tgt_mean": stats.2.to_vec(), "tgt_std": stats.3.to_vec(),
        "ctx_l1": layer(&net.ctx_l1), "ctx_l2": layer(&net.ctx_l2),
        "ema_l1": layer(&net.ema_l1), "ema_l2": layer(&net.ema_l2),
        "pred_l1": layer(&net.pred_l1), "pred_l2": layer(&net.pred_l2),
        "clean_centroid": centroid,
        "val_mean": ctx_m.0, "val_std": ctx_m.1, "val_p95": ctx_m.2, "val_p99": ctx_m.3,
        "prior_mean": prior_m.0, "prior_std": prior_m.1, "prior_p95": prior_m.2, "prior_p99": prior_m.3,
    });
    std::fs::create_dir_all("vendor/shape").expect("mkdir vendor/shape");
    std::fs::write(
        "vendor/shape/jepa_weights.json",
        serde_json::to_string(&payload).expect("json"),
    )
    .expect("write weights");
    println!("Saved v2 vendor/shape/jepa_weights.json");
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("usage: train_jepa <dir1> [dir2 ...]");
        std::process::exit(2);
    }
    let mut raw = Vec::new();
    for dir in &args {
        collect_clean_samples(Path::new(dir), &mut raw);
    }
    println!(
        "Collected {} clean (context, target) function pairs",
        raw.len()
    );
    let mut rng = Rng(42);
    for i in (1..raw.len()).rev() {
        let j = (rng.next_u64() as usize) % (i + 1);
        raw.swap(i, j);
    }
    let (train_raw, val_raw) = raw.split_at((raw.len() * 85) / 100);
    let (ctx_mean, ctx_std) = compute_stats(&train_raw.iter().map(|(c, _)| *c).collect::<Vec<_>>());
    let (tgt_mean, tgt_std) = compute_stats(&train_raw.iter().map(|(_, t)| *t).collect::<Vec<_>>());
    let stats = (&ctx_mean, &ctx_std, &tgt_mean, &tgt_std);

    let mut net = JepaNet::new(&mut rng);
    let mut step = 0usize;
    for epoch in 0..EPOCHS {
        let cos_lr = LR * 0.5 * (1.0 + (std::f32::consts::PI * epoch as f32 / EPOCHS as f32).cos());
        let mut total_loss = 0.0f32;
        for chunk in train_raw.chunks(BATCH_SIZE) {
            step += 1;
            total_loss += train_chunk(&mut net, chunk, stats, cos_lr, step);
        }
        if epoch % 5 == 0 || epoch + 1 == EPOCHS {
            println!(
                "epoch {:>2}/{EPOCHS}: train_jepa_mse = {:.4}",
                epoch + 1,
                total_loss / train_raw.len().max(1) as f32
            );
        }
    }

    let mut centroid = vec![0.0f32; LATENT_DIM];
    for (_, t) in train_raw {
        let ze = net.encode_target(&norm_vec(t, stats.2, stats.3));
        for (m, &v) in centroid.iter_mut().zip(&ze) {
            *m += v / train_raw.len().max(1) as f32;
        }
    }
    let mut ctx_dists = Vec::with_capacity(val_raw.len());
    let mut prior_dists = Vec::with_capacity(val_raw.len());
    for (c, t) in val_raw {
        let zp = net.predict(&norm_vec(c, stats.0, stats.1));
        let ze = net.encode_target(&norm_vec(t, stats.2, stats.3));
        ctx_dists.push(
            zp.iter()
                .zip(&ze)
                .map(|(a, b)| (a - b).powi(2))
                .sum::<f32>()
                .sqrt(),
        );
        prior_dists.push(
            ze.iter()
                .zip(&centroid)
                .map(|(a, b)| (a - b).powi(2))
                .sum::<f32>()
                .sqrt(),
        );
    }
    let ctx_m = dist_stats(ctx_dists);
    let prior_m = dist_stats(prior_dists);
    println!(
        "Val ctx energy:   mean={:.4}, std={:.4}, p95={:.4}, p99={:.4}",
        ctx_m.0, ctx_m.1, ctx_m.2, ctx_m.3
    );
    println!(
        "Val prior energy: mean={:.4}, std={:.4}, p95={:.4}, p99={:.4}",
        prior_m.0, prior_m.1, prior_m.2, prior_m.3
    );
    save_weights(&net, stats, &centroid, ctx_m, prior_m);
}
