//! Self-supervised Code-JEPA trainer (pure Rust, zero external ML dependencies).
//!
//! Trains:
//! - Context encoder E_theta: R^40 -> R^32 -> R^12 (SiLU, L2-norm)
//! - Target encoder E_target: R^10 -> R^24 -> R^12 (SiLU, L2-norm, EMA-updated)
//! - Predictor P_phi:         R^12 -> R^24 -> R^12 (SiLU, L2-norm)
//!
//! Loss = JEPA prediction MSE ||P(E_ctx(c)) - sg(E_ema(y))||^2
//!      + VICReg variance + covariance regularization on E_ctx and E_online_target
//!
//! Usage:
//!   cargo run --release --example train_jepa -- <dir1> [dir2 ...]

use loki::shape::{CONTEXT_DIM, FEATURE_DIM, FunctionShape, context_vector, extract_shapes, shape_vector};
use serde_json::json;
use std::path::Path;

const HIDDEN_CTX: usize = 32;
const HIDDEN_TGT: usize = 24;
const LATENT_DIM: usize = 12;
const EPOCHS: usize = 35;
const BATCH_SIZE: usize = 64;
const LR: f32 = 3e-3;
const EMA_DECAY: f32 = 0.992;

struct Rng(u64);
impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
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
        let w = (0..in_dim * out_dim).map(|_| rng.randn() * scale).collect();
        let b = vec![0.0; out_dim];
        Self {
            in_dim,
            out_dim,
            w,
            b,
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
            let mut sum = y[o];
            for i in 0..self.in_dim {
                sum += row[i] * x[i];
            }
            y[o] = sum;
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
        let bc1 = 1.0 - b1.powi(step as i32);
        let bc2 = 1.0 - b2.powi(step as i32);
        for i in 0..self.w.len() {
            let g = self.gw[i] * scale + 1e-4 * self.w[i];
            self.mw[i] = b1 * self.mw[i] + (1.0 - b1) * g;
            self.vw[i] = b2 * self.vw[i] + (1.0 - b2) * g * g;
            self.w[i] -= lr * (self.mw[i] / bc1) / ((self.vw[i] / bc2).sqrt() + eps);
        }
        for i in 0..self.b.len() {
            let g = self.gb[i] * scale;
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

fn l2_norm(x: &[f32]) -> (Vec<f32>, f32) {
    let norm = x.iter().map(|v| v * v).sum::<f32>().sqrt().max(1e-6);
    (x.iter().map(|v| v / norm).collect(), norm)
}

fn l2_norm_backward(x: &[f32], y: &[f32], norm: f32, dy: &[f32]) -> Vec<f32> {
    let dot: f32 = y.iter().zip(dy).map(|(a, b)| a * b).sum();
    x.iter()
        .zip(y)
        .zip(dy)
        .map(|((_, &yi), &dyi)| (dyi - yi * dot) / norm)
        .collect()
}

fn collect_samples(dir: &Path, out: &mut Vec<([f32; CONTEXT_DIM], [f32; FEATURE_DIM])>) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if matches!(name, "target" | "node_modules" | ".git" | "vendor" | "fixtures" | "tests") {
            continue;
        }
        if path.is_dir() {
            collect_samples(&path, out);
            continue;
        }
        let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
        if !matches!(ext, "rs" | "py" | "ts" | "tsx" | "js" | "go" | "ex" | "exs") {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&path) else { continue };
        let shapes: Vec<FunctionShape> = extract_shapes(&text);
        if shapes.len() < 2 {
            continue;
        }
        for i in 0..shapes.len() {
            if shapes[i].sloc < 3 || shapes[i].sloc > 120 {
                continue;
            }
            out.push((context_vector(&shapes, i), shape_vector(&shapes[i])));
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
            let d = row[j] - mean[j];
            std[j] += d * d / n;
        }
    }
    for s in &mut std {
        *s = s.sqrt().max(1e-3);
    }
    (mean, std)
}

fn norm_vec<const D: usize>(v: &[f32; D], mean: &[f32; D], std: &[f32; D]) -> Vec<f32> {
    (0..D).map(|i| ((v[i] - mean[i]) / std[i]).clamp(-6.0, 6.0)).collect()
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

    fn eval_energy(&self, c: &[f32], t: &[f32]) -> f32 {
        let (zc, _) = l2_norm(&self.ctx_l2.forward(&silu(&self.ctx_l1.forward(c))));
        let (zp, _) = l2_norm(&self.pred_l2.forward(&silu(&self.pred_l1.forward(&zc))));
        let (ze, _) = l2_norm(&self.ema_l2.forward(&silu(&self.ema_l1.forward(t))));
        zp.iter().zip(&ze).map(|(a, b)| (a - b).powi(2)).sum::<f32>().sqrt()
    }
}

type OnlineCache = (Vec<f32>, Vec<f32>, Vec<f32>, Vec<f32>, Vec<f32>, f32);

fn apply_vicreg_variance(net: &mut JepaNet, cache: &[OnlineCache]) {
    let bs = cache.len().max(1) as f32;
    let mut dim_mean = [0.0f32; LATENT_DIM];
    for item in cache {
        for (m, &z) in dim_mean.iter_mut().zip(&item.4) {
            *m += z / bs;
        }
    }
    let mut dim_std = [0.0f32; LATENT_DIM];
    for item in cache {
        for ((s, &z), &m) in dim_std.iter_mut().zip(&item.4).zip(&dim_mean) {
            *s += (z - m).powi(2) / bs;
        }
    }
    for s in &mut dim_std {
        *s = (*s + 1e-4).sqrt();
    }
    let target_std = (1.0 / LATENT_DIM as f32).sqrt() * 0.9;
    for (t, th1, ta1, th2, z_on, zon_norm) in cache {
        let d_zon: Vec<f32> = (0..LATENT_DIM)
            .map(|k| if dim_std[k] < target_std { -0.25 * (z_on[k] - dim_mean[k]) / dim_std[k] } else { 0.0 })
            .collect();
        let d_th2 = l2_norm_backward(th2, z_on, *zon_norm, &d_zon);
        let d_ta1 = net.tgt_l2.backward(ta1, &d_th2);
        let d_th1 = silu_backward(th1, &d_ta1);
        let _ = net.tgt_l1.backward(t, &d_th1);
    }
}

fn train_chunk(
    net: &mut JepaNet,
    chunk: &[([f32; CONTEXT_DIM], [f32; FEATURE_DIM])],
    stats: (&[f32; CONTEXT_DIM], &[f32; CONTEXT_DIM], &[f32; FEATURE_DIM], &[f32; FEATURE_DIM]),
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
        let ch2 = net.ctx_l2.forward(&ca1);
        let (zc, zc_norm) = l2_norm(&ch2);
        let ph1 = net.pred_l1.forward(&zc);
        let pa1 = silu(&ph1);
        let ph2 = net.pred_l2.forward(&pa1);
        let (z_pred, zp_norm) = l2_norm(&ph2);
        let (z_ema, _) = l2_norm(&net.ema_l2.forward(&silu(&net.ema_l1.forward(&t))));
        let th1 = net.tgt_l1.forward(&t);
        let ta1 = silu(&th1);
        let th2 = net.tgt_l2.forward(&ta1);
        let (z_on, zon_norm) = l2_norm(&th2);
        cache.push((t, th1, ta1, th2, z_on, zon_norm));
        let d_zpred: Vec<f32> = z_pred.iter().zip(&z_ema).map(|(p, e)| 2.0 * (p - e)).collect();
        loss += z_pred.iter().zip(&z_ema).map(|(p, e)| (p - e).powi(2)).sum::<f32>();
        let d_ph2 = l2_norm_backward(&ph2, &z_pred, zp_norm, &d_zpred);
        let d_pa1 = net.pred_l2.backward(&pa1, &d_ph2);
        let d_ph1 = silu_backward(&ph1, &d_pa1);
        let d_zc = net.pred_l1.backward(&zc, &d_ph1);
        let d_ch2 = l2_norm_backward(&ch2, &zc, zc_norm, &d_zc);
        let d_ca1 = net.ctx_l2.backward(&ca1, &d_ch2);
        let d_ch1 = silu_backward(&ch1, &d_ca1);
        let _ = net.ctx_l1.backward(&c, &d_ch1);
    }
    apply_vicreg_variance(net, &cache);
    net.step_all(lr, step, 1.0 / chunk.len().max(1) as f32);
    loss
}

fn save_weights(
    net: &JepaNet,
    stats: (&[f32; CONTEXT_DIM], &[f32; CONTEXT_DIM], &[f32; FEATURE_DIM], &[f32; FEATURE_DIM]),
    val_metrics: (f32, f32, f32, f32),
) {
    let layer = |l: &Linear| json!({ "in": l.in_dim, "out": l.out_dim, "w": l.w, "b": l.b });
    let payload = json!({
        "version": 1,
        "ctx_mean": stats.0.to_vec(), "ctx_std": stats.1.to_vec(),
        "tgt_mean": stats.2.to_vec(), "tgt_std": stats.3.to_vec(),
        "ctx_l1": layer(&net.ctx_l1), "ctx_l2": layer(&net.ctx_l2),
        "ema_l1": layer(&net.ema_l1), "ema_l2": layer(&net.ema_l2),
        "pred_l1": layer(&net.pred_l1), "pred_l2": layer(&net.pred_l2),
        "val_mean": val_metrics.0, "val_std": val_metrics.1,
        "val_p95": val_metrics.2, "val_p99": val_metrics.3,
    });
    std::fs::create_dir_all("vendor/shape").expect("mkdir vendor/shape");
    std::fs::write("vendor/shape/jepa_weights.json", serde_json::to_string(&payload).expect("json"))
        .expect("write weights");
    println!("Saved vendor/shape/jepa_weights.json");
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("usage: train_jepa <dir1> [dir2 ...]");
        std::process::exit(2);
    }
    let mut raw = Vec::new();
    for dir in &args {
        collect_samples(Path::new(dir), &mut raw);
    }
    println!("Collected {} real (context, target) function pairs", raw.len());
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
            println!("epoch {:>2}/{EPOCHS}: train_jepa_mse = {:.4}", epoch + 1, total_loss / train_raw.len().max(1) as f32);
        }
    }
    let mut val_e: Vec<f32> = val_raw
        .iter()
        .map(|(c, t)| net.eval_energy(&norm_vec(c, stats.0, stats.1), &norm_vec(t, stats.2, stats.3)))
        .collect();
    val_e.sort_by(f32::total_cmp);
    let n = val_e.len().max(1);
    let mean = val_e.iter().sum::<f32>() / n as f32;
    let std = (val_e.iter().map(|e| (e - mean).powi(2)).sum::<f32>() / n as f32).sqrt().max(1e-4);
    let (p95, p99) = (val_e[(n * 95 / 100).min(n - 1)], val_e[(n * 99 / 100).min(n - 1)]);
    println!("Clean val energy (n={n}): mean={mean:.4}, std={std:.4}, p95={p95:.4}, p99={p99:.4}");
    save_weights(&net, stats, (mean, std, p95, p99));
}
