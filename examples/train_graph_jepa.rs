//! Self-supervised Code-JEPA v3 (Graph-JEPA) trainer (pure Rust, VICReg-regularized).
//!
//! Trains on non-test, non-barrel modules across directories of human repos (0 AI labels):
//! - Context encoder E_theta: R^48 -> R^32 -> R^12 (SiLU, unbounded)
//! - Target encoder E_target: R^16 -> R^24 -> R^12 (SiLU, EMA-updated with decay 0.992)
//! - Predictor P_phi:         R^12 -> R^24 -> R^12 (SiLU, unbounded)
//!
//! Exports cross-repo held-out calibration (`val_mean`, `val_std`, `prior_mean`, `prior_std`,
//! `clean_centroid`) and 3,284 floats to `vendor/shape/graph_jepa_weights.json`.

use loki::graph_jepa::{
    GRAPH_CTX_DIM, GRAPH_HIDDEN_CTX, GRAPH_HIDDEN_TGT, GRAPH_LATENT_DIM, NODE_DIM,
    extract_training_samples,
};
use serde_json::json;
use std::path::Path;

const EPOCHS: usize = 60;
const BATCH_SIZE: usize = 32;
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

struct GraphJepaNet {
    ctx_l1: Linear,
    ctx_l2: Linear,
    tgt_l1: Linear,
    tgt_l2: Linear,
    ema_l1: Linear,
    ema_l2: Linear,
    pred_l1: Linear,
    pred_l2: Linear,
}

impl GraphJepaNet {
    fn new(rng: &mut Rng) -> Self {
        let tgt_l1 = Linear::new(NODE_DIM, GRAPH_HIDDEN_TGT, rng);
        let tgt_l2 = Linear::new(GRAPH_HIDDEN_TGT, GRAPH_LATENT_DIM, rng);
        Self {
            ctx_l1: Linear::new(GRAPH_CTX_DIM, GRAPH_HIDDEN_CTX, rng),
            ctx_l2: Linear::new(GRAPH_HIDDEN_CTX, GRAPH_LATENT_DIM, rng),
            ema_l1: tgt_l1.clone(),
            ema_l2: tgt_l2.clone(),
            tgt_l1,
            tgt_l2,
            pred_l1: Linear::new(GRAPH_LATENT_DIM, GRAPH_HIDDEN_TGT, rng),
            pred_l2: Linear::new(GRAPH_HIDDEN_TGT, GRAPH_LATENT_DIM, rng),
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

fn apply_vicreg(net: &mut GraphJepaNet, cache: &[OnlineCache]) {
    let bs = cache.len().max(1) as f32;
    let mut mean = [0.0f32; GRAPH_LATENT_DIM];
    for item in cache {
        for (m, &z) in mean.iter_mut().zip(&item.3) {
            *m += z / bs;
        }
    }
    let mut std = [0.0f32; GRAPH_LATENT_DIM];
    for item in cache {
        for ((s, &z), &m) in std.iter_mut().zip(&item.3).zip(&mean) {
            *s += (z - m).powi(2) / bs;
        }
    }
    for s in &mut std {
        *s = (*s + 1e-4).sqrt();
    }
    for (t, th1, ta1, z_on) in cache {
        let d_z: Vec<f32> = (0..GRAPH_LATENT_DIM)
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

struct NormStats<'a> {
    ctx_mean: &'a [f32; GRAPH_CTX_DIM],
    ctx_std: &'a [f32; GRAPH_CTX_DIM],
    tgt_mean: &'a [f32; NODE_DIM],
    tgt_std: &'a [f32; NODE_DIM],
}

fn train_chunk(
    net: &mut GraphJepaNet,
    chunk: &[([f32; GRAPH_CTX_DIM], [f32; NODE_DIM])],
    stats: &NormStats<'_>,
    lr: f32,
    step: usize,
) -> f32 {
    net.zero_grad();
    let mut loss = 0.0f32;
    let mut cache = Vec::with_capacity(chunk.len());
    for (c_raw, t_raw) in chunk {
        let c = norm_vec(c_raw, stats.ctx_mean, stats.ctx_std);
        let t = norm_vec(t_raw, stats.tgt_mean, stats.tgt_std);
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
    net: &GraphJepaNet,
    stats: &NormStats<'_>,
    centroid: &[f32],
    ctx_m: (f32, f32, f32, f32),
    prior_m: (f32, f32, f32, f32),
) -> Result<(), Box<dyn std::error::Error>> {
    let layer = |l: &Linear| json!({ "in": l.in_dim, "out": l.out_dim, "w": l.w, "b": l.b });
    let payload = json!({
        "version": 3,
        "ctx_mean": stats.ctx_mean.to_vec(), "ctx_std": stats.ctx_std.to_vec(),
        "tgt_mean": stats.tgt_mean.to_vec(), "tgt_std": stats.tgt_std.to_vec(),
        "ctx_l1": layer(&net.ctx_l1), "ctx_l2": layer(&net.ctx_l2),
        "ema_l1": layer(&net.ema_l1), "ema_l2": layer(&net.ema_l2),
        "pred_l1": layer(&net.pred_l1), "pred_l2": layer(&net.pred_l2),
        "clean_centroid": centroid,
        "val_mean": ctx_m.0, "val_std": ctx_m.1, "val_p95": ctx_m.2, "val_p99": ctx_m.3,
        "prior_mean": prior_m.0, "prior_std": prior_m.1, "prior_p95": prior_m.2, "prior_p99": prior_m.3,
    });
    std::fs::create_dir_all("vendor/shape")?;
    std::fs::write(
        "vendor/shape/graph_jepa_weights.json",
        serde_json::to_string(&payload)?,
    )?;
    println!("Saved v3 vendor/shape/graph_jepa_weights.json");
    Ok(())
}

fn eval_repos(dirs: &[String]) {
    use loki::graph_jepa::{GRAPH_ANOMALY_THRESHOLD, GraphJepaModel, RepoGraph, score_module};
    let model = GraphJepaModel::from_path(Path::new("vendor/shape/graph_jepa_weights.json"));
    for dir in dirs {
        let root = Path::new(dir);
        let t0 = std::time::Instant::now();
        let graph = RepoGraph::build(root);
        let build_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let mut total = 0usize;
        let mut hits = Vec::new();
        let t1 = std::time::Instant::now();
        for rel in graph.nodes.keys() {
            let Ok(text) = std::fs::read_to_string(root.join(rel)) else {
                continue;
            };
            total += 1;
            let (energy, smell, m) = score_module(root, &graph, rel, &text, model.as_ref());
            if let Some(s) = smell.filter(|_| energy >= GRAPH_ANOMALY_THRESHOLD) {
                hits.push(format!(
                    "{rel}: {s} (E={energy:.2}, pass={:.0}%, tiny={:.0}%, out={}, in={})",
                    m.passthrough_fn_ratio * 100.0,
                    m.dist.tiny_fn_ratio * 100.0,
                    m.out_edges.len(),
                    m.in_edges.len()
                ));
            }
        }
        let per_file = if total > 0 {
            t1.elapsed().as_secs_f64() * 1000.0 / total as f64
        } else {
            0.0
        };
        let pct = if total > 0 {
            hits.len() as f64 * 100.0 / total as f64
        } else {
            0.0
        };
        println!(
            "EVAL {dir}: {}/{total} ({pct:.1}%) | build={build_ms:.1}ms, score={per_file:.2}ms/file",
            hits.len()
        );
        for h in hits.iter().take(3) {
            println!("  HIT: {h}");
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("usage: train_graph_jepa [--eval] <repo_dir1> [repo_dir2 ...]");
        std::process::exit(2);
    }
    if args[0] == "--eval" {
        eval_repos(&args[1..]);
        return Ok(());
    }

    let mut per_repo: Vec<Vec<([f32; GRAPH_CTX_DIM], [f32; NODE_DIM])>> = Vec::new();
    for dir in &args {
        let samples = extract_training_samples(Path::new(dir));
        println!("Repo {dir}: {} clean module pairs", samples.len());
        if !samples.is_empty() {
            per_repo.push(samples);
        }
    }

    let mut rng = Rng(42);
    let (mut train_raw, val_raw) = if per_repo.len() >= 4 {
        let holdout = (per_repo.len() / 5).clamp(1, 3);
        let split = per_repo.len() - holdout;
        let train: Vec<_> = per_repo[..split].iter().flatten().copied().collect();
        let val: Vec<_> = per_repo[split..].iter().flatten().copied().collect();
        println!(
            "Cross-repo split: {} train repos ({} samples), {} held-out repos ({} samples)",
            split,
            train.len(),
            holdout,
            val.len()
        );
        (train, val)
    } else {
        let mut all: Vec<_> = per_repo.into_iter().flatten().collect();
        for i in (1..all.len()).rev() {
            let j = (rng.next_u64() as usize) % (i + 1);
            all.swap(i, j);
        }
        let split = ((all.len() * 85) / 100).max(1).min(all.len());
        let val = all.split_off(split);
        (all, val)
    };

    if train_raw.is_empty() {
        eprintln!("No clean training modules found.");
        std::process::exit(1);
    }
    for i in (1..train_raw.len()).rev() {
        let j = (rng.next_u64() as usize) % (i + 1);
        train_raw.swap(i, j);
    }

    let (ctx_mean, ctx_std) = compute_stats(&train_raw.iter().map(|(c, _)| *c).collect::<Vec<_>>());
    let (tgt_mean, tgt_std) = compute_stats(&train_raw.iter().map(|(_, t)| *t).collect::<Vec<_>>());
    let stats = NormStats {
        ctx_mean: &ctx_mean,
        ctx_std: &ctx_std,
        tgt_mean: &tgt_mean,
        tgt_std: &tgt_std,
    };

    let mut net = GraphJepaNet::new(&mut rng);
    let mut step = 0usize;
    for epoch in 0..EPOCHS {
        let cos_lr = LR * 0.5 * (1.0 + (std::f32::consts::PI * epoch as f32 / EPOCHS as f32).cos());
        let mut total_loss = 0.0f32;
        for chunk in train_raw.chunks(BATCH_SIZE) {
            step += 1;
            total_loss += train_chunk(&mut net, chunk, &stats, cos_lr, step);
        }
        if epoch % 10 == 0 || epoch + 1 == EPOCHS {
            println!(
                "epoch {:>2}/{EPOCHS}: train_jepa_mse = {:.4}",
                epoch + 1,
                total_loss / train_raw.len().max(1) as f32
            );
        }
    }

    let mut centroid = vec![0.0f32; GRAPH_LATENT_DIM];
    for (_, t) in &train_raw {
        let ze = net.encode_target(&norm_vec(t, stats.tgt_mean, stats.tgt_std));
        for (m, &v) in centroid.iter_mut().zip(&ze) {
            *m += v / train_raw.len().max(1) as f32;
        }
    }

    let eval_set = if val_raw.is_empty() {
        &train_raw
    } else {
        &val_raw
    };
    let mut ctx_dists = Vec::with_capacity(eval_set.len());
    let mut prior_dists = Vec::with_capacity(eval_set.len());
    for (c, t) in eval_set {
        let zp = net.predict(&norm_vec(c, stats.ctx_mean, stats.ctx_std));
        let ze = net.encode_target(&norm_vec(t, stats.tgt_mean, stats.tgt_std));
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
    save_weights(&net, &stats, &centroid, ctx_m, prior_m)?;
    Ok(())
}
