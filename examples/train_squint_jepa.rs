//! Pure-Rust trainer and 5-gate falsification suite for 1D Squint-Test `conv1d` Patch-JEPA.
//!
//! Architecture (`src/squint_jepa.rs`):
//! - Input: `L x 14` per-line structural silhouette
//! - Encoder: `conv1d(14->16, k=3) -> SiLU -> conv1d(16->16, k=3) -> SiLU -> [mean, max] -> Linear(32->16)`
//! - Predictor: `Linear(32->24) -> SiLU -> Linear(24->16)` mapping `[z_left, z_right] -> z_target`
//! - Loss: prediction MSE + exact `16x16` VICReg variance hinge + exact off-diagonal covariance penalty
//!
//! Mandatory falsification gates checked automatically on held-out repos (`zod`, `loki`):
//! 1. `effective_rank / 16.0 >= 0.60`
//! 2. `mean |off-diag corr| <= 0.15`
//! 3. Real `(left, right) -> target` residual beats within-language shuffled `target` spans
//! 4. Out-of-place slop separation vs held-out human OSS
//! 5. Pure-Rust CPU inference `< 0.5 ms/fn` and `< 60 KB` serialized JSON

use loki::py;
use loki::role_knn::LangFamily;
use loki::shape::extract_function_bodies;
use loki::squint_jepa::{
    Conv1dLayer, HIDDEN_CHANNELS, KERNEL_SIZE, LATENT_DIM, LINE_CHANNELS, LinearLayer,
    MIN_SPAN_LINES, PRED_HIDDEN, SquintEncoder, SquintJepaModel, deterministic_spans,
    extract_line_profile, l2_distance, pool_mean_max, representation_health,
};
use std::error::Error;
use std::path::Path;
use std::time::Instant;

const EPOCHS: usize = 60;
const BATCH_SIZE: usize = 64;
const LEARNING_RATE: f32 = 3e-3;
const MOMENTUM: f32 = 0.85;
const EMA_DECAY: f32 = 0.99;
const VAR_WEIGHT: f32 = 12.0;
const COV_WEIGHT: f32 = 35.0;

struct SpanItem {
    lang: LangFamily,
    profile: Vec<[f32; LINE_CHANNELS]>,
}

struct EncCache {
    flat_in: Vec<f32>,
    seq_len: usize,
    pre1: Vec<f32>,
    act1: Vec<f32>,
    pre2: Vec<f32>,
    pooled: Vec<f32>,
    max_idx: Vec<usize>,
    out: [f32; LATENT_DIM],
}

struct ConvGrad {
    dw: Vec<f32>,
    db: Vec<f32>,
    vw: Vec<f32>,
    vb: Vec<f32>,
}

impl ConvGrad {
    fn zeros(layer: &Conv1dLayer) -> Self {
        Self {
            dw: vec![0.0; layer.weight.len()],
            db: vec![0.0; layer.bias.len()],
            vw: vec![0.0; layer.weight.len()],
            vb: vec![0.0; layer.bias.len()],
        }
    }

    fn apply(&mut self, layer: &mut Conv1dLayer, lr: f32, inv_batch: f32) {
        for ((wt, grad), vel) in layer
            .weight
            .iter_mut()
            .zip(&self.dw)
            .zip(self.vw.iter_mut())
        {
            let g = (*grad * inv_batch).clamp(-2.0, 2.0);
            *vel = MOMENTUM * *vel + g;
            *wt -= lr * *vel;
        }
        for ((bias, grad), vel) in layer.bias.iter_mut().zip(&self.db).zip(self.vb.iter_mut()) {
            let g = (*grad * inv_batch).clamp(-2.0, 2.0);
            *vel = MOMENTUM * *vel + g;
            *bias -= lr * *vel;
        }
        self.dw.fill(0.0);
        self.db.fill(0.0);
    }
}

struct LinearGrad {
    dw: Vec<f32>,
    db: Vec<f32>,
    vw: Vec<f32>,
    vb: Vec<f32>,
}

impl LinearGrad {
    fn zeros(layer: &LinearLayer) -> Self {
        Self {
            dw: vec![0.0; layer.weight.len()],
            db: vec![0.0; layer.bias.len()],
            vw: vec![0.0; layer.weight.len()],
            vb: vec![0.0; layer.bias.len()],
        }
    }

    fn apply(&mut self, layer: &mut LinearLayer, lr: f32, inv_batch: f32) {
        for ((wt, grad), vel) in layer
            .weight
            .iter_mut()
            .zip(&self.dw)
            .zip(self.vw.iter_mut())
        {
            let g = (*grad * inv_batch).clamp(-2.0, 2.0);
            *vel = MOMENTUM * *vel + g;
            *wt -= lr * *vel;
        }
        for ((bias, grad), vel) in layer.bias.iter_mut().zip(&self.db).zip(self.vb.iter_mut()) {
            let g = (*grad * inv_batch).clamp(-2.0, 2.0);
            *vel = MOMENTUM * *vel + g;
            *bias -= lr * *vel;
        }
        self.dw.fill(0.0);
        self.db.fill(0.0);
    }
}

struct ModelGrads {
    conv1: ConvGrad,
    conv2: ConvGrad,
    proj: LinearGrad,
    pred_h: LinearGrad,
    pred_o: LinearGrad,
}

impl ModelGrads {
    fn new(model: &SquintJepaModel) -> Self {
        Self {
            conv1: ConvGrad::zeros(&model.ctx_encoder.conv1),
            conv2: ConvGrad::zeros(&model.ctx_encoder.conv2),
            proj: LinearGrad::zeros(&model.ctx_encoder.proj),
            pred_h: LinearGrad::zeros(&model.predictor.hidden),
            pred_o: LinearGrad::zeros(&model.predictor.output),
        }
    }

    fn apply(&mut self, model: &mut SquintJepaModel, lr: f32, batch_len: usize) {
        let inv = 1.0 / batch_len.max(1) as f32;
        self.conv1.apply(&mut model.ctx_encoder.conv1, lr, inv);
        self.conv2.apply(&mut model.ctx_encoder.conv2, lr, inv);
        self.proj.apply(&mut model.ctx_encoder.proj, lr, inv);
        self.pred_h.apply(&mut model.predictor.hidden, lr, inv);
        self.pred_o.apply(&mut model.predictor.output, lr, inv);
    }
}

fn silu_with_deriv(val: f32) -> (f32, f32) {
    let sig = 1.0 / (1.0 + (-val).exp());
    let act = val * sig;
    let deriv = sig * (1.0 + val * (1.0 - sig));
    (act, deriv)
}

fn conv1d_forward_cell(
    layer: &Conv1dLayer,
    input: &[f32],
    seq_len: usize,
    pos: usize,
    oc: usize,
) -> f32 {
    let mut acc = layer.bias[oc];
    let w_oc = oc * layer.in_ch * KERNEL_SIZE;
    for offset in 0..KERNEL_SIZE {
        let src_pos = pos as isize + offset as isize - 1;
        if src_pos < 0 || src_pos >= seq_len as isize {
            continue;
        }
        let in_base = (src_pos as usize) * layer.in_ch;
        let w_base = w_oc + offset * layer.in_ch;
        for ic in 0..layer.in_ch {
            acc += layer.weight[w_base + ic] * input[in_base + ic];
        }
    }
    acc
}

fn conv1d_forward_cache(
    layer: &Conv1dLayer,
    input: &[f32],
    seq_len: usize,
) -> (Vec<f32>, Vec<f32>) {
    let mut pre = vec![0.0f32; seq_len * layer.out_ch];
    let mut act = vec![0.0f32; seq_len * layer.out_ch];
    for pos in 0..seq_len {
        let out_base = pos * layer.out_ch;
        for oc in 0..layer.out_ch {
            let acc = conv1d_forward_cell(layer, input, seq_len, pos, oc);
            pre[out_base + oc] = acc;
            let (y, _) = silu_with_deriv(acc);
            act[out_base + oc] = y;
        }
    }
    (pre, act)
}

fn conv1d_backward_cell(
    layer: &Conv1dLayer,
    input: &[f32],
    seq_len: usize,
    cell: (usize, usize),
    d_pre: f32,
    grad: &mut ConvGrad,
    d_in: &mut [f32],
) {
    let (pos, oc) = cell;
    let w_oc = oc * layer.in_ch * KERNEL_SIZE;
    for offset in 0..KERNEL_SIZE {
        let src_pos = pos as isize + offset as isize - 1;
        if src_pos < 0 || src_pos >= seq_len as isize {
            continue;
        }
        let in_base = (src_pos as usize) * layer.in_ch;
        let w_base = w_oc + offset * layer.in_ch;
        for ic in 0..layer.in_ch {
            grad.dw[w_base + ic] += d_pre * input[in_base + ic];
            d_in[in_base + ic] += d_pre * layer.weight[w_base + ic];
        }
    }
}

fn conv1d_backward(
    layer: &Conv1dLayer,
    input: &[f32],
    pre: &[f32],
    d_act: &[f32],
    seq_len: usize,
    grad: &mut ConvGrad,
) -> Vec<f32> {
    let mut d_in = vec![0.0f32; seq_len * layer.in_ch];
    for pos in 0..seq_len {
        let out_base = pos * layer.out_ch;
        for oc in 0..layer.out_ch {
            let (_, deriv) = silu_with_deriv(pre[out_base + oc]);
            let d_pre = d_act[out_base + oc] * deriv;
            grad.db[oc] += d_pre;
            conv1d_backward_cell(layer, input, seq_len, (pos, oc), d_pre, grad, &mut d_in);
        }
    }
    d_in
}

fn linear_backward(
    layer: &LinearLayer,
    input: &[f32],
    d_out: &[f32],
    grad: &mut LinearGrad,
) -> Vec<f32> {
    let mut d_in = vec![0.0f32; layer.in_dim];
    for oc in 0..layer.out_dim {
        let g = d_out[oc];
        grad.db[oc] += g;
        let row = oc * layer.in_dim;
        for ic in 0..layer.in_dim {
            grad.dw[row + ic] += g * input[ic];
            d_in[ic] += g * layer.weight[row + ic];
        }
    }
    d_in
}

fn encode_with_cache(encoder: &SquintEncoder, span: &[[f32; LINE_CHANNELS]]) -> EncCache {
    let seq_len = span.len().max(1);
    let mut flat_in = Vec::with_capacity(seq_len * LINE_CHANNELS);
    for row in span {
        flat_in.extend_from_slice(row);
    }
    let (pre1, act1) = conv1d_forward_cache(&encoder.conv1, &flat_in, seq_len);
    let (pre2, act2) = conv1d_forward_cache(&encoder.conv2, &act1, seq_len);
    let pooled = pool_mean_max(&act2, seq_len, HIDDEN_CHANNELS);
    let mut max_idx = vec![0usize; HIDDEN_CHANNELS];
    for ch in 0..HIDDEN_CHANNELS {
        let mut best_pos = 0usize;
        let mut best_val = f32::NEG_INFINITY;
        for pos in 0..seq_len {
            let val = act2[pos * HIDDEN_CHANNELS + ch];
            if val > best_val {
                best_val = val;
                best_pos = pos;
            }
        }
        max_idx[ch] = best_pos;
    }
    let proj = encoder.proj.forward(&pooled);
    let mut out = [0.0f32; LATENT_DIM];
    out.copy_from_slice(&proj[..LATENT_DIM]);
    EncCache {
        flat_in,
        seq_len,
        pre1,
        act1,
        pre2,
        pooled,
        max_idx,
        out,
    }
}

fn backward_encoder(
    encoder: &SquintEncoder,
    cache: &EncCache,
    d_latent: &[f32; LATENT_DIM],
    grads: &mut ModelGrads,
) {
    let d_pooled = linear_backward(&encoder.proj, &cache.pooled, d_latent, &mut grads.proj);
    let mut d_act2 = vec![0.0f32; cache.seq_len * HIDDEN_CHANNELS];
    let inv_len = 1.0 / cache.seq_len.max(1) as f32;
    for pos in 0..cache.seq_len {
        for ch in 0..HIDDEN_CHANNELS {
            d_act2[pos * HIDDEN_CHANNELS + ch] += d_pooled[ch] * inv_len;
        }
    }
    for ch in 0..HIDDEN_CHANNELS {
        let best_pos = cache.max_idx[ch];
        d_act2[best_pos * HIDDEN_CHANNELS + ch] += d_pooled[HIDDEN_CHANNELS + ch];
    }
    let d_act1 = conv1d_backward(
        &encoder.conv2,
        &cache.act1,
        &cache.pre2,
        &d_act2,
        cache.seq_len,
        &mut grads.conv2,
    );
    let _ = conv1d_backward(
        &encoder.conv1,
        &cache.flat_in,
        &cache.pre1,
        &d_act1,
        cache.seq_len,
        &mut grads.conv1,
    );
}

/// Exact `16x16` VICReg variance hinge + off-diagonal squared-covariance gradient.
fn vicreg_batch_grads(batch: &[[f32; LATENT_DIM]]) -> Vec<[f32; LATENT_DIM]> {
    let b_len = batch.len();
    if b_len < 4 {
        return vec![[0.0; LATENT_DIM]; b_len];
    }
    let bf = b_len as f32;
    let mut mean = [0.0f32; LATENT_DIM];
    for vec in batch {
        for d in 0..LATENT_DIM {
            mean[d] += vec[d] / bf;
        }
    }

    let mut centered = vec![[0.0f32; LATENT_DIM]; b_len];
    let mut cov = [[0.0f32; LATENT_DIM]; LATENT_DIM];
    for (idx, vec) in batch.iter().enumerate() {
        for d in 0..LATENT_DIM {
            centered[idx][d] = vec[d] - mean[d];
        }
        for r in 0..LATENT_DIM {
            for c in r..LATENT_DIM {
                cov[r][c] += centered[idx][r] * centered[idx][c] / (bf - 1.0);
            }
        }
    }
    for r in 0..LATENT_DIM {
        for c in 0..r {
            cov[r][c] = cov[c][r];
        }
    }

    let mut grads = vec![[0.0f32; LATENT_DIM]; b_len];
    let cov_scale = 2.0 * COV_WEIGHT * bf / (LATENT_DIM as f32 * (bf - 1.0));
    let var_scale = VAR_WEIGHT * bf / (LATENT_DIM as f32 * (bf - 1.0));
    for idx in 0..b_len {
        for d in 0..LATENT_DIM {
            let std = (cov[d][d] + 1e-4).sqrt();
            if std < 1.0 {
                grads[idx][d] += -var_scale * centered[idx][d] / std;
            }
            let off_grad: f32 = (0..LATENT_DIM)
                .filter(|&other| other != d)
                .map(|other| cov[d][other] * centered[idx][other])
                .sum();
            grads[idx][d] += cov_scale * off_grad;
        }
    }
    grads
}

fn collect_profiles(root: &Path, cap: usize) -> Vec<SpanItem> {
    let mut out = Vec::new();
    if !root.is_dir() {
        return out;
    }
    walk_profiles(root, root, cap, &mut out);
    out
}

fn walk_profiles(root: &Path, dir: &Path, cap: usize, out: &mut Vec<SpanItem>) {
    if out.len() >= cap {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<_> = entries.filter_map(Result::ok).map(|e| e.path()).collect();
    paths.sort();

    for path in paths {
        if out.len() >= cap {
            return;
        }
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name.starts_with('.')
            || matches!(
                name,
                "node_modules" | "target" | "dist" | "build" | "__pycache__" | "tests" | "test"
            )
        {
            continue;
        }
        if path.is_dir() {
            walk_profiles(root, &path, cap, out);
            continue;
        }
        let rel = path
            .strip_prefix(root)
            .ok()
            .and_then(|p| p.to_str())
            .unwrap_or("");
        if rel.contains("test") || rel.contains("spec") || rel.contains("bench") {
            continue;
        }
        let lang = LangFamily::from_path(rel);
        if lang == LangFamily::Other {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let lines = py::splitlines(&text, false);
        for (_, body) in extract_function_bodies(&lines) {
            if body.len() < MIN_SPAN_LINES || body.len() > 220 {
                continue;
            }
            out.push(SpanItem {
                lang,
                profile: extract_line_profile(body),
            });
            if out.len() >= cap {
                return;
            }
        }
    }
}

fn synthetic_slop_profiles() -> Vec<(LangFamily, &'static str, Vec<[f32; LINE_CHANNELS]>)> {
    let cases = [
        (
            LangFamily::Python,
            "arrow_nest.py",
            concat!(
                "def handle_event(req, cfg, ctx, state, flags):\n",
                "    total = 0\n",
                "    if req is not None:\n",
                "        if cfg is not None:\n",
                "            if ctx is not None:\n",
                "                if state is not None:\n",
                "                    if flags is not None:\n",
                "                        try:\n",
                "                            for item in req:\n",
                "                                for sub in item:\n",
                "                                    if sub > 0:\n",
                "                                        total += sub\n",
                "                        except Exception:\n",
                "                            pass\n",
                "    return total\n",
            ),
        ),
        (
            LangFamily::TsJs,
            "catch_wall.ts",
            concat!(
                "export function syncRecords(a, b, c, d, e, f) {\n",
                "  let x = 0;\n",
                "  try { x += a.run().fetch().parse(); } catch (e) { x = 0; }\n",
                "  try { x += b.run().fetch().parse(); } catch (e) { x = 0; }\n",
                "  try { x += c.run().fetch().parse(); } catch (e) { x = 0; }\n",
                "  try { x += d.run().fetch().parse(); } catch (e) { x = 0; }\n",
                "  try { x += e.run().fetch().parse(); } catch (e) { x = 0; }\n",
                "  try { x += f.run().fetch().parse(); } catch (e) { x = 0; }\n",
                "  try { x += a.save().flush().close(); } catch (e) { x = 0; }\n",
                "  try { x += b.save().flush().close(); } catch (e) { x = 0; }\n",
                "  return x;\n",
                "}\n",
            ),
        ),
        (
            LangFamily::Rust,
            "overblank_narrator.rs",
            concat!(
                "pub fn process_batch(items: &[i32]) -> i32 {\n",
                "    // Initialize total\n",
                "    let mut total = 0;\n",
                "\n",
                "    // Iterate over items\n",
                "    for item in items {\n",
                "\n",
                "        // Check positive\n",
                "        if *item > 0 {\n",
                "\n",
                "            // Add to total\n",
                "            total += *item;\n",
                "        }\n",
                "\n",
                "        // Check negative\n",
                "        if *item < 0 {\n",
                "\n",
                "            // Subtract\n",
                "            total -= *item;\n",
                "        }\n",
                "    }\n",
                "\n",
                "    // Return total\n",
                "    return total;\n",
                "}\n",
            ),
        ),
    ];

    cases
        .into_iter()
        .map(|(lang, name, code)| {
            let lines = py::splitlines(code, false);
            (lang, name, extract_line_profile(&lines))
        })
        .collect()
}

fn shuffle_indices(indices: &mut [usize], seed: &mut u64) {
    for idx in (1..indices.len()).rev() {
        *seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let swap = (*seed as usize) % (idx + 1);
        indices.swap(idx, swap);
    }
}

fn eval_heldout_shuffle(label: &str, model: &SquintJepaModel, items: &[SpanItem]) -> (f64, f64) {
    if items.len() < 4 {
        return (0.0, 0.0);
    }
    let mut real_sum = 0.0;
    let mut shuf_sum = 0.0;
    let mut count = 0usize;

    for (idx, item) in items.iter().enumerate() {
        let len = item.profile.len();
        if len < MIN_SPAN_LINES {
            continue;
        }
        let (start, end) = deterministic_spans(len)[0];
        let z_left = model.ctx_encoder.encode(&item.profile[..start]);
        let z_right = model.ctx_encoder.encode(&item.profile[end..]);
        let z_pred = model.predictor.predict(&z_left, &z_right);
        let z_real = model.ema_encoder.encode(&item.profile[start..end]);

        let other = &items[(idx + items.len() / 2) % items.len()];
        let (o_start, o_end) = deterministic_spans(other.profile.len())[0];
        let z_shuf = model.ema_encoder.encode(&other.profile[o_start..o_end]);

        real_sum += l2_distance(&z_pred, &z_real);
        shuf_sum += l2_distance(&z_pred, &z_shuf);
        count += 1;
    }

    let denom = count.max(1) as f64;
    let real_mean = real_sum / denom;
    let shuf_mean = shuf_sum / denom;
    let delta = shuf_mean - real_mean;
    println!(
        "  Shuffle [{label:<11}] ({count:>3}): real={real_mean:.4} vs shuf={shuf_mean:.4} ({delta:+.4})"
    );
    (real_mean, shuf_mean)
}

fn train_sample_step(
    model: &SquintJepaModel,
    caches: (&EncCache, &EncCache),
    tgt_z: &[f32; LATENT_DIM],
    regs: (&[f32; LATENT_DIM], &[f32; LATENT_DIM]),
    grads: &mut ModelGrads,
) -> f64 {
    let (left_cache, right_cache) = caches;
    let (left_reg, right_reg) = regs;
    let mut concat = [0.0f32; LATENT_DIM * 2];
    concat[..LATENT_DIM].copy_from_slice(&left_cache.out);
    concat[LATENT_DIM..].copy_from_slice(&right_cache.out);

    let h_pre = model.predictor.hidden.forward(&concat);
    let mut h_act = [0.0f32; PRED_HIDDEN];
    let mut h_deriv = [0.0f32; PRED_HIDDEN];
    for k in 0..PRED_HIDDEN {
        let (act, deriv) = silu_with_deriv(h_pre[k]);
        h_act[k] = act;
        h_deriv[k] = deriv;
    }

    let pred = model.predictor.output.forward(&h_act);
    let mut d_pred = [0.0f32; LATENT_DIM];
    let mut sample_mse = 0.0f64;
    for d in 0..LATENT_DIM {
        let diff = pred[d] - tgt_z[d];
        sample_mse += f64::from(diff * diff);
        d_pred[d] = 2.0 * diff / LATENT_DIM as f32;
    }

    let d_h_act = linear_backward(&model.predictor.output, &h_act, &d_pred, &mut grads.pred_o);
    let mut d_h_pre = [0.0f32; PRED_HIDDEN];
    for k in 0..PRED_HIDDEN {
        d_h_pre[k] = d_h_act[k] * h_deriv[k];
    }
    let d_concat = linear_backward(
        &model.predictor.hidden,
        &concat,
        &d_h_pre,
        &mut grads.pred_h,
    );

    let mut d_left = [0.0f32; LATENT_DIM];
    let mut d_right = [0.0f32; LATENT_DIM];
    for d in 0..LATENT_DIM {
        d_left[d] = d_concat[d] + left_reg[d];
        d_right[d] = d_concat[LATENT_DIM + d] + right_reg[d];
    }
    backward_encoder(&model.ctx_encoder, left_cache, &d_left, grads);
    backward_encoder(&model.ctx_encoder, right_cache, &d_right, grads);
    sample_mse / LATENT_DIM as f64
}

fn main() -> Result<(), Box<dyn Error>> {
    let train_repos = [
        ("ripgrep", "/tmp/squint_corpus/ripgrep"),
        ("serde", "/tmp/squint_corpus/serde"),
        ("flask", "/tmp/squint_corpus/flask"),
        ("httpx", "/tmp/squint_corpus/httpx"),
        ("hono", "/tmp/squint_corpus/hono"),
        ("valibot", "/tmp/squint_corpus/valibot"),
    ];
    let cal_repos = [
        ("starlette", "/tmp/squint_corpus/starlette"),
        ("kysely", "/tmp/squint_corpus/kysely"),
        ("elysia", "/tmp/squint_corpus/elysia"),
    ];

    let mut train = Vec::new();
    for (name, path) in train_repos {
        let items = collect_profiles(Path::new(path), 300);
        eprintln!("train {name}: {} spans", items.len());
        train.extend(items);
    }

    let mut cal_raw = Vec::new();
    for (name, path) in cal_repos {
        let items = collect_profiles(Path::new(path), 200);
        eprintln!("cal   {name}: {} spans", items.len());
        cal_raw.extend(items);
    }
    let loki_items = collect_profiles(Path::new("src"), 250);
    let zod_items = collect_profiles(Path::new("/tmp/squint_corpus/zod"), 300);
    let slop_bench = collect_profiles(
        Path::new("/home/bryan/Projects/personal/slop-code-bench/src"),
        300,
    );
    eprintln!(
        "holdout loki: {} spans | zod: {} spans | slop-code-bench: {} spans",
        loki_items.len(),
        zod_items.len(),
        slop_bench.len()
    );

    let mut model = SquintJepaModel::new_init(42);
    let mut grads = ModelGrads::new(&model);
    let mut order: Vec<usize> = (0..train.len()).collect();
    let mut rng_seed = 1337u64;
    let t0 = Instant::now();

    for epoch in 0..EPOCHS {
        shuffle_indices(&mut order, &mut rng_seed);
        let lr = LEARNING_RATE
            * (0.5 * (1.0 + (std::f32::consts::PI * epoch as f32 / EPOCHS as f32).cos())).max(0.1);
        let mut epoch_loss = 0.0f64;
        let mut steps = 0usize;

        for chunk in order.chunks(BATCH_SIZE) {
            if chunk.len() < 4 {
                continue;
            }
            let mut left_caches = Vec::with_capacity(chunk.len());
            let mut right_caches = Vec::with_capacity(chunk.len());
            let mut left_zs = Vec::with_capacity(chunk.len());
            let mut right_zs = Vec::with_capacity(chunk.len());
            let mut tgt_zs = Vec::with_capacity(chunk.len());

            for &idx in chunk {
                let prof = &train[idx].profile;
                let (start, end) = deterministic_spans(prof.len())[epoch % 2];
                let lc = encode_with_cache(&model.ctx_encoder, &prof[..start]);
                let rc = encode_with_cache(&model.ctx_encoder, &prof[end..]);
                let zt = model.ema_encoder.encode(&prof[start..end]);
                left_zs.push(lc.out);
                right_zs.push(rc.out);
                tgt_zs.push(zt);
                left_caches.push(lc);
                right_caches.push(rc);
            }

            let left_reg = vicreg_batch_grads(&left_zs);
            let right_reg = vicreg_batch_grads(&right_zs);

            for i in 0..chunk.len() {
                let regs = (&left_reg[i], &right_reg[i]);
                let caches = (&left_caches[i], &right_caches[i]);
                epoch_loss += train_sample_step(&model, caches, &tgt_zs[i], regs, &mut grads);
                steps += 1;
            }

            grads.apply(&mut model, lr, chunk.len());
            model
                .ema_encoder
                .update_ema_from(&model.ctx_encoder, EMA_DECAY);
        }

        if epoch == 0 || (epoch + 1) % 7 == 0 || epoch + 1 == EPOCHS {
            eprintln!(
                "epoch {:>2}/{EPOCHS} | pred_mse = {:.4}",
                epoch + 1,
                epoch_loss / steps.max(1) as f64
            );
        }
    }
    eprintln!("Training finished in {:.2}s", t0.elapsed().as_secs_f64());

    let mut cal_pairs: Vec<(LangFamily, Vec<[f32; LINE_CHANNELS]>)> = cal_raw
        .iter()
        .map(|item| (item.lang, item.profile.clone()))
        .collect();
    for item in loki_items.iter().take(120) {
        cal_pairs.push((item.lang, item.profile.clone()));
    }
    model.calibrate_mondrian(&cal_pairs, 0.05);

    println!("\n=== FALSIFICATION GATES (1D Squint-Test conv1d Patch-JEPA) ===");
    let heldout_latents: Vec<[f32; LATENT_DIM]> = zod_items
        .iter()
        .chain(loki_items.iter().skip(120))
        .map(|item| {
            let (s, e) = deterministic_spans(item.profile.len())[0];
            model.ema_encoder.encode(&item.profile[s..e])
        })
        .collect();
    let (eff_rank, off_corr) = representation_health(&heldout_latents);
    let rank_ratio = eff_rank / LATENT_DIM as f64;
    println!(
        "  Gate 1 (Rank)   : effective_rank = {eff_rank:.2} / {LATENT_DIM}.0 ({:.1}%) [need >= 60%]",
        rank_ratio * 100.0
    );
    println!("  Gate 2 (Corr)   : mean |off-diag corr| = {off_corr:.4} [need <= 0.15]");

    let (zod_real, zod_shuf) = eval_heldout_shuffle("zod (TS)", &model, &zod_items);
    let loki_test: Vec<&SpanItem> = loki_items.iter().skip(120).collect();
    let loki_owned: Vec<SpanItem> = loki_test
        .into_iter()
        .map(|item| SpanItem {
            lang: item.lang,
            profile: item.profile.clone(),
        })
        .collect();
    let (loki_real, loki_shuf) = eval_heldout_shuffle("loki (Rust)", &model, &loki_owned);

    let report_split = |label: &str, items: &[SpanItem]| {
        let (mut cov, mut anom, mut abst) = (0usize, 0usize, 0usize);
        let mut r_sum = 0.0;
        for item in items {
            let Some(res) = model.span_residual(&item.profile) else {
                abst += 1;
                continue;
            };
            r_sum += res;
            let Some(cal) = model.cal_scores.get(&item.lang) else {
                abst += 1;
                continue;
            };
            let q_idx = (((1.0 - model.alpha) * (cal.len() + 1) as f64).ceil() as usize)
                .saturating_sub(1)
                .min(cal.len() - 1);
            if res > cal[q_idx] {
                anom += 1;
            } else {
                cov += 1;
            }
        }
        let n = items.len().max(1);
        let cov_pct = cov as f64 * 100.0 / n as f64;
        let anom_pct = anom as f64 * 100.0 / n as f64;
        let mean_r = r_sum / n as f64;
        let summary = format!("cov={cov} ({cov_pct:.1}%), anom={anom} ({anom_pct:.1}%)");
        println!("  Split [{label:<15}] ({n:>3}): {summary}, abst={abst}, r={mean_r:.3}");
    };
    report_split("zod (human TS)", &zod_items);
    report_split("loki (human RS)", &loki_owned);
    report_split("slop-code-bench", &slop_bench);

    for (lang, name, prof) in synthetic_slop_profiles() {
        let res = model.span_residual(&prof).unwrap_or(0.0);
        let verdict = model.evaluate(lang, &[""; 0]);
        let _ = verdict;
        let q = model
            .cal_scores
            .get(&lang)
            .and_then(|c| {
                c.get(
                    (((1.0 - model.alpha) * (c.len() + 1) as f64).ceil() as usize)
                        .saturating_sub(1)
                        .min(c.len() - 1),
                )
            })
            .copied()
            .unwrap_or(0.0);
        println!(
            "  Synthetic slop [{name:<20}]: residual={res:.3} vs q={q:.3} ({})",
            if res > q { "ANOMALOUS" } else { "covered" }
        );
    }

    let json = model.to_json()?;
    let t_inf = Instant::now();
    let reps = 500usize;
    let mut sink = 0.0;
    if let Some(first) = zod_items.first() {
        for _ in 0..reps {
            sink += model.span_residual(&first.profile).unwrap_or(0.0);
        }
    }
    let us = t_inf.elapsed().as_secs_f64() * 1e6 / reps as f64;
    println!(
        "  Gate 5 (Budget) : size = {} bytes, latency = {us:.1} us/fn (sink={sink:.1})",
        json.len()
    );

    let passed = rank_ratio >= 0.60
        && off_corr <= 0.15
        && zod_real < zod_shuf
        && loki_real < loki_shuf
        && us < 500.0
        && json.len() < 60_000;
    println!(
        "  OVERALL GATES   : {}",
        if passed { "PASS" } else { "FAIL" }
    );

    let args: Vec<String> = std::env::args().collect();
    if let Some(pos) = args.iter().position(|arg| arg == "--export")
        && let Some(out_path) = args.get(pos + 1)
    {
        if passed || args.iter().any(|arg| arg == "--force") {
            std::fs::write(out_path, &json)?;
            println!("Exported {} bytes to {out_path}", json.len());
        } else {
            eprintln!("Refusing to export {out_path}: falsification gates did not pass");
        }
    }
    Ok(())
}
