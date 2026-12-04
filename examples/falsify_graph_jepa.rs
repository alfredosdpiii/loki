//! Falsification suite for Code-JEPA v3 (`research.md` §6):
//! 1. Real vs. Leave-Target-Out vs. Within-Bucket Shuffled neighborhoods.
//! 2. 12-D EMA embedding effective rank & off-diagonal covariance.
//! 3. Linear ridge baseline predicting raw 16-D features from 48-D LTO context.

use loki::graph_jepa::GRAPH_CTX_DIM;
use loki::graph_jepa::GRAPH_LATENT_DIM;
use loki::graph_jepa::NODE_DIM;
use loki::graph_jepa::RepoGraph;
use loki::graph_jepa::default_model;
use loki::graph_jepa::score_module_ablation;
use std::collections::BTreeMap;
use std::path::Path;

fn lang_tag(rel: &str) -> &'static str {
    if rel.ends_with(".rs") {
        "rs"
    } else if rel.ends_with(".py") {
        "py"
    } else {
        "js"
    }
}

fn degree_bucket(deg: usize) -> u8 {
    match deg {
        0 => 0,
        1..=2 => 1,
        3..=5 => 2,
        _ => 3,
    }
}

fn mean_vecs(vecs: &[[f32; NODE_DIM]], fallback: &[f32; NODE_DIM]) -> [f32; NODE_DIM] {
    if vecs.is_empty() {
        return *fallback;
    }
    let mut out = [0.0f32; NODE_DIM];
    let denom = vecs.len() as f32;
    for vec in vecs {
        for (dst, &val) in out.iter_mut().zip(vec) {
            *dst += val / denom;
        }
    }
    out
}

fn leave_target_out_mean(graph: &RepoGraph, target_rel: &str) -> [f32; NODE_DIM] {
    let mut sum = [0.0f32; NODE_DIM];
    let mut count = 0usize;
    for (rel, node) in &graph.nodes {
        if rel == target_rel {
            continue;
        }
        count += 1;
        for (dst, &val) in sum.iter_mut().zip(&node.features) {
            *dst += val;
        }
    }
    if count == 0 {
        return [0.0; NODE_DIM];
    }
    for val in &mut sum {
        *val /= count as f32;
    }
    sum
}

fn parent_dir(rel: &str) -> &str {
    rel.rsplit_once('/').map_or("", |(dir, _)| dir)
}

fn build_lto_context(graph: &RepoGraph, rel: &str) -> [f32; GRAPH_CTX_DIM] {
    let fallback = leave_target_out_mean(graph, rel);
    let node = &graph.nodes[rel];
    let out_vecs: Vec<[f32; NODE_DIM]> = node
        .out_edges
        .iter()
        .filter_map(|target| graph.nodes.get(target).map(|item| item.features))
        .collect();
    let in_vecs: Vec<[f32; NODE_DIM]> = node
        .in_edges
        .iter()
        .filter_map(|src| graph.nodes.get(src).map(|item| item.features))
        .collect();
    let dir = parent_dir(rel);
    let sib_vecs: Vec<[f32; NODE_DIM]> = graph
        .nodes
        .iter()
        .filter(|(key, _)| key.as_str() != rel && parent_dir(key) == dir)
        .map(|(_, item)| item.features)
        .collect();

    let mut ctx = [0.0f32; GRAPH_CTX_DIM];
    ctx[0..NODE_DIM].copy_from_slice(&mean_vecs(&out_vecs, &fallback));
    ctx[NODE_DIM..2 * NODE_DIM].copy_from_slice(&mean_vecs(&in_vecs, &fallback));
    ctx[2 * NODE_DIM..3 * NODE_DIM].copy_from_slice(&mean_vecs(&sib_vecs, &fallback));
    ctx
}

fn l2_dist(lhs: &[f32], rhs: &[f32]) -> f64 {
    let sq: f64 = lhs
        .iter()
        .zip(rhs)
        .map(|(&val_a, &val_b)| f64::from(val_a - val_b).powi(2))
        .sum();
    sq.sqrt()
}

fn next_u64(state: &mut u64) -> u64 {
    *state = state
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
    *state
}

fn shuffle_bucket(members: &[String], rng: &mut u64) -> Vec<String> {
    let mut perm = members.to_vec();
    let len = perm.len();
    if len <= 1 {
        return perm;
    }
    for idx in (1..len).rev() {
        let pick = (next_u64(rng) as usize) % (idx + 1);
        perm.swap(idx, pick);
    }
    for idx in 0..len {
        if perm[idx] == members[idx] {
            perm.swap(idx, (idx + 1) % len);
        }
    }
    perm
}

fn build_shuffled_contexts(
    graph: &RepoGraph,
    eligible: &[String],
    lto_ctxs: &BTreeMap<String, [f32; GRAPH_CTX_DIM]>,
) -> BTreeMap<String, [f32; GRAPH_CTX_DIM]> {
    let mut buckets: BTreeMap<(&'static str, u8), Vec<String>> = BTreeMap::new();
    for rel in eligible {
        let node = &graph.nodes[rel];
        let deg = node.out_edges.len() + node.in_edges.len();
        buckets
            .entry((lang_tag(rel), degree_bucket(deg)))
            .or_default()
            .push(rel.clone());
    }

    let mut rng = 0x5EED_CAFE_1234_5678u64;
    let mut shuffled = BTreeMap::new();
    for members in buckets.values() {
        let perm = shuffle_bucket(members, &mut rng);
        for (orig, donor) in members.iter().zip(perm.iter()) {
            shuffled.insert(orig.clone(), lto_ctxs[donor]);
        }
    }
    shuffled
}

fn largest_off_diag(matrix: &[Vec<f64>]) -> (usize, usize, f64) {
    let mut best_row = 0usize;
    let mut best_col = 1usize;
    let mut best_val = 0.0f64;

    for (row, vals) in matrix.iter().enumerate() {
        for (col, &cell) in vals.iter().enumerate().skip(row + 1) {
            let mag = cell.abs();
            if mag > best_val {
                best_val = mag;
                best_row = row;
                best_col = col;
            }
        }
    }
    (best_row, best_col, best_val)
}

fn jacobi_rotate(matrix: &mut [Vec<f64>], pivot_a: usize, pivot_b: usize) {
    let dim = matrix.len();
    let diff = matrix[pivot_b][pivot_b] - matrix[pivot_a][pivot_a];
    let theta = 0.5 * (2.0 * matrix[pivot_a][pivot_b]).atan2(diff);
    let cos_t = theta.cos();
    let sin_t = theta.sin();

    for idx in 0..dim {
        if idx == pivot_a || idx == pivot_b {
            continue;
        }
        let val_a = matrix[idx][pivot_a];
        let val_b = matrix[idx][pivot_b];
        let next_a = cos_t * val_a - sin_t * val_b;
        let next_b = sin_t * val_a + cos_t * val_b;
        matrix[idx][pivot_a] = next_a;
        matrix[pivot_a][idx] = next_a;
        matrix[idx][pivot_b] = next_b;
        matrix[pivot_b][idx] = next_b;
    }

    let diag_a = matrix[pivot_a][pivot_a];
    let diag_b = matrix[pivot_b][pivot_b];
    let cross = matrix[pivot_a][pivot_b];
    matrix[pivot_a][pivot_a] =
        cos_t * cos_t * diag_a - 2.0 * sin_t * cos_t * cross + sin_t * sin_t * diag_b;
    matrix[pivot_b][pivot_b] =
        sin_t * sin_t * diag_a + 2.0 * sin_t * cos_t * cross + cos_t * cos_t * diag_b;
    matrix[pivot_a][pivot_b] = 0.0;
    matrix[pivot_b][pivot_a] = 0.0;
}

fn embedding_spectrum(embeddings: &[Vec<f32>]) -> (f64, f64, Vec<f64>) {
    let count = embeddings.len() as f64;
    let dim = GRAPH_LATENT_DIM;
    let mut mean = vec![0.0f64; dim];
    for emb in embeddings {
        for (dst, &val) in mean.iter_mut().zip(emb) {
            *dst += f64::from(val) / count;
        }
    }

    let mut cov = vec![vec![0.0f64; dim]; dim];
    let denom = (count - 1.0).max(1.0);
    for emb in embeddings {
        for row in 0..dim {
            let delta_r = f64::from(emb[row]) - mean[row];
            for col in 0..dim {
                cov[row][col] += delta_r * (f64::from(emb[col]) - mean[col]) / denom;
            }
        }
    }

    let mut corr_sum = 0.0f64;
    let mut corr_pairs = 0usize;
    for row in 0..dim {
        for col in (row + 1)..dim {
            let scale = (cov[row][row].max(1e-12) * cov[col][col].max(1e-12)).sqrt();
            corr_sum += (cov[row][col] / scale).abs();
            corr_pairs += 1;
        }
    }
    let mean_off_corr = corr_sum / corr_pairs.max(1) as f64;

    for _ in 0..80 {
        let (pivot_a, pivot_b, mag) = largest_off_diag(&cov);
        if mag < 1e-10 {
            break;
        }
        jacobi_rotate(&mut cov, pivot_a, pivot_b);
    }

    let mut evals: Vec<f64> = (0..dim).map(|idx| cov[idx][idx].max(0.0)).collect();
    evals.sort_by(|lhs, rhs| rhs.total_cmp(lhs));
    let trace: f64 = evals.iter().sum::<f64>().max(1e-12);
    let entropy: f64 = evals
        .iter()
        .filter(|&&val| val > 1e-12)
        .map(|&val| {
            let prob = val / trace;
            -prob * prob.ln()
        })
        .sum();
    (entropy.exp(), mean_off_corr, evals)
}

fn linear_predict(weights: &[f64], bias: f64, ctx: &[f32; GRAPH_CTX_DIM]) -> f64 {
    let dot: f64 = weights
        .iter()
        .zip(ctx)
        .map(|(&weight, &feat)| weight * f64::from(feat))
        .sum();
    bias + dot
}

fn eval_ridge_mse(
    weights: &[Vec<f64>],
    biases: &[f64],
    pairs: &[([f32; GRAPH_CTX_DIM], [f32; NODE_DIM])],
) -> f64 {
    let mut sum_sq = 0.0f64;
    for (ctx, tgt) in pairs {
        for dim in 0..NODE_DIM {
            let pred = linear_predict(&weights[dim], biases[dim], ctx);
            sum_sq += (pred - f64::from(tgt[dim])).powi(2) / NODE_DIM as f64;
        }
    }
    sum_sq / pairs.len().max(1) as f64
}

fn fit_ridge_and_eval(
    train: &[([f32; GRAPH_CTX_DIM], [f32; NODE_DIM])],
    val_real: &[([f32; GRAPH_CTX_DIM], [f32; NODE_DIM])],
    val_shuf: &[([f32; GRAPH_CTX_DIM], [f32; NODE_DIM])],
) -> (f64, f64) {
    let mut weights = vec![vec![0.0f64; GRAPH_CTX_DIM]; NODE_DIM];
    let mut biases = vec![0.0f64; NODE_DIM];
    let step = 0.015;
    let reg = 0.05;
    let count = train.len().max(1) as f64;

    for _ in 0..250 {
        for dim in 0..NODE_DIM {
            let mut grad_w = [0.0f64; GRAPH_CTX_DIM];
            let mut grad_b = 0.0f64;
            for (ctx, tgt) in train {
                let err = linear_predict(&weights[dim], biases[dim], ctx) - f64::from(tgt[dim]);
                grad_b += err / count;
                for (slot, &feat) in grad_w.iter_mut().zip(ctx) {
                    *slot += err * f64::from(feat) / count;
                }
            }
            biases[dim] -= step * grad_b;
            for (weight, grad) in weights[dim].iter_mut().zip(grad_w) {
                *weight -= step * (grad + reg * *weight);
            }
        }
    }

    (
        eval_ridge_mse(&weights, &biases, val_real),
        eval_ridge_mse(&weights, &biases, val_shuf),
    )
}

fn retrieval_hits(preds: &[Vec<f32>], targets: &[Vec<f32>]) -> (usize, usize) {
    let mut top1 = 0usize;
    let mut top5 = 0usize;
    for (idx, pred) in preds.iter().enumerate() {
        let true_dist = l2_dist(pred, &targets[idx]);
        let rank = targets
            .iter()
            .filter(|cand| l2_dist(pred, cand) < true_dist)
            .count();
        if rank == 0 {
            top1 += 1;
        }
        if rank < 5 {
            top5 += 1;
        }
    }
    (top1, top5)
}

fn pct(part: usize, total: usize) -> f64 {
    part as f64 * 100.0 / total.max(1) as f64
}

fn main() {
    let repos = [
        ("ripgrep", "/tmp/squint_corpus/ripgrep", false),
        ("serde", "/tmp/squint_corpus/serde", false),
        ("flask", "/tmp/squint_corpus/flask", false),
        ("httpx", "/tmp/squint_corpus/httpx", false),
        ("starlette", "/tmp/squint_corpus/starlette", false),
        ("hono", "/tmp/squint_corpus/hono", false),
        ("zod", "/tmp/squint_corpus/zod", true),
        ("loki", ".", true),
    ];
    let model = default_model().expect("embedded graph-jepa model");

    let mut all_embs: Vec<Vec<f32>> = Vec::new();
    let mut ridge_train = Vec::new();
    let mut ridge_val_real = Vec::new();
    let mut ridge_val_shuf = Vec::new();

    let (mut tot_n, mut tot_r1, mut tot_r5, mut tot_s1, mut tot_s5) = (0, 0, 0, 0, 0);
    let (mut l2_orig_sum, mut l2_lto_sum, mut l2_shuf_sum) = (0.0, 0.0, 0.0);
    let (mut drift_total, mut drift_real, mut drift_shuf) = (0, 0, 0);

    println!("| Repo | Eval | L2(orig) | L2(LTO) | L2(shuf) | Top1 real/shuf | Top5 real/shuf |");
    println!("| --- | ---: | ---: | ---: | ---: | ---: | ---: |");

    for (name, path_str, is_holdout) in repos {
        let root = Path::new(path_str);
        if !root.is_dir() {
            continue;
        }
        let graph = RepoGraph::build(root);
        let eligible: Vec<String> = graph
            .nodes
            .keys()
            .filter(|rel| {
                std::fs::read_to_string(root.join(rel))
                    .ok()
                    .is_some_and(|text| {
                        !score_module_ablation(root, &graph, rel, &text, Some(model)).exempt
                    })
            })
            .cloned()
            .collect();
        if eligible.is_empty() {
            continue;
        }

        let lto_ctxs: BTreeMap<String, [f32; GRAPH_CTX_DIM]> = eligible
            .iter()
            .map(|rel| (rel.clone(), build_lto_context(&graph, rel)))
            .collect();
        let shuf_ctxs = build_shuffled_contexts(&graph, &eligible, &lto_ctxs);

        let mut embs = Vec::with_capacity(eligible.len());
        let mut preds_lto = Vec::with_capacity(eligible.len());
        let mut preds_shuf = Vec::with_capacity(eligible.len());
        let (mut r_orig, mut r_lto, mut r_shuf) = (0.0, 0.0, 0.0);

        for rel in &eligible {
            let node = &graph.nodes[rel];
            let orig_ctx = graph.context_vector(rel, &node.out_edges);
            let lto_ctx = lto_ctxs[rel];
            let shuf_ctx = shuf_ctxs[rel];

            let ze = model.embed_target(&node.features);
            let zp_orig = model.predict_context(&orig_ctx);
            let zp_lto = model.predict_context(&lto_ctx);
            let zp_shuf = model.predict_context(&shuf_ctx);

            r_orig += l2_dist(&zp_orig, &ze);
            r_lto += l2_dist(&zp_lto, &ze);
            r_shuf += l2_dist(&zp_shuf, &ze);

            let fan = f64::from(node.features[8]);
            if node.out_edges.len() >= 5 && fan >= 0.75 {
                drift_total += 1;
                let (cz_real, _) = model.score(&lto_ctx, &node.features);
                let (cz_shuf, _) = model.score(&shuf_ctx, &node.features);
                drift_real += usize::from(cz_real < 2.0);
                drift_shuf += usize::from(cz_shuf < 2.0);
            }

            if is_holdout {
                ridge_val_real.push((lto_ctx, node.features));
                ridge_val_shuf.push((shuf_ctx, node.features));
            } else {
                ridge_train.push((lto_ctx, node.features));
            }

            all_embs.push(ze.clone());
            embs.push(ze);
            preds_lto.push(zp_lto);
            preds_shuf.push(zp_shuf);
        }

        let count = eligible.len();
        let (r1, r5) = retrieval_hits(&preds_lto, &embs);
        let (s1, s5) = retrieval_hits(&preds_shuf, &embs);
        println!(
            concat!(
                "| {} | {} | {:.3} | {:.3} | {:.3} ",
                "| {}/{} ({:.0}%) vs {}/{} ({:.0}%) ",
                "| {}/{} ({:.0}%) vs {}/{} ({:.0}%) |"
            ),
            name,
            count,
            r_orig / count as f64,
            r_lto / count as f64,
            r_shuf / count as f64,
            r1,
            count,
            pct(r1, count),
            s1,
            count,
            pct(s1, count),
            r5,
            count,
            pct(r5, count),
            s5,
            count,
            pct(s5, count),
        );

        tot_n += count;
        tot_r1 += r1;
        tot_r5 += r5;
        tot_s1 += s1;
        tot_s5 += s5;
        l2_orig_sum += r_orig;
        l2_lto_sum += r_lto;
        l2_shuf_sum += r_shuf;
    }

    let (eff_rank, mean_off_corr, evals) = embedding_spectrum(&all_embs);
    let (ridge_real, ridge_shuf) =
        fit_ridge_and_eval(&ridge_train, &ridge_val_real, &ridge_val_shuf);

    println!("\n### Aggregate Falsification Summary ({tot_n} non-exempt modules)");
    println!(
        "- Mean raw L2 error: orig={:.3} | leave-target-out={:.3} | shuffled={:.3} (delta={:+.3})",
        l2_orig_sum / tot_n as f64,
        l2_lto_sum / tot_n as f64,
        l2_shuf_sum / tot_n as f64,
        (l2_shuf_sum - l2_lto_sum) / tot_n as f64,
    );
    println!(
        concat!(
            "- Masked-target retrieval: Top-1 real={}/{} ({:.1}%) vs shuf={}/{} ({:.1}%) ",
            "| Top-5 real={}/{} ({:.1}%) vs shuf={}/{} ({:.1}%)"
        ),
        tot_r1,
        tot_n,
        pct(tot_r1, tot_n),
        tot_s1,
        tot_n,
        pct(tot_s1, tot_n),
        tot_r5,
        tot_n,
        pct(tot_r5, tot_n),
        tot_s5,
        tot_n,
        pct(tot_s5, tot_n),
    );
    println!(
        concat!(
            "- Import-drift suppression (n={}): ",
            "real suppressed {}/{} | shuffled suppressed {}/{}"
        ),
        drift_total, drift_real, drift_total, drift_shuf, drift_total
    );
    println!(
        "- 12-D EMA rank: effective_rank={eff_rank:.2}/12.00 | mean |off-diag corr|={mean_off_corr:.3}"
    );
    let top4: Vec<String> = evals
        .iter()
        .take(4)
        .map(|val| format!("{val:.3}"))
        .collect();
    let bot4: Vec<String> = evals
        .iter()
        .skip(8)
        .map(|val| format!("{val:.3}"))
        .collect();
    println!(
        "  eigenvalues top4=[{}] ... bot4=[{}]",
        top4.join(", "),
        bot4.join(", ")
    );
    println!(
        concat!(
            "- Linear Ridge (held-out zod+loki): ",
            "real MSE={:.4} vs shuf MSE={:.4} (delta={:+.4})"
        ),
        ridge_real,
        ridge_shuf,
        ridge_shuf - ridge_real
    );
}
