//! Step 4 Falsification Benchmark: Action-Conditioned Change-Impact Predictor vs. `src/impact.rs`.
//!
//! Strict chronological split on git history (`loki`):
//! - Train: first 70% of non-bulk multi-file commits (<= 10 files)
//! - Test:  last 30% of commits (strictly future commits)
//!
//! Compares `Hit@3`:
//! 1. Cheap baseline (`loki::impact::rank_impact_targets`: reverse-imports + git co-change + test-stem)
//! 2. Action-conditioned bilinear scorer (`[src_16d, diff_action_4d] -> tgt_16d`)
//! 3. Action-shuffle control (shuffling diff action vectors on test commits)

use loki::graph_jepa::{NODE_DIM, RepoGraph};
use loki::impact::{CochangeIndex, ImpactMode, rank_impact};
use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::path::Path;
use std::process::Command;
use std::time::Instant;

const MAX_COMMIT_FILES: usize = 10;

struct CommitEvent {
    files: Vec<String>,
    action_vec: [f64; 4],
}

fn load_commits(root: &Path, limit: usize) -> Vec<CommitEvent> {
    let output = Command::new("git")
        .args([
            "-C",
            &root.to_string_lossy(),
            "log",
            "--reverse",
            "--numstat",
            "--pretty=format:===COMMIT===",
            &format!("-n{limit}"),
        ])
        .output();
    let Ok(out) = output else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut commits = Vec::new();
    let mut cur_files = Vec::new();
    let mut added_sum = 0usize;
    let mut deleted_sum = 0usize;

    for line in text.lines() {
        if line == "===COMMIT===" {
            flush_commit(&mut cur_files, added_sum, deleted_sum, &mut commits);
            added_sum = 0;
            deleted_sum = 0;
            continue;
        }
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() != 3 {
            continue;
        }
        let added = parts[0].parse::<usize>().unwrap_or(0);
        let deleted = parts[1].parse::<usize>().unwrap_or(0);
        let file = parts[2].trim().to_string();
        if is_source_file(&file) {
            added_sum += added;
            deleted_sum += deleted;
            cur_files.push(file);
        }
    }
    flush_commit(&mut cur_files, added_sum, deleted_sum, &mut commits);
    commits
}

fn flush_commit(
    cur_files: &mut Vec<String>,
    added: usize,
    deleted: usize,
    commits: &mut Vec<CommitEvent>,
) {
    if cur_files.len() >= 2 && cur_files.len() <= MAX_COMMIT_FILES {
        let total = (added + deleted).max(1) as f64;
        let has_test = cur_files.iter().any(|f| f.contains("test"));
        commits.push(CommitEvent {
            files: std::mem::take(cur_files),
            action_vec: [
                (1.0 + added as f64).ln(),
                (1.0 + deleted as f64).ln(),
                added as f64 / total,
                if has_test { 1.0 } else { 0.0 },
            ],
        });
    } else {
        cur_files.clear();
    }
}

fn is_source_file(rel: &str) -> bool {
    rel.ends_with(".rs") || rel.ends_with(".py") || rel.ends_with(".ts") || rel.ends_with(".tsx")
}

struct ActionImpactModel {
    weights: [[f64; NODE_DIM]; NODE_DIM + 4],
}

fn update_bilinear_step(
    weights: &mut [[f64; NODE_DIM]; NODE_DIM + 4],
    query: &[f64; NODE_DIM + 4],
    pos_f: &[f32; NODE_DIM],
    neg_f: &[f32; NODE_DIM],
    lr: f64,
) {
    let margin = 1.0 - (dot_bilinear(weights, query, pos_f) - dot_bilinear(weights, query, neg_f));
    if margin <= 0.0 {
        return;
    }
    for (row_idx, &q_val) in query.iter().enumerate() {
        for col_idx in 0..NODE_DIM {
            let delta = f64::from(pos_f[col_idx] - neg_f[col_idx]);
            weights[row_idx][col_idx] += lr * q_val * delta;
        }
    }
}

impl ActionImpactModel {
    fn train(
        commits: &[CommitEvent],
        feats: &HashMap<String, [f32; NODE_DIM]>,
        all_nodes: &[String],
    ) -> Self {
        let mut weights = [[0.0f64; NODE_DIM]; NODE_DIM + 4];
        let mut seed = 42u64;

        for _epoch in 0..8 {
            for commit in commits {
                Self::train_commit(&mut weights, commit, feats, all_nodes, &mut seed);
            }
        }
        Self { weights }
    }

    fn train_commit(
        weights: &mut [[f64; NODE_DIM]; NODE_DIM + 4],
        commit: &CommitEvent,
        feats: &HashMap<String, [f32; NODE_DIM]>,
        all_nodes: &[String],
        seed: &mut u64,
    ) {
        let src = &commit.files[0];
        let Some(src_f) = feats.get(src) else {
            return;
        };
        let query = build_query(src_f, &commit.action_vec);
        let pos_set: HashSet<&str> = commit.files.iter().skip(1).map(String::as_str).collect();
        for pos in commit.files.iter().skip(1) {
            let Some(pos_f) = feats.get(pos) else {
                continue;
            };
            *seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            let neg_name = &all_nodes[(*seed as usize) % all_nodes.len()];
            if pos_set.contains(neg_name.as_str()) || neg_name == src {
                continue;
            }
            if let Some(neg_f) = feats.get(neg_name) {
                update_bilinear_step(weights, &query, pos_f, neg_f, 0.005);
            }
        }
    }

    fn rank_top3(
        &self,
        src: &str,
        action: &[f64; 4],
        feats: &HashMap<String, [f32; NODE_DIM]>,
        candidates: &[String],
    ) -> Vec<String> {
        let Some(src_f) = feats.get(src) else {
            return Vec::new();
        };
        let query = build_query(src_f, action);
        let mut scored: Vec<(f64, &String)> = candidates
            .iter()
            .filter(|name| name.as_str() != src)
            .filter_map(|name| {
                let tgt_f = feats.get(name)?;
                Some((dot_bilinear(&self.weights, &query, tgt_f), name))
            })
            .collect();
        scored.sort_by(|a, b| b.0.total_cmp(&a.0));
        scored.into_iter().take(3).map(|(_, n)| n.clone()).collect()
    }
}

fn build_query(src: &[f32; NODE_DIM], action: &[f64; 4]) -> [f64; NODE_DIM + 4] {
    let mut out = [0.0f64; NODE_DIM + 4];
    for idx in 0..NODE_DIM {
        out[idx] = f64::from(src[idx]).clamp(-4.0, 4.0);
    }
    for idx in 0..4 {
        out[NODE_DIM + idx] = action[idx].clamp(-4.0, 4.0);
    }
    out
}

fn dot_bilinear(
    weights: &[[f64; NODE_DIM]; NODE_DIM + 4],
    query: &[f64; NODE_DIM + 4],
    tgt: &[f32; NODE_DIM],
) -> f64 {
    let mut sum = 0.0;
    for (row_idx, &q_val) in query.iter().enumerate() {
        for (col_idx, &t_val) in tgt.iter().enumerate() {
            sum += q_val * weights[row_idx][col_idx] * f64::from(t_val);
        }
    }
    sum
}

fn eval_repo(name: &str, root: &Path) {
    let commits = load_commits(root, 400);
    if commits.len() < 20 {
        return;
    }
    let graph = RepoGraph::build(root);
    let mut feats: HashMap<String, [f32; NODE_DIM]> = HashMap::new();
    let mut all_nodes = Vec::new();
    for rel in graph.nodes.keys() {
        if let Ok(text) = std::fs::read_to_string(root.join(rel)) {
            let m = graph.node_metrics(root, rel, &text);
            feats.insert(rel.clone(), m.features);
            all_nodes.push(rel.clone());
        }
    }
    if all_nodes.len() < 5 {
        return;
    }

    let split = (commits.len() * 7) / 10;
    let (train, test) = commits.split_at(split);
    let model = ActionImpactModel::train(train, &feats, &all_nodes);
    let train_lists: Vec<Vec<String>> = train.iter().map(|c| c.files.clone()).collect();
    let cochange = CochangeIndex::from_commits(&train_lists);

    let t0 = Instant::now();
    let (mut base_hits, mut ac_hits, mut shuf_hits, mut eval_n) = (0usize, 0usize, 0usize, 0usize);
    for (idx, commit) in test.iter().enumerate() {
        let src = &commit.files[0];
        if !feats.contains_key(src) {
            continue;
        }
        let targets: HashSet<&str> = commit.files.iter().skip(1).map(String::as_str).collect();
        let base_top: Vec<String> =
            rank_impact(&graph, &cochange, &all_nodes, src, 3, ImpactMode::Combined)
                .into_iter()
                .map(|item| item.path)
                .collect();
        let ac_top = model.rank_top3(src, &commit.action_vec, &feats, &all_nodes);
        let shuf_act = &test[(idx + test.len() / 2) % test.len()].action_vec;
        let shuf_top = model.rank_top3(src, shuf_act, &feats, &all_nodes);

        base_hits += usize::from(base_top.iter().any(|p| targets.contains(p.as_str())));
        ac_hits += usize::from(ac_top.iter().any(|p| targets.contains(p.as_str())));
        shuf_hits += usize::from(shuf_top.iter().any(|p| targets.contains(p.as_str())));
        eval_n += 1;
    }

    let n = eval_n.max(1) as f64;
    let ms = t0.elapsed().as_secs_f64() * 1000.0 / n;
    println!(
        "| {name:<10} | {eval_n:>4} | {:>5.1}% | {:>5.1}% | {:>5.1}% | {ms:>5.2} ms |",
        base_hits as f64 * 100.0 / n,
        ac_hits as f64 * 100.0 / n,
        shuf_hits as f64 * 100.0 / n,
    );
}

fn main() -> Result<(), Box<dyn Error>> {
    println!("=== STEP 4 FALSIFICATION: ACTION-CONDITIONED IMPACT vs src/impact.rs ===");
    println!("| Repo       | Eval | Base@3 | AC-JEPA| Shuf@3 | Latency  |");
    println!("| ---        | ---: |   ---: |   ---: |   ---: |     ---: |");
    eval_repo("loki", Path::new("."));
    Ok(())
}
