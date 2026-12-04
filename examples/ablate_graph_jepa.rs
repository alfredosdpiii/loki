//! 4-way Graph-JEPA ablation & latency benchmark (`rules_only` vs `rules+ctx` vs `rules+prior`
//! vs `full_model`, plus cold build vs warm incremental `update_file` latency).
//!
//! Usage:
//!   cargo run --release --example ablate_graph_jepa -- /path/to/repo1 /path/to/repo2

use loki::graph_jepa::RepoGraph;
use loki::graph_jepa::ScoreBreakdown;
use loki::graph_jepa::default_model;
use loki::graph_jepa::score_module_ablation;
use std::path::Path;
use std::time::Instant;

struct RepoReport {
    name: String,
    total_nodes: usize,
    non_exempt: usize,
    cold_build_ms: f64,
    warm_patch_mean_ms: f64,
    score_mean_ms: f64,
    rules_only: usize,
    rules_plus_ctx: usize,
    rules_plus_prior: usize,
    full_model: usize,
    raw_ctx: usize,
    raw_prior: usize,
    model_added: Vec<ScoreBreakdown>,
    model_suppressed: Vec<ScoreBreakdown>,
}

fn measure_warm_patches(root: &Path, graph: &mut RepoGraph, sample: &[(String, String)]) -> f64 {
    if sample.is_empty() {
        return 0.0;
    }
    let started = Instant::now();
    for (rel, text) in sample {
        graph.update_file(root, rel, text);
    }
    started.elapsed().as_secs_f64() * 1000.0 / sample.len() as f64
}

fn evaluate_repo(root: &Path) -> RepoReport {
    let name = root
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| root.display().to_string());

    let cold_start = Instant::now();
    let mut graph = RepoGraph::build(root);
    let cold_build_ms = cold_start.elapsed().as_secs_f64() * 1000.0;

    let model = default_model();
    let files: Vec<(String, String)> = graph
        .nodes
        .keys()
        .filter_map(|rel| {
            let text = std::fs::read_to_string(root.join(rel)).ok()?;
            Some((rel.clone(), text))
        })
        .collect();

    let score_start = Instant::now();
    let breakdowns: Vec<ScoreBreakdown> = files
        .iter()
        .map(|(rel, text)| score_module_ablation(root, &graph, rel, text, model))
        .collect();
    let score_mean_ms = if files.is_empty() {
        0.0
    } else {
        score_start.elapsed().as_secs_f64() * 1000.0 / files.len() as f64
    };

    let patch_sample = &files[..files.len().min(20)];
    let warm_patch_mean_ms = measure_warm_patches(root, &mut graph, patch_sample);

    let mut report = RepoReport {
        name,
        total_nodes: graph.nodes.len(),
        non_exempt: 0,
        cold_build_ms,
        warm_patch_mean_ms,
        score_mean_ms,
        rules_only: 0,
        rules_plus_ctx: 0,
        rules_plus_prior: 0,
        full_model: 0,
        raw_ctx: 0,
        raw_prior: 0,
        model_added: Vec::new(),
        model_suppressed: Vec::new(),
    };

    for row in breakdowns {
        if row.exempt {
            continue;
        }
        report.non_exempt += 1;
        report.rules_only += usize::from(row.rules_only_flagged);
        report.rules_plus_ctx += usize::from(row.rules_plus_ctx_flagged);
        report.rules_plus_prior += usize::from(row.rules_plus_prior_flagged);
        report.full_model += usize::from(row.full_model_flagged);
        report.raw_ctx += usize::from(row.raw_ctx_flagged);
        report.raw_prior += usize::from(row.raw_prior_flagged);

        if row.full_model_flagged && !row.rules_only_flagged {
            report.model_added.push(row);
        } else if row.rules_only_flagged && !row.full_model_flagged {
            report.model_suppressed.push(row);
        }
    }
    report
}

fn print_report(r: &RepoReport) {
    println!(
        "| {} | {} ({} eval) | {:.1} ms | {:.2} ms | {:.2} ms | {} | {} | {} | {} | {} | {} |",
        r.name,
        r.total_nodes,
        r.non_exempt,
        r.cold_build_ms,
        r.warm_patch_mean_ms,
        r.score_mean_ms,
        r.rules_only,
        r.rules_plus_ctx,
        r.rules_plus_prior,
        r.full_model,
        r.raw_ctx,
        r.raw_prior,
    );
    for item in r.model_added.iter().take(5) {
        println!(
            "  + model_added: {} (smell={:?}, heur={:.2}, ctx={:.2}, prior={:.2})",
            item.rel_path,
            item.model_smell,
            item.heuristic_energy,
            item.ctx_z.unwrap_or(0.0),
            item.prior_z.unwrap_or(0.0),
        );
    }
    for item in r.model_suppressed.iter().take(5) {
        println!(
            "  - model_suppressed: {} (smell={:?}, heur={:.2}, ctx={:.2}, in={}, out={})",
            item.rel_path,
            item.heuristic_smell,
            item.heuristic_energy,
            item.ctx_z.unwrap_or(0.0),
            item.in_edges,
            item.out_edges,
        );
    }
}

fn print_per_file(root: &Path) {
    let graph = RepoGraph::build(root);
    let model = default_model();
    println!(
        "\n### Per-file scores: {}",
        root.file_name().unwrap_or_default().to_string_lossy()
    );
    println!("| File | Exempt | In | Out | Heur | ctx_z | prior_z | Smell |");
    println!("| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |");
    for rel in graph.nodes.keys() {
        let Ok(text) = std::fs::read_to_string(root.join(rel)) else {
            continue;
        };
        let b = score_module_ablation(root, &graph, rel, &text, model);
        println!(
            "| {} | {} | {} | {} | {:.2} | {:.2}σ | {:.2}σ | {:?} |",
            b.rel_path,
            if b.exempt { "yes" } else { "no" },
            b.in_edges,
            b.out_edges,
            b.heuristic_energy,
            b.ctx_z.unwrap_or(0.0),
            b.prior_z.unwrap_or(0.0),
            b.heuristic_smell,
        );
    }
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let per_file = args.iter().any(|a| a == "--per-file");
    args.retain(|a| a != "--per-file");
    if args.is_empty() {
        eprintln!("Usage: ablate_graph_jepa [--per-file] <repo_dir> [repo_dir...]");
        std::process::exit(2);
    }
    println!(concat!(
        "| Repo | Modules | Cold build | Warm patch | Score/file ",
        "| Rules | Rules+Ctx | Rules+Prior | Full | RawCtx | RawPrior |"
    ));
    println!("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |");
    for arg in &args {
        let path = Path::new(arg);
        if !path.is_dir() {
            eprintln!("skipping non-directory: {arg}");
            continue;
        }
        let report = evaluate_repo(path);
        print_report(&report);
    }
    if per_file {
        for arg in &args {
            let path = Path::new(arg);
            if path.is_dir() {
                print_per_file(path);
            }
        }
    }
}
