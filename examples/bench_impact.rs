//! Chronological Recall@3 benchmark for Loki's deterministic Change-Impact Ranker.
//!
//! Splits each repo's git history chronologically (first 60% warmup, last 40% future commits)
//! so no future co-change ever leaks into predictions. Compares:
//! - Reverse imports only
//! - Recency-weighted git co-change only
//! - Path/test-stem proximity only
//! - Combined 3-signal ranker

use loki::graph_jepa::RepoGraph;
use loki::impact::CochangeIndex;
use loki::impact::EvalMetrics;
use loki::impact::ImpactMode;
use loki::impact::load_recent_commits;
use loki::impact::rank_impact;
use std::collections::BTreeSet;
use std::path::Path;
use std::time::Instant;

fn is_test_like(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.contains("test") || lower.contains(".spec.")
}

fn is_code_file(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    [
        ".rs", ".py", ".ts", ".tsx", ".js", ".jsx", ".go", ".ex", ".exs",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}

fn collect_repo_files(root: &Path) -> Vec<String> {
    let out = std::process::Command::new("git")
        .args(["ls-files"])
        .current_dir(root)
        .output();
    let Ok(output) = out else {
        return Vec::new();
    };
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::trim)
        .filter(|p| is_code_file(p))
        .map(String::from)
        .collect()
}

fn eval_repo(name: &str, root: &Path) {
    let newest_first = load_recent_commits(root, 300);
    if newest_first.len() < 15 {
        return;
    }
    let graph = RepoGraph::build(root);
    let all_files = collect_repo_files(root);

    // Reverse to chronological order (oldest -> newest).
    let chrono: Vec<Vec<String>> = newest_first
        .into_iter()
        .rev()
        .map(|files| files.into_iter().filter(|f| is_code_file(f)).collect())
        .filter(|files: &Vec<String>| files.len() >= 2 && files.len() <= 8)
        .collect();
    if chrono.len() < 10 {
        return;
    }

    let split = (chrono.len() * 60) / 100;
    let mut cochange = CochangeIndex::default();
    for (idx, commit) in chrono[..split].iter().enumerate() {
        let age = split.saturating_sub(idx);
        cochange.record_commit(commit, age);
    }

    let mut m_rev = EvalMetrics::default();
    let mut m_co = EvalMetrics::default();
    let mut m_path = EvalMetrics::default();
    let mut m_comb = EvalMetrics::default();
    let mut latency_us = 0.0f64;

    for commit in &chrono[split..] {
        let edited = commit
            .iter()
            .find(|p| !is_test_like(p))
            .unwrap_or(&commit[0]);
        let truth: BTreeSet<String> = commit.iter().filter(|&p| p != edited).cloned().collect();
        if truth.is_empty() {
            continue;
        }

        let r_rev = rank_impact(
            &graph,
            &cochange,
            &all_files,
            edited,
            3,
            ImpactMode::ReverseImportsOnly,
        );
        let r_co = rank_impact(
            &graph,
            &cochange,
            &all_files,
            edited,
            3,
            ImpactMode::CochangeOnly,
        );
        let r_path = rank_impact(
            &graph,
            &cochange,
            &all_files,
            edited,
            3,
            ImpactMode::PathOnly,
        );

        let started = Instant::now();
        let r_comb = rank_impact(
            &graph,
            &cochange,
            &all_files,
            edited,
            3,
            ImpactMode::Combined,
        );
        latency_us += started.elapsed().as_secs_f64() * 1_000_000.0;

        m_rev.record(&r_rev, &truth);
        m_co.record(&r_co, &truth);
        m_path.record(&r_path, &truth);
        m_comb.record(&r_comb, &truth);

        // Update co-change strictly AFTER evaluating this commit (no future leakage).
        cochange.record_commit(commit, 0);
    }

    let mean_us = latency_us / m_comb.queries.max(1) as f64;
    println!(
        concat!(
            "| {} | {} | {:.1}% | {:.1}% | {:.1}% | {:.1}% ",
            "| {:.1}% | {:.0} us |"
        ),
        name,
        m_comb.queries,
        m_rev.mean_recall(),
        m_co.mean_recall(),
        m_path.mean_recall(),
        m_comb.mean_recall(),
        m_comb.hit_rate(),
        mean_us,
    );
}

fn main() {
    let cli_args: Vec<String> = std::env::args().skip(1).collect();
    let targets: Vec<(String, String)> = if cli_args.is_empty() {
        vec![
            ("loki".into(), ".".into()),
            (
                "slop-code-bench".into(),
                "/home/bryan/Projects/personal/slop-code-bench".into(),
            ),
        ]
    } else {
        cli_args
            .into_iter()
            .map(|p| {
                let name = Path::new(&p)
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| p.clone());
                (name, p)
            })
            .collect()
    };
    println!(concat!(
        "| Repo | Future Commits | RevImp R@3 | CoChange R@3 | Path R@3 ",
        "| Combined R@3 | Hit@3 | Latency |"
    ));
    println!("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |");
    for (name, path_str) in targets {
        let root = Path::new(&path_str);
        if root.join(".git").exists() {
            eval_repo(&name, root);
        }
    }
}
