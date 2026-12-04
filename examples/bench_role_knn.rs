//! Repo-split evaluation of Role-Matched 16-D k-NN + Mondrian Conformal Abstention.
//!
//! Strict 3-way split by repository:
//! - D_gallery: ripgrep, serde, flask, httpx, starlette, hono (capped at 60/repo)
//! - D_cal: loki (disjoint calibration repo for Mondrian quantiles at alpha=0.05)
//! - D_test: zod (held-out OSS) + real agent repos (arm_clean, arm_fragmented)

use loki::graph_jepa::RepoGraph;
use loki::graph_jepa::is_exempt_module;
use loki::role_knn::GalleryEntry;
use loki::role_knn::LangFamily;
use loki::role_knn::RoleKnnModel;
use loki::role_knn::RoleVerdict;
use loki::role_knn::classify_role;
use loki::role_knn::format_role_explanation;
use std::path::Path;

fn extract_entries(repo_name: &str, root: &Path) -> Vec<GalleryEntry> {
    if !root.is_dir() {
        return Vec::new();
    }
    let graph = RepoGraph::build(root);
    let mut out = Vec::new();
    for rel in graph.nodes.keys() {
        let Ok(text) = std::fs::read_to_string(root.join(rel)) else {
            continue;
        };
        let metrics = graph.node_metrics(root, rel, &text);
        if is_exempt_module(rel, &metrics.dist, metrics.reexport_ratio) {
            continue;
        }
        out.push(GalleryEntry {
            repo: repo_name.to_string(),
            rel_path: rel.clone(),
            lang: LangFamily::from_path(rel),
            role: classify_role(rel, &metrics),
            features: metrics.features,
        });
    }
    out
}

fn eval_split(label: &str, model: &RoleKnnModel, entries: &[GalleryEntry]) {
    let (mut covered, mut anomalous, mut abstained) = (0usize, 0usize, 0usize);
    let mut sample_notes = Vec::new();

    for item in entries {
        let verdict = model.evaluate(item.lang, item.role, &item.features, Some(&item.repo));
        match &verdict {
            RoleVerdict::Covered { .. } => covered += 1,
            RoleVerdict::Abstain { .. } => abstained += 1,
            RoleVerdict::Anomalous { .. } => anomalous += 1,
        }
        if sample_notes.len() < 3 {
            sample_notes.extend(format_role_explanation(&item.rel_path, &verdict));
        }
    }

    let total = entries.len().max(1);
    println!(
        "| {:<16} | {:>4} | {:>4} ({:>4.1}%) | {:>4} ({:>4.1}%) | {:>4} ({:>4.1}%) |",
        label,
        entries.len(),
        covered,
        covered as f64 * 100.0 / total as f64,
        anomalous,
        anomalous as f64 * 100.0 / total as f64,
        abstained,
        abstained as f64 * 100.0 / total as f64,
    );
    for note in sample_notes {
        println!("  -> {note}");
    }
}

fn main() {
    let gallery_repos = [
        ("ripgrep", "/tmp/squint_corpus/ripgrep"),
        ("serde", "/tmp/squint_corpus/serde"),
        ("flask", "/tmp/squint_corpus/flask"),
        ("httpx", "/tmp/squint_corpus/httpx"),
        ("hono", "/tmp/squint_corpus/hono"),
        ("valibot", "/tmp/squint_corpus/valibot"),
        ("elysia", "/tmp/squint_corpus/elysia"),
    ];
    let mut gallery = Vec::new();
    for (name, path) in gallery_repos {
        let items = extract_entries(name, Path::new(path));
        eprintln!("gallery {name}: {} modules", items.len());
        gallery.extend(items);
    }
    let mut cal = extract_entries("loki", Path::new("."));
    eprintln!("cal loki: {} modules", cal.len());
    for (name, path) in [
        ("starlette", "/tmp/squint_corpus/starlette"),
        ("kysely", "/tmp/squint_corpus/kysely"),
        ("ky", "/tmp/squint_corpus/ky"),
    ] {
        let items = extract_entries(name, Path::new(path));
        eprintln!("cal {name}: {} modules", items.len());
        cal.extend(items);
    }

    let mut model = RoleKnnModel::fit_gallery(&gallery, 60).with_support_bounds(10, 2);
    model.calibrate_mondrian(&cal, 0.05);

    let args: Vec<String> = std::env::args().collect();
    if let Some(pos) = args.iter().position(|arg| arg == "--export")
        && let Some(out_path) = args.get(pos + 1)
    {
        let json = model.to_json().expect("serialize role gallery");
        std::fs::write(out_path, &json).expect("write role gallery");
        println!("Exported {} bytes to {out_path}", json.len());
        return;
    }

    println!("| Test Repo        | Eval | Covered      | Anomalous    | Abstained    |");
    println!("| ---              | ---: | ---:         | ---:         | ---:         |");
    for (name, path) in [
        (
            "slop-code-bench",
            "/home/bryan/Projects/personal/slop-code-bench/src",
        ),
        ("zod", "/tmp/squint_corpus/zod"),
        ("arm_clean", "/tmp/loki-prior-eval/arm_clean"),
        ("arm_fragmented", "/tmp/loki-prior-eval/arm_fragmented"),
    ] {
        let entries = extract_entries(name, Path::new(path));
        if !entries.is_empty() {
            eval_split(name, &model, &entries);
        }
    }
}
