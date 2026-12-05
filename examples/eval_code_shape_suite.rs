//! Deep apples-to-apples evaluation of Loki code-shape models:
//! - Standalone: Heuristic, Code-JEPA v2 (18-D), MaskedRidge (18-D), Squint-JEPA (L x 14 conv1d)
//! - Combos: Base vs Base+JEPAv2 vs Base+Squint vs Base+max(Squint,Ridge)
//! - Anti-confounder: Length-matched AUROC (Small 10..25, Medium 26..60, Large 61+ SLOC)
//! - Qualitative inspection: Top flagged functions on real agent code and human holdouts

use loki::fn_shape_model::{FnVerdict, MaskedRidgeModel};
use loki::py;
use loki::role_knn::LangFamily;
use loki::shape::{extract_function_bodies, judge_file, score_shape, shape_vector};
use loki::squint_jepa::{SquintJepaModel, SquintVerdict};
use std::error::Error;
use std::path::Path;

const MIN_EVAL_SLOC: usize = 10;
const HEURISTIC_THRESHOLD: f64 = 3.2;
const JEPA_V2_THRESHOLD: f64 = 2.0;

#[derive(Clone)]
struct EvalCase {
    label: String,
    sloc: usize,
    cc: usize,
    max_nest: usize,
    heur_score: f64,
    jepa_v2_score: f64,
    ridge_score: f64,
    ridge_excess: f64,
    ridge_flag: bool,
    squint_score: f64,
    squint_excess: f64,
    squint_flag: bool,
}

fn evaluate_file(
    rel: &str,
    text: &str,
    ridge: &MaskedRidgeModel,
    squint: &SquintJepaModel,
    out: &mut Vec<EvalCase>,
    cap: usize,
) {
    let lang = LangFamily::from_path(rel);
    if lang == LangFamily::Other {
        return;
    }
    let lines = py::splitlines(text, false);
    let bodies = extract_function_bodies(&lines);
    let judgments = judge_file(text);

    for (idx, (shape, body)) in bodies.into_iter().enumerate() {
        if out.len() >= cap {
            return;
        }
        if shape.sloc < MIN_EVAL_SLOC || body.len() < 12 {
            continue;
        }
        let (heur_score, _) = score_shape(&shape);
        let jepa_v2_score = judgments.get(idx).map_or(0.0, |item| item.jepa_z);
        let vec = shape_vector(&shape);

        let (ridge_score, ridge_excess, ridge_flag) = match ridge.evaluate(lang, shape.sloc, &vec) {
            FnVerdict::Covered { residual, .. } => (residual, 0.0, false),
            FnVerdict::Anomalous {
                residual, quantile, ..
            } => (
                residual,
                ((residual - quantile) / quantile.max(0.1)) * 3.0,
                true,
            ),
            FnVerdict::Abstain { residual, .. } => (residual, 0.0, false),
        };

        let (squint_score, squint_excess, squint_flag) = match squint.evaluate(lang, body) {
            SquintVerdict::Covered { residual, .. } => (residual, 0.0, false),
            SquintVerdict::Anomalous {
                residual, quantile, ..
            } => (
                residual,
                ((residual - quantile) / quantile.max(0.1)) * 3.0,
                true,
            ),
            SquintVerdict::Abstain { residual, .. } => (residual.unwrap_or(0.0), 0.0, false),
        };

        out.push(EvalCase {
            label: format!("{rel}:{}", shape.name),
            sloc: shape.sloc,
            cc: shape.cc,
            max_nest: shape.max_nesting,
            heur_score,
            jepa_v2_score,
            ridge_score,
            ridge_excess,
            ridge_flag,
            squint_score,
            squint_excess,
            squint_flag,
        });
    }
}

fn collect_dir(
    root: &Path,
    ridge: &MaskedRidgeModel,
    squint: &SquintJepaModel,
    cap: usize,
) -> Vec<EvalCase> {
    let mut out = Vec::new();
    if !root.is_dir() {
        return out;
    }
    walk_eval(root, root, ridge, squint, cap, &mut out);
    out
}

fn walk_eval(
    root: &Path,
    dir: &Path,
    ridge: &MaskedRidgeModel,
    squint: &SquintJepaModel,
    cap: usize,
    out: &mut Vec<EvalCase>,
) {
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
            walk_eval(root, &path, ridge, squint, cap, out);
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
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        evaluate_file(rel, &text, ridge, squint, out, cap);
    }
}

fn compute_auroc(neg: &[f64], pos: &[f64]) -> f64 {
    if neg.is_empty() || pos.is_empty() {
        return 0.5;
    }
    let mut wins = 0.0;
    for &p in pos {
        for &n in neg {
            if p > n {
                wins += 1.0;
            } else if (p - n).abs() < 1e-12 {
                wins += 0.5;
            }
        }
    }
    wins / (neg.len() * pos.len()) as f64
}

fn print_split_row(label: &str, cases: &[EvalCase]) {
    let n = cases.len().max(1) as f64;
    let mean_sloc = cases.iter().map(|c| c.sloc as f64).sum::<f64>() / n;
    let heur_p = cases
        .iter()
        .filter(|c| c.heur_score >= HEURISTIC_THRESHOLD)
        .count() as f64
        * 100.0
        / n;
    let jepa_p = cases
        .iter()
        .filter(|c| c.jepa_v2_score >= JEPA_V2_THRESHOLD)
        .count() as f64
        * 100.0
        / n;
    let ridge_p = cases.iter().filter(|c| c.ridge_flag).count() as f64 * 100.0 / n;
    let squint_p = cases.iter().filter(|c| c.squint_flag).count() as f64 * 100.0 / n;
    let left = format!("| {label:<22} | {:>4} | {mean_sloc:>5.1}", cases.len());
    let right =
        format!(" | {heur_p:>5.1}% | {jepa_p:>5.1}% | {ridge_p:>5.1}% | {squint_p:>6.1}% |");
    println!("{left}{right}");
}

fn print_auroc_row(title: &str, neg: &[EvalCase], pos: &[EvalCase]) {
    let score_pair = |f: fn(&EvalCase) -> f64| {
        compute_auroc(
            &neg.iter().map(f).collect::<Vec<_>>(),
            &pos.iter().map(f).collect::<Vec<_>>(),
        )
    };
    let a_heur = score_pair(|c| c.heur_score);
    let a_jepa = score_pair(|c| c.jepa_v2_score);
    let a_ridge = score_pair(|c| c.ridge_score);
    let a_squint = score_pair(|c| c.squint_score);
    let base_plus_jepa = score_pair(|case| case.heur_score + 0.5 * case.jepa_v2_score);
    let base_plus_squint = score_pair(|case| case.heur_score + 0.5 * case.squint_excess);
    let base_plus_both =
        score_pair(|case| case.heur_score + 0.5 * case.squint_excess.max(case.ridge_excess));

    let left = format!("| {title:<32} | {a_heur:>5.3} | {a_jepa:>6.3} | {a_ridge:>5.3}");
    let right = format!(
        " | {a_squint:>6.3} | {base_plus_jepa:>6.3} | {base_plus_squint:>6.3} | {base_plus_both:>6.3} |"
    );
    println!("{left}{right}");
}

fn print_top_squint(title: &str, cases: &[EvalCase]) {
    let mut ranked: Vec<&EvalCase> = cases.iter().filter(|c| c.squint_flag).collect();
    ranked.sort_by(|a, b| b.squint_score.total_cmp(&a.squint_score));
    println!("\n=== TOP 5 SQUINT-JEPA FLAGS: {title} ===");
    for item in ranked.into_iter().take(5) {
        let meta = format!("sloc={} cc={} nest={}", item.sloc, item.cc, item.max_nest);
        let scores = format!(
            "heur={:.2} jepa2={:.2} ridge={:.2} squint={:.2}",
            item.heur_score, item.jepa_v2_score, item.ridge_score, item.squint_score
        );
        println!("  {:<42} | {meta:<21} | {scores}", item.label);
    }
}

fn eval_custom_dir(dir: &str, ridge: &MaskedRidgeModel, squint: &SquintJepaModel) {
    let cases = collect_dir(Path::new(dir), ridge, squint, 200);
    println!("\n=== DIR: {dir} ({} fns >= 10 SLOC) ===", cases.len());
    println!("| Function | SLOC | CC | Nest | Heur | JEPAv2 | Ridge | Squint |");
    println!("| --- | ---: | -: | ---: | ---: | ---: | ---: | ---: |");
    for c in &cases {
        let hf = if c.heur_score >= HEURISTIC_THRESHOLD {
            "*"
        } else {
            " "
        };
        let jf = if c.jepa_v2_score >= JEPA_V2_THRESHOLD {
            "*"
        } else {
            " "
        };
        let rf = if c.ridge_flag { "*" } else { " " };
        let sf = if c.squint_flag { "*" } else { " " };
        let left = format!(
            "| {:<38} | {:>4} | {:>2} | {:>4}",
            c.label, c.sloc, c.cc, c.max_nest
        );
        let right = format!(
            " | {:>3.1}{hf} | {:>5.2}{jf} | {:>4.2}{rf} | {:>5.2}{sf} |",
            c.heur_score, c.jepa_v2_score, c.ridge_score, c.squint_score
        );
        println!("{left}{right}");
    }
    for file in ["billing.py", "webhook.ts"] {
        let Ok(text) = std::fs::read_to_string(Path::new(dir).join(file)) else {
            continue;
        };
        for note in loki::fn_shape_model::check_fn_shape_outliers(file, &text) {
            println!("  [ADVISORY] {note}");
        }
        for note in loki::squint_jepa::check_squint_anomalies(file, &text) {
            println!("  [ADVISORY] {note}");
        }
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let ridge_json = std::fs::read_to_string("vendor/shape/fn_masked_ridge.json")?;
    let squint_json = std::fs::read_to_string("vendor/shape/squint_jepa_weights.json")?;
    let ridge = MaskedRidgeModel::from_json(&ridge_json).ok_or("parse fn_masked_ridge.json")?;
    let squint =
        SquintJepaModel::from_json(&squint_json).ok_or("parse squint_jepa_weights.json")?;

    let args: Vec<String> = std::env::args().collect();
    if args.get(1).is_some_and(|arg| arg == "--dirs") {
        for dir in args.iter().skip(2) {
            eval_custom_dir(dir, &ridge, &squint);
        }
        return Ok(());
    }

    let click = collect_dir(
        Path::new("/tmp/squint_corpus/click/src"),
        &ridge,
        &squint,
        300,
    );
    let requests = collect_dir(
        Path::new("/tmp/squint_corpus/requests/src"),
        &ridge,
        &squint,
        300,
    );
    let bytes_rs = collect_dir(
        Path::new("/tmp/squint_corpus/bytes/src"),
        &ridge,
        &squint,
        300,
    );
    let loki_holdout: Vec<EvalCase> = collect_dir(Path::new("src"), &ridge, &squint, 300)
        .into_iter()
        .skip(120)
        .collect();
    let zod = collect_dir(Path::new("/tmp/squint_corpus/zod"), &ridge, &squint, 300);

    let agent_root = Path::new("/home/bryan/Projects/personal/slop-code-bench/outputs/gpt-6.1-sol");
    let agent_base = agent_root.join("codex-0.159.2_just-solve_medium_20261204T2139");
    let mut agent_late = Vec::new();
    for rel_snap in [
        "recli/checkpoint_8/snapshot",
        "mvvault/checkpoint_6/snapshot",
        "datagate/checkpoint_7/snapshot",
        "meshctl/checkpoint_8/snapshot",
        "sith/checkpoint_6/snapshot",
    ] {
        agent_late.extend(collect_dir(
            &agent_base.join(rel_snap),
            &ridge,
            &squint,
            150,
        ));
    }

    let mut human_py = click.clone();
    human_py.extend(requests.clone());
    let agent_high_cc: Vec<EvalCase> = agent_late.iter().filter(|c| c.cc >= 10).cloned().collect();

    println!("=== 1. UNSEEN HUMAN OSS vs REAL AGENT CODE (FLAG RATES) ===");
    println!("| Split                  |  Fns |  SLOC |   Heur | JEPAv2 |  Ridge |  Squint |");
    println!("| ---                    | ---: |  ---: |   ---: |   ---: |   ---: |    ---: |");
    print_split_row("click (unseen Py)", &click);
    print_split_row("requests (unseen Py)", &requests);
    print_split_row("bytes (unseen Rust)", &bytes_rs);
    print_split_row("loki (holdout Rust)", &loki_holdout);
    print_split_row("zod (unseen TS)", &zod);
    print_split_row("agent late-cp (Py)", &agent_late);
    print_split_row("agent high-CC>=10 (Py)", &agent_high_cc);

    println!("\n=== 2. AUROC: STANDALONE vs JUDGE COMBOS (ALL & LENGTH-MATCHED) ===");
    let hdr_l = "| Comparison                       |  Heur | JEPAv2 | Ridge";
    let hdr_r = " | Squint | B+J2   | B+Sq   | B+Both |";
    println!("{hdr_l}{hdr_r}");
    println!(
        "| ---                              |  ---: |   ---: |  ---: |   ---: |   ---: |   ---: |   ---: |"
    );
    print_auroc_row("Human Py vs Agent Late (ALL)", &human_py, &agent_late);
    print_auroc_row("Human Py vs Agent High-CC>=10", &human_py, &agent_high_cc);

    for (bucket_name, lo, hi) in [
        ("Length-matched Small (10..25)", 10usize, 25usize),
        ("Length-matched Med   (26..60)", 26, 60),
        ("Length-matched Large (61+)", 61, 9999),
    ] {
        let neg: Vec<EvalCase> = human_py
            .iter()
            .filter(|c| c.sloc >= lo && c.sloc <= hi)
            .cloned()
            .collect();
        let pos: Vec<EvalCase> = agent_late
            .iter()
            .filter(|c| c.sloc >= lo && c.sloc <= hi)
            .cloned()
            .collect();
        print_auroc_row(bucket_name, &neg, &pos);
    }

    print_top_squint("Real Agent Late-CP (Py)", &agent_late);
    print_top_squint("Unseen Human TS (zod)", &zod);
    Ok(())
}
