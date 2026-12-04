//! 4-way head-to-head benchmark & evaluation of Loki code-shape models:
//! 1. Heuristic `shape::score_shape` (System-1 rules + color axis)
//! 2. Code-JEPA v2 (`jepa_z` from `shape::judge_file`)
//! 3. Function Masked Ridge + Mondrian (`vendor/shape/fn_masked_ridge.json`)
//! 4. 1D Squint-Test `conv1d` Patch-JEPA + Mondrian (`vendor/shape/squint_jepa_weights.json`)

use loki::fn_shape_model::{FnVerdict, MaskedRidgeModel};
use loki::py;
use loki::role_knn::LangFamily;
use loki::shape::{extract_function_bodies, judge_file, score_shape, shape_vector};
use loki::squint_jepa::{SquintJepaModel, SquintVerdict};
use std::error::Error;
use std::path::Path;
use std::time::Instant;

const MIN_EVAL_SLOC: usize = 10;
const HEURISTIC_THRESHOLD: f64 = 3.2;
const JEPA_V2_THRESHOLD: f64 = 2.0;

struct EvalCase {
    lang: LangFamily,
    label: String,
    sloc: usize,
    heur_score: f64,
    jepa_v2_score: f64,
    ridge_score: f64,
    ridge_flag: bool,
    ridge_abstain: bool,
    squint_score: f64,
    squint_flag: bool,
    squint_abstain: bool,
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

        let (ridge_score, ridge_flag, ridge_abstain) = match ridge.evaluate(lang, shape.sloc, &vec)
        {
            FnVerdict::Covered { residual, .. } => (residual, false, false),
            FnVerdict::Anomalous { residual, .. } => (residual, true, false),
            FnVerdict::Abstain { residual, .. } => (residual, false, true),
        };

        let (squint_score, squint_flag, squint_abstain) = match squint.evaluate(lang, body) {
            SquintVerdict::Covered { residual, .. } => (residual, false, false),
            SquintVerdict::Anomalous { residual, .. } => (residual, true, false),
            SquintVerdict::Abstain { residual, .. } => (residual.unwrap_or(0.0), false, true),
        };

        out.push(EvalCase {
            lang,
            label: format!("{rel}:{}", shape.name),
            sloc: shape.sloc,
            heur_score,
            jepa_v2_score,
            ridge_score,
            ridge_flag,
            ridge_abstain,
            squint_score,
            squint_flag,
            squint_abstain,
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

fn synthetic_slop_cases(ridge: &MaskedRidgeModel, squint: &SquintJepaModel) -> Vec<EvalCase> {
    let fixtures: [(&str, &str); 6] = [
        (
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
        (
            "copy_paste_stanza.py",
            concat!(
                "def normalize_payload(raw):\n",
                "    out = {}\n",
                "    if 'a' in raw and raw['a'] is not None:\n",
                "        val_a = str(raw['a']).strip().lower()\n",
                "        out['a'] = val_a if val_a else 'default_a'\n",
                "    if 'b' in raw and raw['b'] is not None:\n",
                "        val_b = str(raw['b']).strip().lower()\n",
                "        out['b'] = val_b if val_b else 'default_b'\n",
                "    if 'c' in raw and raw['c'] is not None:\n",
                "        val_c = str(raw['c']).strip().lower()\n",
                "        out['c'] = val_c if val_c else 'default_c'\n",
                "    if 'd' in raw and raw['d'] is not None:\n",
                "        val_d = str(raw['d']).strip().lower()\n",
                "        out['d'] = val_d if val_d else 'default_d'\n",
                "    if 'e' in raw and raw['e'] is not None:\n",
                "        val_e = str(raw['e']).strip().lower()\n",
                "        out['e'] = val_e if val_e else 'default_e'\n",
                "    return out\n",
            ),
        ),
        (
            "defensive_bloat.ts",
            concat!(
                "export function extractUser(input, fallback, opts, logger, metrics) {\n",
                "  if (!input || typeof input !== 'object') { return fallback; }\n",
                "  if (!input.user || typeof input.user !== 'object') { return fallback; }\n",
                "  if (!input.user.id || typeof input.user.id !== 'string') { return fallback; }\n",
                "  if (!input.user.email || typeof input.user.email !== 'string') { return fallback; }\n",
                "  if (!opts || typeof opts !== 'object') { return fallback; }\n",
                "  if (logger && typeof logger.info === 'function') { logger.info('ok'); }\n",
                "  if (metrics && typeof metrics.inc === 'function') { metrics.inc('u'); }\n",
                "  const id = input.user.id.trim().toLowerCase();\n",
                "  const email = input.user.email.trim().toLowerCase();\n",
                "  if (!id || !email) { return fallback; }\n",
                "  return { id, email };\n",
                "}\n",
            ),
        ),
        (
            "nested_loops.rs",
            concat!(
                "pub fn match_matrix(grid: &[Vec<Vec<i32>>], target: i32) -> usize {\n",
                "    let mut hits = 0;\n",
                "    for plane in grid {\n",
                "        for row in plane {\n",
                "            for cell in row {\n",
                "                if *cell == target {\n",
                "                    hits += 1;\n",
                "                } else if *cell == -target {\n",
                "                    hits += 2;\n",
                "                }\n",
                "            }\n",
                "        }\n",
                "    }\n",
                "    hits\n",
                "}\n",
            ),
        ),
    ];

    let mut out = Vec::new();
    for (file, code) in fixtures {
        evaluate_file(file, code, ridge, squint, &mut out, 32);
    }
    out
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
    let heur_f = cases
        .iter()
        .filter(|c| c.heur_score >= HEURISTIC_THRESHOLD)
        .count();
    let jepa_f = cases
        .iter()
        .filter(|c| c.jepa_v2_score >= JEPA_V2_THRESHOLD)
        .count();
    let ridge_f = cases.iter().filter(|c| c.ridge_flag).count();
    let ridge_a = cases.iter().filter(|c| c.ridge_abstain).count();
    let squint_f = cases.iter().filter(|c| c.squint_flag).count();
    let squint_a = cases.iter().filter(|c| c.squint_abstain).count();

    let h_pct = heur_f as f64 * 100.0 / n;
    let j_pct = jepa_f as f64 * 100.0 / n;
    let r_pct = ridge_f as f64 * 100.0 / n;
    let s_pct = squint_f as f64 * 100.0 / n;
    let h_col = format!("{heur_f:>3} ({h_pct:>4.1}%)");
    let j_col = format!("{jepa_f:>3} ({j_pct:>4.1}%)");
    let r_col = format!("{ridge_f:>3} ({r_pct:>4.1}%, a={ridge_a:<2})");
    let s_col = format!("{squint_f:>3} ({s_pct:>4.1}%, a={squint_a:<2})");
    println!(
        "| {label:<20} | {:>4} | {h_col:>11} | {j_col:>11} | {r_col:>21} | {s_col:>21} |",
        cases.len()
    );
}

fn print_auroc_row(title: &str, neg: &[EvalCase], pos: &[EvalCase]) {
    let a_heur = compute_auroc(
        &neg.iter().map(|c| c.heur_score).collect::<Vec<_>>(),
        &pos.iter().map(|c| c.heur_score).collect::<Vec<_>>(),
    );
    let a_jepa = compute_auroc(
        &neg.iter().map(|c| c.jepa_v2_score).collect::<Vec<_>>(),
        &pos.iter().map(|c| c.jepa_v2_score).collect::<Vec<_>>(),
    );

    let a_ridge = compute_auroc(
        &neg.iter().map(|c| c.ridge_score).collect::<Vec<_>>(),
        &pos.iter().map(|c| c.ridge_score).collect::<Vec<_>>(),
    );
    let a_squint = compute_auroc(
        &neg.iter().map(|c| c.squint_score).collect::<Vec<_>>(),
        &pos.iter().map(|c| c.squint_score).collect::<Vec<_>>(),
    );
    println!("| {title:<32} | {a_heur:>6.3} | {a_jepa:>7.3} | {a_ridge:>6.3} | {a_squint:>7.3} |");
}

fn main() -> Result<(), Box<dyn Error>> {
    let ridge_json = std::fs::read_to_string("vendor/shape/fn_masked_ridge.json")?;
    let squint_json = std::fs::read_to_string("vendor/shape/squint_jepa_weights.json")?;
    let ridge = MaskedRidgeModel::from_json(&ridge_json).ok_or("parse fn_masked_ridge.json")?;
    let squint =
        SquintJepaModel::from_json(&squint_json).ok_or("parse squint_jepa_weights.json")?;

    let click = collect_dir(
        Path::new("/tmp/squint_corpus/click/src"),
        &ridge,
        &squint,
        300,
    );
    let zod = collect_dir(Path::new("/tmp/squint_corpus/zod"), &ridge, &squint, 300);
    let loki_all = collect_dir(Path::new("src"), &ridge, &squint, 300);
    let loki_holdout: Vec<EvalCase> = loki_all.into_iter().skip(120).collect();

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
            120,
        ));
    }

    let synth = synthetic_slop_cases(&ridge, &squint);

    println!("=== 1. PER-SPLIT FLAG RATES (alpha=0.05 / default thresholds) ===");
    let header_left = "| Split                |  Fns | Heur >=3.2  | JEPAv2 >=2  ";
    let header_right = "| MaskedRidge (abstain) | SquintJEPA (abstain)  |";
    println!("{header_left}{header_right}");
    println!("| --- | ---: | ---: | ---: | ---: | ---: |");
    print_split_row("click (human Py)", &click);
    print_split_row("zod (human TS)", &zod);
    print_split_row("loki (human Rust)", &loki_holdout);
    print_split_row("agent late-cp (Py)", &agent_late);
    print_split_row("synthetic slop (6)", &synth);

    let mut human_all = Vec::new();
    for item in click.iter().chain(&zod).chain(&loki_holdout) {
        human_all.push(EvalCase {
            lang: item.lang,
            label: item.label.clone(),
            sloc: item.sloc,
            heur_score: item.heur_score,
            jepa_v2_score: item.jepa_v2_score,
            ridge_score: item.ridge_score,
            ridge_flag: item.ridge_flag,
            ridge_abstain: item.ridge_abstain,
            squint_score: item.squint_score,
            squint_flag: item.squint_flag,
            squint_abstain: item.squint_abstain,
        });
    }

    println!("\n=== 2. THRESHOLD-FREE AUROC (Higher = Better Separation) ===");
    println!("| Comparison                       |   Heur |  JEPAv2 |  Ridge |  Squint |");
    println!("| ---                              |   ---: |    ---: |   ---: |    ---: |");
    print_auroc_row("Human OSS vs Synthetic Slop", &human_all, &synth);
    print_auroc_row("Human Py (click) vs Agent Late", &click, &agent_late);

    println!("\n=== 3. SYNTHETIC SLOP PER-CASE BREAKDOWN ===");
    for case in &synth {
        let h = if case.heur_score >= HEURISTIC_THRESHOLD {
            "FLAG"
        } else {
            "miss"
        };
        let j = if case.jepa_v2_score >= JEPA_V2_THRESHOLD {
            "FLAG"
        } else {
            "miss"
        };
        let r = if case.ridge_flag {
            "FLAG"
        } else if case.ridge_abstain {
            "abst"
        } else {
            "miss"
        };
        let s = if case.squint_flag {
            "FLAG"
        } else if case.squint_abstain {
            "abst"
        } else {
            "miss"
        };
        println!(
            "  {:<36} | Heur={h}({:.2}) | JEPAv2={j}({:.2}) | Ridge={r}({:.2}) | Squint={s}({:.2})",
            case.label, case.heur_score, case.jepa_v2_score, case.ridge_score, case.squint_score
        );
    }

    let ridge_unique_agent = agent_late
        .iter()
        .filter(|c| {
            c.ridge_flag
                && c.heur_score < HEURISTIC_THRESHOLD
                && c.jepa_v2_score < JEPA_V2_THRESHOLD
        })
        .count();
    let squint_unique_agent = agent_late
        .iter()
        .filter(|c| {
            c.squint_flag
                && c.heur_score < HEURISTIC_THRESHOLD
                && c.jepa_v2_score < JEPA_V2_THRESHOLD
        })
        .count();
    println!("\n=== 4. COMPLEMENTARY CATCHES ON REAL AGENT CODE (missed by Heur + JEPAv2) ===");
    println!(
        "  MaskedRidge unique catches : {ridge_unique_agent} / {} agent fns",
        agent_late.len()
    );
    println!(
        "  SquintJEPA  unique catches : {squint_unique_agent} / {} agent fns",
        agent_late.len()
    );

    let t0 = Instant::now();
    let sample_code = std::fs::read_to_string("src/squint_jepa.rs")?;
    let sample_lines = py::splitlines(&sample_code, false);
    let sample_bodies = extract_function_bodies(&sample_lines);
    let mut fn_count = 0usize;
    let mut sink = 0.0;
    for _ in 0..50 {
        for (shape, body) in &sample_bodies {
            if shape.sloc < MIN_EVAL_SLOC || body.len() < 12 {
                continue;
            }
            let vec = shape_vector(shape);
            sink += ridge.score(&vec).residual;
            if let SquintVerdict::Covered { residual, .. }
            | SquintVerdict::Anomalous { residual, .. } = squint.evaluate(LangFamily::Rust, body)
            {
                sink += residual;
            }
            fn_count += 1;
        }
    }
    let total_us = t0.elapsed().as_secs_f64() * 1e6 / fn_count.max(1) as f64;
    println!("\n=== 5. FOOTPRINT & LATENCY ===");
    let ridge_kb = ridge_json.len() as f64 / 1024.0;
    let squint_kb = squint_json.len() as f64 / 1024.0;
    println!("  MaskedRidge: {ridge_kb:.1} KB | SquintJEPA: {squint_kb:.1} KB");
    println!("  Combined eval latency: {total_us:.1} us/fn (sink={sink:.1})");
    Ok(())
}
