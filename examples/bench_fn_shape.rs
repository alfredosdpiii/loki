//! Repo-split evaluation of Function-Level Input-Space Masked Ridge + Mondrian Calibration.
//!
//! Strict 3-way split by repository:
//! - D_train: ripgrep, serde, flask, httpx, hono, kysely (clean human OSS)
//! - D_cal:   loki, starlette, valibot, elysia (disjoint Mondrian calibration at alpha=0.05)
//! - D_test:  zod (held-out human TS), slop-code-bench (agentic Python), synthetic slop fixtures

use loki::fn_shape_model::{FnSample, FnVerdict, MaskedRidgeModel};
use loki::role_knn::LangFamily;
use loki::shape::extract_shapes;
use std::error::Error;
use std::path::Path;
use std::time::Instant;

const MIN_FN_SLOC: usize = 10;

fn collect_repo_functions(repo_name: &str, root: &Path, cap: usize) -> Vec<FnSample> {
    let mut out = Vec::new();
    if !root.is_dir() {
        return out;
    }
    walk_dir(root, root, repo_name, cap, &mut out);
    out
}

fn walk_dir(root: &Path, dir: &Path, repo_name: &str, cap: usize, out: &mut Vec<FnSample>) {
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
            walk_dir(root, &path, repo_name, cap, out);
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
        if LangFamily::from_path(rel) == LangFamily::Other {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        for shape in extract_shapes(&text) {
            if shape.sloc < MIN_FN_SLOC {
                continue;
            }
            out.push(FnSample::from_shape(repo_name, rel, &shape));
            if out.len() >= cap {
                return;
            }
        }
    }
}

fn format_outlier_note(
    item: &FnSample,
    residual: f64,
    quantile: f64,
    p_value: f64,
    top_deviations: &[(String, f64)],
) -> String {
    let axes: Vec<String> = top_deviations
        .iter()
        .map(|(axis, err)| format!("{axis} ({err:+.1}σ)"))
        .collect();
    format!(
        "{}:{} (r={residual:.2} > q={quantile:.2}, p={p_value:.3}) — {}",
        item.rel_path,
        item.name,
        axes.join(", ")
    )
}

fn eval_split(label: &str, model: &MaskedRidgeModel, samples: &[FnSample]) {
    let (mut covered, mut anomalous, mut abstained) = (0usize, 0usize, 0usize);
    let mut res_sum = 0.0;
    let mut top_examples = Vec::new();

    for item in samples {
        let sloc = (item.features[0].exp() - 1.0).round().max(1.0) as usize;
        let verdict = model.evaluate(item.lang, sloc, &item.features);
        match verdict {
            FnVerdict::Covered { residual, .. } => {
                covered += 1;
                res_sum += residual;
            }
            FnVerdict::Anomalous {
                residual,
                quantile,
                p_value,
                top_deviations,
            } => {
                anomalous += 1;
                res_sum += residual;
                let note = format_outlier_note(item, residual, quantile, p_value, &top_deviations);
                if top_examples.len() < 3 {
                    top_examples.push(note);
                }
            }
            FnVerdict::Abstain { residual, .. } => {
                abstained += 1;
                res_sum += residual;
            }
        }
    }

    let total = samples.len().max(1);
    let mean_res = res_sum / total as f64;
    println!(
        "| {:<18} | {:>4} | {:>4} ({:>4.1}%) | {:>4} ({:>4.1}%) | {:>4} ({:>4.1}%) | {:>6.3} |",
        label,
        samples.len(),
        covered,
        covered as f64 * 100.0 / total as f64,
        anomalous,
        anomalous as f64 * 100.0 / total as f64,
        abstained,
        abstained as f64 * 100.0 / total as f64,
        mean_res,
    );
    for ex in top_examples {
        println!("  -> {ex}");
    }
}

fn synthetic_slop_samples() -> Vec<FnSample> {
    let cases = [
        (
            "arrow_nest.py",
            concat!(
                "def handle_event(req, cfg, ctx, state, flags):\n",
                "    if req is not None:\n",
                "        if cfg is not None:\n",
                "            if ctx is not None:\n",
                "                if state is not None:\n",
                "                    if flags is not None:\n",
                "                        try:\n",
                "                            for item in req:\n",
                "                                for sub in item:\n",
                "                                    if sub > 0:\n",
                "                                        state.append(sub)\n",
                "                        except Exception:\n",
                "                            pass\n",
                "    return state\n",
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
            "narrator_slop.rs",
            concat!(
                "pub fn process_batch(items: &[i32]) -> i32 {\n",
                "    // Initialize total to zero\n",
                "    let mut total = 0;\n",
                "    // Loop over each item in items\n",
                "    for item in items {\n",
                "        // Check if item is positive\n",
                "        if *item > 0 {\n",
                "            // Add item to total\n",
                "            total += *item;\n",
                "        }\n",
                "        // Check if item is negative\n",
                "        if *item < 0 {\n",
                "            // Subtract item from total\n",
                "            total -= *item;\n",
                "        }\n",
                "    }\n",
                "    // Return the final total\n",
                "    return total;\n",
                "}\n",
            ),
        ),
    ];

    let mut out = Vec::new();
    for (file, code) in cases {
        for shape in extract_shapes(code) {
            out.push(FnSample::from_shape("synthetic_slop", file, &shape));
        }
    }
    out
}

fn main() -> Result<(), Box<dyn Error>> {
    let train_repos = [
        ("ripgrep", "/tmp/squint_corpus/ripgrep"),
        ("serde", "/tmp/squint_corpus/serde"),
        ("flask", "/tmp/squint_corpus/flask"),
        ("httpx", "/tmp/squint_corpus/httpx"),
        ("hono", "/tmp/squint_corpus/hono"),
        ("kysely", "/tmp/squint_corpus/kysely"),
    ];
    let cal_repos = [
        ("loki", "."),
        ("starlette", "/tmp/squint_corpus/starlette"),
        ("valibot", "/tmp/squint_corpus/valibot"),
        ("elysia", "/tmp/squint_corpus/elysia"),
    ];

    let mut train = Vec::new();
    for (name, path) in train_repos {
        let items = collect_repo_functions(name, Path::new(path), 400);
        eprintln!("train {name}: {} fns", items.len());
        train.extend(items);
    }

    let mut cal = Vec::new();
    for (name, path) in cal_repos {
        let items = collect_repo_functions(name, Path::new(path), 300);
        eprintln!("cal   {name}: {} fns", items.len());
        cal.extend(items);
    }

    let t0 = Instant::now();
    let mut model = MaskedRidgeModel::fit_default(&train);
    model.calibrate_mondrian(&cal, 0.05);
    eprintln!(
        "Fitted MaskedRidgeModel on {} fns + calibrated on {} fns in {:.1} ms",
        train.len(),
        cal.len(),
        t0.elapsed().as_secs_f64() * 1000.0
    );

    let json = model.to_json()?;
    eprintln!("Serialized model size: {} bytes", json.len());

    let args: Vec<String> = std::env::args().collect();
    if let Some(pos) = args.iter().position(|arg| arg == "--export")
        && let Some(out_path) = args.get(pos + 1)
    {
        std::fs::write(out_path, &json)?;
        println!("Exported {} bytes to {out_path}", json.len());
        return Ok(());
    }

    println!("| Test Split         |  Fns | Covered      | Anomalous    | Abstained    | Mean r |");
    println!("| ---                | ---: | ---:         | ---:         | ---:         | ---:   |");
    for (name, path) in [
        ("zod (human TS)", "/tmp/squint_corpus/zod"),
        (
            "slop-code-bench",
            "/home/bryan/Projects/personal/slop-code-bench/src",
        ),
    ] {
        let items = collect_repo_functions(name, Path::new(path), 500);
        if !items.is_empty() {
            eval_split(name, &model, &items);
        }
    }
    let slop = synthetic_slop_samples();
    eval_split("synthetic_slop", &model, &slop);

    let t_bench = Instant::now();
    let reps = 1000usize;
    if let Some(sample) = train.first() {
        let mut sink = 0.0;
        for _ in 0..reps {
            sink += model.score(&sample.features).residual;
        }
        let us = t_bench.elapsed().as_secs_f64() * 1e6 / reps as f64;
        eprintln!("Inference latency: {us:.2} us/fn (sink={sink:.2})");
    }
    Ok(())
}
