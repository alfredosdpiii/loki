//! Differential evaluation of `ctx_z` (neighbor surprise) vs `prior_z` (distance from clean
//! human OSS centroid) across 4 regimes:
//! 1. Clean human OSS modules (false-positive rate)
//! 2. Isolated AI slop inside a clean neighborhood
//! 3. Homogeneous / greenfield AI slop (slop surrounded by slop)
//! 4. Borderline / sub-threshold AI slop that slips under hard-coded heuristic cutoffs

use loki::graph_jepa::RepoGraph;
use loki::graph_jepa::default_model;
use loki::graph_jepa::score_module_ablation;
use std::fs;
use std::path::Path;
use tempfile::TempDir;

fn write_clean_module(path: &Path, name: &str, dep: Option<&str>) {
    let import = dep
        .map(|d| format!("import {{ {d} }} from './{d}';\n"))
        .unwrap_or_default();
    let call = dep
        .map(|d| format!("{d}(x)"))
        .unwrap_or_else(|| "x + 1".into());
    let src = format!(
        concat!(
            "{}export interface {}Config {{\n",
            "  limit: number;\n",
            "  strict: boolean;\n",
            "}}\n\n",
            "export function {}(x: number, cfg: {}Config): number {{\n",
            "  let total = {};\n",
            "  if (cfg.strict && total > cfg.limit) {{\n",
            "    total = cfg.limit;\n",
            "  }}\n",
            "  for (let i = 0; i < 3; i++) {{\n",
            "    total += i * 2;\n",
            "  }}\n",
            "  return total > 0 ? total : 0;\n",
            "}}\n"
        ),
        import, name, name, name, call
    );
    fs::write(path, src).expect("write clean module");
}

fn write_slop_wrapper_module(path: &Path, dep_a: &str, dep_b: &str, sym_a: &str, sym_b: &str) {
    let src = format!(
        concat!(
            "import {{ {sa} }} from './{a}';\n",
            "import {{ {sb} }} from './{b}';\n",
            "export function w1(x: number) {{ return {sa}(x); }}\n",
            "export function w2(x: number) {{ return {sb}(x); }}\n",
            "export function w3(x: number) {{ return {sa}(x + 1); }}\n",
            "export function w4(x: number) {{ return {sb}(x + 1); }}\n",
            "export function w5(x: number) {{ return {sa}(x + 2); }}\n",
            "export function w6(x: number) {{ return {sb}(x + 2); }}\n",
            "export function w7(x: number) {{ return {sa}(x + 3); }}\n",
            "export function w8(x: number) {{ return {sb}(x + 3); }}\n"
        ),
        a = dep_a,
        b = dep_b,
        sa = sym_a,
        sb = sym_b
    );
    fs::write(path, src).expect("write slop wrapper");
}

fn write_borderline_slop(path: &Path, dep_a: &str, dep_b: &str) {
    // 4 tiny functions + 2 medium functions -> passthrough=40% (< 50%), tiny=50% (< 60%),
    // out_deg=2 (< 5). Deliberately slips under every hard-coded heuristic threshold!
    let src = format!(
        concat!(
            "import {{ {a} }} from './{a}';\n",
            "import {{ {b} }} from './{b}';\n",
            "export function f1(x: number) {{ return {a}(x); }}\n",
            "export function f2(x: number) {{ return {b}(x); }}\n",
            "export function f3(x: number) {{ return {a}(x + 1); }}\n",
            "export function f4(x: number) {{ return {b}(x + 1); }}\n",
            "export function f5(x: number) {{\n",
            "  const a = x + 1;\n",
            "  const b = a + 2;\n",
            "  const c = b + 3;\n",
            "  const d = c + 4;\n",
            "  return d;\n",
            "}}\n",
            "export function f6(x: number) {{\n",
            "  const a = x * 2;\n",
            "  const b = a * 3;\n",
            "  const c = b * 4;\n",
            "  const d = c * 5;\n",
            "  return d;\n",
            "}}\n"
        ),
        a = dep_a,
        b = dep_b
    );
    fs::write(path, src).expect("write borderline slop");
}

fn eval_synthetic(label: &str, root: &Path, target_rel: &str) {
    let model = default_model().expect("embedded model");
    let graph = RepoGraph::build(root);
    let text = fs::read_to_string(root.join(target_rel)).expect("read target");
    let b = score_module_ablation(root, &graph, target_rel, &text, Some(model));
    println!(
        "| {:<34} | {:>5.2} | {:>6.2}σ | {:>7.2}σ | {:>5} | {:>6} | {:>8} |",
        label,
        b.heuristic_energy,
        b.ctx_z.unwrap_or(0.0),
        b.prior_z.unwrap_or(0.0),
        if b.rules_only_flagged { "FLAG" } else { "pass" },
        if b.raw_ctx_flagged { "FLAG" } else { "pass" },
        if b.raw_prior_flagged { "FLAG" } else { "pass" },
    );
}

fn eval_clean_oss(repos: &[&str]) {
    let model = default_model().expect("embedded model");
    let mut total = 0usize;
    let mut ctx_sum = 0.0f64;
    let mut prior_sum = 0.0f64;
    let mut raw_ctx_fp = 0usize;
    let mut raw_prior_fp = 0usize;
    let mut prior_only_fp = 0usize;
    let mut ctx_only_fp = 0usize;

    for repo in repos {
        let root = Path::new(repo);
        if !root.is_dir() {
            continue;
        }
        let graph = RepoGraph::build(root);
        for rel in graph.nodes.keys() {
            let Ok(text) = fs::read_to_string(root.join(rel)) else {
                continue;
            };
            let b = score_module_ablation(root, &graph, rel, &text, Some(model));
            if b.exempt {
                continue;
            }
            total += 1;
            ctx_sum += b.ctx_z.unwrap_or(0.0);
            prior_sum += b.prior_z.unwrap_or(0.0);
            if b.raw_ctx_flagged {
                raw_ctx_fp += 1;
            }
            if b.raw_prior_flagged {
                raw_prior_fp += 1;
            }
            if b.raw_prior_flagged && !b.raw_ctx_flagged {
                prior_only_fp += 1;
            }
            if b.raw_ctx_flagged && !b.raw_prior_flagged {
                ctx_only_fp += 1;
            }
        }
    }

    println!(
        "\n### Clean OSS Baseline ({total} non-exempt modules across {} repos)",
        repos.len()
    );
    println!(
        "- mean ctx_z = {:.3}σ | ungated ctx_z >= 3.0σ: {raw_ctx_fp}/{total} ({:.2}% FP)",
        ctx_sum / total.max(1) as f64,
        raw_ctx_fp as f64 * 100.0 / total.max(1) as f64
    );
    println!(
        "- mean prior_z = {:.3}σ | ungated prior_z >= 3.0σ: {raw_prior_fp}/{total} ({:.2}% FP)",
        prior_sum / total.max(1) as f64,
        raw_prior_fp as f64 * 100.0 / total.max(1) as f64
    );
    println!("- disagreements on clean OSS: ctx_only={ctx_only_fp}, prior_only={prior_only_fp}");
}

fn seed_clean_base() -> TempDir {
    let dir = TempDir::new().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    write_clean_module(&dir.path().join("src/a.ts"), "a", None);
    write_clean_module(&dir.path().join("src/b.ts"), "b", Some("a"));
    write_clean_module(&dir.path().join("src/c.ts"), "c", Some("b"));
    dir
}

fn seed_slop_base() -> TempDir {
    let dir = TempDir::new().unwrap();
    fs::create_dir_all(dir.path().join("src")).unwrap();
    write_slop_wrapper_module(&dir.path().join("src/s1.ts"), "s2", "s3", "w1", "w2");
    write_slop_wrapper_module(&dir.path().join("src/s2.ts"), "s1", "s3", "w1", "w2");
    write_slop_wrapper_module(&dir.path().join("src/s3.ts"), "s1", "s2", "w1", "w2");
    dir
}

fn main() {
    println!(
        "| Regime                             |  Heur |   ctx_z |  prior_z | Rules | RawCtx | RawPrior |"
    );
    println!(
        "| ---                                |  ---: |    ---: |     ---: |  ---: |   ---: |     ---: |"
    );

    let r1 = seed_clean_base();
    eval_synthetic("1. Clean file in clean repo", r1.path(), "src/c.ts");

    let r2 = seed_clean_base();
    write_slop_wrapper_module(&r2.path().join("src/slop.ts"), "a", "b", "a", "b");
    eval_synthetic("2. Isolated slop in clean repo", r2.path(), "src/slop.ts");

    let r3 = seed_slop_base();
    write_slop_wrapper_module(&r3.path().join("src/s4.ts"), "s1", "s2", "w1", "w2");
    eval_synthetic("3. Greenfield slop (slop+slop)", r3.path(), "src/s4.ts");

    let r4a = seed_clean_base();
    write_borderline_slop(&r4a.path().join("src/edge.ts"), "a", "b");
    eval_synthetic(
        "4a. Borderline slop (clean nbrs)",
        r4a.path(),
        "src/edge.ts",
    );

    let r4b = seed_slop_base();
    write_borderline_slop(&r4b.path().join("src/edge.ts"), "s1", "s2");
    eval_synthetic("4b. Borderline slop (slop nbrs)", r4b.path(), "src/edge.ts");

    eval_clean_oss(&[
        ".",
        "/tmp/squint_corpus/ripgrep",
        "/tmp/squint_corpus/serde",
        "/tmp/squint_corpus/flask",
        "/tmp/squint_corpus/httpx",
        "/tmp/squint_corpus/starlette",
        "/tmp/squint_corpus/hono",
        "/tmp/squint_corpus/zod",
    ]);
}
