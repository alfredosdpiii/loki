use loki::graph_jepa::{
    GRAPH_CTX_DIM, GRAPH_HIDDEN_CTX, GRAPH_HIDDEN_TGT, GRAPH_LATENT_DIM, GraphJepaModel, NODE_DIM,
    RepoGraph, check_graph_anomaly, check_graph_anomaly_diff, is_exempt_module,
    resolve_internal_edges, score_module,
};
use loki::shape::file_distribution;
use serde_json::json;
use std::time::Instant;

fn setup_sample_repo() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    std::fs::create_dir_all(root.join(".loki")).expect("mkdir .loki");
    std::fs::create_dir_all(root.join("src")).expect("mkdir src");
    std::fs::create_dir_all(root.join("pkg")).expect("mkdir pkg");
    std::fs::create_dir_all(root.join("web")).expect("mkdir web");

    std::fs::write(
        root.join("src/core.rs"),
        r##"pub fn compute_invoice_total(items: &[i64], tax_bps: i64) -> i64 {
    let mut subtotal = 0i64;
    for &item in items {
        if item > 0 {
            subtotal += item;
        }
    }
    let tax = (subtotal * tax_bps) / 10_000;
    subtotal + tax
}

pub fn validate_customer_record(name: &str, age: u32) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 120 {
        return false;
    }
    if age < 18 || age > 130 {
        return false;
    }
    trimmed.chars().all(|c| c.is_alphanumeric() || c == ' ')
}

pub fn format_ledger_entry(id: u64, amount: i64) -> String {
    let sign = if amount < 0 { "-" } else { "+" };
    let abs = amount.unsigned_abs();
    let dollars = abs / 100;
    let cents = abs % 100;
    format!("#{id}: {sign}${dollars}.{cents:02}")
}

pub fn normalize_currency_code(code: &str) -> String {
    let up = code.trim().to_ascii_uppercase();
    if up.len() == 3 && up.bytes().all(|b| b.is_ascii_alphabetic()) {
        up
    } else {
        String::from("USD")
    }
}
"##,
    )
    .expect("write src/core.rs");

    std::fs::write(
        root.join("src/mod.rs"),
        "pub mod core;\npub use crate::core::compute_invoice_total;\n",
    )
    .expect("write src/mod.rs");

    std::fs::write(
        root.join("pkg/engine.py"),
        r#"def calculate_discount(prices, rate):
    total = 0.0
    for p in prices:
        if p > 0:
            total += p
    discount = total * rate
    return max(0.0, total - discount)

def parse_order_header(raw):
    parts = [p.strip() for p in raw.split(",")]
    if len(parts) < 3:
        return None
    return {"id": parts[0], "customer": parts[1], "region": parts[2]}
"#,
    )
    .expect("write pkg/engine.py");

    std::fs::write(
        root.join("pkg/__init__.py"),
        "from .engine import calculate_discount, parse_order_header\n__all__ = ['calculate_discount', 'parse_order_header']\n",
    )
    .expect("write pkg/__init__.py");

    std::fs::write(
        root.join("web/api.ts"),
        r#"export function fetchUserProfile(id: string): Record<string, string> {
  const clean = id.trim();
  if (!clean) {
    throw new Error("missing id");
  }
  const slug = clean.toLowerCase();
  return { id: clean, url: `/users/${slug}` };
}

export function buildAuthHeaders(token: string, tenant: string): Record<string, string> {
  const headers: Record<string, string> = {};
  if (token.length > 0) {
    headers["Authorization"] = `Bearer ${token}`;
  }
  if (tenant.length > 0) {
    headers["X-Tenant"] = tenant;
  }
  return headers;
}
"#,
    )
    .expect("write web/api.ts");

    std::fs::write(
        root.join("web/index.ts"),
        "export { fetchUserProfile, buildAuthHeaders } from './api';\n",
    )
    .expect("write web/index.ts");

    dir
}

#[test]
fn feature_extraction_16d_and_48d_context() {
    let dir = setup_sample_repo();
    let root = dir.path();

    let caller_rs = r#"use crate::core::{compute_invoice_total, validate_customer_record};

pub fn run_billing(items: &[i64], name: &str, age: u32) -> i64 {
    if !validate_customer_record(name, age) {
        return 0;
    }
    let base = compute_invoice_total(items, 825);
    if base > 10_000 {
        base - 500
    } else {
        base
    }
}
"#;
    std::fs::write(root.join("src/billing.rs"), caller_rs).expect("write billing.rs");

    let rs_edges = resolve_internal_edges(root, "src/billing.rs", caller_rs);
    assert!(
        rs_edges.iter().any(|e| e == "src/core.rs"),
        "expected Rust crate:: edge to src/core.rs, got {rs_edges:?}"
    );
    let py_edges = resolve_internal_edges(
        root,
        "pkg/worker.py",
        "from .engine import calculate_discount\n",
    );
    assert!(
        py_edges.iter().any(|e| e == "pkg/engine.py"),
        "expected Python relative edge to pkg/engine.py, got {py_edges:?}"
    );
    let ts_edges = resolve_internal_edges(
        root,
        "web/client.ts",
        "import { fetchUserProfile } from './api';\n",
    );
    assert!(
        ts_edges.iter().any(|e| e == "web/api.ts"),
        "expected TS relative edge to web/api.ts, got {ts_edges:?}"
    );

    let graph = RepoGraph::build(root);
    let metrics = graph.node_metrics(root, "src/billing.rs", caller_rs);
    assert_eq!(metrics.features.len(), NODE_DIM);
    assert!(metrics.features.iter().all(|v| v.is_finite()));
    assert!(
        metrics.features[6] > 0.0,
        "out_degree feature should be > 0"
    );
    assert!((metrics.same_dir_edge_ratio - 1.0).abs() < 1e-6);
    assert!(metrics.external_call_density > 0.0);

    let ctx = graph.context_vector("src/billing.rs", &metrics.out_edges);
    assert_eq!(ctx.len(), GRAPH_CTX_DIM);
    assert!(ctx.iter().all(|v| v.is_finite()));
    assert_eq!(&ctx[NODE_DIM..2 * NODE_DIM], &graph.repo_mean);
}

#[test]
fn barrel_index_and_test_exemptions_have_zero_false_positives() {
    let dir = setup_sample_repo();
    let root = dir.path();

    let barrels = [
        (
            "src/mod.rs",
            "pub mod core;\npub use crate::core::compute_invoice_total;\n",
        ),
        (
            "src/lib.rs",
            "pub mod core;\npub use crate::core::format_ledger_entry;\n",
        ),
        (
            "pkg/__init__.py",
            "from .engine import calculate_discount\n",
        ),
        (
            "web/index.ts",
            "export { fetchUserProfile } from './api';\n",
        ),
        ("web/index.js", "export * from './api';\n"),
        ("web/index.tsx", "export * from './api';\n"),
        ("web/index.mjs", "export * from './api';\n"),
        ("src/empty.rs", "pub const MAX_ITEMS: usize = 100;\n"),
        (
            "src/reexport_only.rs",
            "pub use crate::core::compute_invoice_total;\npub use crate::core::format_ledger_entry;\npub use crate::core::normalize_currency_code;\npub fn id(x: i64) -> i64 { x }\n",
        ),
        (
            "tests/wrapper_test.rs",
            "use crate::core::*;\npub fn w1(a: &[i64]) -> i64 { compute_invoice_total(a, 0) }\npub fn w2(a: &str, b: u32) -> bool { validate_customer_record(a, b) }\npub fn w3(a: u64, b: i64) -> String { format_ledger_entry(a, b) }\npub fn w4(a: &str) -> String { normalize_currency_code(a) }\n",
        ),
    ];

    for (rel, body) in barrels {
        let dist = file_distribution(body);
        assert!(is_exempt_module(rel, &dist, 0.75), "{rel} should be exempt");
        let hit = check_graph_anomaly(root, rel, body);
        assert!(hit.is_none(), "unexpected false positive on {rel}: {hit:?}");
    }
}

#[test]
fn detects_synthetic_horizontal_passthrough_wrapper_sprawl() {
    let dir = setup_sample_repo();
    let root = dir.path();

    let wrapper_sprawl = r#"use crate::core::{
    compute_invoice_total,
    validate_customer_record,
    format_ledger_entry,
    normalize_currency_code,
};

pub fn invoice_wrapper(items: &[i64], tax: i64) -> i64 {
    compute_invoice_total(items, tax)
}

pub fn customer_wrapper(name: &str, age: u32) -> bool {
    validate_customer_record(name, age)
}

pub fn ledger_wrapper(id: u64, amount: i64) -> String {
    format_ledger_entry(id, amount)
}

pub fn currency_wrapper(code: &str) -> String {
    normalize_currency_code(code)
}
"#;

    let hit = check_graph_anomaly(root, "src/wrappers.rs", wrapper_sprawl);
    assert!(
        hit.is_some(),
        "expected loki/graph-anomaly on wrapper sprawl"
    );
    let msg = hit.unwrap();
    assert!(msg.contains("loki/graph-anomaly"), "msg={msg}");
    assert!(msg.contains("wrapper sprawl"), "msg={msg}");

    let diff_hit = check_graph_anomaly_diff(root, "src/wrappers.rs", "", wrapper_sprawl);
    assert!(
        diff_hit.is_some(),
        "expected diff-gated anomaly on new sprawl"
    );
    let no_regression =
        check_graph_anomaly_diff(root, "src/wrappers.rs", wrapper_sprawl, wrapper_sprawl);
    assert!(
        no_regression.is_none(),
        "unchanged sprawl should not re-trigger diff gate: {no_regression:?}"
    );

    let core_text = std::fs::read_to_string(root.join("src/core.rs")).expect("read core.rs");
    assert!(
        check_graph_anomaly(root, "src/core.rs", &core_text).is_none(),
        "cohesive core module should not be flagged"
    );
}

#[test]
fn cache_roundtrip_and_mlp_inference_under_5ms() {
    let dir = setup_sample_repo();
    let root = dir.path();

    let built = RepoGraph::build(root);
    built.save_cache(root).expect("save cache");
    assert!(root.join(".loki/graph.json").is_file());

    let loaded = RepoGraph::load_cache(root).expect("load fresh cache");
    assert_eq!(built.nodes.len(), loaded.nodes.len());
    for (k, v) in &built.nodes {
        let lv = loaded.nodes.get(k).expect("node in loaded cache");
        assert_eq!(v.out_edges, lv.out_edges);
        assert_eq!(v.in_edges, lv.in_edges);
        assert_eq!(v.exports, lv.exports);
        for (a, b) in v.features.iter().zip(&lv.features) {
            assert!((a - b).abs() < 1e-5);
        }
    }

    let layer = |in_d: usize, out_d: usize| {
        json!({
            "in": in_d,
            "out": out_d,
            "w": vec![0.02f32; in_d * out_d],
            "b": vec![0.0f32; out_d],
        })
    };
    let weights = json!({
        "version": 3,
        "ctx_mean": vec![0.0f32; GRAPH_CTX_DIM],
        "ctx_std": vec![1.0f32; GRAPH_CTX_DIM],
        "tgt_mean": vec![0.0f32; NODE_DIM],
        "tgt_std": vec![1.0f32; NODE_DIM],
        "ctx_l1": layer(GRAPH_CTX_DIM, GRAPH_HIDDEN_CTX),
        "ctx_l2": layer(GRAPH_HIDDEN_CTX, GRAPH_LATENT_DIM),
        "ema_l1": layer(NODE_DIM, GRAPH_HIDDEN_TGT),
        "ema_l2": layer(GRAPH_HIDDEN_TGT, GRAPH_LATENT_DIM),
        "pred_l1": layer(GRAPH_LATENT_DIM, GRAPH_HIDDEN_TGT),
        "pred_l2": layer(GRAPH_HIDDEN_TGT, GRAPH_LATENT_DIM),
        "clean_centroid": vec![0.0f32; GRAPH_LATENT_DIM],
        "val_mean": 0.1f32,
        "val_std": 0.05f32,
        "prior_mean": 0.1f32,
        "prior_std": 0.05f32,
    });
    let model = GraphJepaModel::from_str(&weights.to_string()).expect("parse 3284-float model");
    assert_eq!(model.param_count(), 3_284);

    let core_text = std::fs::read_to_string(root.join("src/core.rs")).expect("read core.rs");
    let _ = score_module(root, &loaded, "src/core.rs", &core_text, Some(&model));

    let iters = 50;
    let start = Instant::now();
    for _ in 0..iters {
        let graph = RepoGraph::load_or_build(root);
        let (e, _, _) = score_module(root, &graph, "src/core.rs", &core_text, Some(&model));
        assert!(e.is_finite());
    }
    let avg_ms = start.elapsed().as_secs_f64() * 1000.0 / iters as f64;
    assert!(
        avg_ms < 5.0,
        "warm-cache per-edit Graph-JEPA scoring took {avg_ms:.3}ms (budget < 5.0ms)"
    );
}
