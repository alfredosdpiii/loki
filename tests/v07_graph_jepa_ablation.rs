use loki::graph_jepa::RepoGraph;
use loki::graph_jepa::default_model;
use loki::graph_jepa::score_module_ablation;
use std::fs;
use tempfile::TempDir;

#[test]
fn ablation_rules_vs_model() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    fs::create_dir_all(root.join("src")).expect("mkdir src");

    for idx in 1..=6 {
        let content =
            format!("export function helper{idx}(x: number) {{\n  return x + {idx};\n}}\n");
        fs::write(root.join(format!("src/h{idx}.ts")), content).expect("write helper");
    }

    let facade_src = concat!(
        "import { helper1 } from './h1';\n",
        "export function pubA(x: number) { return helper1(x); }\n",
        "export function pubB(x: number) { return helper1(x + 1); }\n",
        "export function pubC(x: number) { return helper1(x + 2); }\n",
        "export function pubD(x: number) { return helper1(x + 3); }\n"
    );
    fs::write(root.join("src/facade.ts"), facade_src).expect("write facade");

    for caller in 1..=5 {
        let src = format!(
            concat!(
                "import {{ pubA }} from './facade';\n",
                "export function run{}(x: number) {{\n",
                "  let acc = pubA(x);\n",
                "  if (acc > 10) {{ acc -= 1; }}\n",
                "  if (acc > 20) {{ acc -= 2; }}\n",
                "  return acc;\n",
                "}}\n"
            ),
            caller
        );
        fs::write(root.join(format!("src/caller{caller}.ts")), src).expect("write caller");
    }

    let hub_src = concat!(
        "import { helper1 } from './h1';\n",
        "import { helper2 } from './h2';\n",
        "import { helper3 } from './h3';\n",
        "import { helper4 } from './h4';\n",
        "import { helper5 } from './h5';\n",
        "import { helper6 } from './h6';\n",
        "export function orchestrate(x: number) {\n",
        "  let a = helper1(x) + helper2(x);\n",
        "  let b = helper3(a) + helper4(a);\n",
        "  let c = helper5(b) + helper6(b);\n",
        "  if (c > 100) { return c - 10; }\n",
        "  if (c < 0) { return 0; }\n",
        "  return c;\n",
        "}\n"
    );
    fs::write(root.join("src/hub.ts"), hub_src).expect("write hub");

    let graph = RepoGraph::build(root);
    let model = default_model().expect("embedded graph-jepa model");

    // Intentional high-in-degree facade (in_edges == 5 > 3) must stay unflagged in all 4 variants.
    let facade = score_module_ablation(root, &graph, "src/facade.ts", facade_src, Some(model));
    assert!(!facade.rules_only_flagged, "{facade:?}");
    assert!(!facade.full_model_flagged, "{facade:?}");

    // High-out-degree orchestrator triggers rules_only (`architectural import drift`),
    // while `ctx_z` can be measured independently from `prior_z` and `heuristic_energy`.
    let hub = score_module_ablation(root, &graph, "src/hub.ts", hub_src, Some(model));
    assert!(
        hub.rules_only_flagged,
        "rules_only should flag 6-import hub: {hub:?}"
    );
    assert_eq!(hub.heuristic_smell, Some("architectural import drift"));
    assert!(hub.ctx_z.is_some() && hub.prior_z.is_some());
    assert_eq!(hub.rules_plus_ctx_flagged, hub.full_model_flagged);
}
