use loki::graph_jepa::RepoGraph;
use loki::graph_jepa::check_package_erosion;
use loki::mutate::Mutant;
use loki::mutate::Operator;
use loki::mutate::generate_mutants_for_file;
use loki::mutate::is_likely_equivalent_line;
use loki::mutate::killer_test_hint;
use std::collections::BTreeSet;
use std::time::Instant;
use tempfile::TempDir;

#[test]
fn incremental_graph_patch() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    std::fs::create_dir_all(root.join("pkg_a")).expect("mkdir pkg_a");
    std::fs::create_dir_all(root.join("pkg_b")).expect("mkdir pkg_b");

    let a_path = root.join("pkg_a/mod_a.py");
    let b_path = root.join("pkg_b/mod_b.py");
    std::fs::write(&a_path, "def alpha(x):\n    return x + 1\n").expect("write a");
    std::fs::write(&b_path, "def beta(x):\n    return x * 2\n").expect("write b");

    let mut graph = RepoGraph::build(root);
    assert!(graph.nodes["pkg_b/mod_b.py"].in_edges.is_empty());

    let updated_a = "from ..pkg_b.mod_b import beta\n\ndef alpha(x):\n    return beta(x) + 1\n";
    std::fs::write(&a_path, updated_a).expect("update a");

    let started = Instant::now();
    graph.update_file(root, "pkg_a/mod_a.py", updated_a);
    let elapsed_ms = started.elapsed().as_millis();
    assert!(elapsed_ms < 50, "incremental update took {elapsed_ms} ms");
    assert_eq!(
        graph.nodes["pkg_a/mod_a.py"].out_edges,
        vec!["pkg_b/mod_b.py"]
    );
    assert_eq!(
        graph.nodes["pkg_b/mod_b.py"].in_edges,
        vec!["pkg_a/mod_a.py"]
    );
}

#[test]
fn cross_package_cycle_detection() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    std::fs::create_dir_all(root.join("pkg_a")).expect("mkdir pkg_a");
    std::fs::create_dir_all(root.join("pkg_b")).expect("mkdir pkg_b");
    std::fs::create_dir_all(root.join("pkg_c")).expect("mkdir pkg_c");

    std::fs::write(
        root.join("pkg_a/a.ts"),
        "export function a() { return 1; }\n",
    )
    .expect("a");
    std::fs::write(
        root.join("pkg_b/b.ts"),
        "import { a } from '../pkg_a/a';\nexport function b() { return a(); }\n",
    )
    .expect("b");
    std::fs::write(
        root.join("pkg_c/c.ts"),
        "export function c() { return 3; }\n",
    )
    .expect("c");

    let graph = RepoGraph::build(root);

    let acyclic = check_package_erosion(&graph, "pkg_a/a.ts", &[], &["pkg_c/c.ts".to_string()]);
    assert!(
        acyclic.is_none(),
        "acyclic edge should not fire: {acyclic:?}"
    );

    let cyclic = check_package_erosion(&graph, "pkg_a/a.ts", &[], &["pkg_b/b.ts".to_string()])
        .expect("pkg_a -> pkg_b -> pkg_a cycle must be flagged");
    assert!(cyclic.contains("loki/package-cycle"), "{cyclic}");
    assert!(cyclic.contains("pkg_a -> pkg_b -> pkg_a"), "{cyclic}");
}

#[test]
fn equivalent_mutant_and_hint() {
    assert!(is_likely_equivalent_line("    logger.info('count >= 10')"));
    assert!(is_likely_equivalent_line(
        "    let s = format!(\"{x >= 1}\");"
    ));
    assert!(is_likely_equivalent_line("    println!(\"{}\", a == b);"));
    assert!(!is_likely_equivalent_line("    if total >= 100:"));

    let src = concat!(
        "def bill(total):\n",
        "    logger.info(total >= 100)\n",
        "    if total >= 100:\n",
        "        return True\n",
        "    return False\n"
    );
    let all_lines: BTreeSet<usize> = (1..=5).collect();
    let mutants = generate_mutants_for_file("billing.py", src, &all_lines);
    assert!(!mutants.iter().any(|m| m.line == 2), "{mutants:?}");

    let boundary_mutant = Mutant {
        file: "billing.py".into(),
        line: 42,
        operator: Operator::BoundaryFlip,
        before_line: "    if total >= 100:".into(),
        after_line: "    if total > 100:".into(),
        priority: 3,
    };
    let hint = killer_test_hint(&boundary_mutant, &["test_billing.py".into()]);
    assert_eq!(
        hint,
        "flipping >= to > at billing.py:42 survived test_billing.py — add a boundary assertion"
    );
}
