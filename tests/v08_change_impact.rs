use loki::graph_jepa::RepoGraph;
use loki::impact::CochangeIndex;
use loki::impact::ImpactMode;
use loki::impact::format_impact_hint;
use loki::impact::parse_git_log_commits;
use loki::impact::rank_impact;
use std::fs;
use tempfile::TempDir;

#[test]
fn rank_callers_and_tests() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    fs::create_dir_all(root.join("src")).expect("mkdir src");
    fs::create_dir_all(root.join("tests")).expect("mkdir tests");

    fs::write(
        root.join("src/billing.py"),
        "def calc_total(x):\n    return x * 2\n",
    )
    .expect("write billing");
    fs::write(
        root.join("src/checkout.py"),
        "from .billing import calc_total\ndef run(x):\n    return calc_total(x)\n",
    )
    .expect("write checkout");
    fs::write(
        root.join("src/unrelated.py"),
        "def other():\n    return 42\n",
    )
    .expect("write unrelated");
    fs::write(
        root.join("tests/test_billing.py"),
        "def test_total():\n    assert True\n",
    )
    .expect("write test_billing");

    let graph = RepoGraph::build(root);
    let raw_log = concat!(
        "---COMMIT---\n",
        "src/billing.py\n",
        "src/checkout.py\n",
        "tests/test_billing.py\n",
        "---COMMIT---\n",
        "src/billing.py\n",
        "tests/test_billing.py\n"
    );
    let commits = parse_git_log_commits(raw_log);
    let cochange = CochangeIndex::from_commits(&commits);

    let all_files = vec![
        "src/billing.py".into(),
        "src/checkout.py".into(),
        "src/unrelated.py".into(),
        "tests/test_billing.py".into(),
    ];

    let top = rank_impact(
        &graph,
        &cochange,
        &all_files,
        "src/billing.py",
        3,
        ImpactMode::Combined,
    );
    assert_eq!(top.len(), 2, "{top:?}");
    assert_eq!(top[0].path, "src/checkout.py");
    assert_eq!(top[1].path, "tests/test_billing.py");
    assert!(top[1].is_test);

    let hint = format_impact_hint("src/billing.py", &top).expect("impact hint");
    assert!(hint.contains("loki[impact]"), "{hint}");
    assert!(hint.contains("src/checkout.py"), "{hint}");
    assert!(hint.contains("tests/test_billing.py"), "{hint}");
}

#[test]
fn skip_bulk_reformat_commits() {
    let bulk: Vec<String> = (0..25).map(|i| format!("src/f{i}.py")).collect();
    let cochange = CochangeIndex::from_commits(&[bulk]);
    assert_eq!(cochange.score("src/f0.py", "src/f1.py"), 0.0);
}

#[test]
fn preread_surfaces_impact_hint() {
    let tmp = TempDir::new().expect("tempdir");
    let root = tmp.path();
    fs::create_dir_all(root.join("src")).expect("mkdir src");
    fs::write(
        root.join("src/billing.py"),
        "def calc_total(x):\n    return x * 2\n",
    )
    .expect("write billing");
    fs::write(
        root.join("src/checkout.py"),
        "from .billing import calc_total\ndef run(x):\n    return calc_total(x)\n",
    )
    .expect("write checkout");

    let brief = loki::preread::read_context(root, &root.join("src/billing.py"), Some("sess-imp"))
        .expect("read_context should emit impact hint");
    assert!(brief.contains("loki[impact]"), "{brief}");
    assert!(brief.contains("src/checkout.py"), "{brief}");
}
