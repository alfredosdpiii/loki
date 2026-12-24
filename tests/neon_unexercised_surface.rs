//! Integration and CLI tests for Feature 2:
//! - Split prod/test/doc churn accounting in `pre-pr` and `Stop` (`testgate::verify`)
//! - End-to-end `loki/unexercised-surface` enforcement and `rules.warn` demotion

use loki::config::Config;
use loki::obligations::{DEFERRED_STRUCTURAL_RULES, is_deferred_structural_note};
use loki::pre_pr::{
    ChurnCategory, DEFAULT_BLOCK_FILES, DEFAULT_BLOCK_LOC, DEFAULT_WARN_LOC, PrePrOptions,
    check_pr_size_budget, classify_churn_path, compute_churn_breakdown,
    compute_churn_breakdown_with_untracked, run_pre_pr,
};
use loki::proc::Deadline;
use loki::testgate;
use serde_json::json;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Command;

fn git(root: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(args)
        .current_dir(root)
        .output()
        .expect("git command");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn init_repo(root: &Path) {
    git(root, &["init", "-q", "-b", "main"]);
    git(root, &["config", "user.email", "test@example.com"]);
    git(root, &["config", "user.name", "Test"]);
    fs::create_dir_all(root.join("src")).expect("mkdir src");
    fs::create_dir_all(root.join("tests")).expect("mkdir tests");
    fs::create_dir_all(root.join("docs")).expect("mkdir docs");
    fs::write(
        root.join("src/base.py"),
        "def base_ok(x: int) -> int:\n    return x + 1\n",
    )
    .expect("write base");
    fs::write(
        root.join("tests/test_base.py"),
        "from src.base import base_ok\n\ndef test_base_ok():\n    assert base_ok(1) == 2\n",
    )
    .expect("write base test");
    git(root, &["add", "."]);
    git(root, &["commit", "-q", "-m", "init"]);
}

fn pre_pr_opts() -> PrePrOptions {
    PrePrOptions {
        base: "HEAD".to_string(),
        warn_loc: DEFAULT_WARN_LOC,
        block_loc: DEFAULT_BLOCK_LOC,
        block_files: DEFAULT_BLOCK_FILES,
        run_ci: false,
        stress_tests: false,
    }
}

fn pass_contract_config(extra_warn_rules: &[&str]) -> Config {
    serde_json::from_value(json!({
        "commands": { "contract": [["true"]] },
        "rules": { "warn": extra_warn_rules },
    }))
    .expect("valid contract config")
}

fn make_py_data_module(lines: usize) -> String {
    assert!(lines >= 5);
    let mut out = String::from("ITEMS = [\n");
    for i in 0..(lines - 4) {
        out.push_str(&format!("    \"item_{i}\",\n"));
    }
    out.push_str("]\ndef item_count() -> int:\n    return len(ITEMS)\n");
    assert_eq!(out.lines().count(), lines);
    out
}

fn make_py_test_module(lines: usize) -> String {
    assert!(lines >= 6);
    let mut out = String::from("from src.base import base_ok\nEXPECTED = [\n");
    for i in 0..(lines - 5) {
        out.push_str(&format!("    {i},\n"));
    }
    out.push_str("]\ndef test_items():\n    assert base_ok(len(EXPECTED)) > 0\n");
    assert_eq!(out.lines().count(), lines);
    out
}

fn make_doc_markdown(lines: usize) -> String {
    assert!(lines >= 2);
    let mut out = String::from("# Architecture Guide\n");
    for i in 1..lines {
        out.push_str(&format!("- Detail {i}\n"));
    }
    assert_eq!(out.lines().count(), lines);
    out
}

fn seed_unexercised_tp_repo(root: &Path) {
    init_repo(root);
    fs::write(
        root.join("src/client.py"),
        "\
def _fetch(url: str, strict: bool = True) -> str:
    if strict:
        return url.strip()
    return url

def load_users() -> str:
    return _fetch('https://example.com/users')

def load_posts() -> str:
    return _fetch('https://example.com/posts')
",
    )
    .expect("write python tp");
    fs::write(
        root.join("src/math.rs"),
        "\
fn scale(x: i32, factor: i32) -> i32 {
    x * factor
}

pub fn double_ten(a: i32, b: i32) -> i32 {
    scale(a, 10) + scale(b, 10)
}
",
    )
    .expect("write rust tp");
    fs::write(
        root.join("tests/test_surface.py"),
        "from src.client import load_users\n\ndef test_users():\n    assert load_users().startswith('https://')\n",
    )
    .expect("write test");
}

#[test]
fn classify_and_breakdown_split_prod_test_doc_and_other_without_double_counting() {
    assert_eq!(classify_churn_path("src/engine.rs"), ChurnCategory::Prod);
    assert_eq!(
        classify_churn_path("tests/test_engine.py"),
        ChurnCategory::Test
    );
    assert_eq!(classify_churn_path("src/app.spec.ts"), ChurnCategory::Test);
    assert_eq!(classify_churn_path("docs/guide.md"), ChurnCategory::Doc);
    assert_eq!(classify_churn_path("doc/notes.html"), ChurnCategory::Doc);
    assert_eq!(classify_churn_path("README"), ChurnCategory::Doc);
    assert_eq!(classify_churn_path("CHANGELOG.txt"), ChurnCategory::Doc);
    assert_eq!(classify_churn_path("LICENSE"), ChurnCategory::Doc);
    assert_eq!(classify_churn_path("CONTRIBUTING.rst"), ChurnCategory::Doc);
    assert_eq!(classify_churn_path("Cargo.toml"), ChurnCategory::Other);

    let dir = tempfile::tempdir().expect("tempdir");
    fs::create_dir_all(dir.path().join("src")).expect("mkdir src");
    fs::create_dir_all(dir.path().join("docs")).expect("mkdir docs");
    fs::write(dir.path().join("src/tracked.py"), make_py_data_module(20)).expect("write tracked");
    fs::write(dir.path().join("docs/untracked.md"), make_doc_markdown(15)).expect("write doc");

    let numstat = "12\t3\tsrc/tracked.py\n900\t100\tCargo.lock\n";
    let pure = compute_churn_breakdown(numstat);
    assert_eq!(pure.prod_files, 1);
    assert_eq!(pure.prod_loc, 15);
    assert_eq!(pure.total_files(), 1);
    assert_eq!(pure.total_loc(), 15);

    let changed = BTreeSet::from([
        "src/tracked.py".to_string(),
        "docs/untracked.md".to_string(),
        ".loki/state.json".to_string(),
    ]);
    let combined = compute_churn_breakdown_with_untracked(dir.path(), numstat, &changed);
    assert_eq!(combined.prod_files, 1);
    assert_eq!(
        combined.prod_loc, 15,
        "tracked file must not be double counted"
    );
    assert_eq!(combined.doc_files, 1);
    assert_eq!(combined.doc_loc, 15);
    assert_eq!(combined.total_files(), 2);
    assert_eq!(combined.total_loc(), 30);
}

#[test]
fn check_pr_size_budget_evaluates_thresholds_against_prod_churn_only() {
    let mixed = "300\t0\tsrc/feature.py\n1400\t0\ttests/test_feature.py\n500\t0\tdocs/guide.md\n";
    let (files, total_loc, blocking, warnings) = check_pr_size_budget(mixed, 1000, 3000, 50);
    assert_eq!(files, 3);
    assert_eq!(total_loc, 2200);
    assert!(blocking.is_empty(), "expected 0 blocking, got {blocking:?}");
    assert!(warnings.is_empty(), "expected 0 warnings, got {warnings:?}");

    let warn_case = "1100\t0\tsrc/big.py\n100\t0\ttests/test_big.py\n";
    let (_, _, warn_block, warn_msgs) = check_pr_size_budget(warn_case, 1000, 3000, 50);
    assert!(warn_block.is_empty(), "unexpected blocking: {warn_block:?}");
    assert!(
        warn_msgs.iter().any(|w| {
            w.contains("loki/pr-size-warn")
                && w.contains(
                    "prod 1100 LOC (1 files), test 100 LOC (1 files), doc 0 LOC (0 files)",
                )
        }),
        "expected split summary in pr-size-warn, got {warn_msgs:?}"
    );

    let block_case = "3100\t0\tsrc/huge.py\n";
    let (_, _, block_msgs, block_warns) = check_pr_size_budget(block_case, 1000, 3000, 50);
    assert!(
        block_warns.is_empty(),
        "unexpected warnings: {block_warns:?}"
    );
    assert!(
        block_msgs.iter().any(|b| {
            b.contains("loki/pr-too-large")
                && b.contains("prod 3100 LOC (1 files), test 0 LOC (0 files), doc 0 LOC (0 files)")
        }),
        "expected split summary in pr-too-large, got {block_msgs:?}"
    );
}

#[test]
fn pre_pr_report_and_cli_json_report_split_churn_without_penalizing_tests_or_docs() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    init_repo(root);
    fs::write(root.join("src/feature.py"), make_py_data_module(300)).expect("write prod");
    fs::write(
        root.join("tests/test_feature.py"),
        make_py_test_module(1400),
    )
    .expect("write test");
    fs::write(root.join("docs/guide.md"), make_doc_markdown(500)).expect("write doc");
    git(root, &["add", "."]);

    let report = run_pre_pr(root, &pre_pr_opts());
    assert_eq!(report.churn.prod_loc, 300);
    assert_eq!(report.churn.test_loc, 1400);
    assert_eq!(report.churn.doc_loc, 500);
    assert_eq!(report.total_loc, 2200);
    assert!(
        !report
            .warnings
            .iter()
            .any(|w| w.contains("loki/pr-size-warn"))
    );
    assert!(
        !report
            .blocking
            .iter()
            .any(|b| b.contains("loki/pr-too-large"))
    );

    let loki_bin = env!("CARGO_BIN_EXE_loki");
    let json_out = Command::new(loki_bin)
        .args(["--root", root.to_str().expect("utf8"), "pre-pr", "--json"])
        .output()
        .expect("run loki pre-pr --json");
    assert!(
        json_out.status.success(),
        "loki pre-pr --json failed: stdout={} stderr={}",
        String::from_utf8_lossy(&json_out.stdout),
        String::from_utf8_lossy(&json_out.stderr)
    );
    let parsed: serde_json::Value =
        serde_json::from_slice(&json_out.stdout).expect("parse pre-pr json");
    assert_eq!(parsed["passed"], true);
    assert_eq!(parsed["total_loc"], 2200);
    assert_eq!(parsed["prod_loc"], 300);
    assert_eq!(parsed["test_loc"], 1400);
    assert_eq!(parsed["doc_loc"], 500);
    assert_eq!(parsed["churn"]["prod_files"], 1);
    assert_eq!(parsed["churn"]["prod_loc"], 300);
    assert_eq!(parsed["churn"]["test_files"], 1);
    assert_eq!(parsed["churn"]["test_loc"], 1400);
    assert_eq!(parsed["churn"]["doc_files"], 1);
    assert_eq!(parsed["churn"]["doc_loc"], 500);

    let human_out = Command::new(loki_bin)
        .args(["--root", root.to_str().expect("utf8"), "pre-pr"])
        .output()
        .expect("run loki pre-pr");
    assert!(human_out.status.success());
    let summary = "prod 300 LOC (1 files), test 1400 LOC (1 files), doc 500 LOC (1 files)";
    assert!(String::from_utf8_lossy(&human_out.stdout).contains(summary));
    assert!(String::from_utf8_lossy(&human_out.stderr).contains(&format!("CHURN: {summary}")));
}

#[test]
fn split_churn_in_stop_gate_reports_breakdown_and_warns_only_on_prod_loc() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    init_repo(root);

    fs::write(root.join("src/small.py"), make_py_data_module(10)).expect("write small prod");
    fs::write(root.join("tests/test_big.py"), make_py_test_module(1200)).expect("write big test");
    let cfg = pass_contract_config(&[]);

    let rep = testgate::verify(root, &cfg, Deadline::after(30.0)).expect("stop verify");
    assert!(
        !rep.blocked(),
        "expected clean stop, got blocking={:?}",
        rep.blocking
    );
    assert!(
        rep.warnings.iter().any(|w| {
            w.contains("loki/churn-breakdown:")
                && w.contains("prod 10 LOC (1 files), test 1200 LOC (1 files), doc 0 LOC (0 files)")
        }),
        "expected loki/churn-breakdown with split counts, got {:?}",
        rep.warnings
    );
    assert!(
        !rep.warnings.iter().any(|w| w.contains("loki/pr-size-warn")),
        "1200 LOC of tests must not trigger pr-size-warn at Stop: {:?}",
        rep.warnings
    );

    fs::write(root.join("src/large_prod.py"), make_py_data_module(1050)).expect("write large prod");
    let large_rep = testgate::verify(root, &cfg, Deadline::after(30.0)).expect("stop verify large");
    assert!(
        large_rep
            .warnings
            .iter()
            .any(|w| { w.contains("loki/pr-size-warn") && w.contains("prod 1060 LOC (2 files)") }),
        "1060 LOC of prod must emit pr-size-warn at Stop, got {:?}",
        large_rep.warnings
    );
}

#[test]
fn unexercised_surface_blocks_python_and_rust_true_positives_in_pre_pr_and_stop() {
    assert!(DEFERRED_STRUCTURAL_RULES.contains(&"loki/unexercised-surface"));
    assert!(is_deferred_structural_note(
        "src/client.py:1: loki/unexercised-surface: internal `_fetch` parameter `strict` always uses its default across 2 call site(s)"
    ));

    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    seed_unexercised_tp_repo(root);

    let pre_pr_rep = run_pre_pr(root, &pre_pr_opts());
    assert!(
        pre_pr_rep
            .blocking
            .iter()
            .any(|b| b.contains("src/client.py:")
                && b.contains("loki/unexercised-surface")
                && b.contains("`_fetch`")),
        "expected Python loki/unexercised-surface in pre-pr blocking, got {:?}",
        pre_pr_rep.blocking
    );
    assert!(
        pre_pr_rep
            .blocking
            .iter()
            .any(|b| b.contains("src/math.rs:")
                && b.contains("loki/unexercised-surface")
                && b.contains("`scale`")),
        "expected Rust loki/unexercised-surface in pre-pr blocking, got {:?}",
        pre_pr_rep.blocking
    );

    let stop_rep =
        testgate::verify(root, &pass_contract_config(&[]), Deadline::after(30.0)).expect("stop");
    assert!(
        stop_rep
            .blocking
            .iter()
            .any(|b| b.contains("src/client.py:") && b.contains("loki/unexercised-surface")),
        "expected Python loki/unexercised-surface in Stop blocking, got {:?}",
        stop_rep.blocking
    );
    assert!(
        stop_rep
            .blocking
            .iter()
            .any(|b| b.contains("src/math.rs:") && b.contains("loki/unexercised-surface")),
        "expected Rust loki/unexercised-surface in Stop blocking, got {:?}",
        stop_rep.blocking
    );
}

#[test]
fn rules_warn_demotes_unexercised_surface_in_pre_pr_and_stop() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    seed_unexercised_tp_repo(root);
    fs::create_dir_all(root.join(".loki")).expect("mkdir .loki");
    fs::write(
        root.join(".loki/loki.json"),
        serde_json::to_string_pretty(&json!({
            "rules": { "warn": ["loki/unexercised-surface"] }
        }))
        .expect("json"),
    )
    .expect("write .loki/loki.json");

    let demoted_pre_pr = run_pre_pr(root, &pre_pr_opts());
    assert!(
        !demoted_pre_pr
            .blocking
            .iter()
            .any(|b| b.contains("loki/unexercised-surface")),
        "demoted rule must not block pre-pr: {:?}",
        demoted_pre_pr.blocking
    );
    assert!(
        demoted_pre_pr
            .warnings
            .iter()
            .any(|w| w.contains("loki/unexercised-surface") && w.contains("`_fetch`")),
        "demoted rule must emit in pre-pr warnings: {:?}",
        demoted_pre_pr.warnings
    );

    let demoted_stop = testgate::verify(
        root,
        &pass_contract_config(&["loki/unexercised-surface"]),
        Deadline::after(30.0),
    )
    .expect("stop demoted");
    assert!(
        !demoted_stop
            .blocking
            .iter()
            .any(|b| b.contains("loki/unexercised-surface")),
        "demoted rule must not block Stop: {:?}",
        demoted_stop.blocking
    );
    assert!(
        demoted_stop
            .warnings
            .iter()
            .any(|w| w.contains("loki/unexercised-surface") && w.contains("`scale`")),
        "demoted rule must emit in Stop warnings: {:?}",
        demoted_stop.warnings
    );
}

#[test]
fn unexercised_surface_ignores_public_apis_trait_impls_and_varied_params() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    init_repo(root);

    fs::write(
        root.join("src/api.py"),
        "\
def public_fetch(url: str, strict: bool = True) -> str:
    return url.strip() if strict else url

def _varied(x: int, factor: int = 2) -> int:
    return x * factor

def caller(a: int) -> int:
    _ = public_fetch('https://a.test')
    _ = public_fetch('https://b.test')
    return _varied(a, 2) + _varied(a, 5)
",
    )
    .expect("write python fp");
    fs::write(
        root.join("src/trait_impl.rs"),
        "\
pub trait Formatter {
    fn format_item(&self, value: i32, width: usize) -> String;
}

pub struct Plain;

impl Formatter for Plain {
    fn format_item(&self, value: i32, width: usize) -> String {
        format!(\"{value:0width$}\")
    }
}

pub fn render_pair(f: &Plain, a: i32, b: i32) -> String {
    format!(\"{},{}\", f.format_item(a, 4), f.format_item(b, 4))
}
",
    )
    .expect("write rust fp");
    fs::write(
        root.join("tests/test_api.py"),
        "from src.api import caller\n\ndef test_caller():\n    assert caller(3) == 21\n",
    )
    .expect("write test");

    let pre_pr_rep = run_pre_pr(root, &pre_pr_opts());
    assert!(
        !pre_pr_rep
            .blocking
            .iter()
            .any(|b| b.contains("loki/unexercised-surface")),
        "false positive in pre-pr: {:?}",
        pre_pr_rep.blocking
    );

    let stop_rep =
        testgate::verify(root, &pass_contract_config(&[]), Deadline::after(30.0)).expect("stop");
    assert!(
        !stop_rep
            .blocking
            .iter()
            .any(|b| b.contains("loki/unexercised-surface")),
        "false positive in Stop: {:?}",
        stop_rep.blocking
    );
}
