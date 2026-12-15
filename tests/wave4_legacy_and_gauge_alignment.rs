//! Wave 4 legacy-repo regressions: the Stop gate keeps its HEAD baseline after the test run
//! exhausts the deadline, legacy complexity findings get a +3 ratchet, and `cc-gauge` shares
//! the CC limit of 15 with `slop-complexity` and `cognitive-load`.

use loki::cc_gauge::{DEFAULT_GAUGE_CC_LIMIT, analyze_python_gauge, check_cc_gauge};
use loki::config::Config;
use loki::pre_pr::{LEGACY_COMPLEXITY_RATCHET_DELTA, net_new_structural};
use loki::proc::Deadline;
use loki::testgate;
use serde_json::json;
use std::fs;
use std::path::Path;
use std::process::Command;

fn git(root: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(["-c", "user.name=t", "-c", "user.email=t@e.x"])
        .args(args)
        .current_dir(root)
        .output()
        .expect("git");
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

const LEGACY: &str = r#"
def load_archive(path):
    try:
        return read_tar(path)
    except Exception:
        return []


def process_items(items):
    for item in items:
        if item.active:
            if item.ready:
                run(item)
        if item.retry:
            retry(item)
"#;

const NET_NEW: &str = r#"

def load_index(path):
    try:
        return read_index(path)
    except Exception:
        return {}


def sweep(rows):
    for row in rows:
        if row.dirty:
            if row.locked:
                unlock(row)
        if row.stale:
            drop(row)
"#;

fn legacy_repo() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    git(root, &["init", "-q", "-b", "main"]);
    fs::create_dir_all(root.join("src")).expect("mkdir src");
    fs::create_dir_all(root.join("tests")).expect("mkdir tests");
    fs::write(root.join("src/legacy.py"), LEGACY).expect("write legacy");
    fs::write(
        root.join("tests/test_legacy.py"),
        "def test_doubles():\n    assert 2 * 2 == 4\n",
    )
    .expect("write test");
    git(root, &["add", "."]);
    git(root, &["commit", "-q", "-m", "legacy"]);
    dir
}

fn timing_out_contract() -> Config {
    serde_json::from_value(json!({ "commands": { "contract": [["sleep", "30"]] } }))
        .expect("config")
}

fn structural(blocking: &[String], rule: &str) -> Vec<String> {
    blocking
        .iter()
        .filter(|b| b.contains(rule))
        .cloned()
        .collect()
}

#[test]
fn stop_gate_keeps_head_baseline_after_tests_exhaust_the_deadline() {
    let dir = legacy_repo();
    let root = dir.path();
    fs::write(
        root.join("src/legacy.py"),
        format!("# surgical edit\n{LEGACY}\n\ndef helper(v):\n    return v * 2\n"),
    )
    .expect("edit legacy");

    let report =
        testgate::verify(root, &timing_out_contract(), Deadline::after(2.0)).expect("verify");
    assert!(
        report
            .blocking
            .iter()
            .any(|b| b.contains("loki/test-failure")),
        "the contract must time out and spend the caller's deadline: {:?}",
        report.blocking
    );
    for rule in ["loki/lossy-error-swallow", "loki/bumpy-road"] {
        assert!(
            structural(&report.blocking, rule).is_empty(),
            "pre-existing {rule} must not re-fire after a test timeout: {:?}",
            report.blocking
        );
    }
}

#[test]
fn stop_gate_still_flags_net_new_violations_after_tests_exhaust_the_deadline() {
    let dir = legacy_repo();
    let root = dir.path();
    fs::write(root.join("src/legacy.py"), format!("{LEGACY}{NET_NEW}")).expect("edit legacy");

    let report =
        testgate::verify(root, &timing_out_contract(), Deadline::after(2.0)).expect("verify");
    let lossy = structural(&report.blocking, "loki/lossy-error-swallow");
    let bumpy = structural(&report.blocking, "loki/bumpy-road");
    assert_eq!(
        lossy.len(),
        1,
        "only the net-new swallow may fire: {:?}",
        report.blocking
    );
    assert_eq!(
        bumpy.len(),
        1,
        "only the net-new bumpy road may fire: {:?}",
        report.blocking
    );
    assert!(
        bumpy[0].contains("`sweep`"),
        "net-new bumpy road must name `sweep`: {bumpy:?}"
    );
    assert!(
        !lossy[0].contains("src/legacy.py:4:"),
        "the legacy swallow at line 4 must stay baselined: {lossy:?}"
    );
}

fn cognitive_fn(ifs: usize) -> String {
    let mut s = String::from("def work(x):\n");
    for i in 0..ifs {
        s += &format!("    if x > {i}:\n        x -= 1\n");
    }
    s + "    return x\n"
}

fn cognitive_net_new(before_ifs: usize, after_ifs: usize) -> Vec<String> {
    let check = |src: &str| loki::cognitive::check_cognitive_load("app.py", src);
    let after = cognitive_fn(after_ifs);
    net_new_structural(Some(&cognitive_fn(before_ifs)), check(&after), check)
}

#[test]
fn legacy_cognitive_load_absorbs_two_branches_and_refires_at_three() {
    assert_eq!(LEGACY_COMPLEXITY_RATCHET_DELTA, 3);
    assert_eq!(
        loki::cognitive::check_cognitive_load("app.py", &cognitive_fn(18)).len(),
        1,
        "baseline function must already exceed the cognitive limit"
    );
    for delta in [0, 1, 2] {
        assert!(
            cognitive_net_new(18, 18 + delta).is_empty(),
            "+{delta} on a legacy cognitive-load function must be absorbed"
        );
    }
    let refired = cognitive_net_new(18, 21);
    assert_eq!(refired.len(), 1, "+3 must re-fire: {refired:?}");
    assert!(refired[0].contains("cognitive complexity 21"));

    let brand_new = cognitive_net_new(10, 16);
    assert_eq!(
        brand_new.len(),
        1,
        "a function newly crossing the gate must fire: {brand_new:?}"
    );
}

fn cog_note(cog: usize, live: usize) -> String {
    format!(
        "app.py:1: loki/cognitive-load: `work` has cognitive complexity {cog} (limit 15), peak live locals {live}, 0 mutated locals | Fix: x"
    )
}

#[test]
fn legacy_cognitive_load_live_locals_ratchet() {
    let before = vec![cog_note(20, 10)];
    for (live, fires) in [(11, false), (12, false), (13, true)] {
        let out = net_new_structural(Some("legacy"), vec![cog_note(20, live)], |_| before.clone());
        assert_eq!(
            !out.is_empty(),
            fires,
            "peak live locals 10 -> {live} must {}fire: {out:?}",
            if fires { "" } else { "not " }
        );
    }
}

fn gauge_src(main_ifs: usize, helper_ifs: usize) -> String {
    let mut s = String::from("def main(ctx, flag):\n    total = 0\n");
    for i in 0..main_ifs {
        s += &format!("    if ctx.m{i} > total:\n        total += {i}\n");
    }
    s += "    return _collect(ctx, total)\n\ndef _collect(ctx, total):\n";
    for i in 0..helper_ifs {
        s += &format!("    if ctx.h{i} > total:\n        total -= {i}\n");
    }
    s + "    return total\n"
}

fn main_effective_cc(src: &str) -> usize {
    analyze_python_gauge(src)
        .into_iter()
        .find(|g| g.name == "main")
        .expect("main gauge")
        .effective_cc
}

fn gauge_net_new(before: &str, after: &str) -> Vec<String> {
    let check = |src: &str| check_cc_gauge("src/app.py", src, DEFAULT_GAUGE_CC_LIMIT);
    net_new_structural(Some(before), check(after), check)
}

#[test]
fn legacy_cc_gauge_absorbs_two_branches_and_refires_at_three() {
    let legacy = gauge_src(4, 13);
    assert_eq!(main_effective_cc(&legacy), 18);
    for main_ifs in [5, 6] {
        let after = gauge_src(main_ifs, 13);
        assert!(
            gauge_net_new(&legacy, &after).is_empty(),
            "CC* 18 -> {} on legacy `main` must be absorbed",
            main_effective_cc(&after)
        );
    }
    let after = gauge_src(7, 13);
    assert_eq!(main_effective_cc(&after), 21);
    let refired = gauge_net_new(&legacy, &after);
    assert_eq!(refired.len(), 1, "CC* 18 -> 21 must re-fire: {refired:?}");

    let brand_new = gauge_net_new(&gauge_src(1, 6), &gauge_src(2, 13));
    assert_eq!(
        brand_new.len(),
        1,
        "`main` newly crossing the gauge limit must fire: {brand_new:?}"
    );
}

#[test]
fn cc_gauge_limit_matches_slop_and_cognitive_gates() {
    assert_eq!(DEFAULT_GAUGE_CC_LIMIT, 15);
    assert_eq!(
        DEFAULT_GAUGE_CC_LIMIT,
        loki::cognitive::DEFAULT_COGNITIVE_LIMIT
    );

    let at_limit = gauge_src(2, 12);
    assert_eq!(main_effective_cc(&at_limit), 15);
    assert!(
        check_cc_gauge("src/app.py", &at_limit, DEFAULT_GAUGE_CC_LIMIT).is_empty(),
        "CC* == 15 must pass"
    );

    let over = gauge_src(2, 13);
    assert_eq!(main_effective_cc(&over), 16);
    let hits = check_cc_gauge("src/app.py", &over, DEFAULT_GAUGE_CC_LIMIT);
    assert!(
        hits.iter()
            .any(|h| h.contains("loki/cc-gauge") && h.contains("`main`")),
        "CC* == 16 must trigger cc-gauge: {hits:?}"
    );
}
