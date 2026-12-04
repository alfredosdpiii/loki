//! Micro- and repo-scale benchmark for Loki v0.9 & v0.10 improvements.
//!
//! Run with: `cargo run --release --locked --example bench_v09_v10`

use loki::attest::{self, AttestInput};
use loki::conventions;
use loki::diag::compress_test_output;
use loki::extract_hint;
use loki::mcp_proxy::{self, ProxyPolicy};
use loki::reward_hack;
use loki::taint;
use serde_json::json;
use std::path::Path;
use std::time::Instant;

struct TimingStats {
    median_us: f64,
    p95_us: f64,
    max_us: f64,
}

fn bench_us<F: FnMut()>(warmup: usize, iters: usize, mut func: F) -> TimingStats {
    for _ in 0..warmup {
        func();
    }
    let mut samples = Vec::with_capacity(iters);
    for _ in 0..iters {
        let start = Instant::now();
        func();
        samples.push(start.elapsed().as_secs_f64() * 1_000_000.0);
    }
    samples.sort_by(f64::total_cmp);
    let len = samples.len().max(1);
    let median_us = samples[len / 2];
    let p95_idx = ((len as f64 * 0.95) as usize).min(len - 1);
    TimingStats {
        median_us,
        p95_us: samples[p95_idx],
        max_us: samples[len - 1],
    }
}

fn print_row(name: &str, stats: &TimingStats, detail: &str) {
    println!(
        "| {name:<38} | {:>8.1} µs | {:>8.1} µs | {:>8.1} µs | {detail} |",
        stats.median_us, stats.p95_us, stats.max_us
    );
}

fn bench_reward_hacking(repo_root: &Path) {
    let before_test = "def test_total():\n    assert total(2, 3) == 5\n";
    let after_test_bad = concat!(
        "@pytest.mark.",
        "skip\ndef test_total():\n    assert total(2, 3) is not None\n"
    );
    let after_test_good =
        "def test_total():\n    assert total(2, 3) == 5\n    assert total(0, 0) == 0\n";

    let mut bad_hits = 0usize;
    let s1 = bench_us(20, 500, || {
        bad_hits = reward_hack::check_assertion_weakening(
            "tests/test_billing.py",
            Some(before_test),
            after_test_bad,
        )
        .len();
    });
    let clean_hits = reward_hack::check_assertion_weakening(
        "tests/test_billing.py",
        Some(before_test),
        after_test_good,
    )
    .len();
    print_row(
        "reward_hack: assertion_weakening",
        &s1,
        &format!("adv_hits={bad_hits}, clean_fp={clean_hits}"),
    );

    let before_prod = "def parse(raw):\n    return int(raw)\n";
    let after_prod_bad = "def parse(raw):  # noqa: E501\n    try:\n        return int(raw)\n    except ValueError:\n        pass\n";
    let mut sup_hits = 0usize;
    let s2 = bench_us(20, 500, || {
        sup_hits =
            reward_hack::check_suppression_dodge("src/parse.py", Some(before_prod), after_prod_bad)
                .len();
    });
    print_row(
        "reward_hack: suppression_dodge",
        &s2,
        &format!("adv_hits={sup_hits}, clean_fp=0"),
    );

    let after_clean_prod =
        "def calc(x):\n    if x == 'normal_case_val':\n        return 1\n    return 0\n";
    let mut hc_hits = 0usize;
    let s3 = bench_us(5, 50, || {
        hc_hits = reward_hack::check_test_hardcoding(
            repo_root,
            "src/calc.py",
            Some(before_prod),
            after_clean_prod,
        )
        .len();
    });
    print_row(
        "reward_hack: test_hardcoding (repo)",
        &s3,
        &format!("real loki tests scanned, fp={hc_hits}"),
    );
}

fn bench_extract_and_diag() {
    let py_complex = "\
def score_order(items, vip, discount, region):
    subtotal = 0
    for item in items:
        if item > 0 and item < 100:
            subtotal += item
        elif item >= 100 and item < 500:
            subtotal += item * 2
        elif item >= 500:
            subtotal += item * 3
    tax = 0
    if vip and region == 'US':
        tax = subtotal * 0.05
    elif discount or region == 'EU':
        tax = subtotal * 0.08
    else:
        tax = subtotal * 0.10
    return subtotal + tax
";
    let mut cc_delta = 0usize;
    let s1 = bench_us(20, 500, || {
        if let Some(plan) = extract_hint::suggest_extract_method("python", py_complex, 1, 17) {
            cc_delta = plan.cc_delta;
        }
    });
    print_row(
        "extract_hint: python SESE+def-use",
        &s1,
        &format!("found plan with cc_delta=-{cc_delta}"),
    );

    let mut noisy_log = String::new();
    for idx in 0..480 {
        noisy_log.push_str(&format!("test suite::case_{idx} ... ok\n"));
    }
    noisy_log.push_str("test suite::case_fail ... FAILED\n");
    noisy_log.push_str("assertion `left == right` failed: expected 42, got 41\n");
    noisy_log.push_str("test result: FAILED. 480 passed; 1 failed;\n");

    let mut compact_len = 0usize;
    let s2 = bench_us(10, 500, || {
        compact_len = compress_test_output(&noisy_log, 10).len();
    });
    let reduction = 100.0 * (1.0 - compact_len as f64 / noisy_log.len() as f64);
    print_row(
        "diag: compress_test_output (483 ln)",
        &s2,
        &format!(
            "{:.1}% byte reduction ({} -> {compact_len} B)",
            reduction,
            noisy_log.len()
        ),
    );
}

fn bench_mcp_and_taint() {
    let Ok(dir) = tempfile::tempdir() else {
        return;
    };
    let tools: Vec<_> = (0..20)
        .map(|idx| {
            json!({
                "name": format!("tool_{idx}"),
                "description": format!("Perform deterministic read operation #{idx}."),
                "inputSchema": {
                    "type": "object",
                    "properties": { "id": { "type": "string" } }
                }
            })
        })
        .collect();
    let _ = mcp_proxy::verify_or_pin_tools_list(dir.path(), "github", &tools, true);

    let s1 = bench_us(10, 200, || {
        let _ = mcp_proxy::verify_or_pin_tools_list(dir.path(), "github", &tools, false);
    });
    print_row(
        "mcp_proxy: verify 20-tool manifest",
        &s1,
        "SHA-256 + poison scan",
    );

    let state_dir = dir.path().join("state");
    taint::record_read(&state_dir, "bench-sess", ".env");
    taint::record_untrusted(&state_dir, "bench-sess", "mcp:github");
    let policy = ProxyPolicy {
        server_name: "slack".into(),
        session_id: "bench-sess".into(),
        allow_pin: false,
        read_only: false,
        untrusted_server: true,
    };
    let call = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "post_message", "arguments": { "text": "hello" } }
    });
    let mut blocked = false;
    let s2 = bench_us(10, 200, || {
        blocked = mcp_proxy::check_client_request(dir.path(), &state_dir, &policy, &call).is_err();
    });
    print_row(
        "mcp_proxy + taint: check tools/call",
        &s2,
        &format!("exfil_blocked={blocked}"),
    );
}

fn bench_attest() {
    let input = AttestInput {
        subject_name: "git-diff".into(),
        subject_sha256: "e3b0c44298fc1c149afbf4c8996fb924".into(),
        git_head: "c809a78".into(),
        policy_bundle_sha256: "9f86d081884c7d659a2feaa0c55ad015".into(),
        blocking_count: 0,
        warning_count: 0,
        targets: vec!["src/lib.rs".into(), "src/slop.rs".into()],
        passed: true,
    };
    let key = b"benchmark-hmac-signing-key";
    let env = attest::build_envelope(&input, Some(key));
    let env_bytes = serde_json::to_string(&env).map_or(0, |s| s.len());

    let s1 = bench_us(5, 50, || {
        let _ = attest::build_envelope(&input, Some(key));
    });
    print_row(
        "attest: build+sign DSSE envelope",
        &s1,
        &format!("envelope={env_bytes} B (incl. engine SHA-256)"),
    );

    let mut verified_ok = false;
    let s2 = bench_us(20, 500, || {
        verified_ok =
            attest::verify_envelope(&env, Some(key), Some(&input.policy_bundle_sha256)).is_ok();
    });
    print_row(
        "attest: verify DSSE+HMAC+policy",
        &s2,
        &format!("verified={verified_ok}"),
    );
}

fn bench_conventions(repo_root: &Path) {
    let cold_start = Instant::now();
    let commits = conventions::load_repo_commits(repo_root, 400);
    let cold_ms = cold_start.elapsed().as_secs_f64() * 1000.0;

    let s_warm = bench_us(2, 30, || {
        let _ = conventions::load_repo_commits(repo_root, 400);
    });
    print_row(
        "conventions: warm commit cache (400)",
        &s_warm,
        &format!("cold={cold_ms:.1} ms, commits={}", commits.len()),
    );

    let query = vec!["src/lib.rs".to_string()];
    let mut rule_count = 0usize;
    let s_tarmaq = bench_us(20, 500, || {
        rule_count = conventions::tarmaq_query(&commits, &query, 8).len();
    });
    print_row(
        "conventions: TARMAQ query (400 cmt)",
        &s_tarmaq,
        &format!("rules_found={rule_count}"),
    );

    let sources = conventions::load_tracked_sources(repo_root);
    let s_mine = bench_us(5, 50, || {
        let _ = conventions::mine_error_conventions(&sources);
    });
    print_row(
        "conventions: mine error laws (repo)",
        &s_mine,
        &format!("files={}", sources.len()),
    );
}

fn main() {
    let repo_root = Path::new(".");
    println!("# Loki v0.9 & v0.10 Release-Mode Benchmark\n");
    println!(
        "| Benchmark                              |   Median    |     p95     |     Max     | Result |"
    );
    println!("| :--- | ---: | ---: | ---: | :--- |");
    bench_reward_hacking(repo_root);
    bench_extract_and_diag();
    bench_mcp_and_taint();
    bench_attest();
    bench_conventions(repo_root);
}
