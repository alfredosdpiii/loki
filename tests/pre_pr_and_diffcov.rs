//! End-to-end integration tests for `loki pre-pr`, `diffcov`, and `pr_rules`.

use loki::diffcov;
use loki::pr_rules;
use loki::pre_pr;
use std::process::Command;

#[test]
fn pr_rules_catches_aqua_and_parser_studio_footguns_and_flakes() {
    let prod = "\
def handle(request, count_str):
    if not TASKS_OIDC_AUDIENCE:
        return None
    if count_str.isdigit():
        n = int(count_str)
    if request.content_type == \"application/json\":
        payload = await request.json()
    return json.dumps({'n': n, 'p': payload})
";
    let prod_hits = pr_rules::check_pr_rules("backend/app/export.py", Some(""), prod);
    for rule in [
        "loki/fail-open-guard",
        "loki/py-nonascii-isdigit",
        "loki/exact-content-type",
        "loki/uncapped-request-body",
        "loki/py-json-allow-nan",
    ] {
        assert!(
            prod_hits.iter().any(|h| h.contains(rule)),
            "expected {rule} in {prod_hits:?}"
        );
    }

    let test_src = "\
def test_flaky_worker():
    time.sleep(2)
    run_worker('/tmp/worker_state.db')
";
    let test_hits = pr_rules::check_pr_rules("tests/test_worker.py", Some(""), test_src);
    assert!(test_hits.iter().any(|h| h.contains("loki/flaky-test")));
    assert!(test_hits.iter().any(|h| h.contains("loki/mock-theater")));
}

#[test]
fn diffcov_blocks_uncovered_modified_branch_in_existing_file() {
    let diff = "\
+++ b/backend/app/main.py
@@ -4060,0 +4061,3 @@
+if status in (401, 403):
+    return _dead(row)
+return _retry(row)
";
    let cobertura = r#"
<coverage>
  <class filename="backend/app/main.py">
    <lines>
      <line number="4061" hits="1" branch="true" condition-coverage="50% (1/2)"/>
      <line number="4062" hits="0"/>
      <line number="4063" hits="1"/>
    </lines>
  </class>
</coverage>
"#;
    let added = diffcov::parse_diff_added_lines(diff);
    let cov = diffcov::parse_cobertura_xml(cobertura);
    let rep = diffcov::evaluate_diff_coverage(&added, &cov);
    let violations = diffcov::diff_coverage_violations(&rep, 80.0, 75.0);
    assert_eq!(violations.len(), 2);
    assert!(violations[0].contains("backend/app/main.py:4062"));
    assert!(violations[1].contains("branch 1/2"));
}

#[test]
fn pre_pr_cli_runs_and_emits_structured_json() {
    let dir = tempfile::tempdir().expect("tempdir");
    let loki_bin = env!("CARGO_BIN_EXE_loki");

    let help = Command::new(loki_bin)
        .args(["pre-pr", "--help"])
        .output()
        .expect("run loki pre-pr --help");
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("loki pre-pr"));

    let out = Command::new(loki_bin)
        .args([
            "--root",
            dir.path().to_str().expect("utf8"),
            "pre-pr",
            "--json",
        ])
        .output()
        .expect("run loki pre-pr --json");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid json output");
    assert_eq!(parsed["passed"], true);
}

#[test]
fn pre_pr_detects_deploy_spec_drift_and_stress_cmd() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::create_dir_all(dir.path().join("infra")).expect("mkdir infra");
    std::fs::write(
        dir.path().join("infra/trigger.yaml"),
        "args: ['run', 'services', 'update', '--image', '$IMG']\n",
    )
    .expect("write trigger");

    let (_, warnings) = pre_pr::check_wiring_and_manifests(
        dir.path(),
        &["scanner/cloudrun-service.yaml".into()],
        "",
    );
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("loki/deploy-spec-unapplied"))
    );

    let stress = pre_pr::changed_test_stress_cmd(&["tests/unit/test_queue.py".into()])
        .expect("python stress cmd");
    assert_eq!(stress[0], "pytest");
    assert!(stress.iter().any(|s| s == "--count=3"));
}
