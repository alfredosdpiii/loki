use loki::datamodel::check_lossy_error_boundary;
use loki::pre_pr::{
    PrePrOptions, check_diff_scatteredness, check_pr_size_budget, check_test_mock_inflation,
    run_pre_pr,
};
use loki::run;
use std::path::Path;
use std::process::Command;

fn git(dir: &Path, args: &[&str]) {
    let status = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "test")
        .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
        .env("GIT_COMMITTER_NAME", "test")
        .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
        .status()
        .expect("git runs");
    assert!(status.success(), "git {args:?} failed");
}

#[test]
fn lossy_error_boundary_flags_spruce_bool_validator_and_respects_before() {
    let spruce_validator = "\
import sys

def validate_job(job: dict) -> bool:
    if 'when' not in job:
        print('missing when', file=sys.stderr)
        return False
    return True
";
    let hits = check_lossy_error_boundary("scheduler/jobs.py", "", spruce_validator);
    assert_eq!(hits.len(), 1, "expected 1 finding, got {hits:?}");
    assert_eq!(hits[0].rule, "loki/lossy-error-boundary");
    assert!(
        hits[0].message.contains("validate_job"),
        "expected function name in message: {:?}",
        hits[0]
    );

    let unchanged =
        check_lossy_error_boundary("scheduler/jobs.py", spruce_validator, spruce_validator);
    assert!(
        unchanged.is_empty(),
        "pre-existing lossy boundary must not fire net-new: {unchanged:?}"
    );

    let second = "\
def check_schedule(spec):
    if not spec:
        print('empty spec')
        return False
    return True
";
    let with_second = format!("{spruce_validator}\n{second}");
    let net_new = check_lossy_error_boundary("scheduler/jobs.py", spruce_validator, &with_second);
    assert_eq!(
        net_new.len(),
        1,
        "only new function should fire: {net_new:?}"
    );
    assert!(
        net_new[0].message.contains("check_schedule"),
        "expected check_schedule in {net_new:?}"
    );
}

#[test]
fn lossy_error_boundary_allows_structured_and_raising_validators() {
    let raising_py = "\
import logging

def validate_job(job: dict) -> None:
    if 'when' not in job:
        logging.error('missing when')
        raise ValueError('missing when')

def check_tuple(job: dict):
    if 'when' not in job:
        logging.warning('missing when')
        return False, 'missing when'
    return True, ''
";
    let py_hits = check_lossy_error_boundary("scheduler/jobs.py", "", raising_py);
    assert!(
        py_hits.is_empty(),
        "raising and tuple-returning validators must pass: {py_hits:?}"
    );

    let rust_src = "\
pub fn validate_ok(raw: &str) -> Result<(), String> {
    if raw.is_empty() {
        eprintln!(\"empty input\");
        return Err(\"empty\".into());
    }
    Ok(())
}

pub fn validate_lossy(raw: &str) -> bool {
    if raw.is_empty() {
        eprintln!(\"empty input\");
        return false;
    }
    true
}
";
    let rs_hits = check_lossy_error_boundary("src/jobs.rs", "", rust_src);
    assert_eq!(
        rs_hits.len(),
        1,
        "only bool-returning rust validator fires: {rs_hits:?}"
    );
    assert!(rs_hits[0].message.contains("validate_lossy"), "{rs_hits:?}");

    let ts_src = "\
export function verifyPayload(data: unknown): boolean {
  if (!data) {
    console.error('missing payload');
    return false;
  }
  return true;
}

export function verifyStrict(data: unknown): void {
  if (!data) {
    console.error('missing payload');
    throw new Error('missing payload');
  }
}
";
    let ts_hits = check_lossy_error_boundary("web/verify.ts", "", ts_src);
    assert_eq!(
        ts_hits.len(),
        1,
        "only boolean-returning TS validator fires: {ts_hits:?}"
    );
    assert!(ts_hits[0].message.contains("verifyPayload"), "{ts_hits:?}");

    let go_src = "\
package jobs

func handle_parse_error(raw string) bool {
    if raw == \"\" {
        fmt.Fprintln(os.Stderr, \"empty\")
        return false
    }
    return true
}

func validate_with_err(raw string) (bool, error) {
    if raw == \"\" {
        fmt.Fprintln(os.Stderr, \"empty\")
        return false, errors.New(\"empty\")
    }
    return true, nil
}
";
    let go_hits = check_lossy_error_boundary("pkg/jobs.go", "", go_src);
    assert_eq!(
        go_hits.len(),
        1,
        "only bare bool Go handler fires: {go_hits:?}"
    );
    assert!(
        go_hits[0].message.contains("handle_parse_error"),
        "{go_hits:?}"
    );
}

#[test]
fn diff_scatteredness_flags_shotgun_surgery_and_allows_cohesive_prs() {
    let shotgun = "\
4\t2\tapi/routes.py
6\t1\tapi/schemas.py
3\t2\tworker/queue.py
5\t3\tworker/retry.py
8\t2\tcli/commands.py
4\t4\tcli/output.py
";
    let warn = check_diff_scatteredness(shotgun);
    assert!(
        warn.as_deref()
            .is_some_and(|w| w.contains("loki/pre-pr-scatteredness")),
        "expected scatteredness warning, got {warn:?}"
    );

    let cohesive = "\
65\t12\tapi/routes.py
40\t8\tapi/schemas.py
";
    assert!(
        check_diff_scatteredness(cohesive).is_none(),
        "cohesive 2-file PR must pass"
    );

    let deep_multi_dir = "\
25\t5\tapi/routes.py
30\t4\tapi/schemas.py
22\t6\tworker/queue.py
18\t2\tworker/retry.py
28\t4\tcli/commands.py
20\t2\tcli/output.py
";
    assert!(
        check_diff_scatteredness(deep_multi_dir).is_none(),
        "substantive multi-dir PR with median > 15 must pass"
    );

    let single_dir = "\
3\t1\tsrc/a.rs
4\t1\tsrc/b.rs
2\t1\tsrc/c.rs
5\t2\tsrc/d.rs
3\t2\tsrc/e.rs
4\t1\tsrc/f.rs
";
    assert!(
        check_diff_scatteredness(single_dir).is_none(),
        "edits confined to 1 top-level directory must pass"
    );

    let tests_excluded = "\
3\t1\tapi/a.py
4\t1\tworker/b.py
2\t1\tcli/c.py
3\t1\tapi/d.py
4\t1\tworker/e.py
2\t1\ttests/test_a.py
2\t1\ttests/test_b.py
";
    assert!(
        check_diff_scatteredness(tests_excluded).is_none(),
        "test files must not count toward non-test scatteredness"
    );
}

#[test]
fn test_mock_inflation_flags_mock_heavy_and_allows_assertion_rich_diffs() {
    let mock_heavy_py = "\
+++ b/tests/test_worker.py
+from unittest.mock import MagicMock, Mock, patch
+def test_pipeline(monkeypatch):
+    client = MagicMock()
+    store = Mock()
+    monkeypatch.setattr('app.ENV', 'test')
+    with patch('app.fetch'), patch('app.publish'), patch('app.notify'):
+        run_pipeline(client, store)
+    assert client is not None
+    assert store is not None
";
    let py_warn = check_test_mock_inflation(mock_heavy_py);
    assert!(
        py_warn
            .as_deref()
            .is_some_and(|w| w.contains("loki/pre-pr-mock-inflation")),
        "expected mock inflation warning for Python test diff, got {py_warn:?}"
    );

    let mock_heavy_js = "\
+++ b/web/worker.test.ts
+const a = jest.fn();
+const b = jest.fn();
+const c = vi.fn();
+const d = vi.fn();
+const e = sinon.stub(api, 'get');
+const f = sinon.stub(api, 'post');
+expect(a).toBeDefined();
";
    let js_warn = check_test_mock_inflation(mock_heavy_js);
    assert!(
        js_warn
            .as_deref()
            .is_some_and(|w| w.contains("loki/pre-pr-mock-inflation")),
        "expected mock inflation warning for TS test diff, got {js_warn:?}"
    );

    let assertion_rich = "\
+++ b/tests/test_worker.py
+def test_pipeline(monkeypatch):
+    client = MagicMock()
+    store = Mock()
+    monkeypatch.setattr('app.ENV', 'test')
+    with patch('app.fetch'), patch('app.publish'), patch('app.notify'):
+        res = run_pipeline(client, store)
+    assert res.ok
+    assert res.count == 3
+    assert res.status == 'done'
+    assert res.errors == []
+    assert res.retries == 0
";
    assert!(
        check_test_mock_inflation(assertion_rich).is_none(),
        "assertion-rich test diff must pass"
    );

    let prod_only = "\
+++ b/app/fake_harness.py
+a = MagicMock()
+b = MagicMock()
+c = MagicMock()
+d = MagicMock()
+e = MagicMock()
+f = MagicMock()
";
    assert!(
        check_test_mock_inflation(prod_only).is_none(),
        "non-test paths must be ignored"
    );
}

#[test]
fn run_pre_pr_emits_advisory_scatteredness_and_mock_warnings_without_blocking() {
    let dir = tempfile::tempdir().expect("tempdir");
    git(dir.path(), &["init", "-q"]);
    for sub in ["api", "worker", "cli", "tests"] {
        std::fs::create_dir_all(dir.path().join(sub)).expect("mkdir");
    }
    let files = [
        "api/a.py",
        "api/b.py",
        "worker/c.py",
        "worker/d.py",
        "cli/e.py",
        "cli/f.py",
    ];
    for rel in files {
        std::fs::write(dir.path().join(rel), "X = 1\n").expect("seed file");
    }
    std::fs::write(
        dir.path().join("tests/test_all.py"),
        "def test_seed():\n    assert 1 + 1 == 2\n",
    )
    .expect("seed test");
    git(dir.path(), &["add", "."]);
    git(dir.path(), &["commit", "-q", "-m", "base"]);

    for rel in files {
        std::fs::write(dir.path().join(rel), "X = 2\nY = 3\n").expect("update file");
    }
    std::fs::write(
        dir.path().join("tests/test_all.py"),
        "\
def test_seed():
    assert 1 + 1 == 2

def test_mocks(monkeypatch):
    a = MagicMock()
    b = Mock()
    monkeypatch.setattr('api.a.X', 9)
    with patch('worker.c.X'), patch('cli.e.X'), patch('cli.f.X'):
        pass
    assert a is not None
",
    )
    .expect("update test");

    let report = run_pre_pr(
        dir.path(),
        &PrePrOptions {
            base: "HEAD".into(),
            warn_loc: 1000,
            block_loc: 3000,
            block_files: 50,
            run_ci: false,
            stress_tests: false,
        },
    );
    assert!(
        report.passed(),
        "advisory P4 warnings must never block pre-pr: blocking={:?}",
        report.blocking
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("loki/pre-pr-scatteredness")),
        "expected scatteredness warning in {:?}",
        report.warnings
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("loki/pre-pr-mock-inflation")),
        "expected mock-inflation warning in {:?}",
        report.warnings
    );
}

#[test]
fn run_hook_reports_lossy_error_boundary_as_advisory_warning_only() {
    let dir = tempfile::tempdir().expect("tempdir");
    git(dir.path(), &["init", "-q"]);
    std::fs::write(
        dir.path().join("validator.py"),
        "def keep_clean(value: int) -> int:\n    return value + 1\n",
    )
    .expect("seed file");
    git(dir.path(), &["add", "."]);
    git(dir.path(), &["commit", "-q", "-m", "base"]);

    std::fs::write(
        dir.path().join("validator.py"),
        "\
import sys

def keep_clean(value: int) -> int:
    return value + 1

def validate_job(job: dict) -> bool:
    if 'when' not in job:
        print('missing when', file=sys.stderr)
        return False
    return True
",
    )
    .expect("write lossy validator");

    let report = run::hook(dir.path(), &["validator.py".to_string()], None).expect("hook runs");
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("loki/lossy-error-boundary") && w.contains("validate_job")),
        "expected advisory lossy-error-boundary warning, got warnings={:?}",
        report.warnings
    );
    assert!(
        !report
            .blocking
            .iter()
            .any(|b| b.contains("loki/lossy-error-boundary")),
        "lossy-error-boundary must never block: blocking={:?}",
        report.blocking
    );
}

#[test]
fn pr_size_budget_excludes_harness_dirs_lockfiles_and_vendor() {
    let numstat = "\
40\t10\tsrc/app.py
2500\t500\t.loki/state.json
1200\t300\t.claude/hooks/pre.sh
800\t200\t.cursor/rules/style.mdc
700\t100\t.pi/skills/check.md
900\t150\t.ultron/workstream/plan.md
5000\t1000\tpnpm-lock.yaml
4000\t500\tpackage-lock.json
3000\t200\tyarn.lock
2000\t100\tuv.lock
2000\t100\tpoetry.lock
4500\t800\tCargo.lock
6000\t400\tvendor/third_party/parser.py
";
    let (files, loc, blocking, warnings) = check_pr_size_budget(numstat, 1000, 3000, 50);
    assert_eq!(files, 1, "only src/app.py should count toward file budget");
    assert_eq!(loc, 50, "only src/app.py should count toward LOC budget");
    assert!(
        blocking.is_empty(),
        "excluded paths must not trigger pr-too-large: blocking={blocking:?}"
    );
    assert!(
        warnings.is_empty(),
        "excluded paths must not trigger pr-size-warn: warnings={warnings:?}"
    );
}

fn run_pre_pr_after_prod_edit(
    prod_rel: &str,
    before_prod: &str,
    after_prod: &str,
) -> loki::pre_pr::PrePrReport {
    let dir = tempfile::tempdir().expect("tempdir");
    git(dir.path(), &["init", "-q"]);
    std::fs::create_dir_all(dir.path().join("src")).expect("mkdir src");
    std::fs::create_dir_all(dir.path().join("tests")).expect("mkdir tests");
    std::fs::write(dir.path().join(prod_rel), before_prod).expect("seed prod");
    std::fs::write(
        dir.path().join("tests/test_unit.py"),
        "def test_seed():\n    assert 1 + 1 == 2\n",
    )
    .expect("seed test");
    git(dir.path(), &["add", "."]);
    git(dir.path(), &["commit", "-q", "-m", "base"]);

    std::fs::write(dir.path().join(prod_rel), after_prod).expect("update prod");
    std::fs::write(
        dir.path().join("tests/test_unit.py"),
        "def test_seed():\n    assert 1 + 1 == 2\n\ndef test_updated():\n    assert 2 + 2 == 4\n",
    )
    .expect("update test");

    run_pre_pr(
        dir.path(),
        &PrePrOptions {
            base: "HEAD".into(),
            warn_loc: 1000,
            block_loc: 3000,
            block_files: 50,
            run_ci: false,
            stress_tests: false,
        },
    )
}

#[test]
fn run_pre_pr_blocks_broad_swallowed_error_in_modified_production_file() {
    let report = run_pre_pr_after_prod_edit(
        "src/loader.py",
        "def load_config(path: str) -> dict:\n    return {'path': path}\n",
        "\
import json

def load_config(path: str) -> dict:
    try:
        with open(path, 'r', encoding='utf-8') as fh:
            return json.load(fh)
    except Exception:
        return {}
",
    );
    assert!(
        !report.passed(),
        "swallowed error must block pre-pr: blocking={:?} warnings={:?}",
        report.blocking,
        report.warnings
    );
    assert!(
        report
            .blocking
            .iter()
            .any(|b| b.contains("loki/hygiene-swallowed-error")),
        "expected loki/hygiene-swallowed-error in blocking={:?} (warnings={:?})",
        report.blocking,
        report.warnings
    );
}

#[test]
fn run_pre_pr_blocks_gauge_complex_function_in_modified_production_file() {
    let report = run_pre_pr_after_prod_edit(
        "src/router.py",
        "def orchestrate(a, b, c, d, flag=False):\n    return 0\n",
        "\
def orchestrate(a, b, c, d, flag=False):
    if a:
        x = _part_one(a, b, c, d, flag=flag)
    if b:
        y = _part_two(a, b, c, d, flag=flag)
    if c:
        return x + y
    return 0

def _part_one(a, b, c, d, flag=False):
    if a and b:
        return c
    if d or flag:
        return a
    if c and d:
        return b
    return 0

def _part_two(a, b, c, d, flag=False):
    if a or b:
        return d
    if c and flag:
        return a
    if b and d:
        return c
    return 0
",
    );
    assert!(
        !report.passed(),
        "gauge-complex function must block pre-pr: blocking={:?} warnings={:?}",
        report.blocking,
        report.warnings
    );
    assert!(
        report.blocking.iter().any(|b| b.contains("loki/cc-gauge")),
        "expected loki/cc-gauge in blocking={:?} (warnings={:?})",
        report.blocking,
        report.warnings
    );
}
