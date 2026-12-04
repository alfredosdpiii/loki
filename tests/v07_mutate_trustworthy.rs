use loki::config::Config;
use loki::mutate::Lang;
use loki::mutate::RunVerdict;
use loki::mutate::ShadowWorkspace;
use loki::mutate::classify_test_run;
use loki::mutate::verify_diff_mutations;
use loki::proc;
use loki::proc::Deadline;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

fn git(dir: &Path, args: &[&str]) {
    let status = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .status()
        .expect("git command should run");
    assert!(status.success(), "git {args:?} failed");
}

fn init_py_repo(prod_src: &str, test_src: &str) -> TempDir {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();
    git(root, &["init", "-q"]);
    git(root, &["config", "user.name", "Test"]);
    git(root, &["config", "user.email", "test@example.com"]);

    fs::write(root.join("calc.py"), "def placeholder():\n    return 0\n").expect("base prod");
    fs::write(root.join("test_calc.py"), test_src).expect("base test");
    git(root, &["add", "."]);
    git(root, &["commit", "-q", "-m", "init"]);

    fs::write(root.join("calc.py"), prod_src).expect("updated prod");
    dir
}

#[test]
fn runner_verdict_classification() {
    assert_eq!(
        classify_test_run(Lang::Python, 0, "2 passed in 0.02s", ""),
        RunVerdict::Passed
    );
    assert_eq!(
        classify_test_run(Lang::Python, 1, "FAILED test_calc.py::test_edge", ""),
        RunVerdict::AssertionFailure
    );
    assert_eq!(
        classify_test_run(Lang::Python, 5, "collected 0 items\nno tests ran", ""),
        RunVerdict::ZeroTests
    );
    assert_eq!(
        classify_test_run(
            Lang::Python,
            2,
            "ERROR collecting test_calc.py\nModuleNotFoundError: No module named 'missing_dep'",
            ""
        ),
        RunVerdict::CompileOrImportError
    );
    assert_eq!(
        classify_test_run(Lang::Rust, 101, "", "error[E0425]: cannot find value `x`"),
        RunVerdict::CompileOrImportError
    );
    assert_eq!(
        classify_test_run(
            Lang::Rust,
            0,
            "running 0 tests\ntest result: ok. 0 passed; 0 failed",
            ""
        ),
        RunVerdict::ZeroTests
    );
}

#[test]
fn shadow_isolates_snapshot_writes() {
    let dir = TempDir::new().expect("tempdir");
    let root = dir.path();
    fs::create_dir_all(root.join("src")).expect("mkdir src");
    fs::create_dir_all(root.join("snapshots")).expect("mkdir snapshots");
    fs::write(root.join("src/calc.py"), "def f(x):\n    return x >= 1\n").expect("write calc");
    fs::write(root.join("snapshots/out.snap"), "ORIGINAL_SNAPSHOT\n").expect("write snap");

    let ws = ShadowWorkspace::new(root, "src/calc.py", "def f(x):\n    return x > 1\n")
        .expect("shadow workspace");
    fs::write(ws.path().join("snapshots/out.snap"), "MUTATED_BY_TEST\n")
        .expect("test writes sibling snapshot in shadow");

    assert_eq!(
        fs::read_to_string(root.join("snapshots/out.snap")).expect("read checkout snap"),
        "ORIGINAL_SNAPSHOT\n",
        "sibling snapshot write in shadow workspace must never modify the developer checkout"
    );
}

#[test]
fn pytest_six_fixture_trustworthiness() {
    if proc::which("pytest").is_none() {
        return;
    }

    let prod = "def is_adult(age):\n    if age >= 18:\n        return True\n    return False\n";
    let changed = vec!["calc.py".to_string(), "test_calc.py".to_string()];
    let prod_set: BTreeSet<String> = ["calc.py".to_string()].into_iter().collect();
    let cfg = Config::new();

    // 1. Real assertion failure earns a confirmed kill.
    let real_test = concat!(
        "from calc import is_adult\n",
        "def test_adult():\n",
        "    assert is_adult(18) is True\n",
        "    assert is_adult(17) is False\n"
    );
    let repo_real = init_py_repo(prod, real_test);
    let sum_real = verify_diff_mutations(
        repo_real.path(),
        &cfg,
        &changed,
        &prod_set,
        Deadline::after(15.0),
    );
    assert!(sum_real.killed > 0, "real test must kill: {sum_real:?}");
    assert_eq!(sum_real.invalid, 0, "{sum_real:?}");
    assert_eq!(sum_real.inconclusive, 0, "{sum_real:?}");

    // 2. Missing dependency is Invalid and earns zero kills.
    let missing_dep_test = "import nonexistent_loki_pkg_xyz\ndef test_ok():\n    assert True\n";
    let repo_dep = init_py_repo(prod, missing_dep_test);
    let sum_dep = verify_diff_mutations(
        repo_dep.path(),
        &cfg,
        &changed,
        &prod_set,
        Deadline::after(15.0),
    );
    assert_eq!(
        sum_dep.killed, 0,
        "broken import cannot earn a kill: {sum_dep:?}"
    );
    assert!(sum_dep.invalid > 0, "must classify as invalid: {sum_dep:?}");
    assert!(sum_dep.blocking.is_empty(), "{sum_dep:?}");

    // 3. Zero collected tests is Invalid and earns zero kills.
    let zero_test = "def helper_not_a_test():\n    return True\n";
    let repo_zero = init_py_repo(prod, zero_test);
    let sum_zero = verify_diff_mutations(
        repo_zero.path(),
        &cfg,
        &changed,
        &prod_set,
        Deadline::after(15.0),
    );
    assert_eq!(sum_zero.killed, 0, "{sum_zero:?}");
    assert!(
        sum_zero.invalid > 0,
        "0 tests must be invalid: {sum_zero:?}"
    );

    // 4. Syntax/compile error is Invalid and earns zero kills.
    let syntax_test = "def test_broken(:\n    assert True\n";
    let repo_syn = init_py_repo(prod, syntax_test);
    let sum_syn = verify_diff_mutations(
        repo_syn.path(),
        &cfg,
        &changed,
        &prod_set,
        Deadline::after(15.0),
    );
    assert_eq!(sum_syn.killed, 0, "{sum_syn:?}");
    assert!(
        sum_syn.invalid > 0,
        "syntax error must be invalid: {sum_syn:?}"
    );

    // 5. Timeout is Inconclusive and NEVER credited as a kill.
    let timeout_test = concat!(
        "import time\n",
        "from calc import is_adult\n",
        "def test_slow():\n",
        "    if not is_adult(18):\n",
        "        time.sleep(6)\n",
        "    assert True\n"
    );
    let repo_slow = init_py_repo(prod, timeout_test);
    let sum_slow = verify_diff_mutations(
        repo_slow.path(),
        &cfg,
        &changed,
        &prod_set,
        Deadline::after(15.0),
    );
    assert_eq!(
        sum_slow.killed, 0,
        "timeout must not count as killed: {sum_slow:?}"
    );
    assert!(
        sum_slow.inconclusive > 0,
        "timeout must be inconclusive: {sum_slow:?}"
    );

    // 6. Test that overwrites a sibling snapshot cannot mutate the original checkout.
    let snap_test = concat!(
        "from pathlib import Path\n",
        "from calc import is_adult\n",
        "def test_snap():\n",
        "    Path('snap.txt').write_text('DIRTY')\n",
        "    assert is_adult(18) is True\n"
    );
    let repo_snap = init_py_repo(prod, snap_test);
    fs::write(repo_snap.path().join("snap.txt"), "CLEAN").expect("write snap");
    let sum_snap = verify_diff_mutations(
        repo_snap.path(),
        &cfg,
        &changed,
        &prod_set,
        Deadline::after(15.0),
    );
    assert!(sum_snap.killed > 0, "{sum_snap:?}");
    assert_eq!(
        fs::read_to_string(repo_snap.path().join("snap.txt")).expect("read snap"),
        "CLEAN",
        "checkout snapshot must remain untouched"
    );
}
