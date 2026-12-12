//! `loki pre-pr` CI parity honours GitHub Actions working directories, and the
//! changed-test stress run reports missing plugins or usage errors as NOT CHECKED.

use loki::ci_parity::{self, WorkflowStep};
use loki::proc::Deadline;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

fn write(path: &Path, text: &str) {
    std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
    std::fs::write(path, text).expect("write");
}

fn write_exe(path: &Path, text: &str) {
    write(path, text);
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
}

fn step<'a>(steps: &'a [WorkflowStep], command: &str) -> &'a WorkflowStep {
    steps
        .iter()
        .find(|s| s.command == command)
        .unwrap_or_else(|| panic!("no step `{command}` in {steps:?}"))
}

const WORKFLOW: &str = "\
name: ci
defaults:
  run:
    working-directory: top
jobs:
  chatbot:
    runs-on: ubuntu-latest
    defaults:
      run:
        working-directory: btf-chatbot
    steps:
      - uses: actions/checkout@v4
      - run: npm ci
      - run: npm test
      - name: lint elsewhere
        working-directory: web
        run: |
          npm run lint
          npm run typecheck
  plain:
    runs-on: ubuntu-latest
    steps:
      - run: cargo test
";

#[test]
fn workflow_steps_carry_effective_working_directory() {
    let steps = ci_parity::parse_workflow_yaml("btf-chatbot.yml", WORKFLOW);
    assert_eq!(
        step(&steps, "npm test").working_directory.as_deref(),
        Some("btf-chatbot"),
        "job default overrides workflow default"
    );
    assert_eq!(
        step(&steps, "npm run lint").working_directory.as_deref(),
        Some("web"),
        "step-level working-directory overrides job default"
    );
    assert_eq!(
        step(&steps, "npm run typecheck")
            .working_directory
            .as_deref(),
        Some("web"),
        "every line of a multiline run block keeps the step's directory"
    );
    assert_eq!(
        step(&steps, "cargo test").working_directory.as_deref(),
        Some("top"),
        "workflow default applies when the job sets none"
    );
    assert!(step(&steps, "npm test").local_safe);
}

fn npm_available() -> bool {
    std::process::Command::new("npm")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
}

fn npm_project(root: &Path, dir: &str, test_script: &str, with_node_modules: bool) {
    write(
        &root.join(dir).join("package.json"),
        &format!(r#"{{"name":"x","version":"1.0.0","scripts":{{"test":"{test_script}"}}}}"#),
    );
    if with_node_modules {
        std::fs::create_dir_all(root.join(dir).join("node_modules")).expect("node_modules");
    }
}

fn run_ci(root: &Path) -> (Vec<String>, Vec<String>) {
    let mut blocking = Vec::new();
    let mut not_checked = Vec::new();
    ci_parity::run_ci_parity_steps(root, Deadline::after(60.0), &mut blocking, &mut not_checked);
    (blocking, not_checked)
}

const JOB_DEFAULT_WF: &str = "\
jobs:
  chatbot:
    defaults:
      run:
        working-directory: btf-chatbot
    steps:
      - run: npm test
";

#[test]
fn ci_parity_runs_step_in_job_default_working_directory() {
    if !npm_available() {
        eprintln!("skipping: npm not on PATH");
        return;
    }
    let dir = tempfile::tempdir().expect("tempdir");
    write(&dir.path().join(".github/workflows/ci.yml"), JOB_DEFAULT_WF);
    npm_project(dir.path(), "btf-chatbot", "true", true);
    let (blocking, not_checked) = run_ci(dir.path());
    assert!(
        blocking.is_empty(),
        "npm test must run in btf-chatbot: {blocking:?}"
    );
    assert!(not_checked.is_empty(), "{not_checked:?}");
}

#[test]
fn ci_parity_runs_step_in_step_level_working_directory_and_still_blocks_failures() {
    if !npm_available() {
        eprintln!("skipping: npm not on PATH");
        return;
    }
    let dir = tempfile::tempdir().expect("tempdir");
    write(
        &dir.path().join(".github/workflows/ci.yml"),
        "jobs:\n  web:\n    steps:\n      - run: npm test\n        working-directory: web\n",
    );
    npm_project(dir.path(), "web", "exit 3", true);
    let (blocking, not_checked) = run_ci(dir.path());
    assert_eq!(
        blocking.len(),
        1,
        "a failing step in its directory blocks: {blocking:?}"
    );
    assert!(
        blocking[0].contains("loki/ci-parity-failed"),
        "{blocking:?}"
    );
    assert!(
        !blocking[0].contains("Missing script"),
        "the step ran in web/, not the root: {blocking:?}"
    );
    assert!(not_checked.is_empty(), "{not_checked:?}");
}

#[test]
fn ci_parity_reports_missing_node_modules_as_not_checked() {
    let dir = tempfile::tempdir().expect("tempdir");
    write(&dir.path().join(".github/workflows/ci.yml"), JOB_DEFAULT_WF);
    npm_project(dir.path(), "btf-chatbot", "false", false);
    let (blocking, not_checked) = run_ci(dir.path());
    assert!(
        blocking.is_empty(),
        "absent dependencies never block: {blocking:?}"
    );
    assert_eq!(not_checked.len(), 1, "{not_checked:?}");
    assert!(not_checked[0].contains("NOT CHECKED"), "{not_checked:?}");
    assert!(not_checked[0].contains("node_modules"), "{not_checked:?}");
}

#[test]
fn ci_parity_refuses_working_directory_outside_root() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("repo");
    write(
        &root.join(".github/workflows/ci.yml"),
        "jobs:\n  a:\n    steps:\n      - run: cargo test\n        working-directory: ../\n      - run: cargo clippy\n        working-directory: /tmp\n",
    );
    let (blocking, not_checked) = run_ci(&root);
    assert!(blocking.is_empty(), "{blocking:?}");
    assert_eq!(not_checked.len(), 2, "{not_checked:?}");
    assert!(
        not_checked
            .iter()
            .all(|n| n.contains("outside the repository")),
        "{not_checked:?}"
    );
}

/// A stand-in for the project's pytest: `--help` advertises the given plugin flags,
/// any other call records its cwd and argv and exits with `code`.
fn fake_pytest(bin: &Path, help: &str, code: i32) {
    write_exe(
        bin,
        &format!(
            "#!/bin/sh\nif [ \"$1\" = --help ]; then echo '{help}'; exit 0; fi\n\
             pwd > \"$(dirname \"$0\")/calls\"\necho \"$@\" >> \"$(dirname \"$0\")/calls\"\nexit {code}\n"
        ),
    );
}

const WITH_PLUGINS: &str = "  --count=COUNT  repeat\n  --randomly-seed=SEED  shuffle";

fn stress(root: &Path, changed: &[&str]) -> (Vec<String>, Vec<String>) {
    let changed: Vec<String> = changed.iter().map(|s| (*s).to_string()).collect();
    let mut blocking = Vec::new();
    let mut not_checked = Vec::new();
    ci_parity::run_stress_tests(
        root,
        &changed,
        Deadline::after(30.0),
        &mut blocking,
        &mut not_checked,
    );
    (blocking, not_checked)
}

#[test]
fn stress_without_pytest_repeat_is_not_checked() {
    let dir = tempfile::tempdir().expect("tempdir");
    fake_pytest(
        &dir.path().join(".venv/bin/pytest"),
        "  --randomly-seed=SEED",
        4,
    );
    write(
        &dir.path().join("tests/test_a.py"),
        "def test_a():\n    pass\n",
    );
    let (blocking, not_checked) = stress(dir.path(), &["tests/test_a.py"]);
    assert!(
        blocking.is_empty(),
        "a missing plugin is not a flake: {blocking:?}"
    );
    assert_eq!(not_checked.len(), 1, "{not_checked:?}");
    assert!(not_checked[0].contains("pytest-repeat"), "{not_checked:?}");
    assert!(
        !dir.path().join(".venv/bin/calls").exists(),
        "the stress run must not start without its plugins"
    );
}

#[test]
fn stress_usage_error_is_not_checked_but_test_failure_blocks() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bin = dir.path().join(".venv/bin/pytest");
    write(
        &dir.path().join("tests/test_a.py"),
        "def test_a():\n    pass\n",
    );

    fake_pytest(&bin, WITH_PLUGINS, 4);
    let (blocking, not_checked) = stress(dir.path(), &["tests/test_a.py"]);
    assert!(blocking.is_empty(), "exit 4 is a usage error: {blocking:?}");
    assert!(
        not_checked.iter().any(|n| n.contains("exited 4")),
        "{not_checked:?}"
    );

    fake_pytest(&bin, WITH_PLUGINS, 1);
    let (blocking, not_checked) = stress(dir.path(), &["tests/test_a.py"]);
    assert_eq!(blocking.len(), 1, "{blocking:?} {not_checked:?}");
    assert!(
        blocking[0].contains("loki/flaky-stress-failed"),
        "{blocking:?}"
    );
    assert!(blocking[0].contains("--count=3"), "{blocking:?}");
}

#[test]
fn stress_runs_pytest_where_its_config_lives_with_relative_paths() {
    let dir = tempfile::tempdir().expect("tempdir");
    let backend = dir.path().join("backend");
    write(
        &backend.join("pyproject.toml"),
        "[tool.pytest.ini_options]\n",
    );
    write(
        &backend.join("tests/test_b.py"),
        "def test_b():\n    pass\n",
    );
    fake_pytest(&backend.join(".venv/bin/pytest"), WITH_PLUGINS, 0);
    let (blocking, not_checked) = stress(dir.path(), &["backend/tests/test_b.py", "README.md"]);
    assert!(blocking.is_empty(), "{blocking:?}");
    assert!(not_checked.is_empty(), "{not_checked:?}");
    let calls = std::fs::read_to_string(backend.join(".venv/bin/calls")).expect("pytest ran");
    let mut lines = calls.lines();
    let cwd = std::fs::canonicalize(lines.next().expect("cwd")).expect("canonical cwd");
    assert_eq!(cwd, std::fs::canonicalize(&backend).expect("backend"));
    let argv = lines.next().expect("argv");
    assert!(argv.contains("--count=3"), "{argv}");
    assert!(
        argv.ends_with(" tests/test_b.py"),
        "paths relative to backend/: {argv}"
    );
}

const PINNED_RUFF_WF: &str = "\
jobs:
  backend-lint:
    runs-on: ubuntu-latest
    steps:
      - run: pip install ruff==0.9.4
      - run: ruff check backend/
      - run: ruff format --check backend/
  other:
    runs-on: ubuntu-latest
    steps:
      - run: ruff check .
";

/// A stand-in for a venv `ruff`: prints `version` on `--version`, records other calls,
/// and exits with `code`.
fn fake_ruff(bin: &Path, version: &str, code: i32) {
    let script = [
        "#!/bin/sh".to_string(),
        format!("if [ \"$1\" = --version ]; then echo '{version}'; exit 0; fi"),
        "echo \"$@\" >> \"$(dirname \"$0\")/calls\"".to_string(),
        format!("exit {code}"),
    ]
    .join("\n");
    write_exe(bin, &format!("{script}\n"));
}

#[test]
fn parses_pip_pins() {
    let steps = ci_parity::parse_workflow_yaml("ci.yml", PINNED_RUFF_WF);
    assert_eq!(
        step(&steps, "ruff check backend/")
            .pinned_version
            .as_deref(),
        Some("0.9.4")
    );
    assert_eq!(
        step(&steps, "ruff format --check backend/")
            .pinned_version
            .as_deref(),
        Some("0.9.4")
    );
    assert_eq!(
        step(&steps, "ruff check .").pinned_version,
        None,
        "pins do not leak across jobs"
    );
}

const BACKEND_RUFF_WF: &str = "\
jobs:
  backend-lint:
    runs-on: ubuntu-latest
    steps:
      - run: pip install ruff==0.9.4
      - run: ruff check backend/
      - run: ruff format --check backend/
";

#[test]
fn uses_subdir_venv() {
    let dir = tempfile::tempdir().expect("tempdir");
    write(
        &dir.path().join(".github/workflows/ci.yml"),
        BACKEND_RUFF_WF,
    );
    write(&dir.path().join("backend/app.py"), "x = 1\n");
    fake_ruff(&dir.path().join("backend/.venv/bin/ruff"), "ruff 0.9.4", 0);

    let (blocking, not_checked) = run_ci(dir.path());
    assert!(blocking.is_empty(), "{blocking:?}");
    assert_eq!(
        not_checked.len(),
        1,
        "only `pip install` is remote-only: {not_checked:?}"
    );
    let calls = std::fs::read_to_string(dir.path().join("backend/.venv/bin/calls"))
        .expect("backend venv ruff ran");
    assert!(calls.contains("check backend/"), "{calls}");
    assert!(calls.contains("format --check backend/"), "{calls}");
}

#[test]
fn blocks_failed_venv() {
    let dir = tempfile::tempdir().expect("tempdir");
    write(
        &dir.path().join(".github/workflows/ci.yml"),
        BACKEND_RUFF_WF,
    );
    write(&dir.path().join("backend/app.py"), "x = 1\n");
    fake_ruff(&dir.path().join("backend/.venv/bin/ruff"), "ruff 0.9.4", 1);

    let (blocking, _) = run_ci(dir.path());
    assert_eq!(blocking.len(), 2, "{blocking:?}");
    assert!(
        blocking.iter().all(|b| b.contains("loki/ci-parity-failed")),
        "{blocking:?}"
    );
}

#[test]
fn skips_version_mismatch() {
    let dir = tempfile::tempdir().expect("tempdir");
    write(
        &dir.path().join(".github/workflows/ci.yml"),
        BACKEND_RUFF_WF,
    );
    write(&dir.path().join("backend/app.py"), "x = 1\n");
    fake_ruff(&dir.path().join("backend/.venv/bin/ruff"), "ruff 0.15.2", 1);

    let (blocking, not_checked) = run_ci(dir.path());
    assert!(
        blocking.is_empty(),
        "version mismatch must not falsely block: {blocking:?}"
    );
    let mismatch_notes: Vec<&String> = not_checked
        .iter()
        .filter(|n| n.contains("CI pins ruff==0.9.4") && n.contains("ruff 0.15.2"))
        .collect();
    assert_eq!(mismatch_notes.len(), 2, "{not_checked:?}");
    assert!(
        !dir.path().join("backend/.venv/bin/calls").exists(),
        "mismatched ruff must not run lint checks"
    );
}

#[test]
fn ci_parity_marks_missing_or_placeholder_npm_script_as_not_checked() {
    let dir = tempfile::tempdir().expect("tempdir");
    write(
        &dir.path().join(".github/workflows/ci.yml"),
        "jobs:\n\
         \x20 web:\n\
         \x20   defaults:\n\
         \x20     run:\n\
         \x20       working-directory: web\n\
         \x20   steps:\n\
         \x20     - run: npm test\n\
         \x20     - run: npm run lint\n\
         \x20 placeholder:\n\
         \x20   steps:\n\
         \x20     - run: npm test\n\
         \x20       working-directory: placeholder\n",
    );
    write(
        &dir.path().join("web/package.json"),
        r#"{"name":"w","version":"1.0.0","scripts":{}}"#,
    );
    std::fs::create_dir_all(dir.path().join("web/node_modules")).expect("web node_modules");
    write(
        &dir.path().join("placeholder/package.json"),
        r#"{"name":"p","version":"1.0.0","scripts":{"test":"echo \"Error: no test specified\" && exit 1"}}"#,
    );
    std::fs::create_dir_all(dir.path().join("placeholder/node_modules"))
        .expect("placeholder node_modules");

    let (blocking, not_checked) = run_ci(dir.path());
    assert!(
        blocking.is_empty(),
        "missing or placeholder npm scripts must not block: {blocking:?}"
    );
    assert_eq!(not_checked.len(), 3, "{not_checked:?}");
    assert!(
        not_checked
            .iter()
            .any(|n| n.contains("web/package.json has no `test` script")),
        "{not_checked:?}"
    );
    assert!(
        not_checked
            .iter()
            .any(|n| n.contains("web/package.json has no `lint` script")),
        "{not_checked:?}"
    );
    assert!(
        not_checked
            .iter()
            .any(|n| n.contains("placeholder/package.json has no `test` script")),
        "{not_checked:?}"
    );
}

#[test]
fn stress_pytest_uses_main_worktree_venv_from_linked_worktree() {
    let dir = tempfile::tempdir().expect("tempdir");
    let main_repo = dir.path().join("main");
    let wt = dir.path().join("wt1");
    let wt_gitdir = main_repo.join(".git/worktrees/wt1");
    write(&wt_gitdir.join("commondir"), "../..\n");
    write(
        &wt.join(".git"),
        &format!("gitdir: {}\n", wt_gitdir.display()),
    );

    fake_pytest(&main_repo.join("backend/.venv/bin/pytest"), WITH_PLUGINS, 0);
    write(
        &wt.join("backend/pyproject.toml"),
        "[tool.pytest.ini_options]\n",
    );
    write(
        &wt.join("backend/tests/test_x.py"),
        "def test_x():\n    pass\n",
    );

    let (blocking, not_checked) = stress(&wt, &["backend/tests/test_x.py"]);
    assert!(blocking.is_empty(), "{blocking:?}");
    assert!(not_checked.is_empty(), "{not_checked:?}");

    let calls = std::fs::read_to_string(main_repo.join("backend/.venv/bin/calls"))
        .expect("main worktree venv pytest ran");
    let mut lines = calls.lines();
    let cwd = std::fs::canonicalize(lines.next().expect("cwd")).expect("canonical cwd");
    assert_eq!(
        cwd,
        std::fs::canonicalize(wt.join("backend")).expect("wt backend")
    );
    let argv = lines.next().expect("argv");
    assert!(argv.contains("--count=3"), "{argv}");
    assert!(argv.ends_with(" tests/test_x.py"), "{argv}");
}

#[test]
fn stress_pytest_falls_back_to_venv_python_when_shebang_is_broken() {
    let dir = tempfile::tempdir().expect("tempdir");
    write_exe(
        &dir.path().join(".venv/bin/pytest"),
        "#!/nonexistent/relocated/venv/bin/python\nimport sys\n",
    );
    write_exe(
        &dir.path().join(".venv/bin/python"),
        &format!(
            "#!/bin/sh\n\
             if [ \"$1\" = -m ] && [ \"$2\" = pytest ] && [ \"$3\" = --help ]; then echo '{WITH_PLUGINS}'; exit 0; fi\n\
             echo \"$@\" >> \"$(dirname \"$0\")/calls\"\n\
             exit 0\n"
        ),
    );
    write(
        &dir.path().join("tests/test_y.py"),
        "def test_y():\n    pass\n",
    );

    let (blocking, not_checked) = stress(dir.path(), &["tests/test_y.py"]);
    assert!(blocking.is_empty(), "{blocking:?}");
    assert!(not_checked.is_empty(), "{not_checked:?}");

    let calls = std::fs::read_to_string(dir.path().join(".venv/bin/calls"))
        .expect("venv python -m pytest ran");
    assert!(calls.contains("-m pytest"), "{calls}");
    assert!(calls.contains("--count=3"), "{calls}");
}

#[test]
fn stress_pytest_marks_not_checked_when_pyproject_has_no_venv() {
    let dir = tempfile::tempdir().expect("tempdir");
    write(
        &dir.path().join("pyproject.toml"),
        "[project]\nname = \"demo\"\n",
    );
    write(
        &dir.path().join("tests/test_z.py"),
        "def test_z():\n    pass\n",
    );

    let (blocking, not_checked) = stress(dir.path(), &["tests/test_z.py"]);
    assert!(
        blocking.is_empty(),
        "missing venv with pyproject.toml must not block: {blocking:?}"
    );
    assert_eq!(not_checked.len(), 1, "{not_checked:?}");
    assert!(
        not_checked[0].contains("no project virtualenv found"),
        "{not_checked:?}"
    );
}
