use loki::proc::Deadline;
use loki::slop::written_slop_with;
use std::path::Path;
use std::process::Command;

fn run(dir: &Path, program: &str, args: &[&str]) -> std::process::Output {
    Command::new(program)
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap_or_else(|e| panic!("{program} {args:?}: {e}"))
}

fn git(dir: &Path, args: &[&str]) {
    let mut full = vec!["-c", "user.name=t", "-c", "user.email=t@e.x"];
    full.extend_from_slice(args);
    let out = run(dir, "git", &full);
    assert!(out.status.success(), "git {args:?} failed: {out:?}");
}

fn branchy_fn(name: &str, branches: usize) -> String {
    let mut body = format!("def {name}(x):\n    total = 0\n");
    for k in 0..branches {
        body.push_str(&format!("    if x > {k}:\n        total += {k}\n"));
    }
    body.push_str("    return total\n");
    body
}

/// Commits `before` at `src/legacy.py`, rewrites it to `after`, and returns the complexity notes.
fn complexity_notes(before: &str, after: &str) -> Vec<String> {
    let repo = tempfile::tempdir().expect("tempdir");
    git(repo.path(), &["init", "-q"]);
    let path = repo.path().join("src/legacy.py");
    std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
    if !before.is_empty() {
        std::fs::write(&path, before).expect("write before");
        git(repo.path(), &["add", "."]);
    }
    git(
        repo.path(),
        &["commit", "--allow-empty", "-q", "-m", "base"],
    );
    std::fs::write(&path, after).expect("write after");
    written_slop_with(repo.path(), &[path], &[], Deadline::hook())
        .expect("slop")
        .into_iter()
        .filter(|n| n.contains("loki/slop-complexity"))
        .collect()
}

#[test]
fn legacy_function_tolerates_small_bugfix_but_not_complexity_dump() {
    let base = branchy_fn("legacy", 48);
    for added in [1, 2] {
        let notes = complexity_notes(&base, &branchy_fn("legacy", 48 + added));
        assert!(
            notes.is_empty(),
            "CC=49 -> {} on a legacy function must pass: {notes:?}",
            49 + added
        );
    }
    let notes = complexity_notes(&base, &branchy_fn("legacy", 51));
    assert!(
        notes.iter().any(|n| n.contains("CC=52 (was 49)")),
        "CC=49 -> 52 on a legacy function must be flagged: {notes:?}"
    );
}

#[test]
fn new_and_newly_crossing_functions_still_gate_at_15() {
    let notes = complexity_notes("", &branchy_fn("fresh", 15));
    assert!(
        notes.iter().any(|n| n.contains("CC=16 on `fresh`")),
        "a new CC=16 function must be flagged: {notes:?}"
    );
    let notes = complexity_notes(&branchy_fn("clean", 13), &branchy_fn("clean", 15));
    assert!(
        notes.iter().any(|n| n.contains("CC=16 (was 14)")),
        "a clean function crossing 14 -> 16 must be flagged: {notes:?}"
    );
}

#[test]
fn init_installs_oxlint_plugins_that_load_without_node_modules() {
    let repo = tempfile::tempdir().expect("tempdir");
    git(repo.path(), &["init", "-q"]);
    let dir = repo.path().to_str().expect("utf-8 path");
    let out = run(
        repo.path(),
        env!("CARGO_BIN_EXE_loki"),
        &["init", "--dir", dir],
    );
    assert!(out.status.success(), "loki init failed: {out:?}");
    let shim = repo.path().join(".loki/oxlint/oxlint-shim.ts");
    assert!(shim.is_file(), "init must install the plugin shim");
    assert!(!repo.path().join("node_modules").exists());

    if Command::new("oxlint").arg("--version").output().is_err() {
        eprintln!("oxlint not on PATH; skipping the plugin load check");
        return;
    }
    std::fs::write(
        repo.path().join("sample.ts"),
        "export const value = Reflect.get({ a: 1 }, \"a\");\n",
    )
    .expect("write sample");
    let out = run(
        repo.path(),
        "oxlint",
        &["-c", ".oxlintrc.json", "sample.ts"],
    );
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !text.contains("Failed to load JS plugin") && !text.contains("Failed to parse"),
        "every vendored plugin must load without node_modules: {text}"
    );
    assert!(
        text.contains("anti-slop(no-reflect-get)"),
        "the vendored anti-slop rule must run: {text}"
    );
}
