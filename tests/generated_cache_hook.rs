use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

const POLICY: &str = r#"{"approved_dependencies":null,"rule_packs":["core","python"]}"#;

fn git(dir: &Path, args: &[&str]) {
    let ok = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "test")
        .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
        .env("GIT_COMMITTER_NAME", "test")
        .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .status()
        .expect("spawn git")
        .success();
    assert!(ok, "git {args:?} failed");
}

fn write_file(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("mkdir");
    }
    fs::write(path, content).expect("write");
}

fn setup_repo(commit_policy: bool) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    git(dir.path(), &["init", "-q"]);
    write_file(&dir.path().join(".loki/loki.json"), POLICY);
    if commit_policy {
        git(dir.path(), &["add", ".loki/loki.json"]);
        git(dir.path(), &["commit", "-q", "-m", "init"]);
    }
    dir
}

fn loki(root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_loki"))
        .arg("--root")
        .arg(root)
        .args(args)
        .env("LOKI_DAEMON", "0")
        .env_remove("LOKI_ALLOW_PROTECTED")
        .output()
        .expect("run loki")
}

fn loki_stdin(root: &Path, args: &[&str], data: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_loki"))
        .arg("--root")
        .arg(root)
        .args(args)
        .env("LOKI_DAEMON", "0")
        .env_remove("LOKI_ALLOW_PROTECTED")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn loki");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(data.as_bytes())
        .unwrap();
    child.wait_with_output().expect("wait loki")
}

fn assert_ok(out: &Output, case: &str) {
    assert!(
        out.status.success(),
        "{case}: rc={:?} stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr),
    );
}

fn assert_blocked(out: &Output, expected: &str, case: &str) {
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{case}: rc!=2 stderr={err}");
    assert!(
        err.contains(expected),
        "{case}: missing {expected:?} in {err}"
    );
}

fn hook_blocked(root: &Path, target: &str, expected: &str) {
    let out = loki(root, &["hook", "--file", target]);
    assert_blocked(&out, expected, target);
}

#[test]
fn allows_untracked_caches_and_omits_telemetry() {
    let dir = setup_repo(true);
    let root = dir.path();
    write_file(&root.join(".loki/symbols.json"), r#"{"version":1}"#);
    write_file(&root.join(".loki/graph.json"), r#"{"version":1}"#);

    let canon = fs::canonicalize(root).unwrap();
    let abs_sym = canon.join(".loki/symbols.json");
    let abs_gr = canon.join(".loki/graph.json");
    let cases = [
        vec!["hook", "--file", ".loki/symbols.json"],
        vec!["hook", "--file", ".loki/graph.json"],
        vec!["hook", "--file", "./.loki/symbols.json"],
        vec!["hook", "--file", abs_sym.to_str().unwrap()],
        vec!["hook", "--file", abs_gr.to_str().unwrap()],
        vec![
            "hook",
            "--file",
            ".loki/symbols.json",
            "--file",
            ".loki/graph.json",
        ],
    ];
    for args in cases {
        assert_ok(&loki(root, &args), &format!("{args:?}"));
    }

    write_file(
        &root.join(".gitignore"),
        ".loki/symbols.json\n.loki/graph.json\n",
    );
    assert_ok(
        &loki(root, &["hook", "--file", ".loki/symbols.json"]),
        "ignored",
    );

    let payload = serde_json::json!({
        "cwd": canon.to_string_lossy(),
        "tool_name": "Write",
        "tool_input": { "file_path": abs_sym.to_string_lossy() }
    });
    let h_out = loki_stdin(root, &["hook", "--harness", "claude"], &payload.to_string());
    assert_ok(&h_out, "harness hook");
    assert!(
        !root.join(".git/loki-telemetry.jsonl").exists(),
        "cache-only skips telemetry"
    );

    let unborn = setup_repo(false);
    write_file(&unborn.path().join(".loki/symbols.json"), "{}");
    assert_ok(
        &loki(unborn.path(), &["hook", "--file", ".loki/symbols.json"]),
        "unborn HEAD",
    );
}

#[test]
fn checks_mixed_batch_files() {
    let dir = setup_repo(true);
    let root = dir.path();
    write_file(&root.join(".loki/symbols.json"), "{}");
    write_file(&root.join(".loki/graph.json"), "{}");
    write_file(
        &root.join("src/clean.py"),
        "def add(a: int, b: int) -> int:\n    return a + b\n",
    );

    let clean = loki(
        root,
        &[
            "hook",
            "--file",
            ".loki/symbols.json",
            "--file",
            "src/clean.py",
        ],
    );
    assert_ok(&clean, "mixed clean");
    let log = fs::read_to_string(root.join(".git/loki-telemetry.jsonl")).unwrap_or_default();
    assert!(
        log.contains("src/clean.py") && !log.contains(".loki/symbols.json"),
        "log={log}"
    );

    let secret = concat!("TOKEN = \"ghp_", "A9xK2mQ7pL4nR8vW3yZ6bC1dE5fG0hJ2kM4n\"\n");
    write_file(&root.join("src/bad.py"), secret);
    let abs_gr = fs::canonicalize(root).unwrap().join(".loki/graph.json");
    let bad = loki(
        root,
        &[
            "hook",
            "--file",
            abs_gr.to_str().unwrap(),
            "--file",
            "src/bad.py",
        ],
    );
    assert_blocked(&bad, "src/bad.py", "mixed secret");
    assert!(!String::from_utf8_lossy(&bad.stderr).contains(".loki/graph.json"));

    let pol = loki(
        root,
        &[
            "hook",
            "--file",
            ".loki/symbols.json",
            "--file",
            ".loki/loki.json",
        ],
    );
    assert_blocked(&pol, "protected file: .loki/loki.json", "mixed policy");
}

#[test]
fn protects_missing_and_non_cache_loki_files() {
    let dir = setup_repo(true);
    let root = dir.path();
    for missing in [".loki/symbols.json", ".loki/graph.json"] {
        hook_blocked(root, missing, "protected file");
    }
    for other in [
        ".loki/leases.json",
        ".loki/leases.lock",
        ".loki/read-context-seen.json",
        ".loki/pkg-cache.json",
        ".loki/analyzer-cache.json",
        ".loki/loki.json",
    ] {
        write_file(&root.join(other), "{}");
        hook_blocked(root, other, "protected file");
    }
}

#[test]
fn protects_tracked_caches_and_git_errors() {
    let dir = setup_repo(true);
    let root = dir.path();
    write_file(&root.join(".loki/symbols.json"), "{}");
    git(root, &["add", ".loki/symbols.json"]);
    git(root, &["commit", "-q", "-m", "track"]);
    hook_blocked(root, ".loki/symbols.json", "protected file");
    git(root, &["rm", "--cached", "-q", ".loki/symbols.json"]);
    hook_blocked(root, ".loki/symbols.json", "protected file");

    write_file(&root.join(".loki/graph.json"), "{}");
    git(root, &["add", ".loki/graph.json"]);
    hook_blocked(root, ".loki/graph.json", "protected file");
    git(root, &["rm", "--cached", "-q", ".loki/graph.json"]);
    git(root, &["add", "-N", ".loki/graph.json"]);
    hook_blocked(root, ".loki/graph.json", "protected file");

    let non_git = tempfile::tempdir().unwrap();
    write_file(&non_git.path().join(".loki/loki.json"), POLICY);
    write_file(&non_git.path().join(".loki/symbols.json"), "{}");
    hook_blocked(non_git.path(), ".loki/symbols.json", "protected file");

    let sub = root.join("sub");
    write_file(&sub.join(".loki/loki.json"), POLICY);
    write_file(&sub.join(".loki/symbols.json"), "{}");
    hook_blocked(&sub, ".loki/symbols.json", "protected file");

    for (git_file, bad) in [
        (".git/index", b"not-a-valid-index".as_slice()),
        (".git/HEAD", b"garbage-ref\n".as_slice()),
    ] {
        let broken = setup_repo(true);
        write_file(&broken.path().join(".loki/symbols.json"), "{}");
        fs::write(broken.path().join(git_file), bad).unwrap();
        hook_blocked(broken.path(), ".loki/symbols.json", "protected file");
    }
}

#[test]
fn protects_dirs_traversal_and_outside_root() {
    let dir = setup_repo(true);
    let root = dir.path();
    fs::create_dir_all(root.join(".loki/symbols.json")).unwrap();
    hook_blocked(root, ".loki/symbols.json", "directory target");
    fs::remove_dir_all(root.join(".loki/symbols.json")).unwrap();

    let outside = tempfile::tempdir().unwrap();
    let out_cache = outside.path().join(".loki/symbols.json");
    write_file(&out_cache, "{}");
    hook_blocked(root, out_cache.to_str().unwrap(), "outside project root");

    write_file(&root.join(".loki/symbols.json"), "{}");
    fs::create_dir_all(root.join("sub")).unwrap();
    hook_blocked(root, "sub/../.loki/symbols.json", "protected file");
}

#[cfg(unix)]
#[test]
fn protects_unix_links_and_backslash_names() {
    use std::os::unix::fs::symlink;

    let dir = setup_repo(true);
    let root = dir.path();
    write_file(&root.join(".loki/symbols.json"), "{}");
    write_file(&root.join(r".loki\symbols.json"), "{}");
    write_file(&root.join(r".loki\graph.json"), "{}");
    let abs_bs = fs::canonicalize(root).unwrap().join(r".loki\symbols.json");
    for target in [
        r".loki\symbols.json",
        r".loki\graph.json",
        abs_bs.to_str().unwrap(),
    ] {
        hook_blocked(root, target, "protected file");
    }
    let mixed = loki(
        root,
        &[
            "hook",
            "--file",
            ".loki/symbols.json",
            "--file",
            r".loki\symbols.json",
        ],
    );
    assert_blocked(&mixed, "protected file", "mixed cache and backslash");

    symlink(root.join(".loki/symbols.json"), root.join("alias.json")).unwrap();
    hook_blocked(root, "alias.json", "protected file");
    symlink("symbols.json", root.join(".loki/alias.json")).unwrap();
    hook_blocked(root, ".loki/alias.json", "protected file");

    fs::remove_file(root.join(".loki/symbols.json")).unwrap();
    symlink("loki.json", root.join(".loki/symbols.json")).unwrap();
    hook_blocked(root, ".loki/symbols.json", "protected file");
    symlink("missing.json", root.join(".loki/graph.json")).unwrap();
    hook_blocked(root, ".loki/graph.json", "protected file");

    fs::remove_file(root.join(".loki/symbols.json")).unwrap();
    fs::hard_link(
        root.join(".loki/loki.json"),
        root.join(".loki/symbols.json"),
    )
    .unwrap();
    hook_blocked(root, ".loki/symbols.json", "protected file");

    let sym = setup_repo(false);
    fs::remove_dir_all(sym.path().join(".loki")).unwrap();
    write_file(&sym.path().join("real_loki/loki.json"), POLICY);
    write_file(&sym.path().join("real_loki/symbols.json"), "{}");
    symlink("real_loki", sym.path().join(".loki")).unwrap();
    hook_blocked(sym.path(), ".loki/symbols.json", "protected file");
}

#[test]
fn blocks_pre_write_protect_and_apply() {
    let dir = setup_repo(true);
    let root = dir.path();
    write_file(&root.join(".loki/symbols.json"), r#"{"version":1}"#);
    write_file(&root.join(".loki/graph.json"), r#"{"version":1}"#);

    for cache in [".loki/symbols.json", ".loki/graph.json"] {
        assert_blocked(
            &loki(root, &["protect", "--file", cache]),
            "protected file",
            cache,
        );
    }

    let canon = fs::canonicalize(root).unwrap();
    let payload = serde_json::json!({
        "cwd": canon.to_string_lossy(),
        "tool_name": "Write",
        "tool_input": { "file_path": canon.join(".loki/symbols.json").to_string_lossy(), "content": "{}\n" }
    });
    let h_out = loki_stdin(
        root,
        &["protect", "--harness", "claude"],
        &payload.to_string(),
    );
    assert_blocked(&h_out, "protected file", "harness protect");

    let manifest_dir = tempfile::tempdir().expect("tempdir");
    for cache in [".loki/symbols.json", ".loki/graph.json"] {
        let manifest_path = manifest_dir.path().join("manifest.json");
        let manifest = serde_json::json!([{
            "op": "write",
            "path": cache,
            "content": "{\"version\":2}\n",
        }]);
        fs::write(&manifest_path, manifest.to_string()).expect("write manifest");
        let apply = Command::new(env!("CARGO_BIN_EXE_loki"))
            .arg("--root")
            .arg(root)
            .args(["apply", "--manifest"])
            .arg(&manifest_path)
            .env("LOKI_DAEMON", "0")
            .env("LOKI_ALLOW_PROTECTED", "1")
            .output()
            .expect("run loki apply");
        assert_blocked(&apply, "protected file", cache);
        assert_blocked(&apply, cache, cache);
        assert_eq!(
            fs::read_to_string(root.join(cache)).expect("read cache"),
            r#"{"version":1}"#,
            "apply must leave {cache} unchanged even with LOKI_ALLOW_PROTECTED=1"
        );
    }
}
