use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

fn loki_bin() -> &'static str {
    env!("CARGO_BIN_EXE_loki")
}

fn git(dir: &Path, args: &[&str]) {
    let status = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "test")
        .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
        .env("GIT_COMMITTER_NAME", "test")
        .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
        .status()
        .unwrap_or_else(|e| panic!("git {args:?}: {e}"));
    assert!(status.success(), "git {args:?} failed");
}

fn run_with_stdin(args: &[&str], payload: &serde_json::Value) -> Output {
    let mut child = Command::new(loki_bin())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("loki spawn: {e}"));
    if let Some(stdin) = child.stdin.as_mut() {
        let _ = stdin.write_all(payload.to_string().as_bytes());
    }
    child
        .wait_with_output()
        .unwrap_or_else(|e| panic!("loki wait: {e}"))
}

fn setup_repo() -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
    let root = dir.path();
    git(root, &["init", "-q"]);
    let root_s = root.to_string_lossy().into_owned();
    let init = Command::new(loki_bin())
        .args(["init", "--dir", &root_s, "--shell-guard"])
        .output()
        .unwrap_or_else(|e| panic!("loki init: {e}"));
    assert!(
        init.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    let _ = std::fs::write(root.join("app.py"), "def ok() -> int:\n    return 1\n");
    git(root, &["add", "."]);
    git(root, &["commit", "-q", "-m", "init"]);
    (dir, root_s)
}

fn fake_token() -> String {
    format!("{}_{}", "ghp", "aB3dE6gH9jK2mN5pQ8rS1tU4vW7xY0zA2bC4")
}

fn assert_protect_blocks(root_s: &str, harness: &str, payload: serde_json::Value, needle: &str) {
    let out = run_with_stdin(
        &["--root", root_s, "protect", "--harness", harness],
        &payload,
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(2),
        "{harness} protect must block; stderr: {err}"
    );
    assert!(
        err.contains(needle),
        "{harness} expected '{needle}' in stderr: {err}"
    );
}

fn assert_shell_writes(root_s: &str, harness: &str, payload: serde_json::Value, expect_ok: bool) {
    let out = run_with_stdin(
        &["--root", root_s, "shell-writes", "--harness", harness],
        &payload,
    );
    let err = String::from_utf8_lossy(&out.stderr);
    if expect_ok {
        assert!(
            out.status.success(),
            "{harness} shell-writes should pass; stderr: {err}"
        );
    } else {
        assert_eq!(
            out.status.code(),
            Some(2),
            "{harness} shell-writes must block; stderr: {err}"
        );
    }
}

#[test]
fn init_installs_all_seven_harness_configs_and_factory_stop() {
    let (dir, _root_s) = setup_repo();
    let root = dir.path();
    for rel in [
        ".claude/settings.json",
        ".codex/hooks.json",
        ".agents/hooks.json",
        ".cursor/hooks.json",
        ".windsurf/hooks.json",
        ".opencode/hooks.json",
        ".factory/hooks.json",
    ] {
        assert!(root.join(rel).is_file(), "missing harness config: {rel}");
    }
    let raw = std::fs::read_to_string(root.join(".factory/hooks.json")).unwrap_or_default();
    let factory_cfg: serde_json::Value = serde_json::from_str(&raw).unwrap_or_default();
    assert!(
        factory_cfg.get("Stop").is_some(),
        "factory hooks must include Stop verify: {raw}"
    );
}

#[test]
fn cursor_protect_and_shell_writes() {
    let (dir, root_s) = setup_repo();
    let root = dir.path();
    let tok = fake_token();

    assert_protect_blocks(
        &root_s,
        "cursor",
        serde_json::json!({"cwd": root, "tool_name": "Write", "tool_input": {"file_path": "app.py", "content": format!("TOKEN = \"{tok}\"\n")}}),
        "loki/secret",
    );
    assert_shell_writes(
        &root_s,
        "cursor",
        serde_json::json!({"cwd": root, "tool_name": "run_terminal_cmd", "tool_input": {"command": "echo bad > app.py"}}),
        false,
    );
    assert_shell_writes(
        &root_s,
        "cursor",
        serde_json::json!({"cwd": root, "tool_name": "Shell", "tool_input": {"command": "git status"}}),
        true,
    );
}

#[test]
fn windsurf_protect_and_shell_writes() {
    let (dir, root_s) = setup_repo();
    let root = dir.path();
    let tok = fake_token();

    assert_protect_blocks(
        &root_s,
        "windsurf",
        serde_json::json!({"cwd": root, "tool_name": "write_to_file", "tool_input": {"TargetFile": "app.py", "CodeContent": format!("TOKEN = \"{tok}\"\n")}}),
        "loki/secret",
    );
    assert_protect_blocks(
        &root_s,
        "windsurf",
        serde_json::json!({"cwd": root, "tool_name": "replace_file_content", "tool_input": {"TargetFile": "app.py", "TargetContent": "return 1", "ReplacementContent": format!("return \"{tok}\"")}}),
        "loki/secret",
    );
    assert_shell_writes(
        &root_s,
        "windsurf",
        serde_json::json!({"tool_name": "run_command", "tool_input": {"CommandLine": "cat <<EOF > app.py\nx=1\nEOF", "Cwd": root}}),
        false,
    );
}

#[test]
fn opencode_protect_patch_and_shell_writes() {
    let (dir, root_s) = setup_repo();
    let root = dir.path();
    let tok = fake_token();

    assert_protect_blocks(
        &root_s,
        "opencode",
        serde_json::json!({"cwd": root, "tool_name": "edit", "tool_input": {"filePath": "app.py", "oldString": "return 1", "newString": format!("return \"{tok}\"")}}),
        "loki/secret",
    );
    assert_protect_blocks(
        &root_s,
        "opencode",
        serde_json::json!({"cwd": root, "tool_name": "patch", "tool_input": {"patch": "*** Begin Patch\n*** Update File: .opencode/hooks.json\n@@\n-a\n+b\n*** End Patch\n"}}),
        "protected file",
    );
    assert_shell_writes(
        &root_s,
        "opencode",
        serde_json::json!({"cwd": root, "tool_name": "bash", "tool_input": {"command": "echo x > app.py"}}),
        false,
    );
}

#[test]
fn agy_multiedit_preview_blocks_secret() {
    let (dir, root_s) = setup_repo();
    let root = dir.path();
    let tok = fake_token();

    let agy_multi = run_with_stdin(
        &["--root", &root_s, "protect", "--harness", "agy"],
        &serde_json::json!({
            "cwd": root,
            "toolCall": {
                "name": "edit_file",
                "args": {
                    "Path": root.join("app.py"),
                    "Edits": [{"Target": "return 1", "Replacement": format!("return \"{tok}\"")}]
                }
            }
        }),
    );
    assert!(agy_multi.status.success());
    let agy_json: serde_json::Value = serde_json::from_slice(&agy_multi.stdout).unwrap_or_default();
    assert_eq!(agy_json["decision"], "deny", "got: {agy_json}");
    assert!(
        agy_json["reason"]
            .as_str()
            .unwrap_or("")
            .contains("loki/secret")
    );
}
