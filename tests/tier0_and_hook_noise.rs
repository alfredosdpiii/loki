use loki::obligations::{MAX_DEFER_EDITS, ObligationLedger};
use serde_json::{Value, json};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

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
        .expect("git runs");
    assert!(status.success(), "git {args:?} failed");
}

fn run_loki_stdin(args: &[&str], payload: &Value, extra_env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(loki_bin());
    cmd.args(args)
        .env("LOKI_DAEMON", "0")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().expect("spawn loki");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(serde_json::to_string(payload).expect("json").as_bytes())
        .expect("write stdin");
    child.wait_with_output().expect("wait loki")
}

fn init_repo(files: &[(&str, &str)], extra_config: Option<Value>) -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    git(root, &["init", "-q"]);
    let init = Command::new(loki_bin())
        .args(["init", "--minimal", "--dir", root.to_str().unwrap()])
        .env("LOKI_DAEMON", "0")
        .output()
        .expect("loki init");
    assert!(
        init.status.success(),
        "loki init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );
    if let Some(cfg) = extra_config {
        std::fs::write(
            root.join(".loki/loki.json"),
            serde_json::to_string_pretty(&cfg).expect("config json"),
        )
        .expect("write config");
    }
    for (rel, content) in files {
        let path = root.join(rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("mkdir");
        }
        std::fs::write(path, content).expect("write file");
    }
    git(root, &["add", "-A"]);
    git(root, &["commit", "-qm", "init"]);
    dir
}

fn write_recent_edits(root: &Path, rel: &str, count: usize) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let mut hist = String::new();
    for idx in 0..count {
        hist.push_str(&format!(
            "{{\"ts\":{},\"path\":\"{rel}\",\"hash\":{},\"start_line\":1,\"end_line\":20}}\n",
            now.saturating_sub(10 + idx as u64),
            idx + 1,
        ));
    }
    std::fs::write(root.join(".git/loki-edit-history.jsonl"), hist).expect("write edit history");
}

#[test]
fn pre_write_security_still_blocks_trojan_and_reward_hacking() {
    let dir = init_repo(
        &[
            ("app.py", "def ok() -> int:\n    return 1\n"),
            ("tests/test_app.py", "def test_ok():\n    assert 1 == 1\n"),
        ],
        Some(json!({
            "pre_write": "security",
            "architecture": {
                "forbid_imports": [
                    {"from": "core/**", "to": "web", "reason": "core must not depend on web"}
                ]
            }
        })),
    );
    let root = dir.path();
    let root_s = root.to_str().unwrap();

    let trojan_out = run_loki_stdin(
        &["--root", root_s, "protect", "--harness", "claude"],
        &json!({
            "cwd": root_s,
            "tool_name": "Write",
            "tool_input": {
                "file_path": root.join("app.py"),
                "content": "def ok() -> int:\n    # \u{202E}hidden\n    return 1\n"
            }
        }),
        &[],
    );
    let trojan_err = String::from_utf8_lossy(&trojan_out.stderr);
    assert_eq!(
        trojan_out.status.code(),
        Some(2),
        "pre_write=security must block invisible unicode: stderr={trojan_err}"
    );
    assert!(
        trojan_err.contains("loki/trojan-unicode"),
        "expected loki/trojan-unicode, got: {trojan_err}"
    );

    let dodge_out = run_loki_stdin(
        &["--root", root_s, "protect", "--harness", "claude"],
        &json!({
            "cwd": root_s,
            "tool_name": "Edit",
            "tool_input": {
                "file_path": root.join("app.py"),
                "old_string": "    return 1\n",
                "new_string": concat!("    return 1  # ", "noqa: F401\n")
            }
        }),
        &[],
    );
    let dodge_err = String::from_utf8_lossy(&dodge_out.stderr);
    assert_eq!(
        dodge_out.status.code(),
        Some(2),
        "pre_write=security must block reward hacking suppression dodge: stderr={dodge_err}"
    );
    assert!(
        dodge_err.contains("loki/suppression-dodge"),
        "expected loki/suppression-dodge, got: {dodge_err}"
    );

    let weakened_out = run_loki_stdin(
        &["--root", root_s, "protect", "--harness", "claude"],
        &json!({
            "cwd": root_s,
            "tool_name": "Edit",
            "tool_input": {
                "file_path": root.join("tests/test_app.py"),
                "old_string": "    assert 1 == 1\n",
                "new_string": concat!("    assert ", "True\n")
            }
        }),
        &[],
    );
    let weakened_err = String::from_utf8_lossy(&weakened_out.stderr);
    assert_eq!(
        weakened_out.status.code(),
        Some(2),
        "pre_write=security must block weakened test assertions: stderr={weakened_err}"
    );
    assert!(
        weakened_err.contains("loki/assertion-weakened"),
        "expected loki/assertion-weakened, got: {weakened_err}"
    );

    let arch_out = run_loki_stdin(
        &["--root", root_s, "protect", "--harness", "claude"],
        &json!({
            "cwd": root_s,
            "tool_name": "Write",
            "tool_input": {
                "file_path": root.join("core/util.py"),
                "content": "import web.handler\n"
            }
        }),
        &[],
    );
    let arch_err = String::from_utf8_lossy(&arch_out.stderr);
    assert_eq!(
        arch_out.status.code(),
        Some(2),
        "pre_write=security must still block arch-boundary: stderr={arch_err}"
    );
    assert!(
        arch_err.contains("loki/arch-boundary"),
        "expected loki/arch-boundary, got: {arch_err}"
    );
}

#[test]
fn post_tool_use_blocks_trojan_and_reward_hacking_even_after_thrash_rounds() {
    let dir = init_repo(
        &[
            ("app.py", "def ok() -> int:\n    return 1\n"),
            ("tests/test_app.py", "def test_ok():\n    assert 1 == 1\n"),
        ],
        None,
    );
    let root = dir.path();
    let root_s = root.to_str().unwrap();

    write_recent_edits(root, "app.py", 6);
    std::fs::write(
        root.join("app.py"),
        "def ok() -> int:\n    # \u{202E}hidden\n    return 1\n",
    )
    .expect("write trojan");
    let trojan_hook = run_loki_stdin(
        &["--root", root_s, "hook", "--harness", "claude"],
        &json!({
            "cwd": root_s,
            "tool_name": "Write",
            "tool_input": { "file_path": "app.py" }
        }),
        &[],
    );
    let trojan_err = String::from_utf8_lossy(&trojan_hook.stderr);
    assert_eq!(
        trojan_hook.status.code(),
        Some(2),
        "PostToolUse must block invisible unicode trojan: stderr={trojan_err}"
    );
    assert!(
        trojan_err.contains("loki/trojan-unicode"),
        "expected loki/trojan-unicode, got: {trojan_err}"
    );

    write_recent_edits(root, "tests/test_app.py", 6);
    std::fs::write(
        root.join("tests/test_app.py"),
        concat!("def test_ok():\n    assert ", "True\n"),
    )
    .expect("write weakened assertion");
    let hack_hook = run_loki_stdin(
        &["--root", root_s, "hook", "--harness", "claude"],
        &json!({
            "cwd": root_s,
            "tool_name": "Write",
            "tool_input": { "file_path": "tests/test_app.py" }
        }),
        &[],
    );
    let hack_err = String::from_utf8_lossy(&hack_hook.stderr);
    assert_eq!(
        hack_hook.status.code(),
        Some(2),
        "PostToolUse must block reward hacking even past MAX_ROUNDS: stderr={hack_err}"
    );
    assert!(
        hack_err.contains("loki/assertion-weakened"),
        "expected loki/assertion-weakened, got: {hack_err}"
    );
}

#[test]
fn post_tool_use_does_not_reflag_preexisting_cognitive_load_or_cc_gauge_debt() {
    let legacy = "\
def _step_a(a: int, b: int, c: int, d: int) -> int:
    if a == 1 and b == 2:
        return 10
    if c == 3 or d == 4:
        return 20
    if a + b > c:
        return 30
    if c + d > a:
        return 40
    return 0


def _step_b(a: int, b: int, c: int, d: int) -> int:
    if a == 5 and b == 6:
        return 50
    if c == 7 or d == 8:
        return 60
    if a * b > c:
        return 70
    if c * d > a:
        return 80
    return 0


def _step_c(a: int, b: int, c: int, d: int) -> int:
    if a == 9 and b == 10:
        return 90
    if c == 11 or d == 12:
        return 100
    if a - b > c:
        return 110
    if c - d > a:
        return 120
    return 0


def legacy_gauge_orchestrator(a: int, b: int, c: int, d: int) -> int:
    return _step_a(a, b, c, d) + _step_b(a, b, c, d) + _step_c(a, b, c, d)


def legacy_deep_nested(items: list[int], flag: bool) -> int:
    total = 0
    for item in items:
        if item > 0:
            for step in range(item):
                if flag:
                    if step % 2 == 0:
                        if step > 3:
                            total += step
                        else:
                            total += 1
                    elif step % 3 == 0:
                        total += 2
                else:
                    if step > 5:
                        total -= 1
    return total


def unrelated_helper(val: int) -> int:
    return val + 1
";

    let dir = init_repo(&[("legacy.py", legacy)], None);
    let root = dir.path();
    let root_s = root.to_str().unwrap();

    assert!(
        !loki::cognitive::check_cognitive_load("legacy.py", legacy).is_empty(),
        "fixture must have pre-existing cognitive-load debt"
    );
    assert!(
        !loki::cc_gauge::check_cc_gauge_in_package(
            root,
            "legacy.py",
            legacy,
            loki::cc_gauge::DEFAULT_GAUGE_CC_LIMIT,
        )
        .is_empty(),
        "fixture must have pre-existing cc-gauge debt"
    );

    let two_line_fix = legacy.replace(
        "def unrelated_helper(val: int) -> int:\n    return val + 1\n",
        "def unrelated_helper(val: int) -> int:\n    adjusted = val + 2\n    return adjusted\n",
    );
    std::fs::write(root.join("legacy.py"), &two_line_fix).expect("write small edit");

    let hook_out = run_loki_stdin(
        &["--root", root_s, "hook", "--harness", "claude"],
        &json!({
            "cwd": root_s,
            "tool_name": "Edit",
            "tool_input": { "file_path": "legacy.py" }
        }),
        &[],
    );
    let stderr = String::from_utf8_lossy(&hook_out.stderr);
    let stdout = String::from_utf8_lossy(&hook_out.stdout);
    assert!(
        hook_out.status.success(),
        "2-line edit in legacy file must not re-flag untouched debt: stdout={stdout} stderr={stderr}"
    );
    assert!(
        !stderr.contains("legacy_deep_nested") && !stderr.contains("legacy_gauge_orchestrator"),
        "untouched legacy functions must be suppressed: stderr={stderr}"
    );
    assert!(
        stdout.trim().is_empty(),
        "passing PostToolUse must not emit additionalContext: stdout={stdout}"
    );

    let newly_added = r#"
def newly_added_nested(rows: list[list[int]], mode: str) -> int:
    result = 0
    idx = 0
    while idx < len(rows):
        row = rows[idx]
        if row:
            for val in row:
                if mode == "strict":
                    if val > 10:
                        if val % 2 == 0:
                            result += val * 2
                        elif val % 5 == 0:
                            result += val
                    else:
                        if val < -3:
                            result -= val
                elif mode == "loose" and val != 0:
                    result += 1
        idx += 1
    return result
"#;
    let with_new_debt = format!("{two_line_fix}{newly_added}");
    std::fs::write(root.join("legacy.py"), &with_new_debt).expect("write net-new debt");

    let new_debt_out = run_loki_stdin(
        &["--root", root_s, "hook", "--harness", "claude"],
        &json!({
            "cwd": root_s,
            "tool_name": "Edit",
            "tool_input": { "file_path": "legacy.py" }
        }),
        &[],
    );
    let new_err = String::from_utf8_lossy(&new_debt_out.stderr);
    assert_eq!(
        new_debt_out.status.code(),
        Some(2),
        "net-new cognitive-load function must still block: stderr={new_err}"
    );
    assert!(
        new_err.contains("newly_added_nested"),
        "expected net-new function in error, got: {new_err}"
    );
    assert!(
        !new_err.contains("legacy_deep_nested") && !new_err.contains("legacy_gauge_orchestrator"),
        "pre-existing untouched functions must remain suppressed: stderr={new_err}"
    );
}

#[test]
fn passing_post_tool_use_emits_no_additional_context_and_records_telemetry() {
    let dir = init_repo(
        &[("chain.py", "def leaf(x: int) -> int:\n    return x + 1\n")],
        Some(json!({
            "rules": {
                "warn": ["loki/cognitive-load"]
            }
        })),
    );
    let root = dir.path();
    let root_s = root.to_str().unwrap();

    let advised = "\
def leaf(x: int) -> int:
    return x + 1


def hop_c(x: int) -> int:
    return leaf(x)


def hop_b(x: int) -> int:
    return hop_c(x)


def hop_a(x: int) -> int:
    return hop_b(x)
";
    std::fs::write(root.join("chain.py"), advised).expect("write indirection chain");

    let hook_out = run_loki_stdin(
        &["--root", root_s, "hook", "--harness", "claude"],
        &json!({
            "cwd": root_s,
            "tool_name": "Write",
            "tool_input": { "file_path": "chain.py" }
        }),
        &[],
    );
    let stdout = String::from_utf8_lossy(&hook_out.stdout);
    let stderr = String::from_utf8_lossy(&hook_out.stderr);
    assert!(
        hook_out.status.success(),
        "advisory-only PostToolUse should pass (exit 0): stdout={stdout} stderr={stderr}"
    );
    assert!(
        stdout.trim().is_empty() && !stdout.contains("additionalContext"),
        "passing PostToolUse must not dump warnings into additionalContext: stdout={stdout}"
    );
    assert!(
        !stderr.contains("loki/squint-anomaly") && !stderr.contains("loki/fn-shape-outlier"),
        "Squint-JEPA and fn_shape_model must not run in active PostToolUse: stderr={stderr}"
    );
    let telemetry =
        std::fs::read_to_string(root.join(".git/loki-telemetry.jsonl")).unwrap_or_default();
    assert!(
        telemetry.contains("\"outcome\":\"warned\""),
        "advisory warnings must still be recorded to telemetry: {telemetry}"
    );
}

#[test]
fn five_normal_edits_do_not_disable_structural_rules_and_skip_scope_ssm_shadow() {
    let dir = init_repo(
        &[("work.py", "def ok(x: int) -> int:\n    return x\n")],
        None,
    );
    let root = dir.path();
    let root_s = root.to_str().unwrap();

    write_recent_edits(root, "work.py", 6);

    let with_debt = "\
def _step_a(a: int, b: int, c: int, d: int) -> int:
    if a == 1 and b == 2:
        return 10
    if c == 3 or d == 4:
        return 20
    if a + b > c:
        return 30
    if c + d > a:
        return 40
    return 0


def _step_b(a: int, b: int, c: int, d: int) -> int:
    if a == 5 and b == 6:
        return 50
    if c == 7 or d == 8:
        return 60
    if a * b > c:
        return 70
    if c * d > a:
        return 80
    return 0


def _step_c(a: int, b: int, c: int, d: int) -> int:
    if a == 9 and b == 10:
        return 90
    if c == 11 or d == 12:
        return 100
    if a - b > c:
        return 110
    if c - d > a:
        return 120
    return 0


def gauge_orchestrator(a: int, b: int, c: int, d: int) -> int:
    return _step_a(a, b, c, d) + _step_b(a, b, c, d) + _step_c(a, b, c, d)


def deep_nested(items: list[int], flag: bool) -> int:
    total = 0
    for item in items:
        if item > 0:
            for step in range(item):
                if flag:
                    if step % 2 == 0:
                        if step > 3:
                            total += step
                        else:
                            total += 1
                    elif step % 3 == 0:
                        total += 2
                else:
                    if step > 5:
                        total -= 1
    return total
";
    std::fs::write(root.join("work.py"), with_debt).expect("write work.py");

    let hook_out = run_loki_stdin(
        &["--root", root_s, "hook", "--harness", "claude"],
        &json!({
            "cwd": root_s,
            "tool_name": "Write",
            "tool_input": { "file_path": "work.py" }
        }),
        &[],
    );
    let stderr = String::from_utf8_lossy(&hook_out.stderr);
    assert_eq!(
        hook_out.status.code(),
        Some(2),
        "6 normal edits must NOT disable cc-gauge or cognitive-load on new functions: stderr={stderr}"
    );
    assert!(
        stderr.contains("loki/cc-gauge") || stderr.contains("loki/cognitive-load"),
        "expected cc-gauge or cognitive-load to still block, got: {stderr}"
    );
    let telemetry =
        std::fs::read_to_string(root.join(".git/loki-telemetry.jsonl")).unwrap_or_default();
    assert!(
        !stderr.contains("loki/scope-ssm-shadow") && !telemetry.contains("loki/scope-ssm-shadow"),
        "scope-ssm-shadow must not fire in PostToolUse: stderr={stderr} telemetry={telemetry}"
    );
}

#[test]
fn two_blocked_strikes_demote_same_symbol_complexity_and_record_obligation() {
    let dir = init_repo(
        &[("complex.py", "def ok(x: int) -> int:\n    return x\n")],
        None,
    );
    let root = dir.path();
    let root_s = root.to_str().unwrap();

    let high_cc = r#"def dispatch(a: int, b: int, c: int, d: int, e: int) -> int:
    out = 0
    if a > 0:
        out += 1
    if b > 1:
        out += 2
    if c > 2:
        out += 3
    if d > 3:
        out += 4
    if e > 4:
        out += 5
    if a + b > 5:
        out += 6
    if b + c > 6:
        out += 7
    if c + d > 7:
        out += 8
    if a == 9:
        out += 9
    if b == 10:
        out += 10
    if c == 11:
        out += 11
    if d == 12:
        out += 12
    return out
"#;
    std::fs::write(root.join("complex.py"), high_cc).expect("write complex.py");

    for strike in 1..=2 {
        let out = run_loki_stdin(
            &["--root", root_s, "hook", "--harness", "claude"],
            &json!({
                "cwd": root_s,
                "tool_name": "Write",
                "tool_input": { "file_path": "complex.py" }
            }),
            &[],
        );
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(2),
            "strike {strike} on (complex.py, dispatch, complexity) must still block: stderr={err}"
        );
    }

    let demoted_out = run_loki_stdin(
        &["--root", root_s, "hook", "--harness", "claude"],
        &json!({
            "cwd": root_s,
            "tool_name": "Write",
            "tool_input": { "file_path": "complex.py" }
        }),
        &[],
    );
    let demoted_err = String::from_utf8_lossy(&demoted_out.stderr);
    assert!(
        demoted_out.status.success(),
        "3rd attempt after 2 blocked strikes on (complex.py, dispatch, complexity) must demote: stderr={demoted_err}"
    );
    assert!(
        demoted_out.stdout.is_empty(),
        "demoted passing hook must not emit additionalContext"
    );

    let ledger = ObligationLedger::load(&root.join(".git"));
    assert!(
        ledger.open.iter().any(|ob| {
            ob.file == "complex.py"
                && (ob.rule == "loki/slop-complexity" || ob.rule == "loki/cc-gauge")
        }),
        "strike-demoted complexity finding must be recorded in ObligationLedger: {:?}",
        ledger.open
    );
    assert!(
        ledger
            .commit_blockers()
            .iter()
            .any(|b| b.contains("dispatch") && b.contains("unresolved deferred obligation")),
        "Stop/pre-pr commit_blockers must surface deferred complexity debt: {:?}",
        ledger.commit_blockers()
    );

    let other_fn = r#"
def newly_nested(items: list[int], flag: bool) -> int:
    acc = 0
    for item in items:
        if item > 0:
            for step in range(item):
                if flag:
                    if step % 2 == 0:
                        if step > 3:
                            acc += step
                        else:
                            acc += 1
                    elif step % 3 == 0:
                        acc += 2
                else:
                    if step > 5:
                        acc -= 1
    return acc
"#;
    let with_other_fn = format!("{high_cc}{other_fn}");
    std::fs::write(root.join("complex.py"), with_other_fn).expect("write other fn");
    let other_out = run_loki_stdin(
        &["--root", root_s, "hook", "--harness", "claude"],
        &json!({
            "cwd": root_s,
            "tool_name": "Write",
            "tool_input": { "file_path": "complex.py" }
        }),
        &[],
    );
    let other_err = String::from_utf8_lossy(&other_out.stderr);
    assert_eq!(
        other_out.status.code(),
        Some(2),
        "different function/rule in same file must still block even when dispatch is strike-demoted: stderr={other_err}"
    );
    assert!(
        other_err.contains("newly_nested") && other_err.contains("loki/cognitive-load"),
        "expected newly_nested cognitive-load to block, got: {other_err}"
    );
}

#[test]
fn obligation_ledger_defers_f401_and_ts2304_in_post_tool_use() {
    let fake_tsc = r#"
const fs = require('node:fs');
const path = require('node:path');
module.exports = {
  sys: {
    readFile: p => (fs.existsSync(p) ? fs.readFileSync(p, 'utf8') : undefined),
    fileExists: p => fs.existsSync(p),
    readDirectory: () => [],
    directoryExists: p => fs.existsSync(p),
    getDirectories: () => [],
    useCaseSensitiveFileNames: true,
    newLine: '\n',
    getCurrentDirectory: () => process.cwd(),
  },
  readConfigFile: (p, read) => ({ config: JSON.parse(read(p)) }),
  parseJsonConfigFileContent: (cfg, _host, root) => ({
    options: { noEmit: true },
    fileNames: (cfg.files || ['app.ts']).map(f => path.join(root, f)),
    errors: [],
  }),
  createCompilerHost: () => ({
    readFile: p => (fs.existsSync(p) ? fs.readFileSync(p, 'utf8') : undefined),
    fileExists: p => fs.existsSync(p),
  }),
  createSourceFile: (fileName, text) => ({
    fileName,
    text,
    isDeclarationFile: false,
    getLineAndCharacterOfPosition: pos => {
      const before = text.slice(0, pos).split(/\r?\n/);
      return { line: before.length - 1, character: before[before.length - 1].length };
    },
    getStart: () => 0,
  }),
  createProgram: (fileNames, _opts, host) => {
    const sfs = fileNames
      .map(f => host.getSourceFile(f, 1))
      .filter(Boolean);
    return {
      getSourceFiles: () => sfs,
      getSourceFile: f => sfs.find(sf => sf.fileName === f),
      getTypeChecker: () => ({}),
    };
  },
  getPreEmitDiagnostics: program => {
    const out = [];
    for (const sf of program.getSourceFiles()) {
      const idx = sf.text.indexOf('missingSymbol');
      if (idx >= 0) {
        out.push({
          file: sf,
          start: idx,
          code: 2304,
          messageText: "Cannot find name 'missingSymbol'.",
        });
      }
    }
    return out;
  },
  flattenDiagnosticMessageText: msg => String(msg),
  forEachChild: () => {},
  isExpressionStatement: () => false,
  isCallExpression: () => false,
  isPropertyAccessExpression: () => false,
  TypeFlags: { NumberLike: 1, BigIntLike: 2 },
};
"#;

    let dir = init_repo(
        &[
            (".ruff.toml", "[lint]\nselect = [\"F\"]\n"),
            ("app.py", "def ok() -> int:\n    return 1\n"),
            ("tsconfig.json", "{\"files\":[\"app.ts\"]}\n"),
            ("app.ts", "export const ok = 1;\n"),
            ("node_modules/typescript/lib/typescript.js", fake_tsc),
        ],
        Some(json!({ "typescript_check": true })),
    );
    let root = dir.path();
    let root_s = root.to_str().unwrap();

    let fake_bin = tempfile::tempdir().expect("fake bin tempdir");
    let fake_ruff = fake_bin.path().join("ruff");
    std::fs::write(
        &fake_ruff,
        r#"#!/bin/sh
for arg in "$@"; do
  if [ "$arg" = "--fix" ]; then
    exit 0
  fi
done
if grep -q 'import os'; then
  printf '[{"code":"F401","message":"`os` imported but unused","location":{"row":1,"column":8}}]\n'
  exit 1
fi
printf '[]\n'
exit 0
"#,
    )
    .expect("write fake ruff");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fake_ruff, std::fs::Permissions::from_mode(0o755))
            .expect("chmod fake ruff");
    }
    let existing_path = std::env::var_os("PATH").unwrap_or_default();
    let fake_path = std::env::join_paths(
        std::iter::once(fake_bin.path().to_path_buf()).chain(std::env::split_paths(&existing_path)),
    )
    .expect("join PATH");
    let fake_path = fake_path.to_str().expect("utf8 PATH");

    std::fs::write(
        root.join("app.py"),
        "import os\n\n\ndef ok() -> int:\n    return 1\n",
    )
    .expect("write F401");
    let py_out = run_loki_stdin(
        &["--root", root_s, "hook", "--harness", "claude"],
        &json!({
            "cwd": root_s,
            "tool_name": "Write",
            "tool_input": { "file_path": "app.py" }
        }),
        &[("PATH", fake_path)],
    );
    let py_err = String::from_utf8_lossy(&py_out.stderr);
    let py_stdout = String::from_utf8_lossy(&py_out.stdout);
    assert!(
        py_out.status.success(),
        "F401 in PostToolUse must defer instead of blocking: stdout={py_stdout} stderr={py_err}"
    );
    assert!(
        py_stdout.trim().is_empty(),
        "deferred PostToolUse must not dump additionalContext: stdout={py_stdout}"
    );
    let ledger_after_py = ObligationLedger::load(&root.join(".git"));
    assert!(
        ledger_after_py
            .commit_blockers()
            .iter()
            .any(|b| b.contains("F401")),
        "F401 must remain open in ObligationLedger for Stop/pre-pr: {:?}",
        ledger_after_py.commit_blockers()
    );

    std::fs::write(root.join("app.ts"), "export const x = missingSymbol;\n").expect("write TS2304");
    let ts_out = run_loki_stdin(
        &["--root", root_s, "hook", "--harness", "claude"],
        &json!({
            "cwd": root_s,
            "tool_name": "Write",
            "tool_input": { "file_path": "app.ts" }
        }),
        &[],
    );
    let ts_err = String::from_utf8_lossy(&ts_out.stderr);
    let ts_stdout = String::from_utf8_lossy(&ts_out.stdout);
    assert!(
        ts_out.status.success(),
        "TS2304 in PostToolUse must defer instead of blocking: stdout={ts_stdout} stderr={ts_err}"
    );
    assert!(
        ts_stdout.trim().is_empty(),
        "deferred TS PostToolUse must not dump additionalContext: stdout={ts_stdout}"
    );
    let ledger_after_ts = ObligationLedger::load(&root.join(".git"));
    assert!(
        ledger_after_ts
            .commit_blockers()
            .iter()
            .any(|b| b.contains("TS2304")),
        "TS2304 must remain open in ObligationLedger for Stop/pre-pr: {:?}",
        ledger_after_ts.commit_blockers()
    );

    std::fs::write(root.join("app.ts"), "export const ok = 2;\n").expect("fix TS2304");
    let ts_fixed = run_loki_stdin(
        &["--root", root_s, "hook", "--harness", "claude"],
        &json!({
            "cwd": root_s,
            "tool_name": "Write",
            "tool_input": { "file_path": "app.ts" }
        }),
        &[],
    );
    assert!(
        ts_fixed.status.success(),
        "fixed TS file must pass: {}",
        String::from_utf8_lossy(&ts_fixed.stderr)
    );
    let ledger_discharged = ObligationLedger::load(&root.join(".git"));
    assert!(
        !ledger_discharged
            .commit_blockers()
            .iter()
            .any(|b| b.contains("TS2304")),
        "fixing app.ts must discharge TS2304 obligation: {:?}",
        ledger_discharged.commit_blockers()
    );

    let mut direct = ObligationLedger::default();
    let sample = vec![
        "mod.ts:2: TS6133: 'unused' is declared but its value is never read.".to_string(),
        "mod.rs:3: unused_imports: unused import".to_string(),
        "mod.rs:5: dead_code: function never used".to_string(),
        "mod.rs:7: unused_variables: unused variable".to_string(),
    ];
    let first = direct.admit("mod.rs", &sample);
    assert_eq!(first.deferred.len(), 4);
    assert!(first.deny.is_empty());
    for _ in 1..MAX_DEFER_EDITS {
        let next = direct.admit("mod.rs", &sample);
        assert!(next.deny.is_empty());
    }
    let aged = direct.admit("mod.rs", &sample);
    assert_eq!(
        aged.deny.len(),
        4,
        "obligations must age out after MAX_DEFER_EDITS"
    );
}
