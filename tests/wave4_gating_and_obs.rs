use loki::config::Config;
use loki::obligations::{MAX_DEFER_EDITS, ObligationLedger};
use loki::proc::Deadline;
use loki::run::partition_hygiene_notes_adaptive;
use loki::testgate;
use serde_json::{Value, json};
use std::collections::HashMap;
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
        .expect("git runs");
    assert!(status.success(), "git {args:?} failed");
}

fn init_repo(files: &[(&str, &str)]) -> tempfile::TempDir {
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
    for (rel, text) in files {
        std::fs::write(root.join(rel), text).expect("write fixture");
    }
    git(root, &["add", "-A"]);
    git(root, &["commit", "-q", "-m", "init"]);
    dir
}

fn post_tool_use(root: &Path, rel: &str) -> Output {
    let root_s = root.to_str().unwrap();
    let mut child = Command::new(loki_bin())
        .args(["--root", root_s, "hook", "--harness", "claude"])
        .env("LOKI_DAEMON", "0")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn loki hook");
    let payload: Value = json!({
        "cwd": root_s,
        "tool_name": "Write",
        "tool_input": { "file_path": rel }
    });
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(payload.to_string().as_bytes())
        .expect("write stdin");
    child.wait_with_output().expect("wait loki hook")
}

fn structural_rules_for(root: &Path, file: &str) -> Vec<String> {
    let mut rules: Vec<String> = ObligationLedger::load(&root.join(".git"))
        .open
        .into_iter()
        .filter(|ob| ob.file == file && ob.structural)
        .map(|ob| ob.rule)
        .collect();
    rules.sort();
    rules.dedup();
    rules
}

const HIGH_CC: &str = r#"def dispatch(a: int, b: int, c: int, d: int, e: int) -> int:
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
    if e == 13:
        out += 13
    if a == 14:
        out += 14
    if b == 15:
        out += 15
    if c == 16:
        out += 16
    if d == 17:
        out += 17
    return out
"#;

const CLEAN: &str =
    "def dispatch(a: int, b: int, c: int, d: int, e: int) -> int:\n    return a + b + c + d + e\n";

#[test]
fn structural_rules_defer_at_write_never_age_surface_at_stop_and_clear_when_fixed() {
    let dir = init_repo(&[("complex.py", CLEAN)]);
    let root = dir.path();
    std::fs::write(root.join("complex.py"), HIGH_CC).expect("write high-CC");

    for write in 1..=MAX_DEFER_EDITS + 2 {
        let out = post_tool_use(root, "complex.py");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            out.status.success(),
            "write {write}: a structural finding must not block PostToolUse: stderr={stderr}"
        );
        let rules = structural_rules_for(root, "complex.py");
        assert!(
            rules
                .iter()
                .any(|r| r == "loki/slop-complexity" || r == "loki/cc-gauge"),
            "write {write}: complexity must stay open in the ledger without aging out: {rules:?}"
        );
    }

    let config: Config = serde_json::from_value(json!({
        "commands": { "contract": [["true"]] }
    }))
    .expect("contract config");
    let stop = testgate::verify(root, &config, Deadline::after(30.0)).expect("stop verify");
    let deferred: Vec<&String> = stop
        .blocking
        .iter()
        .filter(|b| b.contains("unresolved deferred obligation"))
        .collect();
    assert!(
        deferred
            .iter()
            .any(|b| b.contains("complex.py") && b.contains("dispatch")),
        "Stop must surface the deferred complexity obligation: {:?}",
        stop.blocking
    );
    let mut unique = deferred.clone();
    unique.dedup();
    assert_eq!(
        unique.len(),
        deferred.len(),
        "Stop must surface each obligation once"
    );

    std::fs::write(root.join("complex.py"), CLEAN).expect("write fix");
    let fixed = post_tool_use(root, "complex.py");
    assert!(
        fixed.status.success(),
        "clean rewrite must pass: stderr={}",
        String::from_utf8_lossy(&fixed.stderr)
    );
    assert!(
        structural_rules_for(root, "complex.py").is_empty(),
        "fixing the file must clear its structural obligations"
    );
    let after_fix = testgate::verify(root, &config, Deadline::after(30.0)).expect("stop verify");
    assert!(
        !after_fix
            .blocking
            .iter()
            .any(|b| b.contains("unresolved deferred obligation")),
        "resolved obligations must not resurface at Stop: {:?}",
        after_fix.blocking
    );
}

#[test]
fn mutable_call_state_and_concept_overload_no_longer_block() {
    let seed = "class TaskChecker:\n    pass\n";
    let dir = init_repo(&[("validate.py", seed)]);
    let root = dir.path();
    let per_call_state = "\
class TaskChecker:
    def __init__(self) -> None:
        self.in_requires = False
        self.body: list[str] = []
        self.declared: set[str] = set()

    def check_body(self, body: list[str], declared: set[str]) -> int:
        self.in_requires = True
        self.body = body
        self.declared = declared
        return len(self.body)
";
    std::fs::write(root.join("validate.py"), per_call_state).expect("write per-call state");
    let out = post_tool_use(root, "validate.py");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "per-call self state must not block: stderr={stderr}"
    );
    assert!(
        !stderr.contains("loki/mutable-call-state"),
        "mutable-call-state is deleted: stderr={stderr}"
    );

    let concept = "runner.py:1: loki/concept-overload: imports 18 distinct modules (limit 14)";
    let mutable = "validate.py:7: loki/mutable-call-state: `check_body` overwrites 3 `self` fields";
    let positional = "pipe.py:10: loki/positional-record: positional tuple indexing on `node`";
    let (mut msgs, mut warns) = (Vec::new(), Vec::new());
    partition_hygiene_notes_adaptive(
        vec![
            concept.to_string(),
            mutable.to_string(),
            positional.to_string(),
        ],
        true,
        &[],
        &HashMap::new(),
        &mut msgs,
        &mut warns,
    );
    assert_eq!(
        msgs,
        vec![positional.to_string()],
        "only the local rule blocks"
    );
    assert_eq!(
        warns.len(),
        2,
        "concept-overload and mutable-call-state stay advisory: {warns:?}"
    );
}

fn history_rows(git_dir: &Path) -> usize {
    std::fs::read_to_string(git_dir.join("loki-edit-history.jsonl"))
        .unwrap_or_default()
        .lines()
        .count()
}

#[test]
fn thrash_history_is_idempotent_quiet_on_sequential_edits_and_catches_oscillation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let gd = dir.path();
    let record = |text: &str| loki::thrash::record_and_check(gd, "app.py", text, 3);

    assert_eq!(record("v1"), None);
    assert_eq!(record("v1"), None, "identical content must not be flagged");
    assert_eq!(
        history_rows(gd),
        1,
        "identical content must not append a row"
    );

    for text in ["v2", "v3", "v4", "v5", "v6"] {
        assert_eq!(
            record(text),
            None,
            "sequential non-oscillating edits to the same lines must not nag"
        );
    }
    assert_eq!(history_rows(gd), 6);

    let osc = record("v3").expect("A -> B -> A must be flagged");
    assert!(osc.contains("app.py:3: loki/edit-oscillation"), "{osc}");
    assert_eq!(history_rows(gd), 7);
    assert_eq!(
        loki::thrash::record_and_check(gd, "other.py", "v1", 1),
        None,
        "history is per path"
    );
}
