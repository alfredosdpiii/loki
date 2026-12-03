use loki::agy;
use loki::config::Config;
use loki::mutate::{
    MAX_MUTANTS, Operator, ShadowWorkspace, diff_added_lines, generate_mutants_for_file,
    select_mutants, verify_diff_mutations,
};
use loki::preread::{read_context, run_read_context};
use loki::proc::{self, Deadline};
use loki::testgate;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::process::Command;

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

fn init_git_repo(dir: &Path) {
    git(dir, &["init", "-q"]);
    git(dir, &["config", "user.name", "Test"]);
    git(dir, &["config", "user.email", "test@example.com"]);
}

#[test]
fn preread_emits_cc_arch_reuse_and_deduplicates_per_session() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    init_git_repo(root);

    fs::create_dir_all(root.join(".loki")).unwrap();
    fs::write(
        root.join(".loki/loki.json"),
        serde_json::to_string_pretty(&json!({
            "architecture": {
                "forbid_imports": [
                    {"from": "src/domain/**", "to": "src/infra/**", "reason": "layer boundary"}
                ]
            }
        }))
        .unwrap(),
    )
    .unwrap();

    fs::create_dir_all(root.join("src/domain")).unwrap();
    fs::write(
        root.join("src/domain/helpers.py"),
        "def normalize_order_id(raw):\n    return raw.strip().lower()\n",
    )
    .unwrap();

    let complex_py = [
        "def classify_order(a, b, c, d, e, f, g, h, i):",
        "    if a:",
        "        return 1",
        "    if b:",
        "        return 2",
        "    if c:",
        "        return 3",
        "    if d:",
        "        return 4",
        "    if e:",
        "        return 5",
        "    if f:",
        "        return 6",
        "    if g:",
        "        return 7",
        "    if h:",
        "        return 8",
        "    if i:",
        "        return 9",
        "    return 0",
        "",
    ]
    .join("\n");
    fs::write(root.join("src/domain/orders.py"), &complex_py).unwrap();
    git(root, &["add", "."]);
    git(root, &["commit", "-q", "-m", "init"]);

    let first = read_context(root, Path::new("src/domain/orders.py"), Some("sess-1"))
        .expect("first read should emit context");
    let lines: Vec<&str> = first.lines().collect();
    assert!(lines.len() <= 2, "must be <= 2 lines, got: {first}");
    assert!(
        first.contains("CC near cap(10): classify_order:1"),
        "missing CC hotspot: {first}"
    );
    assert!(
        first.contains("arch: forbid src/infra/**"),
        "missing arch rule: {first}"
    );
    assert!(
        first.contains("normalize_order_id (src/domain/helpers.py)"),
        "missing reusable helper: {first}"
    );

    assert_eq!(
        read_context(root, Path::new("src/domain/orders.py"), Some("sess-1")),
        None
    );
    assert!(root.join(".loki/read-context-seen.json").is_file());

    assert!(read_context(root, Path::new("src/domain/orders.py"), Some("sess-2")).is_some());

    fs::create_dir_all(root.join("tests")).unwrap();
    fs::write(root.join("tests/test_orders.py"), &complex_py).unwrap();
    assert_eq!(
        read_context(root, Path::new("tests/test_orders.py"), Some("sess-3")),
        None
    );
}

#[test]
fn preread_cli_helper_handles_claude_codex_and_agy() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    init_git_repo(root);
    fs::create_dir_all(root.join(".loki")).unwrap();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("src/utils.py"),
        "def compute_checksum(data):\n    return len(data)\n",
    )
    .unwrap();
    fs::write(root.join("src/app.py"), "def entry():\n    return 1\n").unwrap();
    git(root, &["add", "."]);
    git(root, &["commit", "-q", "-m", "init"]);

    let claude_payload = json!({
        "session_id": "claude-1",
        "tool_name": "Read",
        "tool_input": { "file_path": root.join("src/app.py").to_string_lossy() }
    })
    .to_string();
    let out1 = run_read_context(root, "claude", &claude_payload);
    let parsed1: Value = serde_json::from_str(&out1).unwrap();
    let ctx = parsed1["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .expect("claude should receive additionalContext");
    assert!(ctx.contains("compute_checksum (src/utils.py)"), "{ctx}");

    assert_eq!(run_read_context(root, "claude", &claude_payload), "{}");

    let agy_payload = json!({
        "conversationId": "conv-agy-1",
        "tool_name": "read_file",
        "tool_input": { "Path": root.join("src/app.py").to_string_lossy() }
    })
    .to_string();
    assert_eq!(run_read_context(root, "agy", &agy_payload), "{}");
    let drained = agy::drain_pre_invocation(root, Some("conv-agy-1"))
        .expect("agy pre-invocation should contain spooled preread context");
    assert!(
        drained.contains("compute_checksum (src/utils.py)"),
        "{drained}"
    );
}

#[test]
fn hook_templates_wire_post_tool_use_read_context() {
    let cases = [
        ("templates/claude-settings.fragment.json", "Read", "claude"),
        ("templates/codex-hooks.json", "Read|read_file", "codex"),
        ("templates/agy-hooks.json", "read_file", "agy"),
    ];
    for (path, matcher, harness) in cases {
        let raw = fs::read_to_string(path).unwrap();
        let val: Value = serde_json::from_str(&raw).unwrap();
        let container = val.get("hooks").or_else(|| val.get("loki")).unwrap();
        let entries = container["PostToolUse"].as_array().unwrap();
        let found = entries.iter().any(|entry| {
            entry["matcher"].as_str() == Some(matcher)
                && entry["hooks"].as_array().is_some_and(|hs| {
                    hs.iter().any(|h| {
                        h["command"].as_str().is_some_and(|c| {
                            c.contains(&format!("read-context --harness {harness}"))
                        })
                    })
                })
        });
        assert!(
            found,
            "{path} missing PostToolUse read-context hook for {matcher}"
        );
    }
}

#[test]
fn mutate_operators_cover_all_four_languages_and_exclusions() {
    let py_src = [
        "def check(x, y):",
        "    if x > 0:",
        "        ok = x == y",
        "        edge = x >= 10",
        "        both = x and y",
        "        return True",
        "    # if x == 1:",
        "    msg = 'if x == 1 and y >= 2'",
        "    logger.info(x == y)",
        "    if x == 99:  # loki: no-mutate",
        "        return False",
        "    if __name__ == '__main__':",
        "        pass",
    ]
    .join("\n");
    let all_lines: BTreeSet<usize> = (1..=13).collect();
    let py_muts = generate_mutants_for_file("src/calc.py", &py_src, &all_lines);
    let ops: Vec<(usize, Operator)> = py_muts.iter().map(|m| (m.line, m.operator)).collect();
    assert_eq!(
        ops,
        vec![
            (2, Operator::BranchPolarity),
            (3, Operator::EqualityFlip),
            (4, Operator::BoundaryFlip),
            (5, Operator::LogicalFlip),
            (6, Operator::BoolReturnFlip),
            (11, Operator::BoolReturnFlip),
        ],
        "unexpected py mutants: {py_muts:?}"
    );
    assert_eq!(py_muts[0].after_line, "    if not (x > 0):");
    assert_eq!(py_muts[1].after_line, "        ok = x != y");
    assert_eq!(py_muts[2].after_line, "        edge = x > 10");
    assert_eq!(py_muts[3].after_line, "        both = x or y");
    assert_eq!(py_muts[4].after_line, "        return False");

    let ts_src = [
        "export function check(a: number, b: number) {",
        "  if (a > 0) {",
        "    const eq = a === b;",
        "    const both = a && b;",
        "    const cfg = { enabled: true };",
        "    return true;",
        "  }",
        "}",
    ]
    .join("\n");
    let ts_muts = generate_mutants_for_file("src/calc.ts", &ts_src, &(1..=8).collect());
    assert_eq!(ts_muts.len(), 4, "{ts_muts:?}");
    assert_eq!(ts_muts[0].after_line, "  if (!(a > 0)) {");
    assert_eq!(ts_muts[1].after_line, "    const eq = a !== b;");
    assert_eq!(ts_muts[2].after_line, "    const both = a || b;");
    assert_eq!(ts_muts[3].after_line, "    return false;");

    let rs_src = [
        "pub fn check(opt: Option<i32>, x: i32) -> bool {",
        "    if let Some(v) = opt { return v > 0; }",
        "    if x <= 5 {",
        "        return false;",
        "    }",
        "    true",
        "}",
    ]
    .join("\n");
    let rs_muts = generate_mutants_for_file("src/calc.rs", &rs_src, &(1..=7).collect());
    assert_eq!(rs_muts.len(), 3, "{rs_muts:?}");
    assert_eq!(rs_muts[0].line, 3);
    assert_eq!(rs_muts[0].after_line, "    if !(x <= 5) {");
    assert_eq!(rs_muts[1].after_line, "        return true;");
    assert_eq!(rs_muts[2].after_line, "    false");

    let ex_src = [
        "defmodule Calc do",
        "  def ok?(x, y) do",
        "    if x >= 1 do",
        "      true",
        "    end",
        "  end",
        "end",
    ]
    .join("\n");
    let ex_muts = generate_mutants_for_file("lib/calc.ex", &ex_src, &(1..=7).collect());
    assert_eq!(ex_muts.len(), 2, "{ex_muts:?}");
    assert_eq!(ex_muts[0].after_line, "    unless x >= 1 do");
    assert_eq!(ex_muts[1].after_line, "      false");
}

#[test]
fn mutate_diff_scoping_round_robin_cap_and_shadow_workspace() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    init_git_repo(root);

    fs::create_dir_all(root.join("src")).unwrap();
    let v1 = "def f(x):\n    if x > 0:\n        return True\n    return False\n";
    fs::write(root.join("src/a.py"), v1).unwrap();
    git(root, &["add", "."]);
    git(root, &["commit", "-q", "-m", "base"]);

    let v2 =
        "def f(x):\n    if x > 0:\n        return True\n    if x < -10:\n        return False\n";
    fs::write(root.join("src/a.py"), v2).unwrap();
    let added = diff_added_lines(root, "src/a.py", v2, Deadline::after(5.0));
    assert!(
        !added.contains(&2),
        "untouched line 2 should not be in diff: {added:?}"
    );
    assert!(
        added.contains(&4),
        "added line 4 should be in diff: {added:?}"
    );

    let mut by_file = BTreeMap::new();
    let m_a = generate_mutants_for_file("src/a.py", "if a:\nif b:\nif c:\n", &(1..=3).collect());
    let m_b = generate_mutants_for_file("src/b.py", "if d:\nif e:\nif f:\n", &(1..=3).collect());
    by_file.insert("src/a.py".into(), m_a);
    by_file.insert("src/b.py".into(), m_b);
    let picked = select_mutants(by_file, MAX_MUTANTS);
    assert_eq!(picked.len(), 4);
    assert_eq!(picked[0].file, "src/a.py");
    assert_eq!(picked[1].file, "src/b.py");
    assert_eq!(picked[2].file, "src/a.py");
    assert_eq!(picked[3].file, "src/b.py");

    let shadow_path;
    {
        let ws = ShadowWorkspace::new(root, "src/a.py", "# mutated\n").unwrap();
        shadow_path = ws.path().to_path_buf();
        assert!(
            shadow_path
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("loki-mut-")
        );
        assert_eq!(
            fs::read_to_string(ws.path().join("src/a.py")).unwrap(),
            "# mutated\n"
        );
        assert_eq!(fs::read_to_string(root.join("src/a.py")).unwrap(), v2);
    }
    assert!(
        !shadow_path.exists(),
        "shadow workspace must clean up on drop"
    );
}

#[test]
fn mutate_e2e_python_blocks_rubber_stamp_and_passes_real_assertions() {
    if proc::which("pytest").is_none() {
        eprintln!("skipping python e2e mutation test: pytest not on PATH");
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    init_git_repo(root);

    fs::create_dir_all(root.join(".loki")).unwrap();
    fs::write(root.join(".loki/loki.json"), "{}").unwrap();

    let prod_code = [
        "def is_adult(age):",
        "    if age >= 18:",
        "        return True",
        "    return False",
        "",
    ]
    .join("\n");
    fs::write(root.join("eligibility.py"), &prod_code).unwrap();
    fs::write(
        root.join("test_eligibility.py"),
        "from eligibility import is_adult\n\ndef test_smoke():\n    is_adult(20)\n",
    )
    .unwrap();

    let cfg = Config::default();
    let report = testgate::verify(root, &cfg, Deadline::after(30.0)).unwrap();
    assert!(
        report.blocked(),
        "rubber-stamp test should be blocked by mutation gate, got: {report:?}"
    );
    assert!(
        report
            .blocking
            .iter()
            .any(|b| b.contains("loki/weak-test-mutation")),
        "expected loki/weak-test-mutation, got: {:?}",
        report.blocking
    );
    assert_eq!(
        fs::read_to_string(root.join("eligibility.py")).unwrap(),
        prod_code
    );

    let disabled_cfg: Config = serde_json::from_value(json!({
        "mutation": { "enabled": false }
    }))
    .unwrap();
    let changed = vec!["eligibility.py".into(), "test_eligibility.py".into()];
    let prod_changed = BTreeSet::from(["eligibility.py".into()]);
    let disabled = verify_diff_mutations(
        root,
        &disabled_cfg,
        &changed,
        &prod_changed,
        Deadline::after(15.0),
    );
    assert!(disabled.blocking.is_empty() && disabled.killed == 0 && disabled.survived == 0);

    fs::write(
        root.join("test_eligibility.py"),
        "from eligibility import is_adult\n\ndef test_boundary():\n    assert is_adult(18) is True\n    assert is_adult(17) is False\n",
    )
    .unwrap();
    let clean = testgate::verify(root, &cfg, Deadline::after(30.0)).unwrap();
    assert!(
        !clean.blocked(),
        "strong boundary test should pass verify, got: {clean:?}"
    );
}
