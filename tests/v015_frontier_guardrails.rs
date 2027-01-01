use serde_json::{Value, json};
use std::path::Path;
use std::process::Command;

fn loki_bin() -> &'static str {
    env!("CARGO_BIN_EXE_loki")
}

fn git(root: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(args)
        .current_dir(root)
        .env("GIT_AUTHOR_NAME", "test")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "test")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .output()
        .expect("git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn testimonials_path_is_not_exempt_as_test_in_datamodel_or_deadcode() {
    let loose_ts = "export function f(x: any) { return x as any; }\n";
    let ts_hits = loki::datamodel::check_loose_ts_types("app/testimonials/views.ts", "", loose_ts);
    assert!(!ts_hits.is_empty(), "testimonials/ must be treated as prod");

    let dead_py = "def _unused_helper(x):\n    return x + 1\n";
    let dead_hits = loki::deadcode::check_dead_and_wrappers("app/testimonials/views.py", "", dead_py);
    assert!(
        !dead_hits.is_empty(),
        "deadcode must not exempt app/testimonials/views.py"
    );
}

#[test]
fn plugin_json_version_matches_crate_version() {
    let raw = std::fs::read_to_string(".claude-plugin/plugin.json").expect("read plugin.json");
    let parsed: Value = serde_json::from_str(&raw).expect("parse plugin.json");
    assert_eq!(parsed["version"].as_str(), Some(loki::VERSION));
}

#[test]
fn mcp_serve_dry_run_catches_dataflow_typing_and_lists_helpers() {
    let dir = tempfile::tempdir().expect("tempdir");
    git(dir.path(), &["init", "-q"]);
    let src = dir.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(
        src.join("helpers.py"),
        "def normalize_slug(raw: str) -> str:\n    return raw.strip().lower()\n",
    )
    .unwrap();
    std::fs::write(
        src.join("caller.py"),
        "from src.helpers import normalize_slug\ndef go(x):\n    return normalize_slug(x)\n",
    )
    .unwrap();
    git(dir.path(), &["add", "-A"]);
    git(dir.path(), &["commit", "-qm", "init"]);

    // 1. validate_patch_dry_run (fast tier) catches TS any-dodge + SQL local taint
    let req = json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": {
            "name": "validate_patch_dry_run",
            "arguments": {
                "path": "src/api.ts",
                "tier": "fast",
                "content": "// @ts-ignore\nexport function run(x: unknown) { return x as any; }\n"
            }
        }
    });
    let resp = loki::mcp_serve::handle_jsonrpc_request(dir.path(), dir.path(), &req).unwrap();
    let payload: Value =
        serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(payload["ok"].as_bool(), Some(false));
    let joined = payload["findings"].to_string();
    assert!(joined.contains("loki/ts-any-dodge"), "{joined}");
    assert!(joined.contains("loki/ts-suppression-no-reason"), "{joined}");

    // 2. get_reusable_helpers surfaces normalize_slug with a real call site
    let hreq = json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "tools/call",
        "params": {
            "name": "get_reusable_helpers",
            "arguments": { "path": "src/new_feature.py", "query": "slug" }
        }
    });
    let hresp = loki::mcp_serve::handle_jsonrpc_request(dir.path(), dir.path(), &hreq).unwrap();
    let hpayload: Value =
        serde_json::from_str(hresp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(hpayload["count"].as_u64(), Some(1));
    assert_eq!(hpayload["helpers"][0]["name"].as_str(), Some("normalize_slug"));
}

#[test]
fn soft_deadline_and_fail_closed_claude_pretool_error_json() {
    assert!(loki::proc::Deadline::soft_hook_budget(20.0) <= 17.5);
    assert!(loki::proc::Deadline::soft_hook_budget(1.0) >= 0.5);

    let dir = tempfile::tempdir().expect("tempdir");
    // Malformed JSON triggers protect error -> must emit fail-closed permissionDecision=deny on stdout
    let mut child = Command::new(loki_bin())
        .args([
            "--root",
            dir.path().to_str().unwrap(),
            "protect",
            "--harness",
            "claude",
        ])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn loki");
    use std::io::Write;
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(b"{invalid-json")
        .unwrap();
    let out = child.wait_with_output().expect("wait");
    assert_eq!(out.status.code(), Some(2));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let parsed: Value = serde_json::from_str(stdout.trim()).expect("fail-closed JSON stdout");
    assert_eq!(
        parsed["hookSpecificOutput"]["permissionDecision"].as_str(),
        Some("deny")
    );
}

#[test]
fn warm_daemon_caches_and_cli_audit_scope_compile_review_packet_end_to_end() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    git(root, &["init", "-q"]);
    std::fs::create_dir_all(root.join("src")).unwrap();
    std::fs::write(
        root.join("src/app.py"),
        "def ok(x: int) -> int:\n    return x + 1\n",
    )
    .unwrap();
    std::fs::write(
        root.join("AGENTS.md"),
        "- `src/api/` must not import `src/db/`\n- Never use package `requests` (use `httpx`)\n",
    )
    .unwrap();
    git(root, &["add", "-A"]);
    git(root, &["commit", "-qm", "init"]);

    // 1. Daemon warm state
    let warm = loki::daemon::warm_repository_caches(root);
    assert!(!warm.head_sha.is_empty());
    assert!(warm.graph_nodes >= 1);

    // 2. Zero-init `loki audit --json`
    let audit = Command::new(loki_bin())
        .args(["audit", root.to_str().unwrap(), "--json"])
        .output()
        .expect("loki audit");
    assert!(audit.status.success());
    let audit_json: Value = serde_json::from_slice(&audit.stdout).expect("audit json");
    assert_eq!(audit_json["schema"].as_str(), Some("loki.dev/audit/v1"));
    assert_eq!(audit_json["prod_files"].as_u64(), Some(1));

    // 3. `loki compile-rules --apply --json`
    let comp = Command::new(loki_bin())
        .args([
            "--root",
            root.to_str().unwrap(),
            "compile-rules",
            "--apply",
            "--json",
        ])
        .output()
        .expect("loki compile-rules");
    assert!(comp.status.success());
    let comp_json: Value = serde_json::from_slice(&comp.stdout).expect("compile json");
    assert_eq!(comp_json["forbid_imports"].as_array().unwrap().len(), 1);
    assert_eq!(comp_json["banned_packages"].as_array().unwrap().len(), 1);
    assert!(root.join(".loki/loki.json").is_file());

    // 4. `loki scope set / show / clear`
    let scope_set = Command::new(loki_bin())
        .args([
            "--root",
            root.to_str().unwrap(),
            "scope",
            "set",
            "--strict",
            "src/**",
        ])
        .output()
        .expect("scope set");
    assert!(scope_set.status.success());
    let scope_show = Command::new(loki_bin())
        .args(["--root", root.to_str().unwrap(), "scope", "show"])
        .output()
        .expect("scope show");
    assert!(String::from_utf8_lossy(&scope_show.stdout).contains("strict=true"));
    let scope_clear = Command::new(loki_bin())
        .args(["--root", root.to_str().unwrap(), "scope", "clear"])
        .output()
        .expect("scope clear");
    assert!(scope_clear.status.success());

    // 5. `loki review-packet --json`
    let packet = Command::new(loki_bin())
        .args([
            "--root",
            root.to_str().unwrap(),
            "review-packet",
            "--base",
            "HEAD",
            "--json",
        ])
        .output()
        .expect("review-packet");
    assert!(packet.status.success());
    let pkt_json: Value = serde_json::from_slice(&packet.stdout).expect("packet json");
    assert_eq!(
        pkt_json["schema"].as_str(),
        Some("loki.dev/review-packet/v1")
    );

    // 6. `loki pre-pr --attest` writes a verifiable DSSE Proof-of-Guardrail envelope
    let pre_pr = Command::new(loki_bin())
        .args([
            "--root",
            root.to_str().unwrap(),
            "pre-pr",
            "--base",
            "HEAD",
            "--attest",
            "attestation.dsse.json",
        ])
        .env("LOKI_ATTEST_KEY", "test-secret-key")
        .output()
        .expect("loki pre-pr --attest");
    assert!(
        pre_pr.status.success(),
        "pre-pr stderr: {}",
        String::from_utf8_lossy(&pre_pr.stderr)
    );
    let att_raw = std::fs::read_to_string(root.join("attestation.dsse.json")).expect("att file");
    let att_env: Value = serde_json::from_str(&att_raw).expect("att json");
    let verified = loki::attest::verify_envelope(&att_env, Some(b"test-secret-key"), None)
        .expect("verify dsse attestation");
    assert!(verified.passed);

    // 7. `select_affected_tests` maps changed prod file to its matching test file
    std::fs::create_dir_all(root.join("tests")).unwrap();
    std::fs::write(
        root.join("tests/test_app.py"),
        "from src.app import ok\ndef test_ok(): assert ok(1) == 2\n",
    )
    .unwrap();
    let prod_changed = std::collections::BTreeSet::from(["src/app.py".to_string()]);
    let selected = loki::testgate::select_affected_tests(root, &prod_changed, &[]);
    assert!(
        selected.iter().any(|p| p == "tests/test_app.py"),
        "expected tests/test_app.py in {selected:?}"
    );

    // 8. Copilot & Gemini CLI hook installers
    loki::init::install_target_for_host(root.to_str().unwrap(), "copilot", true).unwrap();
    loki::init::install_target_for_host(root.to_str().unwrap(), "gemini", true).unwrap();
    assert!(root.join(".github/hooks/loki.json").is_file());
    assert!(root.join(".gemini/settings.json").is_file());
}

#[test]
fn ts_go_strict_typing_and_breakpoint_obligations() {
    let go_src = "\
package svc
func A(x any) any { return x }
func B(x interface{}) {}
func C(m map[string]any) {
    v := m[\"k\"].(string)
    _ = v
}
";
    let go_hits = loki::datamodel::check_loose_go_types("pkg/svc.go", "", go_src);
    assert!(go_hits.iter().any(|h| h.rule == "loki/go-any-sprawl"));
    assert!(go_hits.iter().any(|h| h.rule == "loki/go-unchecked-type-assert"));

    let mut ledger = loki::obligations::ObligationLedger::default();
    ledger.defer_structural(
        "src/auth/login.py",
        &["src/auth/login.py:10: loki/cc-gauge: CC* 18".into()],
    );
    // Same top-level dir -> no breakpoint warning
    assert!(ledger.breakpoint_advisories("src/auth/session.py").is_empty());
    // Moving to a different top-level dir -> emits breakpoint advisory
    let bp = ledger.breakpoint_advisories("billing/invoice.py");
    assert_eq!(bp.len(), 1);
    assert!(bp[0].contains("loki[breakpoint]"));
}
