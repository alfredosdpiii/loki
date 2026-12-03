use loki::config;
use loki::deadcode::check_rebuilt_dispatch_tables;
use loki::hygiene::refusal_key;
use loki::run::{SHAPE_BLOCK_ENERGY, partition_hygiene_notes_adaptive};
use loki::shape::{check_shape_anomalies, judge_file_for_path, refactor_hotspot_hint};
use loki::telemetry::{
    apply_audit_recommendations, audit_rules_from_data, format_audit_report, recent_edit_count,
};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

#[test]
fn test_file_color_exemption_prevents_fixture_energy_spike() {
    let fixture_heavy = r#"def test_billing_matrix(service, cache, req):
    user = service.authenticate(req)
    raw = req.headers["X-Legacy-Tenant-Token"][7:39]
    if raw == "tenant_prod_legacy_v2":
        cache.invalidate(user.id)
    payload = req.body[12:128]
    status = 422 if payload == "ERR_MALFORMED_V1" else 202
    service.audit_log(user, "LEGACY_ROUTE_FALLBACK", status)
    retry_ms = 3750 if status == 422 else 1250
    cache.put(raw, payload, retry_ms)
    headers = {"X-Retry-After": "3750", "X-Fallback-Mode": "compat-v2"}
    service.emit_metric("legacy.fallback.hit", 1)
    return service.respond(status, headers, payload)
"#;

    let prod_judgments = judge_file_for_path("src/billing.py", fixture_heavy);
    let test_judgments = judge_file_for_path("tests/test_billing.py", fixture_heavy);
    assert_eq!(prod_judgments.len(), 1);
    assert_eq!(test_judgments.len(), 1);
    assert!(
        prod_judgments[0].energy > test_judgments[0].energy,
        "expected prod energy ({:.2}) > test energy ({:.2})",
        prod_judgments[0].energy,
        test_judgments[0].energy
    );
    assert!(
        !test_judgments[0]
            .top_axes
            .iter()
            .any(|a| a.contains("mixed_abstraction") || a.contains("magic_in_logic")),
        "test file should not have color axis: {:?}",
        test_judgments[0].top_axes
    );

    for test_path in [
        "tests/test_billing.py",
        "pkg/billing_test.py",
        "web/billing.test.ts",
        "web/billing.spec.js",
    ] {
        let notes = check_shape_anomalies(test_path, "", fixture_heavy);
        assert!(
            notes.is_empty(),
            "test file {test_path} should not trigger color-driven shape-anomaly: {notes:?}"
        );
    }
}

#[test]
fn refactor_hotspot_hint_and_dispatch_table_emit_concrete_hints() {
    let nested_body = [
        "def process(a, b, c, d, e, f):",
        "    if a:",
        "        for x in b:",
        "            if c:",
        "                while d:",
        "                    return x + e + f",
        "    return 0",
    ];
    let nest_hint = refactor_hotspot_hint(&nested_body, 10, Some("nesting=5"));
    assert!(
        nest_hint.contains("L15-L15") && nest_hint.contains("depth 5"),
        "expected concrete nesting hint, got: {nest_hint}"
    );
    assert!(
        nest_hint.contains("`while`") || nest_hint.contains("`if`"),
        "{nest_hint}"
    );

    let branch_body = [
        "def route(cmd, a, b):",
        "    if cmd == 'a':",
        "        return 1",
        "    elif cmd == 'b':",
        "        return 2",
        "    elif cmd == 'c' && a:",
        "        return 3",
        "    elif cmd == 'd' || b:",
        "        return 4",
        "    return 0",
    ];
    let cc_hint = refactor_hotspot_hint(&branch_body, 20, Some("cc=9"));
    assert!(
        cc_hint.contains("extract branch chain L21-L27") && cc_hint.contains("branches"),
        "expected concrete branch hint, got: {cc_hint}"
    );

    let params_hint = refactor_hotspot_hint(&nested_body, 10, Some("params=6"));
    assert!(
        params_hint.contains("group 6 params into a struct/options arg"),
        "unexpected params hint: {params_hint}"
    );

    let rebuilt = r#"def eval_add(n): return 1
def eval_sub(n): return 2
def eval_mul(n): return 3
def eval_div(n): return 4

def evaluate(node):
    handlers = {
        "add": eval_add,
        "sub": eval_sub,
        "mul": eval_mul,
        "div": eval_div,
    }
    return handlers[node.kind](node)
"#;
    let findings = check_rebuilt_dispatch_tables("pipe_eval.py", "", rebuilt);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert_eq!(findings[0].rule, "loki/rebuilt-dispatch-table");
    assert!(
        findings[0].message.contains("`handlers`")
            && findings[0].message.contains("L7-L12")
            && findings[0].message.contains("`HANDLERS`"),
        "expected concrete dispatch table hint, got: {}",
        findings[0].message
    );
}

#[test]
fn tier0_immutability_tier2_thrash_demotion_and_normalized_refusal_keys() {
    assert!((SHAPE_BLOCK_ENERGY - 4.5).abs() < 1e-9);

    for immutable in [
        "loki/secret",
        "loki/arch-boundary",
        "loki/banned-package",
        "loki/sobelow-high",
        "loki/conflict-marker",
        "loki/gh-actions-injection",
    ] {
        let cfg = json!({ "rules": { "warn": [immutable] } });
        let err = config::validate_config(&cfg).expect_err("Tier-0 rule must be rejected");
        assert!(
            err.contains("Tier-0"),
            "unexpected error for {immutable}: {err}"
        );
    }

    let valid_cfg = json!({ "rules": { "warn": ["loki/positional-record"] } });
    let parsed = config::validate_config(&valid_cfg).expect("valid rules.warn");
    assert_eq!(
        config::rules_warn(&parsed).expect("rules_warn"),
        vec!["loki/positional-record".to_string()]
    );

    let notes = vec![
        "app.py:12: loki/arch-boundary: forbidden import".to_string(),
        "app.py:20: loki/shape-anomaly: System-1 code-shape energy 4.80 (jepa 0.90σ) on `foo`"
            .to_string(),
        "app.py:30: loki/shape-anomaly: System-1 code-shape energy 4.20 (jepa 0.40σ) on `bar`"
            .to_string(),
        "app.py:40: loki/micro-helper-sprawl: added 3 helpers".to_string(),
        "other.py:10: loki/micro-helper-sprawl: added 3 helpers".to_string(),
    ];
    let mut recent_edits = HashMap::new();
    recent_edits.insert("app.py".to_string(), 2usize);

    let (mut msgs, mut warns) = (Vec::new(), Vec::new());
    partition_hygiene_notes_adaptive(notes, true, &[], &recent_edits, &mut msgs, &mut warns);
    assert_eq!(msgs.len(), 2, "msgs={msgs:?}, warns={warns:?}");
    assert!(msgs.iter().any(|m| m.contains("loki/arch-boundary")));
    assert!(msgs.iter().any(|m| m.starts_with("other.py:")));
    assert_eq!(warns.len(), 3, "warns={warns:?}");

    let k1 = refusal_key(
        "src/app.py:12: loki/shape-anomaly: System-1 code-shape energy 4.25 (jepa 0.80σ) on `monster` [cc=12]",
    );
    let k2 = refusal_key(
        "src/app.py:29: loki/shape-anomaly: System-1 code-shape energy 4.61 (jepa 1.10σ) on `monster` [cc=14]",
    );
    assert_eq!(k1, k2);
    assert_eq!(k1, "src/app.py|loki/shape-anomaly|monster");

    let tmp = tempfile::tempdir().expect("tempdir");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let hist = format!(
        "{{\"ts\":{},\"path\":\"app.py\",\"hash\":1,\"start_line\":1,\"end_line\":5}}\n\
         {{\"ts\":{},\"path\":\"app.py\",\"hash\":2,\"start_line\":1,\"end_line\":5}}\n\
         {{\"ts\":{},\"path\":\"app.py\",\"hash\":3,\"start_line\":1,\"end_line\":5}}\n",
        now.saturating_sub(120),
        now.saturating_sub(60),
        now.saturating_sub(1200)
    );
    std::fs::write(tmp.path().join("loki-edit-history.jsonl"), hist).expect("write hist");
    assert_eq!(recent_edit_count(tmp.path(), "app.py", 600), 2);
}

#[test]
fn audit_rules_scores_metrics_and_apply_writes_rules_warn() {
    let mut telemetry = String::new();
    let mut edits = String::new();
    let mut commits: HashMap<String, Vec<u64>> = HashMap::new();

    for i in 0..12u64 {
        let ts = 10_000 + i * 1000;
        let path = format!("src/noisy_{i}.py");
        telemetry.push_str(&format!(
            "{{\"ts\":{ts},\"rule\":\"loki/micro-helper-sprawl\",\"stage\":\"hook\",\"path\":\"{path}\",\"outcome\":\"blocked\"}}\n"
        ));
        if i < 6 {
            edits.push_str(&format!(
                "{{\"ts\":{},\"path\":\"{path}\",\"hash\":1,\"start_line\":1,\"end_line\":10}}\n\
                 {{\"ts\":{},\"path\":\"{path}\",\"hash\":2,\"start_line\":1,\"end_line\":10}}\n",
                ts + 30,
                ts + 90
            ));
        }
        if i < 5 {
            telemetry.push_str(&format!(
                "{{\"ts\":{},\"rule\":\"loki/micro-helper-sprawl\",\"stage\":\"protect\",\"path\":\"{path}\",\"outcome\":\"bypassed\"}}\n",
                ts + 120
            ));
        }
    }

    for i in 0..10u64 {
        let ts = 50_000 + i * 1000;
        let path = format!("src/good_{i}.py");
        telemetry.push_str(&format!(
            "{{\"ts\":{ts},\"rule\":\"loki/phantom-import\",\"stage\":\"hook\",\"path\":\"{path}\",\"outcome\":\"blocked\"}}\n\
             {{\"ts\":{},\"stage\":\"hook\",\"path\":\"{path}\",\"outcome\":\"clean\"}}\n",
            ts + 60
        ));
        commits.entry(path).or_default().push(ts + 300);
    }

    for i in 0..12u64 {
        let ts = 90_000 + i * 1000;
        let path = format!("src/sec_{i}.py");
        telemetry.push_str(&format!(
            "{{\"ts\":{ts},\"rule\":\"loki/secret\",\"stage\":\"protect\",\"path\":\"{path}\",\"outcome\":\"blocked\"}}\n"
        ));
        edits.push_str(&format!(
            "{{\"ts\":{},\"path\":\"{path}\",\"hash\":1,\"start_line\":1,\"end_line\":5}}\n\
             {{\"ts\":{},\"path\":\"{path}\",\"hash\":2,\"start_line\":1,\"end_line\":5}}\n",
            ts + 10,
            ts + 20
        ));
    }

    let rows = audit_rules_from_data(&telemetry, &edits, &commits);
    let noisy = rows
        .iter()
        .find(|r| r.rule == "loki/micro-helper-sprawl")
        .expect("noisy row");
    assert_eq!(noisy.blocks, 12);
    assert!(
        noisy.thrash_rate >= 0.49,
        "thrash_rate={}",
        noisy.thrash_rate
    );
    assert!(noisy.recommend_warn, "expected noisy rule to be flagged");

    let good = rows
        .iter()
        .find(|r| r.rule == "loki/phantom-import")
        .expect("good row");
    assert_eq!(good.blocks, 10);
    assert!((good.conversion_rate - 1.0).abs() < 1e-6);
    assert!(!good.recommend_warn);

    let sec = rows
        .iter()
        .find(|r| r.rule == "loki/secret")
        .expect("secret row");
    assert!(sec.immutable);
    assert!(
        !sec.recommend_warn,
        "Tier-0 rule must never be recommended for warn"
    );

    let json_text = format_audit_report(&rows, true);
    let parsed_json: Value = serde_json::from_str(&json_text).expect("valid audit JSON");
    assert_eq!(
        parsed_json["rules"].as_array().expect("rules array").len(),
        3
    );

    let repo = tempfile::tempdir().expect("temp repo");
    let added = apply_audit_recommendations(repo.path(), &rows).expect("apply recommendations");
    assert_eq!(added, vec!["loki/micro-helper-sprawl".to_string()]);
    let loaded = config::load_config(repo.path()).expect("load applied loki.json");
    assert_eq!(
        config::rules_warn(&loaded).expect("rules_warn"),
        vec!["loki/micro-helper-sprawl".to_string()]
    );
}
