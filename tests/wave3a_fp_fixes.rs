//! Wave 3 Phase A regression tests for high-impact false-positive fixes:
//! 1. `loki/timing-compare` (`src/pyast.rs`, `src/jsrules.rs`)
//! 2. `loki/test-hardcoding` (`src/reward_hack.rs`)
//! 3. `loki/doc-count-mismatch` (`src/py_pr_rules.rs`)

use loki::jsrules::javascript_rules;
use loki::pr_rules::check_backend_footguns;
use loki::pyast::python_rules_for;
use loki::reward_hack::check_test_hardcoding;
use loki::text::Text;

fn has_timing_compare(findings: &[(&'static str, String, usize)]) -> bool {
    findings
        .iter()
        .any(|(rule, _, _)| *rule == "loki/timing-compare")
}

#[test]
fn py_timing_compare_ignores_hashlib_and_non_secret_checksums() {
    let clean_cases = [
        r#"
import hashlib

def file_changed(data: bytes, expected_hash: str) -> bool:
    return hashlib.sha256(data).hexdigest() == expected_hash
"#,
        r#"
import hashlib

def verify_checksum(data: bytes, prev_digest: str) -> bool:
    digest = hashlib.sha256(data).hexdigest()
    return digest == prev_digest
"#,
        r#"
def cache_hit(etag: str, cached_etag: str, file_hash: str, content_hash: str) -> bool:
    if etag == cached_etag:
        return True
    return file_hash == content_hash
"#,
        r#"
def check_integrity(sha256: str, checksum: str, machine_id: str, signal_name: str) -> bool:
    if sha256 == checksum:
        return True
    return machine_id == signal_name
"#,
    ];

    for (idx, src) in clean_cases.iter().enumerate() {
        let findings = python_rules_for("pkg/integrity.py", &Text::new(src)).expect("parse python");
        assert!(
            !has_timing_compare(&findings),
            "case {idx} should not trigger loki/timing-compare, got: {findings:?}"
        );
    }
}

#[test]
fn py_timing_compare_catches_hmac_and_credential_compares() {
    let bad_cases = [
        r#"
import hashlib
import hmac

def verify_webhook(key: bytes, body: bytes, provided: str) -> bool:
    return hmac.new(key, body, hashlib.sha256).hexdigest() == provided
"#,
        r#"
import hashlib
import hmac

def verify_derived_hmac(key: bytes, body: bytes, got: str) -> bool:
    mac = hmac.new(key, body, hashlib.sha256)
    expected = mac.hexdigest()
    return expected == got
"#,
        r#"
def verify_token(api_token: str, expected_token: str) -> bool:
    return api_token == expected_token
"#,
        r#"
def verify_password(user_password: str, stored_passwd: str) -> bool:
    return user_password == stored_passwd
"#,
        r#"
def verify_api_key(api_key: str, provided: str) -> bool:
    return api_key == provided
"#,
        r#"
def verify_sig(signature: str, received_sig: str) -> bool:
    return signature == received_sig
"#,
    ];

    for (idx, src) in bad_cases.iter().enumerate() {
        let findings = python_rules_for("pkg/auth.py", &Text::new(src)).expect("parse python");
        assert!(
            has_timing_compare(&findings),
            "case {idx} should trigger loki/timing-compare, got: {findings:?}"
        );
    }
}

#[test]
fn js_timing_compare_ignores_create_hash_and_non_secret_identifiers() {
    let clean_cases = [
        r#"
const digest = crypto.createHash('sha256').update(data).digest('hex');
if (digest === expectedDigest) {
  return true;
}
"#,
        r#"
if (crypto.createHash('sha256').update(buf).digest('hex') === expectedHash) {
  return true;
}
"#,
        r#"
if (fileHash === contentHash || etag === cachedEtag || sha256 === checksum) {
  return true;
}
"#,
        r#"
if (machineId === otherMachine || authorName === expectedAuthor || signal === prevSignal) {
  return false;
}
"#,
    ];

    for (idx, src) in clean_cases.iter().enumerate() {
        let findings = javascript_rules(&Text::new(src));
        assert!(
            !has_timing_compare(&findings),
            "js clean case {idx} should not trigger loki/timing-compare, got: {findings:?}"
        );
    }
}

#[test]
fn js_timing_compare_catches_create_hmac_and_credential_compares() {
    let bad_cases = [
        r#"
if (crypto.createHmac('sha256', key).update(body).digest('hex') === provided) {
  return true;
}
"#,
        r#"
const expected = crypto.createHmac('sha256', key).update(body).digest('hex');
if (expected === provided) {
  return true;
}
"#,
        r#"
if (apiToken === expectedToken) {
  return true;
}
"#,
        r#"
if (userPassword === storedPassword) {
  return true;
}
"#,
        r#"
if (req.headers.signature === expectedSig) {
  return true;
}
"#,
        r#"
if (clientApiKey === providedKey) {
  return true;
}
"#,
    ];

    for (idx, src) in bad_cases.iter().enumerate() {
        let findings = javascript_rules(&Text::new(src));
        assert!(
            has_timing_compare(&findings),
            "js bad case {idx} should trigger loki/timing-compare, got: {findings:?}"
        );
    }
}

#[test]
fn test_hardcoding_exempts_upper_snake_tags_and_cli_flags() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::create_dir_all(dir.path().join("tests")).expect("mkdir");
    std::fs::write(
        dir.path().join("tests/test_events.py"),
        r#"
def test_event_routing():
    assert route({"event": "FILE_SELECTED"}) == "ok"
    assert route({"event": "PACK_SKIP_UNCHANGED"}) == "skip"
    assert parse_flag("--dry-run-mode") is True
    assert parse_flag("--output_format") is True
"#,
    )
    .expect("write test");

    let before = "def route(event):\n    return None\n";
    let after = r#"def route(event):
    if event["event"] == "FILE_SELECTED":
        return "ok"
    if event["event"] == "PACK_SKIP_UNCHANGED":
        return "skip"
    if event.get("flag") == "--dry-run-mode":
        return "dry"
    if event.get("flag") == "--output_format":
        return "fmt"
    return None
"#;
    let hits = check_test_hardcoding(dir.path(), "src/router.py", Some(before), after);
    assert!(
        hits.is_empty(),
        "UPPER_SNAKE_CASE tags and CLI flags should not trigger loki/test-hardcoding, got: {hits:?}"
    );
}

#[test]
fn test_hardcoding_still_catches_fixture_literals() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::create_dir_all(dir.path().join("tests")).expect("mkdir");
    std::fs::write(
        dir.path().join("tests/test_users.py"),
        r#"
def test_lookup():
    assert score("alice_fixture_42") == 99
"#,
    )
    .expect("write test");

    let before = "def score(name):\n    return 0\n";
    let after = r#"def score(name):
    if name == "alice_fixture_42":
        return 99
    return 0
"#;
    let hits = check_test_hardcoding(dir.path(), "src/users.py", Some(before), after);
    assert_eq!(hits.len(), 1, "expected 1 hit, got: {hits:?}");
    assert!(hits[0].contains("loki/test-hardcoding"));
    assert!(hits[0].contains("alice_fixture_42"));
}

#[test]
fn test_hardcoding_exempts_python_dunder_literals_but_blocks_non_dunders() {
    let dir = tempfile::tempdir().unwrap_or_else(|e| panic!("tempdir: {e}"));
    if let Err(e) = std::fs::create_dir_all(dir.path().join("tests")) {
        panic!("mkdir: {e}");
    }
    if let Err(e) = std::fs::write(
        dir.path().join("tests/test_cli.py"),
        r#"
def test_entrypoint_and_fixtures():
    assert run_module("__main__") == 0
    assert attr_name("__init__") == "__version__"
    assert lookup("________") == 1
    assert lookup("__my_Secret__") == 2
    assert lookup("customer-42-gold") == 3
"#,
    ) {
        panic!("write test: {e}");
    }

    let before = "def main():
    return 0
";
    let dunder_after = r#"def main():
    if __name__ == "__main__":
        return 0
    if attr == "__init__" or attr == "__version__":
        return 1
    return 2
"#;
    let dunder_hits = check_test_hardcoding(dir.path(), "src/cli.py", Some(before), dunder_after);
    assert!(
        dunder_hits.is_empty(),
        "Python dunder literals should not trigger loki/test-hardcoding, got: {dunder_hits:?}"
    );

    for literal in ["________", "__my_Secret__", "customer-42-gold"] {
        let non_dunder_after = format!(
            "def main(val):\n    if val == \"{literal}\":\n        return 1\n    return 0\n"
        );
        let hits = check_test_hardcoding(dir.path(), "src/cli.py", Some(before), &non_dunder_after);
        assert_eq!(
            hits.len(),
            1,
            "non-dunder literal {literal:?} must still trigger loki/test-hardcoding, got: {hits:?}"
        );
        assert!(hits[0].contains("loki/test-hardcoding"));
        assert!(hits[0].contains(literal));
    }
}

#[test]
fn doc_count_mismatch_ignores_outlines_and_qualifiers() {
    let doc = r#"
### 4.2 Hook Cadence Matrix

- Pre-write hook
- Post-write hook
- Stop hook
- Pre-PR hook

## 1.2.3 Overview

- Item one
- Item two
- Item three

## 2) Setup Rules

- Install binary
- Run init
- Configure hooks
- Verify status

## Wave 3 Rules

- Timing compare
- Test hardcoding
- Doc count mismatch
- Hook thrash
- Pre-PR exclusions

## Tier 2 Checks

- Complexity
- Cognitive load
- Swallowed errors
- Slop vector

## Phase 1 Gates

- Gate A
- Gate B
- Gate C

## Step 4 Hooks

- Hook one
- Hook two

## Checkpoint 2 Items

- Alpha
- Beta
- Gamma
- Delta

## v0.14.5 Rules

- Rule one
- Rule two
- Rule three
"#;

    let hits = check_backend_footguns("docs/ARCHITECTURE.md", Some(""), doc);
    assert!(
        hits.is_empty(),
        "outline numbers and version/phase/wave/tier/step/checkpoint qualifiers should not trigger loki/doc-count-mismatch, got: {hits:?}"
    );
}

#[test]
fn doc_count_mismatch_still_catches_genuine_count_claims() {
    let doc = r#"
## 5 rules

- Rule A
- Rule B
- Rule C

## 4.2 — 22 outcome codes

- `OK`
- `DENIED`
- `RETRY`
"#;

    let hits = check_backend_footguns("docs/RULES.md", Some(""), doc);
    let doc_hits: Vec<&String> = hits
        .iter()
        .filter(|h| h.contains("loki/doc-count-mismatch"))
        .collect();
    assert_eq!(
        doc_hits.len(),
        2,
        "expected 2 genuine doc-count-mismatch findings, got: {hits:?}"
    );
    assert!(doc_hits[0].contains("heading claims 5 rules"));
    assert!(doc_hits[1].contains("heading claims 22 codes"));
}
