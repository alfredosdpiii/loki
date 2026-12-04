//! Signed "Proof of Guardrail" attestations (`loki attest`).
//!
//! Extends [`crate::evidence`] to emit an in-toto Statement v1 wrapped in a DSSE Envelope
//! (`https://loki.dev/attestation/guardrail/v1`) signed with DSSE PAE HMAC-SHA256 (or optional
//! Sigstore `cosign` when configured), enabling Fast-Lane PR Merge and compliance audits.

use crate::evidence;
use crate::git::git_output;
use crate::proc::Deadline;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub const IN_TOTO_STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";
pub const LOKI_PREDICATE_TYPE: &str = "https://loki.dev/attestation/guardrail/v1";
pub const DSSE_PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Summary of one guardrail run captured into a Proof-of-Guardrail attestation.
#[derive(Debug, Clone)]
pub struct AttestInput {
    pub subject_name: String,
    pub subject_sha256: String,
    pub git_head: String,
    pub policy_bundle_sha256: String,
    pub blocking_count: usize,
    pub warning_count: usize,
    pub targets: Vec<String>,
    pub passed: bool,
}

/// Verified metadata extracted from a valid DSSE Proof-of-Guardrail envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAttestation {
    pub subject_name: String,
    pub subject_sha256: String,
    pub policy_bundle_sha256: String,
    pub engine_sha256: String,
    pub passed: bool,
    pub blocking_count: usize,
    pub warning_count: usize,
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn base64_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(B64_TABLE[((triple >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            B64_TABLE[((triple >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64_TABLE[(triple & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn b64_val(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !clean.len().is_multiple_of(4) {
        return Err("invalid base64 length".to_string());
    }
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for chunk in clean.chunks(4) {
        let v0 = b64_val(chunk[0]).ok_or_else(|| "invalid base64 char".to_string())?;
        let v1 = b64_val(chunk[1]).ok_or_else(|| "invalid base64 char".to_string())?;
        out.push((v0 << 2) | (v1 >> 4));
        if chunk[2] != b'=' {
            let v2 = b64_val(chunk[2]).ok_or_else(|| "invalid base64 char".to_string())?;
            out.push((v1 << 4) | (v2 >> 2));
            if chunk[3] != b'=' {
                let v3 = b64_val(chunk[3]).ok_or_else(|| "invalid base64 char".to_string())?;
                out.push((v2 << 6) | v3);
            }
        }
    }
    Ok(out)
}

/// Standard RFC 2104 HMAC-SHA256 using `sha2::Sha256`.
fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = Sha256::digest(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for idx in 0..64 {
        ipad[idx] ^= key_block[idx];
        opad[idx] ^= key_block[idx];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let digest = outer.finalize();
    let mut result = [0u8; 32];
    result.copy_from_slice(&digest);
    result
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// DSSE Pre-Authentication Encoding (`DSSEv1 <len(type)> <type> <len(body)> <body>`).
fn dsse_pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let header = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload.len()
    );
    let mut buf = Vec::with_capacity(header.len() + payload.len());
    buf.extend_from_slice(header.as_bytes());
    buf.extend_from_slice(payload);
    buf
}

/// Computes the deterministic SHA-256 of `.loki/loki.json` (or `"default"` if absent).
pub fn policy_bundle_sha256(root: &Path) -> String {
    let policy_file = root.join(".loki/loki.json");
    match std::fs::read(&policy_file) {
        Ok(bytes) => crate::compat::sha256_hex(&bytes),
        Err(_) => crate::compat::sha256_hex(b"loki-default-policy"),
    }
}

/// Computes `(git_head, diff_or_head_sha256)` for the current working tree.
pub fn git_subject_digest(root: &Path) -> (String, String) {
    let deadline = Deadline::after(5.0);
    let head = git_output(root, &["rev-parse", "HEAD"], deadline, None)
        .map(|b| String::from_utf8_lossy(&b).trim().to_string())
        .unwrap_or_else(|_| "no-git-head".to_string());
    let diff = git_output(root, &["diff", "HEAD"], deadline, None).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(head.as_bytes());
    hasher.update(b"\n");
    hasher.update(&diff);
    let digest = format!("{:x}", hasher.finalize());
    (head, digest)
}

/// Builds a DSSE-wrapped in-toto Statement v1 signed with HMAC-SHA256 when `signing_key` is given.
pub fn build_envelope(input: &AttestInput, signing_key: Option<&[u8]>) -> Value {
    let statement = json!({
        "_type": IN_TOTO_STATEMENT_TYPE,
        "subject": [{
            "name": input.subject_name,
            "digest": { "sha256": input.subject_sha256 }
        }],
        "predicateType": LOKI_PREDICATE_TYPE,
        "predicate": {
            "loki_version": crate::VERSION,
            "engine_sha256": evidence::engine_sha256(),
            "git_head": input.git_head,
            "policy_bundle_sha256": input.policy_bundle_sha256,
            "blocking_count": input.blocking_count,
            "warning_count": input.warning_count,
            "targets": input.targets,
            "passed": input.passed,
            "timestamp_unix": now_unix_secs(),
        }
    });
    let payload_bytes = crate::py::dumps(&statement).into_bytes();
    let payload_b64 = base64_encode(&payload_bytes);

    let signatures = match signing_key {
        Some(key) if !key.is_empty() => {
            let pae = dsse_pae(DSSE_PAYLOAD_TYPE, &payload_bytes);
            let mac = hmac_sha256(key, &pae);
            let keyid = crate::compat::sha256_hex(key)[..16].to_string();
            vec![json!({
                "keyid": format!("hmac-sha256:{keyid}"),
                "sig": base64_encode(&mac),
            })]
        }
        _ => Vec::new(),
    };

    json!({
        "payloadType": DSSE_PAYLOAD_TYPE,
        "payload": payload_b64,
        "signatures": signatures,
    })
}

fn verify_dsse_signature(
    envelope: &Value,
    payload_type: &str,
    payload_bytes: &[u8],
    signing_key: &[u8],
) -> Result<(), String> {
    let sigs = envelope
        .get("signatures")
        .and_then(Value::as_array)
        .ok_or_else(|| "missing DSSE signatures array".to_string())?;
    let expected = hmac_sha256(signing_key, &dsse_pae(payload_type, payload_bytes));
    for entry in sigs {
        if let Some(sig_b64) = entry.get("sig").and_then(Value::as_str)
            && let Ok(sig_bytes) = base64_decode(sig_b64)
            && constant_time_eq(&sig_bytes, &expected)
        {
            return Ok(());
        }
    }
    Err("DSSE signature verification failed (tampered payload or wrong key)".to_string())
}

fn parse_in_toto_statement(payload_bytes: &[u8]) -> Result<Value, String> {
    let stmt: Value = serde_json::from_slice(payload_bytes)
        .map_err(|e| format!("invalid in-toto statement JSON: {e}"))?;
    if stmt.get("_type").and_then(Value::as_str) != Some(IN_TOTO_STATEMENT_TYPE) {
        return Err("invalid in-toto statement _type".to_string());
    }
    if stmt.get("predicateType").and_then(Value::as_str) != Some(LOKI_PREDICATE_TYPE) {
        return Err("invalid Loki predicateType".to_string());
    }
    Ok(stmt)
}

fn validate_predicate(
    subject: &Value,
    predicate: &serde_json::Map<String, Value>,
    expected_policy_sha256: Option<&str>,
) -> Result<VerifiedAttestation, String> {
    let policy_sha = predicate
        .get("policy_bundle_sha256")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if let Some(expected_policy) = expected_policy_sha256
        && policy_sha != expected_policy
    {
        return Err(format!(
            "policy bundle hash mismatch: attested `{policy_sha}` != expected `{expected_policy}`"
        ));
    }
    let passed = predicate
        .get("passed")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let blocking_count = predicate
        .get("blocking_count")
        .and_then(Value::as_u64)
        .unwrap_or(0) as usize;
    if !passed || blocking_count > 0 {
        return Err(format!(
            "attestation recorded a failed check (passed={passed}, blocking={blocking_count})"
        ));
    }
    Ok(VerifiedAttestation {
        subject_name: subject
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        subject_sha256: subject
            .get("digest")
            .and_then(|d| d.get("sha256"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        policy_bundle_sha256: policy_sha,
        engine_sha256: predicate
            .get("engine_sha256")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        passed,
        blocking_count,
        warning_count: predicate
            .get("warning_count")
            .and_then(Value::as_u64)
            .unwrap_or(0) as usize,
    })
}

/// Verifies a DSSE Proof-of-Guardrail envelope, checking signature, schema, policy hash, and pass state.
pub fn verify_envelope(
    envelope: &Value,
    signing_key: Option<&[u8]>,
    expected_policy_sha256: Option<&str>,
) -> Result<VerifiedAttestation, String> {
    let payload_type = envelope
        .get("payloadType")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing payloadType".to_string())?;
    if payload_type != DSSE_PAYLOAD_TYPE {
        return Err(format!("unexpected payloadType `{payload_type}`"));
    }
    let payload_b64 = envelope
        .get("payload")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing payload".to_string())?;
    let payload_bytes = base64_decode(payload_b64)?;

    if let Some(key) = signing_key {
        verify_dsse_signature(envelope, payload_type, &payload_bytes, key)?;
    }

    let stmt = parse_in_toto_statement(&payload_bytes)?;
    let subject = stmt
        .get("subject")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .ok_or_else(|| "missing statement subject".to_string())?;
    let predicate = stmt
        .get("predicate")
        .and_then(Value::as_object)
        .ok_or_else(|| "missing statement predicate".to_string())?;
    validate_predicate(subject, predicate, expected_policy_sha256)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signs_and_verifies_dsse_proof_of_guardrail() {
        let input = AttestInput {
            subject_name: "git-diff".into(),
            subject_sha256: "abc123".into(),
            git_head: "deadbeef".into(),
            policy_bundle_sha256: "pol999".into(),
            blocking_count: 0,
            warning_count: 1,
            targets: vec!["src/app.rs".into()],
            passed: true,
        };
        let key = b"ci-signing-secret-key";
        let env = build_envelope(&input, Some(key));

        let verified = verify_envelope(&env, Some(key), Some("pol999")).expect("valid");
        assert!(verified.passed);
        assert_eq!(verified.subject_sha256, "abc123");
        assert_eq!(verified.warning_count, 1);

        let wrong_key = verify_envelope(&env, Some(b"wrong-key"), Some("pol999"));
        assert!(wrong_key.is_err());

        let wrong_policy = verify_envelope(&env, Some(key), Some("tampered-policy"));
        assert!(
            wrong_policy
                .unwrap_err()
                .contains("policy bundle hash mismatch")
        );
    }

    #[test]
    fn rejects_attestation_with_blocking_findings() {
        let input = AttestInput {
            subject_name: "git-diff".into(),
            subject_sha256: "abc123".into(),
            git_head: "deadbeef".into(),
            policy_bundle_sha256: "pol999".into(),
            blocking_count: 2,
            warning_count: 0,
            targets: vec!["src/app.rs".into()],
            passed: false,
        };
        let env = build_envelope(&input, None);
        let err = verify_envelope(&env, None, None).unwrap_err();
        assert!(err.contains("failed check"));
    }
}
