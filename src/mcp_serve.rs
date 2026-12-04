//! Proactive pre-edit MCP server (`loki mcp-serve`, `<200 KB`, `<1 ms` dispatch).
//!
//! Exposes 3 read-only/dry-run tools over JSON-RPC 2.0 stdio so agents check constraints and
//! validate edits *before* touching disk and wasting turns on hook rejections:
//! - `get_file_constraints(path, session_id?)`
//! - `validate_patch_dry_run(path, content)`
//! - `check_invariants(paths[])`

use crate::config;
use crate::infra_rules;
use crate::leases;
use crate::pr_rules;
use crate::reward_hack;
use crate::schema_guard::{self, SchemaGraph};
use crate::taint;
use crate::trojan;
use serde_json::{Value, json};
use std::io::{BufRead, Write};
use std::path::Path;

fn tool_definitions() -> Value {
    json!([
        {
            "name": "get_file_constraints",
            "description": "Return active Loki guardrails, protected status, multi-agent leases, and session taint for a file before editing.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "session_id": { "type": "string" }
                },
                "required": ["path"]
            }
        },
        {
            "name": "validate_patch_dry_run",
            "description": "Run Loki deterministic static checks on proposed file content in memory without modifying disk.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "content": { "type": "string" }
                },
                "required": ["path", "content"]
            }
        },
        {
            "name": "check_invariants",
            "description": "Check multi-agent leases, Dockerfile COPY coverage, and formal/DST triggers for a list of paths.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "paths": { "type": "array", "items": { "type": "string" } },
                    "session_id": { "type": "string" }
                },
                "required": ["paths"]
            }
        }
    ])
}

fn eval_get_file_constraints(root: &Path, state_dir: &Path, args: &Value) -> Value {
    let path = args.get("path").and_then(Value::as_str).unwrap_or("");
    let session_id = args
        .get("session_id")
        .and_then(Value::as_str)
        .unwrap_or("default");
    let cfg = config::load_config(root).unwrap_or_default();
    let protected = crate::protect_path(path, root, &cfg).unwrap_or_default();
    let lease_conflict = leases::check_lease_conflict(root, path, session_id);
    let session_taint = taint::load_session(state_dir, session_id);
    let lang = crate::rules::language(path).unwrap_or("other");

    json!({
        "path": path,
        "language": lang,
        "protected_violations": protected,
        "lease_conflict": lease_conflict,
        "session_taint": {
            "confidential": session_taint.confidential,
            "untrusted": session_taint.untrusted,
            "privilege": session_taint.privilege.as_str(),
        }
    })
}

fn eval_validate_patch_dry_run(root: &Path, args: &Value) -> Value {
    let path = args.get("path").and_then(Value::as_str).unwrap_or("");
    let content = args.get("content").and_then(Value::as_str).unwrap_or("");
    let before = std::fs::read_to_string(root.join(path)).ok();
    let before_ref = before.as_deref();

    let mut findings = trojan::check_invisible_unicode(path, content);
    findings.extend(trojan::check_cuckoo_config(
        path,
        before_ref.unwrap_or(""),
        content,
    ));
    findings.extend(reward_hack::check_reward_hacking(
        root, path, before_ref, content,
    ));
    findings.extend(pr_rules::check_pr_rules(path, before_ref, content));
    findings.extend(infra_rules::check_infra_write_rules(
        path, before_ref, content,
    ));
    let graph = SchemaGraph::load_from_repo(root);
    findings.extend(schema_guard::check_schema_rules(
        &graph, path, before_ref, content,
    ));
    findings.extend(schema_guard::check_vacuous_authz(path, before_ref, content));

    json!({
        "path": path,
        "ok": findings.is_empty(),
        "finding_count": findings.len(),
        "findings": findings,
    })
}

fn eval_check_invariants(root: &Path, args: &Value) -> Value {
    let paths: Vec<String> = args
        .get("paths")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    let session_id = args
        .get("session_id")
        .and_then(Value::as_str)
        .unwrap_or("default");

    let mut issues = infra_rules::check_dockerfile_missing_copy(root, &paths);
    for path in &paths {
        if let Some(conflict) = leases::check_lease_conflict(root, path, session_id) {
            issues.push(conflict);
        }
    }
    let caps = leases::detect_capabilities(root, &paths);
    json!({
        "ok": issues.is_empty(),
        "issues": issues,
        "has_jujutsu": caps.has_jujutsu,
        "has_mergiraf": caps.has_mergiraf,
        "recommended_formal_triggers": caps.formal_triggers,
    })
}

fn mcp_text_result(id: &Value, payload: &Value) -> Value {
    let text = serde_json::to_string_pretty(payload).unwrap_or_else(|_| "{}".to_string());
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "content": [{ "type": "text", "text": text }]
        }
    })
}

/// Handles one parsed JSON-RPC 2.0 MCP message and returns an optional response.
pub fn handle_jsonrpc_request(root: &Path, state_dir: &Path, msg: &Value) -> Option<Value> {
    let method = msg.get("method").and_then(Value::as_str)?;
    let id = msg.get("id").cloned().unwrap_or(Value::Null);
    if method == "notifications/initialized" {
        return None;
    }
    match method {
        "initialize" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "loki", "version": crate::VERSION }
            }
        })),
        "ping" => Some(json!({ "jsonrpc": "2.0", "id": id, "result": {} })),
        "tools/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": { "tools": tool_definitions() }
        })),
        "tools/call" => {
            let params = msg.get("params").unwrap_or(&Value::Null);
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params.get("arguments").unwrap_or(&Value::Null);
            let payload = match name {
                "get_file_constraints" => eval_get_file_constraints(root, state_dir, args),
                "validate_patch_dry_run" => eval_validate_patch_dry_run(root, args),
                "check_invariants" => eval_check_invariants(root, args),
                _ => {
                    return Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32601, "message": format!("unknown tool `{name}`") }
                    }));
                }
            };
            Some(mcp_text_result(&id, &payload))
        }
        _ => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": format!("unknown method `{method}`") }
        })),
    }
}

/// Runs the line-delimited JSON-RPC stdio MCP server until EOF.
pub fn run_stdio_server(root: &Path, state_dir: &Path) -> Result<(), String> {
    let stdin = std::io::stdin().lock();
    let mut stdout = std::io::stdout().lock();
    for line in stdin.lines().map_while(Result::ok) {
        if line.trim().is_empty() {
            continue;
        }
        let Ok(msg) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        if let Some(reply) = handle_jsonrpc_request(root, state_dir, &msg) {
            let encoded = serde_json::to_string(&reply).unwrap_or_default();
            if writeln!(stdout, "{encoded}").is_err() || stdout.flush().is_err() {
                break;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serves_tools_list_and_dry_run_validation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let list_req = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" });
        let list_resp =
            handle_jsonrpc_request(dir.path(), dir.path(), &list_req).expect("tools/list");
        let tools = list_resp["result"]["tools"]
            .as_array()
            .expect("tools array");
        assert_eq!(tools.len(), 3);

        let dry_req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "validate_patch_dry_run",
                "arguments": {
                    "path": "src/auth.py",
                    "content": "def can_access(u, ids):\n    return all(ok(u, i) for i in ids)\n"
                }
            }
        });
        let dry_resp = handle_jsonrpc_request(dir.path(), dir.path(), &dry_req).expect("dry run");
        let text = dry_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("text");
        assert!(text.contains("loki/vacuous-authz-all"));
    }
}
