//! Deterministic API & schema contract guard for Protobuf (`.proto`) and OpenAPI/Swagger
//! specs (`.yaml`/`.yml`/`.json`), pure Rust (`<5 ms`, zero LLM calls).
//!
//! Closes the `buf` + `spectral` layer:
//! - Protobuf breaking changes: package rename, field tag reassignment/reuse, wire type change,
//!   unreserved field deletion, enum value removal/reassignment, RPC removal/signature change,
//!   plus missing `package` hygiene.
//! - OpenAPI 3.x / Swagger 2.x breaking changes: removed path/method, newly required parameter,
//!   removed `2xx` response schema property, plus missing `operationId` and unconstrained
//!   `type: object` schema advisories.

use regex::Regex;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::LazyLock;
use yaml_rust2::{Yaml, YamlLoader};

const HTTP_METHODS: [&str; 7] = ["get", "post", "put", "patch", "delete", "head", "options"];

static PROTO_PACKAGE_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^\s*package\s+([A-Za-z_][A-Za-z0-9_.]*)\s*;").ok());
static PROTO_FIELD_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"^\s*(?:(?:repeated|optional|required)\s+)?(map\s*<[^>]+>|[A-Za-z_][A-Za-z0-9_.]*)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(\d+)\b",
    )
    .ok()
});
static PROTO_ENUM_VAL_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(-?\d+)\b").ok());
static PROTO_RPC_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"^\s*rpc\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]+)\)\s*returns\s*\(([^)]+)\)",
    )
    .ok()
});
static PROTO_RANGE_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(\d+)\s+to\s+(\d+|max)").ok());
static PROTO_NUM_RE: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"\b(\d+)\b").ok());

/// Returns true when `path` is a `.proto` schema file.
pub fn is_proto_path(path: &str) -> bool {
    Path::new(path)
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("proto"))
}

/// Returns true when `path` is a YAML/JSON file whose contents look like an OpenAPI/Swagger spec.
pub fn is_openapi_candidate(path: &str, text: &str) -> bool {
    let is_doc_ext = matches!(
        Path::new(path)
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase)
            .as_deref(),
        Some("yaml" | "yml" | "json")
    );
    if !is_doc_ext {
        return false;
    }
    let head: String = text.chars().take(1024).collect();
    head.contains("openapi:")
        || head.contains("\"openapi\"")
        || head.contains("swagger:")
        || head.contains("\"swagger\"")
}

// ---------------------------------------------------------------------------
// Protobuf parser & breaking-change diff
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
struct ProtoMessage {
    fields_by_tag: BTreeMap<u32, (String, String, usize)>, // tag -> (type, name, line)
    tags_by_name: BTreeMap<String, u32>,
    reserved_tags: BTreeSet<u32>,
}

#[derive(Debug, Clone, Default)]
struct ProtoSchema {
    package: Option<(String, usize)>,
    messages: BTreeMap<String, ProtoMessage>,
    enums: BTreeMap<String, BTreeMap<String, (i64, usize)>>,
    services: BTreeMap<String, BTreeMap<String, (String, usize)>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlockKind {
    Message,
    Enum,
    Service,
    Other,
}

fn strip_proto_line_comment(line: &str) -> &str {
    line.split("//").next().unwrap_or("")
}

fn parse_reserved_tags(stmt: &str, out: &mut BTreeSet<u32>) {
    let body = stmt
        .trim()
        .strip_prefix("reserved")
        .unwrap_or("")
        .trim_end_matches(';');
    if let Some(range_re) = PROTO_RANGE_RE.as_ref() {
        for cap in range_re.captures_iter(body) {
            if let Ok(start) = cap[1].parse::<u32>() {
                let end = if &cap[2] == "max" {
                    start.saturating_add(100)
                } else {
                    cap[2].parse::<u32>().unwrap_or(start).min(start + 1000)
                };
                for n in start..=end {
                    out.insert(n);
                }
            }
        }
    }
    if let Some(num_re) = PROTO_NUM_RE.as_ref() {
        for cap in num_re.captures_iter(body) {
            if let Ok(n) = cap[1].parse::<u32>() {
                out.insert(n);
            }
        }
    }
}

fn current_scope_name(stack: &[(BlockKind, String)], want: BlockKind) -> Option<String> {
    if stack.last().map(|(k, _)| *k) != Some(want) {
        return None;
    }
    let parts: Vec<&str> = stack
        .iter()
        .filter(|(_, n)| !n.is_empty())
        .map(|(_, n)| n.as_str())
        .collect();
    (!parts.is_empty()).then(|| parts.join("."))
}

fn split_proto_segments(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_str = false;
    let mut esc = false;
    for ch in line.chars() {
        if esc {
            cur.push(ch);
            esc = false;
            continue;
        }
        if ch == '\\' && in_str {
            cur.push(ch);
            esc = true;
            continue;
        }
        if ch == '"' {
            in_str = !in_str;
            cur.push(ch);
            continue;
        }
        if !in_str && matches!(ch, '{' | '}' | ';') {
            if ch == '}' {
                let pre = cur.trim();
                if !pre.is_empty() {
                    out.push(pre.to_string());
                }
                cur.clear();
                out.push("}".to_string());
            } else {
                cur.push(ch);
                let seg = cur.trim();
                if !seg.is_empty() {
                    out.push(seg.to_string());
                }
                cur.clear();
            }
        } else {
            cur.push(ch);
        }
    }
    let rem = cur.trim();
    if !rem.is_empty() {
        out.push(rem.to_string());
    }
    out
}

fn parse_proto(text: &str) -> ProtoSchema {
    let mut schema = ProtoSchema::default();
    let mut stack: Vec<(BlockKind, String)> = Vec::new();
    let mut in_block_comment = false;

    for (idx, raw) in text.lines().enumerate() {
        let line_no = idx + 1;
        let mut line = strip_proto_line_comment(raw).trim().to_string();
        if in_block_comment {
            if let Some((_, after)) = line.split_once("*/") {
                line = after.trim().to_string();
                in_block_comment = false;
            } else {
                continue;
            }
        }
        if let Some((before, rest)) = line.split_once("/*") {
            if let Some((_, after)) = rest.split_once("*/") {
                line = format!("{before} {after}").trim().to_string();
            } else {
                line = before.trim().to_string();
                in_block_comment = true;
            }
        }
        if line.is_empty() {
            continue;
        }

        for seg in split_proto_segments(&line) {
            if seg == "}" {
                stack.pop();
                continue;
            }
            if stack.is_empty()
                && let Some(cap) = PROTO_PACKAGE_RE.as_ref().and_then(|r| r.captures(&seg))
            {
                schema.package = Some((cap[1].to_string(), line_no));
            }
            if let Some(svc_name) = current_scope_name(&stack, BlockKind::Service)
                && let Some(cap) = PROTO_RPC_RE.as_ref().and_then(|r| r.captures(&seg))
            {
                let sig = format!(
                    "({}) -> ({})",
                    cap[2].split_whitespace().collect::<Vec<_>>().join(" "),
                    cap[3].split_whitespace().collect::<Vec<_>>().join(" ")
                );
                schema
                    .services
                    .entry(svc_name)
                    .or_default()
                    .insert(cap[1].to_string(), (sig, line_no));
            }
            if seg.ends_with('{') {
                let head = seg.trim_end_matches('{').trim();
                let mut words = head.split_whitespace();
                let kw = words.next().unwrap_or("");
                let name = words.next().unwrap_or("").to_string();
                let kind = match kw {
                    "message" => BlockKind::Message,
                    "enum" => BlockKind::Enum,
                    "service" => BlockKind::Service,
                    _ => BlockKind::Other,
                };
                stack.push((kind, name));
                if let Some(m) = current_scope_name(&stack, BlockKind::Message) {
                    schema.messages.entry(m).or_default();
                } else if let Some(e) = current_scope_name(&stack, BlockKind::Enum) {
                    schema.enums.entry(e).or_default();
                } else if let Some(s) = current_scope_name(&stack, BlockKind::Service) {
                    schema.services.entry(s).or_default();
                }
            } else if let Some(msg_name) = current_scope_name(&stack, BlockKind::Message) {
                let msg = schema.messages.entry(msg_name).or_default();
                if seg.starts_with("reserved ") {
                    parse_reserved_tags(&seg, &mut msg.reserved_tags);
                } else if !seg.starts_with("option ")
                    && !seg.starts_with("oneof ")
                    && let Some(cap) = PROTO_FIELD_RE.as_ref().and_then(|r| r.captures(&seg))
                    && let Ok(tag) = cap[3].parse::<u32>()
                {
                    let ftype = cap[1].split_whitespace().collect::<Vec<_>>().join("");
                    let fname = cap[2].to_string();
                    msg.fields_by_tag.insert(tag, (ftype, fname.clone(), line_no));
                    msg.tags_by_name.insert(fname, tag);
                }
            } else if let Some(enum_name) = current_scope_name(&stack, BlockKind::Enum)
                && !seg.starts_with("option ")
                && !seg.starts_with("reserved ")
                && let Some(cap) = PROTO_ENUM_VAL_RE.as_ref().and_then(|r| r.captures(&seg))
                && let Ok(num) = cap[2].parse::<i64>()
            {
                schema
                    .enums
                    .entry(enum_name)
                    .or_default()
                    .insert(cap[1].to_string(), (num, line_no));
            }
        }
    }
    schema
}

fn check_proto_contracts(
    path: &str,
    before: Option<&str>,
    after: &str,
) -> (Vec<String>, Vec<String>) {
    let mut blocking = Vec::new();
    let mut advisory = Vec::new();
    let new_schema = parse_proto(after);

    if new_schema.package.is_none()
        && (!new_schema.messages.is_empty() || !new_schema.services.is_empty())
    {
        advisory.push(format!(
            "{path}:1: loki/proto-missing-package: Protobuf file defines messages/services without a `package` declaration \
             | Fix: add a versioned `package <domain>.v1;` header to prevent symbol collisions."
        ));
    }

    let Some(old_raw) = before else {
        return (blocking, advisory);
    };
    let old_schema = parse_proto(old_raw);

    if let Some((old_pkg, _)) = &old_schema.package {
        match &new_schema.package {
            Some((new_pkg, ln)) if new_pkg != old_pkg => blocking.push(format!(
                "{path}:{ln}: loki/proto-breaking-package: package renamed `{old_pkg}` -> `{new_pkg}` breaks wire/gRPC clients \
                 | Fix: keep `{old_pkg}` or publish a new versioned package."
            )),
            None => blocking.push(format!(
                "{path}:1: loki/proto-breaking-package: package `{old_pkg}` was removed \
                 | Fix: preserve the existing package declaration."
            )),
            _ => {}
        }
    }

    for (msg_name, old_msg) in &old_schema.messages {
        let Some(new_msg) = new_schema.messages.get(msg_name) else {
            blocking.push(format!(
                "{path}:1: loki/proto-breaking-message-removed: message `{msg_name}` was removed \
                 | Fix: deprecate instead of deleting published Protobuf messages."
            ));
            continue;
        };
        for (&tag, (old_ty, old_name, _)) in &old_msg.fields_by_tag {
            match new_msg.fields_by_tag.get(&tag) {
                Some((new_ty, new_name, ln)) => {
                    if new_ty != old_ty {
                        blocking.push(format!(
                            "{path}:{ln}: loki/proto-breaking-field-type: `{msg_name}.{old_name}` (tag {tag}) changed type `{old_ty}` -> `{new_ty}` \
                             | Fix: add a new field with a new tag number instead of mutating wire type."
                        ));
                    } else if new_name != old_name && !old_msg.tags_by_name.contains_key(new_name) {
                        blocking.push(format!(
                            "{path}:{ln}: loki/proto-breaking-field-number: tag {tag} in `{msg_name}` was reassigned from `{old_name}` to `{new_name}` \
                             | Fix: reserve tag {tag} and assign `{new_name}` a fresh field number."
                        ));
                    }
                }
                None => {
                    if let Some(&moved_tag) = new_msg.tags_by_name.get(old_name) {
                        let ln = new_msg
                            .fields_by_tag
                            .get(&moved_tag)
                            .map_or(1, |(_, _, l)| *l);
                        blocking.push(format!(
                            "{path}:{ln}: loki/proto-breaking-field-number: `{msg_name}.{old_name}` changed tag {tag} -> {moved_tag} \
                             | Fix: never renumber an existing Protobuf field."
                        ));
                    } else if !new_msg.reserved_tags.contains(&tag) {
                        blocking.push(format!(
                            "{path}:1: loki/proto-breaking-field-removed: `{msg_name}.{old_name}` (tag {tag}) removed without `reserved {tag};` \
                             | Fix: add `reserved {tag};` so the deleted tag is never accidentally reused."
                        ));
                    }
                }
            }
        }
    }

    for (enum_name, old_vals) in &old_schema.enums {
        let Some(new_vals) = new_schema.enums.get(enum_name) else {
            blocking.push(format!(
                "{path}:1: loki/proto-breaking-enum-removed: enum `{enum_name}` was removed \
                 | Fix: preserve published enums or deprecate values."
            ));
            continue;
        };
        for (val_name, &(old_num, _)) in old_vals {
            match new_vals.get(val_name) {
                None => blocking.push(format!(
                    "{path}:1: loki/proto-breaking-enum-removed: enum value `{enum_name}.{val_name}` ({old_num}) was removed \
                     | Fix: keep `{val_name}` or reserve its number."
                )),
                Some(&(new_num, ln)) if new_num != old_num => blocking.push(format!(
                    "{path}:{ln}: loki/proto-breaking-enum-removed: enum `{enum_name}.{val_name}` changed number {old_num} -> {new_num} \
                     | Fix: keep wire enum numbers immutable."
                )),
                _ => {}
            }
        }
    }

    for (svc_name, old_rpcs) in &old_schema.services {
        let Some(new_rpcs) = new_schema.services.get(svc_name) else {
            blocking.push(format!(
                "{path}:1: loki/proto-breaking-rpc-removed: service `{svc_name}` was removed \
                 | Fix: keep published gRPC services backwards-compatible."
            ));
            continue;
        };
        for (rpc_name, (old_sig, _)) in old_rpcs {
            match new_rpcs.get(rpc_name) {
                None => blocking.push(format!(
                    "{path}:1: loki/proto-breaking-rpc-removed: RPC `{svc_name}.{rpc_name}` was removed \
                     | Fix: deprecate the RPC instead of breaking existing clients."
                )),
                Some((new_sig, ln)) if new_sig != old_sig => blocking.push(format!(
                    "{path}:{ln}: loki/proto-breaking-rpc-removed: RPC `{svc_name}.{rpc_name}` changed signature `{old_sig}` -> `{new_sig}` \
                     | Fix: add a new RPC method instead of changing request/response message types."
                )),
                _ => {}
            }
        }
    }

    (blocking, advisory)
}

// ---------------------------------------------------------------------------
// OpenAPI 3.x / Swagger 2.x parser & breaking-change diff
// ---------------------------------------------------------------------------

fn yaml_to_json(y: &Yaml) -> Value {
    match y {
        Yaml::Null | Yaml::BadValue => Value::Null,
        Yaml::Boolean(b) => Value::Bool(*b),
        Yaml::Integer(i) => Value::Number((*i).into()),
        Yaml::Real(s) => s
            .parse::<f64>()
            .ok()
            .and_then(serde_json::Number::from_f64)
            .map_or_else(|| Value::String(s.clone()), Value::Number),
        Yaml::String(s) => Value::String(s.clone()),
        Yaml::Array(arr) => Value::Array(arr.iter().map(yaml_to_json).collect()),
        Yaml::Hash(map) => {
            let mut obj = Map::new();
            for (k, v) in map {
                let key = match k {
                    Yaml::String(s) => s.clone(),
                    Yaml::Integer(i) => i.to_string(),
                    Yaml::Boolean(b) => b.to_string(),
                    _ => continue,
                };
                obj.insert(key, yaml_to_json(v));
            }
            Value::Object(obj)
        }
        Yaml::Alias(_) => Value::Null,
    }
}

fn parse_openapi_doc(path: &str, text: &str) -> Option<Value> {
    let val = if path.to_ascii_lowercase().ends_with(".json") {
        serde_json::from_str::<Value>(text).ok()?
    } else {
        let docs = YamlLoader::load_from_str(text).ok()?;
        yaml_to_json(docs.first()?)
    };
    let obj = val.as_object()?;
    if obj.contains_key("openapi") || obj.contains_key("swagger") {
        Some(val)
    } else {
        None
    }
}

fn resolve_local_ref<'a>(doc: &'a Value, schema: &'a Value) -> &'a Value {
    let Some(ref_str) = schema.get("$ref").and_then(Value::as_str) else {
        return schema;
    };
    let Some(pointer) = ref_str.strip_prefix('#') else {
        return schema;
    };
    doc.pointer(pointer).unwrap_or(schema)
}

fn collect_param_requirements(op: &Value) -> BTreeMap<(String, String), bool> {
    let mut out = BTreeMap::new();
    let Some(params) = op.get("parameters").and_then(Value::as_array) else {
        return out;
    };
    for p in params {
        let Some(name) = p.get("name").and_then(Value::as_str) else {
            continue;
        };
        let loc = p.get("in").and_then(Value::as_str).unwrap_or("query");
        let req = p.get("required").and_then(Value::as_bool).unwrap_or(false);
        out.insert((loc.to_string(), name.to_string()), req);
    }
    out
}

fn collect_2xx_response_props(doc: &Value, op: &Value) -> BTreeMap<String, BTreeSet<String>> {
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let Some(responses) = op.get("responses").and_then(Value::as_object) else {
        return out;
    };
    for (status, resp) in responses {
        if !status.starts_with('2') {
            continue;
        }
        // OpenAPI 3.x: responses.<status>.content.application/json.schema
        // Swagger 2.x: responses.<status>.schema
        let schema_opt = resp
            .get("content")
            .and_then(|c| c.get("application/json"))
            .and_then(|m| m.get("schema"))
            .or_else(|| resp.get("schema"));
        let Some(raw_schema) = schema_opt else {
            continue;
        };
        let resolved = resolve_local_ref(doc, raw_schema);
        if let Some(props) = resolved.get("properties").and_then(Value::as_object) {
            out.insert(status.clone(), props.keys().cloned().collect());
        }
    }
    out
}

fn collect_openapi_hygiene(doc: &Value) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut missing_op_ids = BTreeSet::new();
    let mut unconstrained_objs = BTreeSet::new();

    if let Some(paths) = doc.get("paths").and_then(Value::as_object) {
        for (p, item) in paths {
            let Some(item_obj) = item.as_object() else {
                continue;
            };
            for method in HTTP_METHODS {
                let Some(op) = item_obj.get(method) else {
                    continue;
                };
                let has_id = op
                    .get("operationId")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.trim().is_empty());
                if !has_id {
                    missing_op_ids.insert(format!("{} {p}", method.to_ascii_uppercase()));
                }
            }
        }
    }

    let schemas = doc
        .pointer("/components/schemas")
        .or_else(|| doc.get("definitions"))
        .and_then(Value::as_object);
    if let Some(map) = schemas {
        for (name, schema) in map {
            let Some(obj) = schema.as_object() else {
                continue;
            };
            let is_obj = obj.get("type").and_then(Value::as_str) == Some("object");
            let constrained = obj.contains_key("properties")
                || obj.contains_key("additionalProperties")
                || obj.contains_key("$ref")
                || obj.contains_key("allOf")
                || obj.contains_key("oneOf")
                || obj.contains_key("anyOf");
            if is_obj && !constrained {
                unconstrained_objs.insert(name.clone());
            }
        }
    }

    (missing_op_ids, unconstrained_objs)
}

fn check_openapi_contracts(
    path: &str,
    before: Option<&str>,
    after: &str,
) -> (Vec<String>, Vec<String>) {
    let mut blocking = Vec::new();
    let mut advisory = Vec::new();
    let Some(new_doc) = parse_openapi_doc(path, after) else {
        return (blocking, advisory);
    };

    let (new_missing_ops, new_unconstrained) = collect_openapi_hygiene(&new_doc);
    let old_doc = before.and_then(|b| parse_openapi_doc(path, b));
    let (old_missing_ops, old_unconstrained) = old_doc
        .as_ref()
        .map(collect_openapi_hygiene)
        .unwrap_or_default();

    for op in new_missing_ops.difference(&old_missing_ops) {
        advisory.push(format!(
            "{path}:1: loki/openapi-missing-operation-id: operation `{op}` is missing `operationId` \
             | Fix: add a unique camelCase `operationId` for deterministic SDK/client generation."
        ));
    }
    for name in new_unconstrained.difference(&old_unconstrained) {
        advisory.push(format!(
            "{path}:1: loki/openapi-unconstrained-object: schema `{name}` declares `type: object` without `properties` or `additionalProperties` \
             | Fix: declare explicit `properties` or typed `additionalProperties`."
        ));
    }

    let Some(old_doc) = old_doc else {
        return (blocking, advisory);
    };
    let Some(old_paths) = old_doc.get("paths").and_then(Value::as_object) else {
        return (blocking, advisory);
    };
    let new_paths = new_doc.get("paths").and_then(Value::as_object);

    for (endpoint, old_item) in old_paths {
        let Some(old_obj) = old_item.as_object() else {
            continue;
        };
        let new_item = new_paths.and_then(|m| m.get(endpoint)).and_then(Value::as_object);
        for method in HTTP_METHODS {
            let Some(old_op) = old_obj.get(method) else {
                continue;
            };
            let op_label = format!("{} {endpoint}", method.to_ascii_uppercase());
            let Some(new_op) = new_item.and_then(|m| m.get(method)) else {
                blocking.push(format!(
                    "{path}:1: loki/openapi-breaking-path-removed: endpoint `{op_label}` was removed \
                     | Fix: deprecate (`deprecated: true`) instead of breaking API consumers."
                ));
                continue;
            };

            let old_params = collect_param_requirements(old_op);
            let new_params = collect_param_requirements(new_op);
            for ((loc, name), &is_req) in &new_params {
                if !is_req {
                    continue;
                }
                match old_params.get(&(loc.clone(), name.clone())) {
                    None => blocking.push(format!(
                        "{path}:1: loki/openapi-breaking-param-required: `{op_label}` added new required {loc} parameter `{name}` \
                         | Fix: make `{name}` optional with a default or version the endpoint."
                    )),
                    Some(false) => blocking.push(format!(
                        "{path}:1: loki/openapi-breaking-param-required: `{op_label}` changed {loc} parameter `{name}` from optional to required \
                         | Fix: keep `{name}` optional for backwards compatibility."
                    )),
                    Some(true) => {}
                }
            }

            let old_props = collect_2xx_response_props(&old_doc, old_op);
            let new_props = collect_2xx_response_props(&new_doc, new_op);
            for (status, old_fields) in &old_props {
                if let Some(new_fields) = new_props.get(status) {
                    for removed in old_fields.difference(new_fields) {
                        blocking.push(format!(
                            "{path}:1: loki/openapi-breaking-response-field-removed: `{op_label}` ({status}) removed response field `{removed}` \
                             | Fix: keep `{removed}` deprecated in the response schema."
                        ));
                    }
                }
            }
        }
    }

    (blocking, advisory)
}

/// Runs pure-Rust Protobuf and OpenAPI/Swagger breaking-change and contract checks.
/// Returns `(blocking, advisory)`.
pub fn check_api_contracts(
    path: &str,
    before: Option<&str>,
    after: &str,
) -> (Vec<String>, Vec<String>) {
    if is_proto_path(path) {
        return check_proto_contracts(path, before, after);
    }
    if is_openapi_candidate(path, after) || before.is_some_and(|b| is_openapi_candidate(path, b)) {
        return check_openapi_contracts(path, before, after);
    }
    (Vec::new(), Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catches_proto_breaking_changes_and_allows_reserved_removals() {
        let before = r#"
syntax = "proto3";
package billing.v1;

enum Status {
  STATUS_UNSPECIFIED = 0;
  STATUS_PAID = 1;
}

message Invoice {
  string id = 1;
  int64 amount_cents = 2;
  string legacy_note = 3;
}

service BillingService {
  rpc GetInvoice(Invoice) returns (Invoice);
}
"#;
        let breaking = r#"
syntax = "proto3";
package billing.v2;

enum Status {
  STATUS_UNSPECIFIED = 0;
}

message Invoice {
  string id = 1;
  string amount_cents = 2;
}

service BillingService {
}
"#;
        let (b, _) = check_api_contracts("proto/billing.proto", Some(before), breaking);
        let joined = b.join("\n");
        assert!(joined.contains("loki/proto-breaking-package"), "{joined}");
        assert!(joined.contains("loki/proto-breaking-field-type"), "{joined}");
        assert!(joined.contains("loki/proto-breaking-field-removed"), "{joined}");
        assert!(joined.contains("loki/proto-breaking-enum-removed"), "{joined}");
        assert!(joined.contains("loki/proto-breaking-rpc-removed"), "{joined}");

        // Safe additive + reserved removal passes without blocking
        let safe = r#"
syntax = "proto3";
package billing.v1;

enum Status {
  STATUS_UNSPECIFIED = 0;
  STATUS_PAID = 1;
}

message Invoice {
  reserved 3;
  string id = 1;
  int64 amount_cents = 2;
  string currency = 4;
}

service BillingService {
  rpc GetInvoice(Invoice) returns (Invoice);
}
"#;
        let (b_safe, _) = check_api_contracts("proto/billing.proto", Some(before), safe);
        assert!(b_safe.is_empty(), "safe proto change blocked: {b_safe:?}");

        // Single-line message and brace-bodied RPC (e.g. google.api.http options)
        let one_line_before = "syntax = \"proto3\";\npackage acme.v1;\nmessage Item { string id = 1; string name = 2; }\nservice S { rpc Get(Item) returns (Item) { option (google.api.http) = { get: \"/v1/items\" }; } }\n";
        let one_line_after = "syntax = \"proto3\";\npackage acme.v1;\nmessage Item { string id = 1; }\nservice S {}\n";
        let (b_one, _) =
            check_api_contracts("proto/item.proto", Some(one_line_before), one_line_after);
        let j_one = b_one.join("\n");
        assert!(j_one.contains("loki/proto-breaking-field-removed"), "{j_one}");
        assert!(j_one.contains("loki/proto-breaking-rpc-removed"), "{j_one}");
    }

    #[test]
    fn catches_openapi_breaking_changes_and_contract_hygiene() {
        let before = r#"
openapi: 3.0.3
info:
  title: Orders API
  version: 1.0.0
paths:
  /orders:
    get:
      operationId: listOrders
      parameters:
        - name: cursor
          in: query
          required: false
      responses:
        '200':
          description: ok
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Order'
  /health:
    get:
      operationId: getHealth
      responses:
        '200':
          description: ok
components:
  schemas:
    Order:
      type: object
      properties:
        id:
          type: string
        total:
          type: integer
"#;
        let after = r#"
openapi: 3.0.3
info:
  title: Orders API
  version: 1.0.0
paths:
  /orders:
    get:
      parameters:
        - name: cursor
          in: query
          required: true
        - name: tenant_id
          in: header
          required: true
      responses:
        '200':
          description: ok
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/Order'
components:
  schemas:
    Order:
      type: object
      properties:
        id:
          type: string
    LooseBag:
      type: object
"#;
        let (b, w) = check_api_contracts("api/openapi.yaml", Some(before), after);
        let bj = b.join("\n");
        let wj = w.join("\n");
        assert!(bj.contains("loki/openapi-breaking-path-removed"), "{bj}");
        assert!(bj.contains("loki/openapi-breaking-param-required"), "{bj}");
        assert!(bj.contains("loki/openapi-breaking-response-field-removed"), "{bj}");
        assert!(wj.contains("loki/openapi-missing-operation-id"), "{wj}");
        assert!(wj.contains("loki/openapi-unconstrained-object"), "{wj}");
    }
}
