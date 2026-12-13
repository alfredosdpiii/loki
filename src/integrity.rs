//! Boundary, State & Error Integrity analyzers (Wave 3 Lever 4).
//!
//! Deterministic predicates across Python, TypeScript/JS, Rust, and Go:
//! - `loki/data-clump`: recurring parameter clumps, wide single-use private helpers,
//!   and consecutive primitive parameter runs.
//! - `loki/temporal-state`: mutable field sprawl initialized to empty sentinels in
//!   constructors and overwritten across lifecycle methods.
//! - `loki/lossy-error-swallow`: broad error catches substituting empty/zero fallbacks
//!   without logging, re-raising, or explicit error state.
//! - `loki/dict-control-flow`: internal untyped string-keyed maps branched on by
//!   intra-module callers (exempting boundary deserializers).

use crate::text::{Text, mask_go, mask_javascript, mask_rust, matching_close};
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::LazyLock;

#[derive(Debug, Clone, Default)]
pub struct IntegrityMetrics {
    pub data_clump_count: usize,
    pub temporal_state_count: usize,
    pub lossy_swallow_count: usize,
    pub dict_control_flow_count: usize,
    pub findings: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Lang {
    Python,
    TypeScript,
    Rust,
    Go,
}

impl Lang {
    fn from_path(path: &str) -> Option<Self> {
        let ext = Path::new(path)
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase)?;
        match ext.as_str() {
            "py" | "pyi" => Some(Self::Python),
            "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" | "mts" | "cts" => Some(Self::TypeScript),
            "rs" => Some(Self::Rust),
            "go" => Some(Self::Go),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
struct Param {
    norm_name: String,
    norm_type: String,
}

#[derive(Debug, Clone)]
struct FnInfo {
    name: String,
    line: usize,
    is_private: bool,
    params: Vec<Param>,
    ret_type: String,
    body: String,
    raw_body: String,
}

static PY_FN_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"^(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*(?:->\s*([^:]+))?:")
        .ok()
});
static TS_FN_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"^(export\s+)?(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:<[^>]*>)?\s*\(([^)]*)\)\s*(?::\s*([^{]+))?",
    )
    .ok()
});
static TS_ARROW_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"^(export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?\(([^)]*)\)\s*(?::\s*([^=]+))?=>",
    )
    .ok()
});
static RS_FN_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"^(pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?(?:const\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\s*\(([^)]*)\)\s*(?:->\s*([^{]+))?",
    )
    .ok()
});
static GO_FN_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"^func\s+(?:\([^)]*\)\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*([^{]*)").ok()
});
static CALL_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?:[A-Za-z_$][A-Za-z0-9_$]*\s*(?:\.|::)\s*)?\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\(")
        .ok()
});

static PY_EXCEPT_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^except(?:\s+([^:]+))?:").ok());
static TS_CATCH_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\bcatch\s*(?:\(\s*([^)]*)\s*\))?\s*\{").ok());
static RS_ERR_ARM_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\bErr\s*\(\s*([^)]*)\s*\)\s*(?:if\s+[^=>]+)?=>").ok());
static GO_ERR_IF_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\bif\s+err\s*!=\s*nil\s*\{").ok());

static PY_CLASS_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^class\s+([A-Za-z_][A-Za-z0-9_]*)\b").ok());
static PY_SELF_ASSIGN_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\bself\.([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=]+)?=\s*(.+)").ok());
static PY_SELF_MUT_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"\bself\.([A-Za-z_][A-Za-z0-9_]*)\s*(?:\+=|-=|\*=|/=|=|\.(?:append|extend|clear|update|pop|add|remove|setdefault)\s*\(|\[[^\]]+\]\s*=)",
    )
    .ok()
});

static TS_CLASS_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"^(?:export\s+)?(?:default\s+)?(?:abstract\s+)?class\s+([A-Za-z_$][A-Za-z0-9_$]*)\b",
    )
    .ok()
});
static TS_METHOD_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"^(?:(?:public|private|protected|readonly|static|async)\s+)*([A-Za-z_$][A-Za-z0-9_$]*)\s*\([^)]*\)",
    )
    .ok()
});
static TS_THIS_ASSIGN_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\bthis\.([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*([^;]+)").ok());
static TS_THIS_MUT_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"\bthis\.([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:\+=|-=|=|\.(?:push|set|clear|delete|splice|add)\s*\(|\[[^\]]+\]\s*=)",
    )
    .ok()
});

static RS_IMPL_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^impl(?:\s*<[^>]*>)?\s+([A-Za-z_][A-Za-z0-9_]*)\b").ok());
static RS_FIELD_INIT_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^\s*([a-z_][a-z0-9_]*)\s*:\s*([^,}]+)").ok());
static RS_SELF_MUT_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"\bself\.([a-z_][a-z0-9_]*)\s*(?:\+=|-=|=|\.(?:push|insert|clear|extend|pop|remove)\s*\(|\[[^\]]+\]\s*=)",
    )
    .ok()
});

static GO_METHOD_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"^func\s+\(\s*([A-Za-z_][A-Za-z0-9_]*)\s+\*?([A-Za-z_][A-Za-z0-9_]*)\s*\)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(",
    )
    .ok()
});
static GO_CTOR_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^func\s+New([A-Z][A-Za-z0-9_]*)\s*\(").ok());
static GO_FIELD_INIT_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*:\s*([^,}]+)").ok());

static DECODER_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:json\.loads|json\.load|JSON\.parse|yaml\.safe_load|yaml\.load|yaml\.parse|yaml\.Unmarshal|tomllib\.loads|tomli\.loads|toml\.loads|toml\.parse|toml\.Unmarshal|toml\.Decode|serde_json::from_|serde_yaml::from_|toml::from_|json\.Unmarshal|json\.NewDecoder|msgpack\.unpack)\b|\.\s*json\s*(?:::<[^>]*>)?\s*\(",
    )
    .ok()
});

const LOG_MARKERS: &[&str] = &[
    "log.",
    "logger.",
    "logging.",
    "console.",
    "eprintln!",
    "tracing::",
    "warn!",
    "error!",
    "slog.",
    "stderr",
];

const ERROR_STATE_MARKERS: &[&str] = &["error", "failed", "ok: false", "success: false"];

const EMPTY_RETURN_FALLBACKS: &[&str] = &[
    "nil, nil",
    "0, nil",
    "\"\", nil",
    "false, nil",
    "Ok(vec![])",
    "Ok(Vec::new())",
];

/// Analyze a source file for Lever 4 boundary, state, and error integrity defects.
pub fn analyze_integrity(path: &str, source: &str) -> IntegrityMetrics {
    let Some(lang) = Lang::from_path(path) else {
        return IntegrityMetrics::default();
    };
    let mut analyzer = IntegrityAnalyzer {
        path,
        lang,
        source,
        metrics: IntegrityMetrics::default(),
    };
    analyzer.run();
    analyzer.metrics
}

/// Check a source file for Lever 4 integrity findings, skipping test files.
pub fn check_integrity(path: &str, source: &str) -> Vec<String> {
    if crate::testgate::is_test_path(path) {
        return Vec::new();
    }
    analyze_integrity(path, source).findings
}

struct IntegrityAnalyzer<'a> {
    path: &'a str,
    lang: Lang,
    source: &'a str,
    metrics: IntegrityMetrics,
}

impl<'a> IntegrityAnalyzer<'a> {
    fn run(&mut self) {
        let fns = extract_functions(self.source, self.lang);
        self.check_data_clumps(&fns);
        self.check_temporal_state();
        self.check_lossy_swallows();
        self.check_dict_control_flow(&fns);
    }

    fn check_data_clumps(&mut self, fns: &[FnInfo]) {
        for (fn_indices, params) in collect_recurring_triples(fns) {
            let first_line = fn_indices.first().map(|&i| fns[i].line).unwrap_or(1);
            let fn_names: Vec<&str> = fn_indices.iter().map(|&i| fns[i].name.as_str()).collect();
            let param_list: Vec<String> = params
                .iter()
                .map(|(n, t)| {
                    if t.is_empty() {
                        n.clone()
                    } else {
                        format!("{n}: {t}")
                    }
                })
                .collect();
            self.metrics.data_clump_count += 1;
            self.metrics.findings.push(format!(
                "{}:{first_line}: loki/data-clump: {} functions ({}) repeat parameter tuple ({}); extract a named struct/config object.",
                self.path,
                fn_names.len(),
                fn_names.join(", "),
                param_list.join(", "),
            ));
        }

        let wide_helpers = find_wide_single_use_helpers(fns);
        if wide_helpers.len() >= 2 {
            let names: Vec<String> = wide_helpers
                .iter()
                .map(|(h, c)| format!("{h} (from {c})"))
                .collect();
            self.metrics.data_clump_count += 1;
            self.metrics.findings.push(format!(
                "{}:1: loki/data-clump: {} single-use private helpers with >=5 params share >=3 params with their caller ({}); group shared state into a context struct or inline.",
                self.path,
                wide_helpers.len(),
                names.join(", "),
            ));
        }

        for f in fns {
            if let Some((ty, count)) = consecutive_primitive_run(&f.params, self.lang) {
                self.metrics.data_clump_count += 1;
                self.metrics.findings.push(format!(
                    "{}:{}: loki/data-clump: `{}` takes {} consecutive `{}` parameters; wrap positional primitives in a typed struct or newtype.",
                    self.path, f.line, f.name, count, ty,
                ));
            }
        }
    }

    fn check_temporal_state(&mut self) {
        match self.lang {
            Lang::Python => self.audit_python_classes(),
            Lang::TypeScript => self.audit_ts_classes(),
            Lang::Rust => self.audit_rust_impls(),
            Lang::Go => self.audit_go_structs(),
        }
    }

    fn audit_python_classes(&mut self) {
        let lines: Vec<&str> = self.source.lines().collect();
        for (idx, &raw) in lines.iter().enumerate() {
            let Some(cap) = PY_CLASS_RE.as_ref().and_then(|re| re.captures(raw.trim())) else {
                continue;
            };
            let indent = raw.len() - raw.trim_start_matches([' ', '\t']).len();
            let end = python_block_end(&lines, idx, indent);
            let mut audit = StateAudit::new(cap[1].to_string(), idx + 1);
            scan_python_class_lines(&lines[idx + 1..end], &mut audit);
            audit.emit_if_sprawl(self.path, &mut self.metrics);
        }
    }

    fn audit_ts_classes(&mut self) {
        let ms = MaskedSource::new(self.source, Lang::TypeScript);
        let starts = line_starts(&ms.masked.s);
        for (idx, &start) in starts.iter().enumerate() {
            let end = starts.get(idx + 1).copied().unwrap_or(ms.masked.s.len());
            let Some(cap) = TS_CLASS_RE
                .as_ref()
                .and_then(|re| re.captures(ms.masked.s[start..end].trim()))
            else {
                continue;
            };
            let Some(raw_body) = ms.slice_brace_block(start) else {
                continue;
            };
            let mut audit = StateAudit::new(cap[1].to_string(), idx + 1);
            scan_ts_class_body(raw_body, &mut audit);
            audit.emit_if_sprawl(self.path, &mut self.metrics);
        }
    }

    fn audit_rust_impls(&mut self) {
        let ms = MaskedSource::new(self.source, Lang::Rust);
        let starts = line_starts(&ms.masked.s);
        let mut audits: BTreeMap<String, StateAudit> = BTreeMap::new();

        for (idx, &start) in starts.iter().enumerate() {
            let end = starts.get(idx + 1).copied().unwrap_or(ms.masked.s.len());
            let Some(cap) = RS_IMPL_RE
                .as_ref()
                .and_then(|re| re.captures(ms.masked.s[start..end].trim()))
            else {
                continue;
            };
            let Some(block) = ms.slice_brace_block(start) else {
                continue;
            };
            let audit = audits
                .entry(cap[1].to_string())
                .or_insert_with(|| StateAudit::new(cap[1].to_string(), idx + 1));
            scan_rust_impl_block(block, audit);
        }
        for audit in audits.values() {
            audit.emit_if_sprawl(self.path, &mut self.metrics);
        }
    }

    fn audit_go_structs(&mut self) {
        let ms = MaskedSource::new(self.source, Lang::Go);
        let starts = line_starts(&ms.masked.s);
        let mut audits: BTreeMap<String, StateAudit> = BTreeMap::new();

        for (idx, &start) in starts.iter().enumerate() {
            let end = starts.get(idx + 1).copied().unwrap_or(ms.masked.s.len());
            let line = ms.masked.s[start..end].trim();
            let Some(block) = ms.slice_brace_block(start) else {
                continue;
            };
            record_go_type_block(line, block, idx + 1, &mut audits);
        }
        for audit in audits.values() {
            audit.emit_if_sprawl(self.path, &mut self.metrics);
        }
    }

    fn check_lossy_swallows(&mut self) {
        match self.lang {
            Lang::Python => self.check_python_swallows(),
            Lang::TypeScript => self.check_ts_swallows(),
            Lang::Rust => self.check_rust_swallows(),
            Lang::Go => self.check_go_swallows(),
        }
    }

    fn check_python_swallows(&mut self) {
        let lines: Vec<&str> = self.source.lines().collect();
        for (idx, &raw) in lines.iter().enumerate() {
            let Some(cap) = PY_EXCEPT_RE.as_ref().and_then(|re| re.captures(raw.trim())) else {
                continue;
            };
            let spec = cap.get(1).map(|m| m.as_str().trim()).unwrap_or("");
            if is_narrow_python_except(spec) {
                continue;
            }
            let indent = raw.len() - raw.trim_start_matches([' ', '\t']).len();
            let end = python_block_end(&lines, idx, indent);
            let body = lines.get(idx + 1..end).unwrap_or(&[]).join("\n");
            if body_is_empty_fallback(&body) && !body_handles_or_logs_error(&body, Lang::Python) {
                self.metrics.lossy_swallow_count += 1;
                self.metrics.findings.push(format!(
                    "{}:{}: loki/lossy-error-swallow: broad `except {}` silently substitutes an empty/zero fallback without logging, re-raising, or returning error state.",
                    self.path,
                    idx + 1,
                    if spec.is_empty() { "<bare>" } else { spec },
                ));
            }
        }
    }

    fn check_ts_swallows(&mut self) {
        let ms = MaskedSource::new(self.source, Lang::TypeScript);
        let starts = line_starts(&ms.masked.s);
        let Some(re) = TS_CATCH_RE.as_ref() else {
            return;
        };
        for m in re.find_iter(&ms.masked.s) {
            let raw_body = ms.slice_from_open_brace(m.end() - 1);
            if raw_body.contains("ENOENT") || raw_body.contains("NotFound") {
                continue;
            }
            if body_is_empty_fallback(raw_body)
                && !body_handles_or_logs_error(raw_body, Lang::TypeScript)
            {
                let line = byte_to_line(&starts, m.start()) + 1;
                self.metrics.lossy_swallow_count += 1;
                self.metrics.findings.push(format!(
                    "{}:{line}: loki/lossy-error-swallow: generic `catch` silently returns an empty/zero fallback without logging, re-throwing, or returning explicit error state.",
                    self.path,
                ));
            }
        }
    }

    fn check_rust_swallows(&mut self) {
        let ms = MaskedSource::new(self.source, Lang::Rust);
        let starts = line_starts(&ms.masked.s);
        let Some(re) = RS_ERR_ARM_RE.as_ref() else {
            return;
        };
        for m in re.find_iter(&ms.masked.s) {
            let matched = ms.slice_bytes(m.start(), m.end());
            if matched.contains("NotFound") {
                continue;
            }
            let raw_arm = ms.extract_rust_arm_body(m.end());
            if raw_arm.contains("NotFound") {
                continue;
            }
            if body_is_empty_fallback(raw_arm) && !body_handles_or_logs_error(raw_arm, Lang::Rust) {
                let line = byte_to_line(&starts, m.start()) + 1;
                self.metrics.lossy_swallow_count += 1;
                self.metrics.findings.push(format!(
                    "{}:{line}: loki/lossy-error-swallow: `Err(_)` arm silently substitutes an empty/zero fallback without logging, propagating, or checking `ErrorKind::NotFound`.",
                    self.path,
                ));
            }
        }
    }

    fn check_go_swallows(&mut self) {
        let ms = MaskedSource::new(self.source, Lang::Go);
        let starts = line_starts(&ms.masked.s);
        let Some(re) = GO_ERR_IF_RE.as_ref() else {
            return;
        };
        for m in re.find_iter(&ms.masked.s) {
            let raw_body = ms.slice_from_open_brace(m.end() - 1);
            if raw_body.contains("IsNotExist")
                || raw_body.contains("ErrNotExist")
                || raw_body.contains("ErrNoRows")
            {
                continue;
            }
            if body_is_empty_fallback(raw_body) && !body_handles_or_logs_error(raw_body, Lang::Go) {
                let line = byte_to_line(&starts, m.start()) + 1;
                self.metrics.lossy_swallow_count += 1;
                self.metrics.findings.push(format!(
                    "{}:{line}: loki/lossy-error-swallow: `if err != nil` swallows error with empty/zero fallback without returning `err`, logging, or checking `os.IsNotExist`.",
                    self.path,
                ));
            }
        }
    }

    fn check_dict_control_flow(&mut self, fns: &[FnInfo]) {
        for (idx, callee) in fns.iter().enumerate() {
            let is_deser = DECODER_RE
                .as_ref()
                .is_some_and(|re| re.is_match(&callee.raw_body));
            if !returns_untyped_map(&callee.ret_type, self.lang) || is_deser {
                continue;
            }
            let branching_callers: Vec<&str> = fns
                .iter()
                .enumerate()
                .filter(|(c_idx, caller)| {
                    *c_idx != idx && caller_branches_on_return_keys(caller, &callee.name)
                })
                .map(|(_, caller)| caller.name.as_str())
                .collect();
            if !branching_callers.is_empty() {
                self.metrics.dict_control_flow_count += 1;
                self.metrics.findings.push(format!(
                    "{}:{}: loki/dict-control-flow: internal function `{}` returns `{}` and intra-module caller(s) ({}) branch on string keys; return a typed struct/dataclass/enum instead.",
                    self.path,
                    callee.line,
                    callee.name,
                    callee.ret_type,
                    branching_callers.join(", "),
                ));
            }
        }
    }
}

struct MaskedSource {
    raw: Text,
    masked: Text,
}

impl MaskedSource {
    fn new(source: &str, lang: Lang) -> Self {
        let raw = Text::new(source);
        let masked = match lang {
            Lang::TypeScript => mask_javascript(&raw),
            Lang::Rust => mask_rust(&raw),
            Lang::Go => mask_go(&raw),
            Lang::Python => Text::new(source),
        };
        Self { raw, masked }
    }

    fn slice_bytes(&self, start_b: usize, end_b: usize) -> &str {
        self.raw
            .sl(self.masked.index(start_b), self.masked.index(end_b))
    }

    fn slice_from_open_brace(&self, open_b: usize) -> &str {
        let open_c = self.masked.index(open_b);
        let end_c = matching_close(&self.masked.c, open_c);
        let close_c = end_c.saturating_sub(1);
        let body_end_c = if self.masked.c.get(close_c) == Some(&'}') {
            close_c
        } else {
            end_c
        };
        self.raw.sl(open_c.saturating_add(1), body_end_c)
    }

    fn slice_brace_block(&self, start_b: usize) -> Option<&str> {
        let open_rel = self.masked.s.get(start_b..)?.find('{')?;
        Some(self.slice_from_open_brace(start_b + open_rel))
    }

    fn extract_rust_arm_body(&self, after_arrow_b: usize) -> &str {
        let Some(after) = self.masked.s.get(after_arrow_b..) else {
            return "";
        };
        let trimmed = after.trim_start();
        let arm_start_b = after_arrow_b + (after.len() - trimmed.len());
        if trimmed.starts_with('{') {
            return self.slice_from_open_brace(arm_start_b);
        }
        let end_rel = trimmed.find([',', '\n', '}']).unwrap_or(trimmed.len());
        self.slice_bytes(arm_start_b, arm_start_b + end_rel)
    }
}

fn line_starts(s: &str) -> Vec<usize> {
    let mut starts = vec![0];
    for (idx, b) in s.bytes().enumerate() {
        if b == b'\n' {
            starts.push(idx + 1);
        }
    }
    starts
}

fn byte_to_line(starts: &[usize], byte_off: usize) -> usize {
    starts.partition_point(|&s| s <= byte_off).saturating_sub(1)
}

fn split_top_level_commas(s: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    for ch in s.chars() {
        match ch {
            '(' | '[' | '<' | '{' => {
                depth += 1;
                cur.push(ch);
            }
            ')' | ']' | '>' | '}' => {
                depth = (depth - 1).max(0);
                cur.push(ch);
            }
            ',' if depth == 0 => {
                let t = cur.trim();
                if !t.is_empty() {
                    parts.push(t.to_string());
                }
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    let t = cur.trim();
    if !t.is_empty() {
        parts.push(t.to_string());
    }
    parts
}

fn normalize_name(raw: &str) -> String {
    raw.trim()
        .trim_start_matches(['*', '&', '_'])
        .trim_end_matches('?')
        .trim_start_matches("mut ")
        .trim()
        .to_ascii_lowercase()
}

fn normalize_type(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn parse_go_params(raw: &str) -> Vec<Param> {
    let mut parsed: Vec<(String, String)> = Vec::new();
    for part in split_top_level_commas(raw) {
        let tokens: Vec<&str> = part.split_whitespace().collect();
        if tokens.is_empty() {
            continue;
        }
        let name = normalize_name(tokens[0]);
        let ty = if tokens.len() > 1 {
            normalize_type(&tokens[1..].join(" "))
        } else {
            String::new()
        };
        parsed.push((name, ty));
    }
    let mut last_ty = String::new();
    for (_, ty) in parsed.iter_mut().rev() {
        if ty.is_empty() {
            *ty = last_ty.clone();
        } else {
            last_ty = ty.clone();
        }
    }
    parsed
        .into_iter()
        .map(|(norm_name, norm_type)| Param {
            norm_name,
            norm_type,
        })
        .collect()
}

fn parse_params(raw: &str, lang: Lang) -> Vec<Param> {
    if lang == Lang::Go {
        return parse_go_params(raw);
    }
    let mut out = Vec::new();
    for part in split_top_level_commas(raw) {
        let before_eq = part.split('=').next().unwrap_or("").trim();
        if before_eq.is_empty() || before_eq == "*" || before_eq == "/" {
            continue;
        }
        let (name_part, type_part) = match before_eq.split_once(':') {
            Some((n, t)) => (n.trim(), t.trim()),
            None => (before_eq, ""),
        };
        let norm_name = normalize_name(name_part);
        if matches!(norm_name.as_str(), "" | "self" | "cls" | "this") {
            continue;
        }
        out.push(Param {
            norm_name,
            norm_type: normalize_type(type_part),
        });
    }
    out
}

fn python_block_end(lines: &[&str], start: usize, base_indent: usize) -> usize {
    let mut end = start + 1;
    while end < lines.len() {
        let t = lines[end].trim();
        if !t.is_empty() && !t.starts_with('#') {
            let ind = lines[end].len() - lines[end].trim_start_matches([' ', '\t']).len();
            if ind <= base_indent {
                break;
            }
        }
        end += 1;
    }
    end
}

fn extract_python_functions(source: &str) -> Vec<FnInfo> {
    let lines: Vec<&str> = source.lines().collect();
    let mut out = Vec::new();
    for (idx, &raw) in lines.iter().enumerate() {
        let Some(cap) = PY_FN_RE.as_ref().and_then(|re| re.captures(raw.trim())) else {
            continue;
        };
        let indent = raw.len() - raw.trim_start_matches([' ', '\t']).len();
        let name = cap[1].to_string();
        let end = python_block_end(&lines, idx, indent);
        let raw_body = lines.get(idx + 1..end).unwrap_or(&[]).join("\n");
        let is_private = name.starts_with('_') && !name.starts_with("__");
        out.push(FnInfo {
            name,
            line: idx + 1,
            is_private,
            params: parse_params(&cap[2], Lang::Python),
            ret_type: cap
                .get(3)
                .map(|m| m.as_str().trim().to_string())
                .unwrap_or_default(),
            body: raw_body.clone(),
            raw_body,
        });
    }
    out
}

struct BraceHeader {
    name: String,
    is_private: bool,
    param_str: String,
    ret_type: String,
}

impl BraceHeader {
    fn from_caps(c: regex::Captures<'_>) -> Self {
        Self {
            name: c[2].to_string(),
            is_private: c.get(1).is_none(),
            param_str: c[3].to_string(),
            ret_type: c
                .get(4)
                .map(|m| m.as_str().trim().to_string())
                .unwrap_or_default(),
        }
    }

    fn parse(line: &str, lang: Lang) -> Option<Self> {
        match lang {
            Lang::TypeScript => TS_FN_RE
                .as_ref()
                .and_then(|re| re.captures(line))
                .or_else(|| TS_ARROW_RE.as_ref().and_then(|re| re.captures(line)))
                .map(Self::from_caps),
            Lang::Rust => RS_FN_RE
                .as_ref()
                .and_then(|re| re.captures(line))
                .map(Self::from_caps),
            Lang::Go => GO_FN_RE
                .as_ref()
                .and_then(|re| re.captures(line))
                .map(|c| Self {
                    name: c[1].to_string(),
                    is_private: c[1]
                        .chars()
                        .next()
                        .is_some_and(|ch| ch.is_ascii_lowercase()),
                    param_str: c[2].to_string(),
                    ret_type: c[3].trim().to_string(),
                }),
            Lang::Python => None,
        }
    }

    fn into_fn_info(
        self,
        line: usize,
        start: usize,
        ms: &MaskedSource,
        lang: Lang,
    ) -> Option<FnInfo> {
        let open_b = start + ms.masked.s.get(start..)?.find('{')?;
        let close_c = matching_close(&ms.masked.c, ms.masked.index(open_b));
        let close_b = ms.masked.byte(close_c);
        Some(FnInfo {
            name: self.name,
            line,
            is_private: self.is_private,
            params: parse_params(&self.param_str, lang),
            ret_type: self.ret_type,
            body: ms
                .masked
                .s
                .get(open_b + 1..close_b)
                .unwrap_or("")
                .to_string(),
            raw_body: ms.raw.sl(ms.masked.index(start), close_c).to_string(),
        })
    }
}

fn extract_brace_functions(source: &str, lang: Lang) -> Vec<FnInfo> {
    let ms = MaskedSource::new(source, lang);
    let starts = line_starts(&ms.masked.s);
    let mut out = Vec::new();

    for (idx, &start) in starts.iter().enumerate() {
        let end = starts.get(idx + 1).copied().unwrap_or(ms.masked.s.len());
        let Some(hdr) = BraceHeader::parse(ms.masked.s[start..end].trim(), lang) else {
            continue;
        };
        if let Some(info) = hdr.into_fn_info(idx + 1, start, &ms, lang) {
            out.push(info);
        }
    }
    out
}

fn extract_functions(source: &str, lang: Lang) -> Vec<FnInfo> {
    if lang == Lang::Python {
        extract_python_functions(source)
    } else {
        extract_brace_functions(source, lang)
    }
}

fn is_primitive_type(ty: &str, lang: Lang) -> bool {
    let clean = ty.trim();
    match lang {
        Lang::Python => matches!(clean, "str" | "int" | "float" | "bool" | "bytes"),
        Lang::TypeScript => matches!(clean, "string" | "number" | "boolean" | "bigint"),
        Lang::Rust => matches!(
            clean,
            "str"
                | "&str"
                | "String"
                | "bool"
                | "char"
                | "i8"
                | "i16"
                | "i32"
                | "i64"
                | "i128"
                | "isize"
                | "u8"
                | "u16"
                | "u32"
                | "u64"
                | "u128"
                | "usize"
                | "f32"
                | "f64"
        ),
        Lang::Go => matches!(
            clean,
            "string"
                | "bool"
                | "byte"
                | "rune"
                | "int"
                | "int8"
                | "int16"
                | "int32"
                | "int64"
                | "uint"
                | "uint8"
                | "uint16"
                | "uint32"
                | "uint64"
                | "float32"
                | "float64"
        ),
    }
}

fn consecutive_primitive_run(params: &[Param], lang: Lang) -> Option<(String, usize)> {
    let mut run_ty = "";
    let mut run_len = 0usize;
    for p in params {
        if !p.norm_type.is_empty() && is_primitive_type(&p.norm_type, lang) {
            if p.norm_type == run_ty {
                run_len += 1;
            } else {
                run_ty = &p.norm_type;
                run_len = 1;
            }
            if run_len >= 3 {
                return Some((run_ty.to_string(), run_len));
            }
        } else {
            run_ty = "";
            run_len = 0;
        }
    }
    None
}

fn record_fn_triples(
    fn_idx: usize,
    params: &[Param],
    triple_to_fns: &mut BTreeMap<[(String, String); 3], BTreeSet<usize>>,
) {
    let mut keys: Vec<(String, String)> = params
        .iter()
        .take(12)
        .map(|p| (p.norm_name.clone(), p.norm_type.clone()))
        .collect();
    keys.sort();
    keys.dedup();
    if keys.len() < 3 {
        return;
    }
    for i in 0..keys.len() {
        for j in (i + 1)..keys.len() {
            for k in (j + 1)..keys.len() {
                let triple = [keys[i].clone(), keys[j].clone(), keys[k].clone()];
                triple_to_fns.entry(triple).or_default().insert(fn_idx);
            }
        }
    }
}

fn collect_recurring_triples(fns: &[FnInfo]) -> BTreeMap<Vec<usize>, Vec<(String, String)>> {
    let mut triple_to_fns: BTreeMap<[(String, String); 3], BTreeSet<usize>> = BTreeMap::new();
    for (fn_idx, f) in fns.iter().enumerate() {
        record_fn_triples(fn_idx, &f.params, &mut triple_to_fns);
    }

    let mut by_fn_set: BTreeMap<Vec<usize>, BTreeSet<(String, String)>> = BTreeMap::new();
    for (triple, fn_set) in triple_to_fns {
        if fn_set.len() >= 3 {
            by_fn_set
                .entry(fn_set.into_iter().collect())
                .or_default()
                .extend(triple);
        }
    }
    by_fn_set
        .into_iter()
        .map(|(k, v)| (k, v.into_iter().collect()))
        .collect()
}

fn build_caller_sets(fns: &[FnInfo]) -> Vec<BTreeSet<usize>> {
    let name_to_idx: BTreeMap<&str, usize> = fns
        .iter()
        .enumerate()
        .map(|(i, f)| (f.name.as_str(), i))
        .collect();
    let mut callers: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); fns.len()];
    let Some(re) = CALL_RE.as_ref() else {
        return callers;
    };
    for (u, f) in fns.iter().enumerate() {
        for cap in re.captures_iter(&f.body) {
            if let Some(&v) = name_to_idx.get(&cap[1])
                && v != u
            {
                callers[v].insert(u);
            }
        }
    }
    callers
}

fn find_wide_single_use_helpers(fns: &[FnInfo]) -> Vec<(String, String)> {
    let callers = build_caller_sets(fns);
    let mut flagged = Vec::new();
    for (v, f) in fns.iter().enumerate() {
        if !f.is_private || f.params.len() < 5 || callers[v].len() != 1 {
            continue;
        }
        let Some(&caller_idx) = callers[v].iter().next() else {
            continue;
        };
        let names: BTreeSet<&str> = fns[caller_idx]
            .params
            .iter()
            .map(|p| p.norm_name.as_str())
            .collect();
        let shared = f
            .params
            .iter()
            .filter(|p| names.contains(p.norm_name.as_str()))
            .count();
        if shared >= 3 {
            flagged.push((f.name.clone(), fns[caller_idx].name.clone()));
        }
    }
    flagged
}

fn is_lifecycle_method(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "begin" | "open" | "start" | "setup" | "init_run" | "finalize"
    ) || lower.starts_with("begin_")
        || lower.starts_with("open_")
        || lower.starts_with("start_")
        || lower.starts_with("setup_")
        || lower.starts_with("finalize_")
        || (lower.starts_with("init_") && lower != "__init__")
}

fn is_empty_sentinel(rhs: &str) -> bool {
    let v = rhs.trim().trim_end_matches([',', ';']).trim();
    matches!(
        v,
        "[]" | "{}"
            | "()"
            | "0"
            | "0.0"
            | "None"
            | "nil"
            | "null"
            | "undefined"
            | "\"\""
            | "''"
            | "false"
            | "False"
            | "set()"
            | "dict()"
            | "list()"
            | "new Map()"
            | "new Set()"
            | "Vec::new()"
            | "vec![]"
            | "HashMap::new()"
            | "BTreeMap::new()"
            | "HashSet::new()"
            | "BTreeSet::new()"
            | "String::new()"
            | "Default::default()"
    ) || (v.starts_with("[]") && v.ends_with("{}"))
        || (v.starts_with("map[") && v.ends_with("{}"))
        || v.starts_with("make(")
}

struct StateAudit {
    name: String,
    line: usize,
    sentinel_fields: BTreeSet<String>,
    mutated_fields: BTreeSet<String>,
    mutating_methods: BTreeSet<String>,
    lifecycle_overwritten: BTreeSet<String>,
}

impl StateAudit {
    fn new(name: String, line: usize) -> Self {
        Self {
            name,
            line,
            sentinel_fields: BTreeSet::new(),
            mutated_fields: BTreeSet::new(),
            mutating_methods: BTreeSet::new(),
            lifecycle_overwritten: BTreeSet::new(),
        }
    }

    fn record_mutation(&mut self, field: String, method: &str) {
        self.mutated_fields.insert(field.clone());
        self.mutating_methods.insert(method.to_string());
        if is_lifecycle_method(method) {
            self.lifecycle_overwritten.insert(field);
        }
    }

    fn emit_if_sprawl(&self, path: &str, metrics: &mut IntegrityMetrics) {
        let overwritten_sentinels = self
            .sentinel_fields
            .intersection(&self.lifecycle_overwritten)
            .count();
        if self.mutated_fields.len() >= 6
            && self.mutating_methods.len() >= 3
            && overwritten_sentinels >= 2
        {
            metrics.temporal_state_count += 1;
            metrics.findings.push(format!(
                "{path}:{}: loki/temporal-state: `{}` mutates {} fields across {} methods with {} sentinel-initialized fields overwritten in lifecycle methods; split into explicit phase types.",
                self.line,
                self.name,
                self.mutated_fields.len(),
                self.mutating_methods.len(),
                overwritten_sentinels,
            ));
        }
    }
}

fn scan_python_class_lines(lines: &[&str], audit: &mut StateAudit) {
    let mut cur_method: Option<String> = None;
    for &line in lines {
        let trimmed = line.trim();
        if let Some(mcap) = PY_FN_RE.as_ref().and_then(|re| re.captures(trimmed)) {
            cur_method = Some(mcap[1].to_string());
            continue;
        }
        let Some(ref method) = cur_method else {
            continue;
        };
        if method == "__init__" {
            if let Some(ac) = PY_SELF_ASSIGN_RE
                .as_ref()
                .and_then(|re| re.captures(trimmed))
                && is_empty_sentinel(&ac[2])
            {
                audit.sentinel_fields.insert(ac[1].to_string());
            }
            continue;
        }
        if let Some(mc) = PY_SELF_MUT_RE.as_ref().and_then(|re| re.captures(trimmed)) {
            audit.record_mutation(mc[1].to_string(), method);
        }
    }
}

fn scan_ts_class_member(trimmed: &str, cur_method: &mut Option<String>, audit: &mut StateAudit) {
    if let Some(mcap) = TS_METHOD_RE.as_ref().and_then(|re| re.captures(trimmed)) {
        let name = mcap[1].to_string();
        if !matches!(name.as_str(), "if" | "for" | "while" | "switch" | "catch") {
            *cur_method = Some(name);
        }
        return;
    }
    if let Some((lhs, rhs)) = trimmed.split_once('=')
        && is_empty_sentinel(rhs)
    {
        let field = lhs
            .split_whitespace()
            .last()
            .unwrap_or("")
            .split(':')
            .next()
            .unwrap_or("")
            .trim();
        if !field.is_empty() {
            audit.sentinel_fields.insert(field.to_string());
        }
    }
}

fn scan_ts_method_line(trimmed: &str, method: &str, audit: &mut StateAudit) {
    if method == "constructor" {
        if let Some(ac) = TS_THIS_ASSIGN_RE
            .as_ref()
            .and_then(|re| re.captures(trimmed))
            && is_empty_sentinel(&ac[2])
        {
            audit.sentinel_fields.insert(ac[1].to_string());
        }
        return;
    }
    if let Some(mc) = TS_THIS_MUT_RE.as_ref().and_then(|re| re.captures(trimmed)) {
        audit.record_mutation(mc[1].to_string(), method);
    }
}

fn scan_ts_class_body(body: &str, audit: &mut StateAudit) {
    let mut cur_method: Option<String> = None;
    let mut depth = 0i32;

    for raw in body.lines() {
        let trimmed = raw.trim();
        if depth == 0 {
            scan_ts_class_member(trimmed, &mut cur_method, audit);
        } else if let Some(ref method) = cur_method {
            scan_ts_method_line(trimmed, method, audit);
        }
        for ch in trimmed.chars() {
            if ch == '{' {
                depth += 1;
            } else if ch == '}' {
                depth = (depth - 1).max(0);
                if depth == 0 {
                    cur_method = None;
                }
            }
        }
    }
}

fn scan_rust_impl_block(block: &str, audit: &mut StateAudit) {
    let mut cur_fn: Option<String> = None;
    for raw in block.lines() {
        let trimmed = raw.trim();
        if let Some(fc) = RS_FN_RE.as_ref().and_then(|re| re.captures(trimmed)) {
            cur_fn = Some(fc[2].to_string());
            continue;
        }
        let Some(ref method) = cur_fn else {
            continue;
        };
        if matches!(method.as_str(), "new" | "default") {
            if let Some(ic) = RS_FIELD_INIT_RE
                .as_ref()
                .and_then(|re| re.captures(trimmed))
                && is_empty_sentinel(&ic[2])
            {
                audit.sentinel_fields.insert(ic[1].to_string());
            }
            continue;
        }
        if let Some(mc) = RS_SELF_MUT_RE.as_ref().and_then(|re| re.captures(trimmed)) {
            audit.record_mutation(mc[1].to_string(), method);
        }
    }
}

fn record_go_type_block(
    line: &str,
    block: &str,
    line_num: usize,
    audits: &mut BTreeMap<String, StateAudit>,
) {
    if let Some(cc) = GO_CTOR_RE.as_ref().and_then(|re| re.captures(line)) {
        let audit = audits
            .entry(cc[1].to_string())
            .or_insert_with(|| StateAudit::new(cc[1].to_string(), line_num));
        for raw in block.lines() {
            if let Some(fc) = GO_FIELD_INIT_RE.as_ref().and_then(|re| re.captures(raw))
                && is_empty_sentinel(&fc[2])
            {
                audit.sentinel_fields.insert(fc[1].to_string());
            }
        }
        return;
    }
    if let Some(mc) = GO_METHOD_RE.as_ref().and_then(|re| re.captures(line)) {
        let audit = audits
            .entry(mc[2].to_string())
            .or_insert_with(|| StateAudit::new(mc[2].to_string(), line_num));
        scan_go_method_mutations(block, &mc[1], &mc[3], audit);
    }
}

fn scan_go_method_mutations(block: &str, recv: &str, method: &str, audit: &mut StateAudit) {
    let prefix = format!("{recv}.");
    for raw in block.lines() {
        let Some(rest) = raw.trim().strip_prefix(&prefix) else {
            continue;
        };
        let field: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        let after = rest[field.len()..].trim_start();
        let is_mut =
            after.starts_with(['=', '+', '-']) || (after.starts_with('[') && after.contains('='));
        if !field.is_empty() && is_mut {
            audit.record_mutation(field, method);
        }
    }
}

fn body_handles_or_logs_error(body: &str, lang: Lang) -> bool {
    let lower = body.to_ascii_lowercase();
    if LOG_MARKERS.iter().any(|m| lower.contains(m))
        || ERROR_STATE_MARKERS.iter().any(|m| lower.contains(m))
    {
        return true;
    }
    match lang {
        Lang::Python => lower.contains("raise"),
        Lang::TypeScript => lower.contains("throw "),
        Lang::Rust => body.contains("Err(") || lower.contains("panic!"),
        Lang::Go => {
            lower.contains("panic(") || body.contains(", err") || body.contains("return err")
        }
    }
}

fn is_empty_return_expr(expr: &str) -> bool {
    let r = expr.trim();
    is_empty_sentinel(r)
        || EMPTY_RETURN_FALLBACKS.contains(&r)
        || (r.starts_with("[]") && r.ends_with(", nil"))
        || (r.starts_with("map[") && r.ends_with(", nil"))
}

fn body_is_empty_fallback(body: &str) -> bool {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return true;
    }
    let last_stmt = trimmed
        .lines()
        .rev()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with("//") && !l.starts_with('#'))
        .unwrap_or("")
        .trim_end_matches(';');

    if matches!(
        last_stmt,
        "pass" | "continue" | "break" | "return" | "Ok(())" | "()"
    ) || is_empty_sentinel(last_stmt)
    {
        return true;
    }
    if let Some(ret) = last_stmt.strip_prefix("return ") {
        return is_empty_return_expr(ret);
    }
    last_stmt
        .split_once('=')
        .is_some_and(|(_, rhs)| !last_stmt.contains("==") && is_empty_sentinel(rhs))
}

fn is_narrow_python_except(spec: &str) -> bool {
    let s = spec.trim();
    if s.is_empty() {
        return false;
    }
    let head = s.split(" as ").next().unwrap_or(s).trim();
    if head.starts_with('(') {
        return false;
    }
    matches!(
        head,
        "FileNotFoundError"
            | "KeyError"
            | "IndexError"
            | "AttributeError"
            | "StopIteration"
            | "LookupError"
    )
}

fn returns_untyped_map(ret_type: &str, lang: Lang) -> bool {
    let norm = normalize_type(ret_type);
    match lang {
        Lang::Python => {
            norm.contains("dict[str, Any]")
                || norm.contains("Dict[str, Any]")
                || norm.contains("dict[str, object]")
                || norm.contains("Mapping[str, Any]")
        }
        Lang::TypeScript => {
            norm.contains("Record<string, unknown>")
                || norm.contains("Record<string, any>")
                || norm.contains("{ [key: string]: unknown }")
                || norm.contains("{ [key: string]: any }")
        }
        Lang::Rust => {
            ((norm.contains("HashMap<String,") || norm.contains("BTreeMap<String,"))
                && norm.contains("Value"))
                || norm.contains("Map<String, Value>")
        }
        Lang::Go => norm.contains("map[string]any") || norm.contains("map[string]interface{}"),
    }
}

fn extract_assigned_vars_for_call(raw_body: &str, fn_name: &str) -> Vec<String> {
    let mut vars = Vec::new();
    let call_pat = format!("{fn_name}(");
    for line in raw_body.lines() {
        let trimmed = line.trim();
        if !trimmed.contains(&call_pat) {
            continue;
        }
        let Some((lhs, _)) = trimmed.split_once(":=").or_else(|| trimmed.split_once('=')) else {
            continue;
        };
        let cleaned = lhs
            .trim()
            .trim_start_matches("const ")
            .trim_start_matches("let ")
            .trim_start_matches("var ")
            .trim_start_matches("mut ");
        let first_ident = cleaned
            .split([',', ':'])
            .next()
            .unwrap_or("")
            .trim()
            .trim_start_matches("mut ");
        if !first_ident.is_empty()
            && first_ident
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            vars.push(first_ident.to_string());
        }
    }
    vars
}

fn line_branches_on_var_key(line: &str, var: &str) -> bool {
    let trimmed = line.trim();
    let is_branch = trimmed.starts_with("if ")
        || trimmed.starts_with("if(")
        || trimmed.starts_with("elif ")
        || trimmed.starts_with("match ")
        || trimmed.starts_with("switch ")
        || trimmed.starts_with("switch(");
    if !is_branch || !trimmed.contains(var) {
        return false;
    }
    let key_patterns = [
        format!("{var}[\""),
        format!("{var}['"),
        format!("{var}.get(\""),
        format!("{var}.get('"),
        format!("{var}.contains_key(\""),
        format!(" in {var}"),
    ];
    key_patterns.iter().any(|p| trimmed.contains(p))
        || (trimmed.contains(&format!("{var}."))
            && (trimmed.contains("==") || trimmed.contains("!=")))
}

fn caller_branches_on_return_keys(caller: &FnInfo, callee_name: &str) -> bool {
    let call_pat = format!("{callee_name}(");
    let direct_hit = caller.raw_body.lines().any(|l| {
        let t = l.trim();
        (t.starts_with("if ")
            || t.starts_with("elif ")
            || t.starts_with("match ")
            || t.starts_with("switch "))
            && t.contains(&call_pat)
            && (t.contains("[\"")
                || t.contains("['")
                || t.contains(".get(\"")
                || t.contains(".get('"))
    });
    if direct_hit {
        return true;
    }
    extract_assigned_vars_for_call(&caller.raw_body, callee_name)
        .iter()
        .any(|var| {
            caller
                .raw_body
                .lines()
                .any(|l| line_branches_on_var_key(l, var))
        })
}
