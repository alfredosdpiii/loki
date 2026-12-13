//! Hub-stripped intra-file modularity & acyclic split planner (`loki/monolith-cohesion`).
//!
//! Detects large single-file monoliths (`total_sloc >= 350`, `top_level_defs >= 15`) that
//! contain 3+ separable subsystems (`>= 50` SLOC each) hidden behind an orchestrator hub
//! or ubiquitous carrier type, and emits a concrete acyclic split plan while preserving
//! tightly coupled deep modules.

use crate::text::{Text, mask_go, mask_javascript, mask_rust, matching_close};
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::LazyLock;

const MIN_TOTAL_SLOC: usize = 350;
const MIN_TOP_LEVEL_DEFS: usize = 15;
const MIN_COMMUNITY_COUNT: usize = 3;
const MIN_COMMUNITY_SLOC: usize = 50;
const MIN_MODULARITY_Q: f64 = 0.35;
const MAX_MEAN_CONDUCTANCE: f64 = 0.20;
const HUB_OUT_DEGREE_FRACTION: f64 = 0.25;
const CARRIER_REF_FRACTION: f64 = 0.45;

const WEIGHT_CALL: f64 = 1.0;
const WEIGHT_TYPE_REF: f64 = 0.7;
const WEIGHT_SHARED_STATE: f64 = 0.5;

#[derive(Debug, Clone, Default)]
pub struct CohesionCommunity {
    pub name: String,
    pub symbols: Vec<String>,
    pub sloc: usize,
    pub conductance: f64,
}

#[derive(Debug, Clone, Default)]
pub struct CohesionReport {
    pub total_sloc: usize,
    pub top_level_defs: usize,
    pub stripped_hubs: Vec<String>,
    pub stripped_carriers: Vec<String>,
    pub modularity_q: f64,
    pub mean_conductance: f64,
    pub is_dag: bool,
    pub communities: Vec<CohesionCommunity>,
    pub dag_edges: Vec<(String, String)>,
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

    fn extension(self) -> &'static str {
        match self {
            Self::Python => "py",
            Self::TypeScript => "ts",
            Self::Rust => "rs",
            Self::Go => "go",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DefKind {
    Function,
    Type,
}

#[derive(Debug, Clone)]
struct TopDef {
    name: String,
    kind: DefKind,
    sloc: usize,
    body: String,
    signature: String,
}

static PY_DEF_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(").ok());
static PY_CLASS_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^class\s+([A-Za-z_][A-Za-z0-9_]*)\b").ok());
static PY_STATE_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=]+)?=\s*").ok());

static TS_FN_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"^(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\b",
    )
    .ok()
});
static TS_ARROW_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"^(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=]+)?=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][A-Za-z0-9_$]*)\s*=>|^(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=]+)?=\s*(?:async\s+)?function\b",
    )
    .ok()
});
static TS_TYPE_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"^(?:export\s+)?(?:default\s+)?(?:abstract\s+)?(?:class|interface|type|enum)\s+([A-Za-z_$][A-Za-z0-9_$]*)\b",
    )
    .ok()
});
static TS_STATE_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"^(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\b").ok()
});

static RS_FN_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"^(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?(?:const\s+)?(?:extern\s+\S+\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\b",
    )
    .ok()
});
static RS_TYPE_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"^(?:pub(?:\([^)]*\))?\s+)?(?:struct|enum|trait|type)\s+([A-Za-z_][A-Za-z0-9_]*)\b")
        .ok()
});
static RS_IMPL_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"^impl(?:\s*<[^>]*>)?\s+(?:[A-Za-z0-9_:<>,\s&']+?\s+for\s+)?([A-Za-z_][A-Za-z0-9_]*)\b",
    )
    .ok()
});
static RS_STATE_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"^(?:pub(?:\([^)]*\))?\s+)?(?:static(?:\s+mut)?|const)\s+([A-Za-z_][A-Za-z0-9_]*)\b",
    )
    .ok()
});

static GO_FN_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"^func\s+(?:\(\s*[A-Za-z_][A-Za-z0-9_]*\s+\*?([A-Za-z_][A-Za-z0-9_]*)\s*\)\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\(",
    )
    .ok()
});
static GO_TYPE_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^type\s+([A-Za-z_][A-Za-z0-9_]*)\b").ok());
static GO_STATE_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^(?:var|const)\s+([A-Za-z_][A-Za-z0-9_]*)\b").ok());

static CALL_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?:[A-Za-z_$][A-Za-z0-9_$]*\s*(?:\.|::)\s*)?\b([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:<[^<>()]*>\s*)?\(",
    )
    .ok()
});
static IDENT_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\b([A-Za-z_][A-Za-z0-9_]*)\b").ok());

fn count_sloc(source: &str, lang: Lang) -> usize {
    if lang == Lang::Python {
        return source
            .lines()
            .map(str::trim)
            .filter(|t| !t.is_empty() && !t.starts_with('#'))
            .count();
    }
    let text = Text::new(source);
    let masked = match lang {
        Lang::TypeScript => mask_javascript(&text),
        Lang::Rust => mask_rust(&text),
        Lang::Go => mask_go(&text),
        Lang::Python => text,
    };
    masked.s.lines().filter(|l| !l.trim().is_empty()).count()
}

fn blank_triple_quote(chars: &[char], out: &mut [char], start: usize, q: char) -> usize {
    let n = chars.len();
    out[start..start + 3].fill(' ');
    let mut i = start + 3;
    while i < n {
        if i + 2 < n && chars[i] == q && chars[i + 1] == q && chars[i + 2] == q {
            out[i..i + 3].fill(' ');
            return i + 3;
        }
        if chars[i] != '\n' {
            out[i] = ' ';
        }
        i += 1;
    }
    i
}

fn blank_single_quote(chars: &[char], out: &mut [char], start: usize, q: char) -> usize {
    let n = chars.len();
    out[start] = ' ';
    let mut i = start + 1;
    while i < n && chars[i] != '\n' {
        if chars[i] == '\\' && i + 1 < n {
            out[i] = ' ';
            out[i + 1] = if chars[i + 1] == '\n' { '\n' } else { ' ' };
            i += 2;
            continue;
        }
        let done = chars[i] == q;
        out[i] = ' ';
        i += 1;
        if done {
            break;
        }
    }
    i
}

fn mask_python_strings_and_comments(source: &str) -> String {
    let chars: Vec<char> = source.chars().collect();
    let mut out = chars.clone();
    let n = chars.len();
    let mut i = 0;
    while i < n {
        if chars[i] == '#' {
            while i < n && chars[i] != '\n' {
                out[i] = ' ';
                i += 1;
            }
            continue;
        }
        if chars[i] == '"' || chars[i] == '\'' {
            let q = chars[i];
            let triple = i + 2 < n && chars[i + 1] == q && chars[i + 2] == q;
            i = if triple {
                blank_triple_quote(&chars, &mut out, i, q)
            } else {
                blank_single_quote(&chars, &mut out, i, q)
            };
            continue;
        }
        i += 1;
    }
    out.into_iter().collect()
}

fn python_block_end(lines: &[&str], start: usize) -> usize {
    let mut end = start + 1;
    while end < lines.len() {
        let t = lines[end].trim();
        if !t.is_empty() && !t.starts_with('#') && !lines[end].starts_with([' ', '\t']) {
            break;
        }
        end += 1;
    }
    end
}

fn match_python_top_def(trimmed: &str) -> Option<(String, DefKind)> {
    if let Some(c) = PY_DEF_RE.as_ref().and_then(|re| re.captures(trimmed)) {
        return Some((c[1].to_string(), DefKind::Function));
    }
    PY_CLASS_RE
        .as_ref()
        .and_then(|re| re.captures(trimmed))
        .map(|c| (c[1].to_string(), DefKind::Type))
}

fn extract_python_defs(source: &str) -> (Vec<TopDef>, BTreeSet<String>) {
    let masked = mask_python_strings_and_comments(source);
    let raw_lines: Vec<&str> = source.lines().collect();
    let masked_lines: Vec<&str> = masked.lines().collect();
    let mut defs = Vec::new();
    let mut module_state = BTreeSet::new();

    let mut i = 0;
    while i < raw_lines.len() {
        let raw = raw_lines[i];
        let trimmed = raw.trim();
        if raw.starts_with([' ', '\t']) || trimmed.is_empty() || trimmed.starts_with(['#', '@']) {
            i += 1;
            continue;
        }
        if let Some((name, kind)) = match_python_top_def(trimmed) {
            let end = python_block_end(&raw_lines, i);
            defs.push(TopDef {
                name,
                kind,
                sloc: count_sloc(&raw_lines[i..end].join("\n"), Lang::Python),
                body: masked_lines.get(i + 1..end).unwrap_or(&[]).join("\n"),
                signature: masked_lines.get(i).copied().unwrap_or("").to_string(),
            });
            i = end;
            continue;
        }
        if !trimmed.starts_with("import ")
            && !trimmed.starts_with("from ")
            && !trimmed.starts_with("if ")
            && let Some(cap) = PY_STATE_RE.as_ref().and_then(|re| re.captures(trimmed))
        {
            module_state.insert(cap[1].to_string());
        }
        i += 1;
    }
    (defs, module_state)
}

enum BraceDecl {
    Def {
        name: String,
        kind: DefKind,
        receiver_type: Option<String>,
    },
    RustImpl {
        target_type: String,
    },
    State(String),
}

fn parse_ts_decl(line: &str) -> Option<BraceDecl> {
    if let Some(cap) = TS_FN_RE.as_ref().and_then(|re| re.captures(line)) {
        return Some(BraceDecl::Def {
            name: cap[1].to_string(),
            kind: DefKind::Function,
            receiver_type: None,
        });
    }
    if let Some(cap) = TS_ARROW_RE.as_ref().and_then(|re| re.captures(line)) {
        let name = cap.get(1).or_else(|| cap.get(2))?.as_str().to_string();
        return Some(BraceDecl::Def {
            name,
            kind: DefKind::Function,
            receiver_type: None,
        });
    }
    if let Some(cap) = TS_TYPE_RE.as_ref().and_then(|re| re.captures(line)) {
        return Some(BraceDecl::Def {
            name: cap[1].to_string(),
            kind: DefKind::Type,
            receiver_type: None,
        });
    }
    TS_STATE_RE
        .as_ref()
        .and_then(|re| re.captures(line))
        .map(|cap| BraceDecl::State(cap[1].to_string()))
}

fn parse_rs_decl(line: &str) -> Option<BraceDecl> {
    if let Some(cap) = RS_FN_RE.as_ref().and_then(|re| re.captures(line)) {
        return Some(BraceDecl::Def {
            name: cap[1].to_string(),
            kind: DefKind::Function,
            receiver_type: None,
        });
    }
    if let Some(cap) = RS_TYPE_RE.as_ref().and_then(|re| re.captures(line)) {
        return Some(BraceDecl::Def {
            name: cap[1].to_string(),
            kind: DefKind::Type,
            receiver_type: None,
        });
    }
    if let Some(cap) = RS_IMPL_RE.as_ref().and_then(|re| re.captures(line)) {
        return Some(BraceDecl::RustImpl {
            target_type: cap[1].to_string(),
        });
    }
    RS_STATE_RE
        .as_ref()
        .and_then(|re| re.captures(line))
        .map(|cap| BraceDecl::State(cap[1].to_string()))
}

fn parse_go_decl(line: &str) -> Option<BraceDecl> {
    if let Some(cap) = GO_FN_RE.as_ref().and_then(|re| re.captures(line)) {
        return Some(BraceDecl::Def {
            name: cap[2].to_string(),
            kind: DefKind::Function,
            receiver_type: cap.get(1).map(|m| m.as_str().to_string()),
        });
    }
    if let Some(cap) = GO_TYPE_RE.as_ref().and_then(|re| re.captures(line)) {
        return Some(BraceDecl::Def {
            name: cap[1].to_string(),
            kind: DefKind::Type,
            receiver_type: None,
        });
    }
    GO_STATE_RE
        .as_ref()
        .and_then(|re| re.captures(line))
        .map(|cap| BraceDecl::State(cap[1].to_string()))
}

struct BraceScanner<'a> {
    lang: Lang,
    raw_lines: Vec<&'a str>,
    masked: Text,
    starts: Vec<usize>,
    defs: Vec<TopDef>,
    type_indices: BTreeMap<String, usize>,
    module_state: BTreeSet<String>,
}

impl<'a> BraceScanner<'a> {
    fn new(source: &'a str, lang: Lang) -> Self {
        let text = Text::new(source);
        let masked = match lang {
            Lang::TypeScript => mask_javascript(&text),
            Lang::Rust => mask_rust(&text),
            Lang::Go => mask_go(&text),
            Lang::Python => text,
        };
        let mut starts = vec![0];
        for (idx, b) in masked.s.bytes().enumerate() {
            if b == b'\n' {
                starts.push(idx + 1);
            }
        }
        Self {
            lang,
            raw_lines: source.lines().collect(),
            masked,
            starts,
            defs: Vec::new(),
            type_indices: BTreeMap::new(),
            module_state: BTreeSet::new(),
        }
    }

    fn line_of(&self, byte_off: usize) -> usize {
        self.starts
            .partition_point(|&s| s <= byte_off)
            .saturating_sub(1)
    }

    fn item_span(&self, line_idx: usize) -> (usize, String, String) {
        let base = self.starts[line_idx];
        let tail = &self.masked.s[base..];
        let next_brace = tail.find('{');
        let next_semi = tail.find(';');

        if let Some(semi) = next_semi
            && next_brace.is_none_or(|b| semi < b)
        {
            let end_b = base + semi;
            return (
                self.line_of(end_b),
                String::new(),
                self.masked.s[base..=end_b].to_string(),
            );
        }
        if let Some(open_rel) = next_brace {
            let open_b = base + open_rel;
            let close_b = self
                .masked
                .byte(matching_close(&self.masked.c, self.masked.index(open_b)).saturating_sub(1));
            let body = if open_b + 1 < close_b {
                self.masked.s[open_b + 1..close_b].to_string()
            } else {
                String::new()
            };
            return (
                self.line_of(close_b),
                body,
                self.masked.s[base..open_b].to_string(),
            );
        }
        let end_b = self
            .starts
            .get(line_idx + 1)
            .copied()
            .unwrap_or(self.masked.s.len());
        (
            line_idx,
            String::new(),
            self.masked.s[base..end_b].to_string(),
        )
    }

    fn slice_sloc(&self, start: usize, end: usize) -> usize {
        let clamped = end.min(self.raw_lines.len().saturating_sub(1));
        count_sloc(&self.raw_lines[start..=clamped].join("\n"), self.lang)
    }

    fn record_rust_impl(&mut self, line_idx: usize, target_type: String) -> usize {
        let (end_line, body, sig) = self.item_span(line_idx);
        let sloc = self.slice_sloc(line_idx, end_line);
        if let Some(&idx) = self.type_indices.get(&target_type) {
            self.defs[idx].sloc += sloc;
            self.defs[idx].body.push('\n');
            self.defs[idx].body.push_str(&body);
            self.defs[idx].signature.push(' ');
            self.defs[idx].signature.push_str(&sig);
        } else {
            self.type_indices
                .insert(target_type.clone(), self.defs.len());
            self.defs.push(TopDef {
                name: target_type,
                kind: DefKind::Type,
                sloc,
                body,
                signature: sig,
            });
        }
        end_line + 1
    }

    fn handle_top_decl(&mut self, line_idx: usize, masked_line: &str) -> Option<usize> {
        let decl = match self.lang {
            Lang::TypeScript => parse_ts_decl(masked_line),
            Lang::Rust => parse_rs_decl(masked_line),
            Lang::Go => parse_go_decl(masked_line),
            Lang::Python => None,
        }?;
        match decl {
            BraceDecl::Def {
                name,
                kind,
                receiver_type,
            } => {
                let (end_line, body, mut sig) = self.item_span(line_idx);
                if let Some(recv) = receiver_type {
                    sig.push(' ');
                    sig.push_str(&recv);
                }
                if kind == DefKind::Type {
                    self.type_indices.insert(name.clone(), self.defs.len());
                }
                self.defs.push(TopDef {
                    name,
                    kind,
                    sloc: self.slice_sloc(line_idx, end_line),
                    body,
                    signature: sig,
                });
                Some(end_line + 1)
            }
            BraceDecl::RustImpl { target_type } => {
                Some(self.record_rust_impl(line_idx, target_type))
            }
            BraceDecl::State(name) => {
                self.module_state.insert(name);
                None
            }
        }
    }

    fn run(mut self) -> (Vec<TopDef>, BTreeSet<String>) {
        let mut depth = 0i32;
        let mut line_idx = 0usize;
        let mut skip_cfg_test = false;

        while line_idx < self.raw_lines.len() {
            let start = self.starts[line_idx];
            let end = self
                .starts
                .get(line_idx + 1)
                .copied()
                .unwrap_or(self.masked.s.len());
            let masked_line = self.masked.s[start..end].trim().to_string();

            if depth == 0
                && self.lang == Lang::Rust
                && self.raw_lines[line_idx].trim().starts_with("#[cfg(test)]")
            {
                skip_cfg_test = true;
                line_idx += 1;
                continue;
            }
            if depth == 0 && skip_cfg_test {
                skip_cfg_test = false;
                line_idx = self.item_span(line_idx).0 + 1;
                continue;
            }
            if depth == 0
                && !masked_line.is_empty()
                && let Some(next_line) = self.handle_top_decl(line_idx, &masked_line)
            {
                line_idx = next_line;
                continue;
            }

            depth = masked_line.chars().fold(depth, |d, ch| match ch {
                '{' => d + 1,
                '}' => (d - 1).max(0),
                _ => d,
            });
            line_idx += 1;
        }
        (self.defs, self.module_state)
    }
}

struct DepGraph {
    dir_edges: BTreeMap<(usize, usize), f64>,
    ref_by: Vec<BTreeSet<usize>>,
    state_refs: BTreeMap<String, BTreeSet<usize>>,
    ext_type_refs: BTreeMap<String, BTreeSet<usize>>,
}

impl DepGraph {
    fn build(defs: &[TopDef], module_state: &BTreeSet<String>) -> Self {
        let mut name_to_idx: BTreeMap<String, usize> = BTreeMap::new();
        for (idx, d) in defs.iter().enumerate() {
            name_to_idx.entry(d.name.clone()).or_insert(idx);
        }
        let mut graph = Self {
            dir_edges: BTreeMap::new(),
            ref_by: vec![BTreeSet::new(); defs.len()],
            state_refs: BTreeMap::new(),
            ext_type_refs: BTreeMap::new(),
        };
        for u in 0..defs.len() {
            let called = graph.scan_calls(u, &defs[u].body, &name_to_idx);
            graph.scan_idents(u, defs, &name_to_idx, module_state, &called);
        }
        graph
    }

    fn scan_calls(
        &mut self,
        u: usize,
        body: &str,
        name_to_idx: &BTreeMap<String, usize>,
    ) -> BTreeSet<usize> {
        let mut called = BTreeSet::new();
        let Some(re) = CALL_RE.as_ref() else {
            return called;
        };
        for cap in re.captures_iter(body) {
            if let Some(&v) = name_to_idx.get(&cap[1])
                && v != u
            {
                called.insert(v);
                self.ref_by[v].insert(u);
                let e = self.dir_edges.entry((u, v)).or_insert(0.0);
                *e = e.max(WEIGHT_CALL);
            }
        }
        called
    }

    fn record_ident(
        &mut self,
        u: usize,
        ident: &str,
        defs: &[TopDef],
        name_to_idx: &BTreeMap<String, usize>,
        module_state: &BTreeSet<String>,
        called: &BTreeSet<usize>,
    ) {
        if let Some(&v) = name_to_idx.get(ident) {
            if v == u {
                return;
            }
            self.ref_by[v].insert(u);
            if !called.contains(&v) && defs[v].kind == DefKind::Type {
                let e = self.dir_edges.entry((u, v)).or_insert(0.0);
                *e = e.max(WEIGHT_TYPE_REF);
            }
            return;
        }
        if module_state.contains(ident) {
            self.state_refs
                .entry(ident.to_string())
                .or_default()
                .insert(u);
        } else if is_pascal_domain_type(ident) {
            self.ext_type_refs
                .entry(ident.to_string())
                .or_default()
                .insert(u);
        }
    }

    fn scan_idents(
        &mut self,
        u: usize,
        defs: &[TopDef],
        name_to_idx: &BTreeMap<String, usize>,
        module_state: &BTreeSet<String>,
        called: &BTreeSet<usize>,
    ) {
        let Some(re) = IDENT_RE.as_ref() else {
            return;
        };
        let combined = format!("{}\n{}", defs[u].signature, defs[u].body);
        for cap in re.captures_iter(&combined) {
            self.record_ident(u, &cap[1], defs, name_to_idx, module_state, called);
        }
    }

    fn degrees(&self, n: usize) -> (Vec<usize>, Vec<usize>) {
        let mut in_deg = vec![0usize; n];
        let mut out_deg = vec![0usize; n];
        for &(u, v) in self.dir_edges.keys() {
            out_deg[u] += 1;
            in_deg[v] += 1;
        }
        (in_deg, out_deg)
    }

    fn strip_hubs_and_carriers(
        &self,
        defs: &[TopDef],
        report: &mut CohesionReport,
    ) -> StrippedGraph {
        let n = defs.len();
        let (in_deg, out_deg) = self.degrees(n);
        let carrier_limit = CARRIER_REF_FRACTION * (n as f64);
        let hub_limit = HUB_OUT_DEGREE_FRACTION * (n as f64);
        let mut active_nodes = Vec::with_capacity(n);

        for i in 0..n {
            if (self.ref_by[i].len() as f64) > carrier_limit {
                report.stripped_carriers.push(defs[i].name.clone());
            } else if in_deg[i] <= 1 && (out_deg[i] as f64) >= hub_limit {
                report.stripped_hubs.push(defs[i].name.clone());
            } else {
                active_nodes.push(i);
            }
        }

        let orig_to_sub: BTreeMap<usize, usize> = active_nodes
            .iter()
            .enumerate()
            .map(|(sub, &orig)| (orig, sub))
            .collect();

        let mut undir_edges: BTreeMap<(usize, usize), f64> = BTreeMap::new();
        let mut active_dir_edges = Vec::new();
        for (&(u, v), &w) in &self.dir_edges {
            if let (Some(&su), Some(&sv)) = (orig_to_sub.get(&u), orig_to_sub.get(&v))
                && su != sv
            {
                active_dir_edges.push((su, sv));
                *undir_edges.entry((su.min(sv), su.max(sv))).or_insert(0.0) += w;
            }
        }

        add_clique_edges(
            &self.state_refs,
            &orig_to_sub,
            carrier_limit,
            WEIGHT_SHARED_STATE,
            &mut undir_edges,
        );
        add_clique_edges(
            &self.ext_type_refs,
            &orig_to_sub,
            carrier_limit,
            WEIGHT_TYPE_REF,
            &mut undir_edges,
        );

        StrippedGraph {
            active_nodes,
            undir_edges,
            active_dir_edges,
        }
    }
}

struct StrippedGraph {
    active_nodes: Vec<usize>,
    undir_edges: BTreeMap<(usize, usize), f64>,
    active_dir_edges: Vec<(usize, usize)>,
}

impl StrippedGraph {
    fn node_degrees(&self) -> (Vec<f64>, f64) {
        let mut deg = vec![0.0f64; self.active_nodes.len()];
        let mut total_w = 0.0f64;
        for (&(u, v), &w) in &self.undir_edges {
            deg[u] += w;
            deg[v] += w;
            total_w += w;
        }
        (deg, 2.0 * total_w)
    }

    fn conductance_of(&self, members: &[usize], deg: &[f64], two_m: f64) -> f64 {
        let member_set: BTreeSet<usize> = members.iter().copied().collect();
        let vol: f64 = members.iter().map(|&u| deg[u]).sum();
        let cut: f64 = self
            .undir_edges
            .iter()
            .filter(|((u, v), _)| member_set.contains(u) != member_set.contains(v))
            .map(|(_, &w)| w)
            .sum();
        let denom = vol.min((two_m - vol).max(0.0));
        if denom <= 1e-12 { 0.0 } else { cut / denom }
    }

    fn build_communities(
        &self,
        defs: &[TopDef],
        partition: &[usize],
    ) -> (Vec<CohesionCommunity>, BTreeMap<usize, usize>) {
        let mut groups: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for (sub_idx, &comm_id) in partition.iter().enumerate() {
            groups.entry(comm_id).or_default().push(sub_idx);
        }
        let (deg, two_m) = self.node_degrees();
        let mut used_names = BTreeSet::new();
        let mut communities = Vec::new();
        let mut comm_id_to_idx = BTreeMap::new();

        for (idx, (&comm_id, members)) in groups.iter().enumerate() {
            let symbols: Vec<String> = members
                .iter()
                .map(|&sub| defs[self.active_nodes[sub]].name.clone())
                .collect();
            let sloc = members
                .iter()
                .map(|&sub| defs[self.active_nodes[sub]].sloc)
                .sum();
            let name = choose_community_name(&symbols, idx + 1, &mut used_names);
            comm_id_to_idx.insert(comm_id, communities.len());
            communities.push(CohesionCommunity {
                name,
                symbols,
                sloc,
                conductance: self.conductance_of(members, &deg, two_m),
            });
        }
        (communities, comm_id_to_idx)
    }
}

fn add_clique_edges(
    groups: &BTreeMap<String, BTreeSet<usize>>,
    orig_to_sub: &BTreeMap<usize, usize>,
    max_users: f64,
    weight: f64,
    undir_edges: &mut BTreeMap<(usize, usize), f64>,
) {
    for users in groups.values() {
        if users.len() < 2 || (users.len() as f64) > max_users {
            continue;
        }
        let active: Vec<usize> = users
            .iter()
            .filter_map(|u| orig_to_sub.get(u).copied())
            .collect();
        for a in 0..active.len() {
            for b in (a + 1)..active.len() {
                let key = (active[a].min(active[b]), active[a].max(active[b]));
                *undir_edges.entry(key).or_insert(0.0) += weight;
            }
        }
    }
}

fn populate_quotient_metrics(
    communities: &[CohesionCommunity],
    comm_id_to_idx: &BTreeMap<usize, usize>,
    partition: &[usize],
    active_dir_edges: &[(usize, usize)],
    report: &mut CohesionReport,
) {
    let eval_indices: Vec<usize> = {
        let big: Vec<usize> = communities
            .iter()
            .enumerate()
            .filter(|(_, c)| c.sloc >= MIN_COMMUNITY_SLOC)
            .map(|(i, _)| i)
            .collect();
        if big.len() >= 2 {
            big
        } else {
            (0..communities.len()).collect()
        }
    };

    if !eval_indices.is_empty() {
        let sum_c: f64 = eval_indices
            .iter()
            .map(|&i| communities[i].conductance)
            .sum();
        report.mean_conductance = sum_c / (eval_indices.len() as f64);
    }

    let q_edges: BTreeSet<(usize, usize)> = {
        let eval_set: BTreeSet<usize> = eval_indices.iter().copied().collect();
        active_dir_edges
            .iter()
            .filter_map(|&(su, sv)| {
                let cu = comm_id_to_idx[&partition[su]];
                let cv = comm_id_to_idx[&partition[sv]];
                (cu != cv && eval_set.contains(&cu) && eval_set.contains(&cv)).then_some((cu, cv))
            })
            .collect()
    };

    report.is_dag = check_acyclic(&eval_indices, &q_edges);
    report.dag_edges = q_edges
        .iter()
        .map(|&(a, b)| (communities[a].name.clone(), communities[b].name.clone()))
        .collect();
}

/// Analyze intra-file modularity after stripping orchestrator hubs and ubiquitous carriers.
pub fn analyze_intra_file_cohesion(path: &str, source: &str) -> CohesionReport {
    let Some(lang) = Lang::from_path(path) else {
        return CohesionReport::default();
    };
    let total_sloc = count_sloc(source, lang);
    let (defs, module_state) = match lang {
        Lang::Python => extract_python_defs(source),
        _ => BraceScanner::new(source, lang).run(),
    };
    let mut report = CohesionReport {
        total_sloc,
        top_level_defs: defs.len(),
        ..CohesionReport::default()
    };
    if total_sloc < MIN_TOTAL_SLOC || defs.len() < MIN_TOP_LEVEL_DEFS {
        return report;
    }

    let graph = DepGraph::build(&defs, &module_state);
    let sg = graph.strip_hubs_and_carriers(&defs, &mut report);
    if sg.active_nodes.len() < MIN_COMMUNITY_COUNT {
        return report;
    }

    let (partition, modularity_q) =
        ModularityGraph::new(sg.active_nodes.len(), &sg.undir_edges).partition();
    report.modularity_q = modularity_q;

    let (mut communities, comm_id_to_idx) = sg.build_communities(&defs, &partition);
    populate_quotient_metrics(
        &communities,
        &comm_id_to_idx,
        &partition,
        &sg.active_dir_edges,
        &mut report,
    );

    communities.sort_by(|a, b| b.sloc.cmp(&a.sloc).then_with(|| a.name.cmp(&b.name)));
    report.communities = communities;
    report
}

fn format_sibling_plan(c: &CohesionCommunity, ext: &str) -> String {
    let preview: Vec<&str> = c.symbols.iter().take(5).map(String::as_str).collect();
    let extra = if c.symbols.len() > 5 {
        format!(", +{} more", c.symbols.len() - 5)
    } else {
        String::new()
    };
    format!(
        "`{}.{}` ({} SLOC: {}{})",
        c.name,
        ext,
        c.sloc,
        preview.join(", "),
        extra
    )
}

fn format_stripped_note(report: &CohesionReport) -> String {
    let mut parts = Vec::new();
    if !report.stripped_hubs.is_empty() {
        parts.push(format!("hubs: {}", report.stripped_hubs.join(", ")));
    }
    if !report.stripped_carriers.is_empty() {
        parts.push(format!("carriers: {}", report.stripped_carriers.join(", ")));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(" [stripped {}]", parts.join("; "))
    }
}

/// Check if a file triggers `loki/monolith-cohesion` and emit a concrete acyclic split plan.
pub fn check_intra_file_cohesion(path: &str, source: &str) -> Option<String> {
    if crate::testgate::is_test_path(path) {
        return None;
    }
    let lang = Lang::from_path(path)?;
    let report = analyze_intra_file_cohesion(path, source);

    let qualifying: Vec<&CohesionCommunity> = report
        .communities
        .iter()
        .filter(|c| c.sloc >= MIN_COMMUNITY_SLOC)
        .collect();
    let triggers = report.total_sloc >= MIN_TOTAL_SLOC
        && report.top_level_defs >= MIN_TOP_LEVEL_DEFS
        && qualifying.len() >= MIN_COMMUNITY_COUNT
        && report.modularity_q >= MIN_MODULARITY_Q
        && report.mean_conductance <= MAX_MEAN_CONDUCTANCE
        && report.is_dag;
    if !triggers {
        return None;
    }

    let file_name = Path::new(path)
        .file_name()
        .and_then(|f| f.to_str())
        .unwrap_or(path);
    let siblings: Vec<String> = qualifying
        .iter()
        .map(|c| format_sibling_plan(c, lang.extension()))
        .collect();
    let dag_summary = if report.dag_edges.is_empty() {
        "independent siblings (no cross-module edges)".to_string()
    } else {
        report
            .dag_edges
            .iter()
            .map(|(a, b)| format!("{a} -> {b}"))
            .collect::<Vec<_>>()
            .join(", ")
    };

    Some(format!(
        "{path}:1: loki/monolith-cohesion: {}-SLOC file ({} top-level defs) decomposes into {} acyclic subsystems (Q={:.2}, mean conductance={:.2}){}. Split plan: {}. DAG imports: {}. Keep `{}` as the public facade re-exporting and orchestrating these siblings.",
        report.total_sloc,
        report.top_level_defs,
        qualifying.len(),
        report.modularity_q,
        report.mean_conductance,
        format_stripped_note(&report),
        siblings.join("; "),
        dag_summary,
        file_name,
    ))
}

fn is_pascal_domain_type(ident: &str) -> bool {
    let Some(first) = ident.chars().next() else {
        return false;
    };
    if !first.is_ascii_uppercase() || ident.len() < 3 {
        return false;
    }
    if ident
        .chars()
        .all(|c| c.is_ascii_uppercase() || c == '_' || c.is_ascii_digit())
    {
        return false;
    }
    !matches!(
        ident,
        "String"
            | "Vec"
            | "Option"
            | "Result"
            | "Box"
            | "Arc"
            | "Rc"
            | "HashMap"
            | "BTreeMap"
            | "HashSet"
            | "BTreeSet"
            | "Self"
            | "Some"
            | "None"
            | "Ok"
            | "Err"
            | "True"
            | "False"
            | "Any"
            | "Dict"
            | "List"
            | "Tuple"
            | "Set"
            | "Optional"
            | "Union"
            | "Promise"
            | "Record"
            | "Array"
            | "Map"
            | "Error"
            | "Exception"
            | "ValueError"
            | "TypeError"
            | "RuntimeError"
            | "KeyError"
            | "OSError"
            | "Path"
            | "PathBuf"
    )
}

struct ModularityGraph<'a> {
    n: usize,
    edges: &'a BTreeMap<(usize, usize), f64>,
    deg: Vec<f64>,
    adj: Vec<Vec<usize>>,
    total_m: f64,
}

impl<'a> ModularityGraph<'a> {
    fn new(n: usize, edges: &'a BTreeMap<(usize, usize), f64>) -> Self {
        let mut deg = vec![0.0f64; n];
        let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
        let mut total_m = 0.0f64;
        for (&(u, v), &w) in edges {
            deg[u] += w;
            deg[v] += w;
            adj[u].push(v);
            adj[v].push(u);
            total_m += w;
        }
        Self {
            n,
            edges,
            deg,
            adj,
            total_m,
        }
    }

    fn modularity(&self, comm: &[usize]) -> f64 {
        if self.total_m <= 1e-12 {
            return 0.0;
        }
        let mut e_in: BTreeMap<usize, f64> = BTreeMap::new();
        let mut vol: BTreeMap<usize, f64> = BTreeMap::new();
        for (i, &c) in comm.iter().enumerate() {
            *vol.entry(c).or_insert(0.0) += self.deg[i];
        }
        for (&(u, v), &w) in self.edges {
            if comm[u] == comm[v] {
                *e_in.entry(comm[u]).or_insert(0.0) += w;
            }
        }
        vol.into_iter()
            .map(|(c, v)| {
                let ratio = v / (2.0 * self.total_m);
                (e_in.get(&c).copied().unwrap_or(0.0) / self.total_m) - ratio * ratio
            })
            .sum()
    }

    fn best_merge(&self, comm: &[usize]) -> Option<(usize, usize)> {
        let mut comm_vol: BTreeMap<usize, f64> = BTreeMap::new();
        for (i, &c) in comm.iter().enumerate() {
            *comm_vol.entry(c).or_insert(0.0) += self.deg[i];
        }
        let mut between: BTreeMap<(usize, usize), f64> = BTreeMap::new();
        for (&(u, v), &w) in self.edges {
            if comm[u] != comm[v] {
                let key = (comm[u].min(comm[v]), comm[u].max(comm[v]));
                *between.entry(key).or_insert(0.0) += w;
            }
        }
        let denom = 2.0 * self.total_m * self.total_m;
        between
            .into_iter()
            .map(|((c1, c2), e12)| {
                let dq = (e12 / self.total_m) - (comm_vol[&c1] * comm_vol[&c2]) / denom;
                ((c1, c2), dq)
            })
            .filter(|(_, dq)| *dq > 1e-9)
            .max_by(|(p1, d1), (p2, d2)| d1.total_cmp(d2).then_with(|| p2.cmp(p1)))
            .map(|(pair, _)| pair)
    }

    fn refine_once(&self, comm: &mut [usize], current_q: &mut f64) -> bool {
        let mut moved = false;
        for u in 0..self.n {
            let orig_c = comm[u];
            let candidates: BTreeSet<usize> = self.adj[u]
                .iter()
                .map(|&v| comm[v])
                .filter(|&c| c != orig_c)
                .collect();
            let mut best_c = orig_c;
            for cand_c in candidates {
                comm[u] = cand_c;
                let q = self.modularity(comm);
                if q > *current_q + 1e-9 {
                    *current_q = q;
                    best_c = cand_c;
                    moved = true;
                }
            }
            comm[u] = best_c;
        }
        moved
    }

    fn partition(&self) -> (Vec<usize>, f64) {
        let mut comm: Vec<usize> = (0..self.n).collect();
        if self.total_m <= 1e-12 || self.n <= 1 {
            return (comm, 0.0);
        }
        while let Some((c1, c2)) = self.best_merge(&comm) {
            for c in &mut comm {
                if *c == c2 {
                    *c = c1;
                }
            }
        }
        let mut q = self.modularity(&comm);
        for _ in 0..10 {
            if !self.refine_once(&mut comm, &mut q) {
                break;
            }
        }
        (comm, q)
    }
}

fn check_acyclic(nodes: &[usize], edges: &BTreeSet<(usize, usize)>) -> bool {
    let mut in_deg: BTreeMap<usize, usize> = nodes.iter().map(|&n| (n, 0)).collect();
    let mut adj: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for &(u, v) in edges {
        if in_deg.contains_key(&u) && in_deg.contains_key(&v) {
            adj.entry(u).or_default().push(v);
            *in_deg.entry(v).or_insert(0) += 1;
        }
    }

    let mut ready: BTreeSet<usize> = in_deg
        .iter()
        .filter(|(_, d)| **d == 0)
        .map(|(&n, _)| n)
        .collect();
    let mut visited = 0usize;

    while let Some(u) = ready.pop_first() {
        visited += 1;
        let Some(neighbors) = adj.get(&u) else {
            continue;
        };
        for &v in neighbors {
            let Some(d) = in_deg.get_mut(&v) else {
                continue;
            };
            *d -= 1;
            if *d == 0 {
                ready.insert(v);
            }
        }
    }

    visited == nodes.len()
}

fn choose_community_name(
    symbols: &[String],
    fallback_idx: usize,
    used: &mut BTreeSet<String>,
) -> String {
    let mut freq: BTreeMap<String, usize> = BTreeMap::new();
    for sym in symbols {
        for tok in split_ident_tokens(sym) {
            if tok.len() >= 3 && !is_generic_token(&tok) {
                *freq.entry(tok).or_insert(0) += 1;
            }
        }
    }

    let base = freq
        .into_iter()
        .max_by(|(ta, ca), (tb, cb)| ca.cmp(cb).then_with(|| tb.cmp(ta)))
        .map(|(tok, _)| tok)
        .unwrap_or_else(|| format!("subsystem_{fallback_idx}"));

    if used.insert(base.clone()) {
        return base;
    }
    for suffix in 2.. {
        let cand = format!("{base}_{suffix}");
        if used.insert(cand.clone()) {
            return cand;
        }
    }
    base
}

fn split_ident_tokens(ident: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let chars: Vec<char> = ident.chars().collect();
    for (i, &ch) in chars.iter().enumerate() {
        if ch == '_' || ch == '$' {
            if !cur.is_empty() {
                tokens.push(cur.to_ascii_lowercase());
                cur.clear();
            }
            continue;
        }
        let is_camel_split = ch.is_ascii_uppercase()
            && !cur.is_empty()
            && chars
                .get(i.saturating_sub(1))
                .is_some_and(|p| p.is_ascii_lowercase());
        if is_camel_split {
            tokens.push(cur.to_ascii_lowercase());
            cur.clear();
        }
        cur.push(ch);
    }
    if !cur.is_empty() {
        tokens.push(cur.to_ascii_lowercase());
    }
    tokens
}

fn is_generic_token(tok: &str) -> bool {
    matches!(
        tok,
        "get"
            | "set"
            | "new"
            | "run"
            | "handle"
            | "make"
            | "build"
            | "init"
            | "from"
            | "into"
            | "check"
            | "process"
            | "helper"
            | "utils"
            | "internal"
            | "private"
            | "impl"
            | "data"
            | "item"
            | "value"
            | "step"
    )
}
