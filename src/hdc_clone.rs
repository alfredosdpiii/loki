//! Hyperdimensional Computing (HDC) 1024-bit sign sketch for near-clone detection.
//!
//! Zero learned weights, 100% deterministic integer path (`128 B` per function,
//! `~17 µs/fn`, `~10 ns` per comparison, exact incremental updates). Encodes bound
//! scope-aware relational features (event-in-scope, statement-head paths, verb-in-scope,
//! and def-use role transitions) into a 1024-bit SimHash signature.

use crate::event_lex::{Event, Lang, ScopeState, ev, lex_events, mix_u64};
use crate::git::{git_output, texts_at};
use crate::proc::Deadline;
use crate::py;
use crate::shape::extract_function_bodies;
use std::collections::HashSet;
use std::path::Path;

/// Hypervector dimension in bits.
pub const SKETCH_BITS: usize = 1024;
/// Number of 64-bit words per binary signature (`128 B`).
pub const SKETCH_WORDS: usize = SKETCH_BITS / 64;

const MIN_CLONE_SLOC: usize = 10;
/// Minimum distinct structural features required to trust a 1024-bit SimHash signature.
pub const MIN_DISTINCT_FEATURES: usize = 24;
/// Minimum distinct structural features required for sub-function inline-reinvention matching.
pub const INLINE_MIN_DISTINCT_FEATURES: usize = 28;
const HDC_CLONE_THRESHOLD: f32 = 0.88;

/// Minimum non-empty statement lines in a sub-function sliding window.
pub const INLINE_WINDOW_MIN_LINES: usize = 8;
/// Maximum non-empty statement lines in a sub-function sliding window.
pub const INLINE_WINDOW_MAX_LINES: usize = 15;
/// Minimum helper SLOC eligible for inline-reinvention indexing.
pub const INLINE_HELPER_MIN_SLOC: usize = 6;
/// Maximum helper SLOC eligible for inline-reinvention indexing.
pub const INLINE_HELPER_MAX_SLOC: usize = 40;
/// Minimum HDC cosine estimate to flag a sub-function window as resembling an existing helper.
pub const INLINE_REINVENTION_THRESHOLD: f32 = 0.90;

const INLINE_MIN_SHARED_ANCHORS: usize = 3;
const INLINE_FALLBACK_SHARED_ANCHORS: usize = 2;
const INLINE_FALLBACK_JACCARD: f32 = 0.25;
const INLINE_FALLBACK_SIMILARITY: f32 = 0.93;
const MAX_INLINE_HITS_PER_FILE: usize = 3;
const MAX_HEAD_HELPER_FILES: usize = 120;
const MAX_HELPER_FILE_BYTES: usize = 128 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperSketch {
    pub name: String,
    pub file: String,
    pub line: usize,
    pub sloc: usize,
    pub distinct_features: usize,
    pub signature: [u64; SKETCH_WORDS],
    pub lang: Lang,
    pub stmt_count: usize,
    pub anchor_tokens: Vec<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct InlineReinventionHit {
    pub target_fn: String,
    pub window_start_line: usize,
    pub window_end_line: usize,
    pub helper_name: String,
    pub helper_file: String,
    pub helper_line: usize,
    pub similarity: f32,
}

#[inline]
fn hash_feat(tag: u64, first: u64, second: u64, third: u64, fourth: u64) -> u64 {
    mix_u64(
        mix_u64(
            mix_u64(
                mix_u64(tag.wrapping_mul(0x9E37_79B9_7F4A_7C15), first),
                second,
            ),
            third,
        ),
        fourth,
    )
}

/// 1024-dimensional signed accumulator supporting exact incremental updates (`weight = +1 / -1`).
#[derive(Clone)]
pub struct SignSketch {
    counters: [i32; SKETCH_BITS],
}

impl Default for SignSketch {
    fn default() -> Self {
        Self {
            counters: [0; SKETCH_BITS],
        }
    }
}

impl SignSketch {
    /// Adds (or removes, for `weight < 0`) one hashed feature via 8 sparse `±1` taps.
    #[inline]
    pub fn add(&mut self, feat: u64, weight: i32) {
        let mut state = feat | 1;
        for _ in 0..2 {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            let mut word = state.wrapping_mul(0x2545_F491_4F6C_DD1D);
            for _ in 0..4 {
                let idx = (word & 1023) as usize;
                let signed = if (word >> 10) & 1 == 1 {
                    weight
                } else {
                    -weight
                };
                self.counters[idx] += signed;
                word >>= 11;
            }
        }
    }

    /// Binarizes counters into a 128-byte signature with deterministic parity tie-breaking.
    pub fn signature(&self) -> [u64; SKETCH_WORDS] {
        let mut bits = [0u64; SKETCH_WORDS];
        for (idx, &val) in self.counters.iter().enumerate() {
            if val > 0 || (val == 0 && idx & 1 == 1) {
                bits[idx / 64] |= 1u64 << (idx % 64);
            }
        }
        bits
    }
}

/// Estimates cosine angle between two 1024-bit signatures (`1 - 2 * Hamming / 1024`).
pub fn signature_similarity(left: &[u64; SKETCH_WORDS], right: &[u64; SKETCH_WORDS]) -> f32 {
    let hamming: u32 = left
        .iter()
        .zip(right)
        .map(|(a, b)| (a ^ b).count_ones())
        .sum();
    1.0 - 2.0 * hamming as f32 / SKETCH_BITS as f32
}

struct DefUseTracker {
    last_role: Vec<(u64, u16)>,
    paren_depth: u32,
}

impl DefUseTracker {
    fn new() -> Self {
        Self {
            last_role: Vec::new(),
            paren_depth: 0,
        }
    }

    fn record_name(
        &mut self,
        events: &[Event],
        idx: usize,
        state: &ScopeState,
        out: &mut Vec<u64>,
    ) {
        let event = &events[idx];
        let depth = state.hdr.len();
        let h0 = u64::from(state.hdr[depth - 1]);
        let next_ty = events.get(idx + 1).map_or(0, |next| next.ty);
        let is_target =
            matches!(next_ty, ev::ASSIGN | ev::AUG) || matches!(state.prev[0], ev::DECL | ev::FOR);
        let stmt = if state.line_first == 0 {
            u64::from(event.ty)
        } else {
            u64::from(state.line_first)
        };
        let role = hash_feat(
            5,
            stmt,
            u64::from(is_target),
            u64::from(self.paren_depth.min(2)),
            h0,
        );

        let slot = event.slot as usize;
        if self.last_role.len() <= slot {
            self.last_role.resize(slot + 1, (0, 0));
        }
        let (prev_role, prev_depth) = self.last_role[slot];
        if prev_role != 0 {
            let delta = (depth as i32 - i32::from(prev_depth)).clamp(-2, 2) + 2;
            out.push(hash_feat(6, prev_role, role, delta as u64, 0));
        } else {
            out.push(hash_feat(7, role, 0, 0, 0));
        }
        self.last_role[slot] = (role, depth as u16);
    }
}

/// Extracts scope-aware relational feature hashes from an event stream.
pub fn extract_features(events: &[Event], lang: Lang, out: &mut Vec<u64>) {
    out.clear();
    let mut state = ScopeState::new(lang);
    let mut tracker = DefUseTracker::new();

    for (idx, event) in events.iter().enumerate() {
        let depth = state.hdr.len();
        let h0 = u64::from(state.hdr[depth - 1]);
        let h1 = if depth >= 2 {
            u64::from(state.hdr[depth - 2])
        } else {
            0
        };
        let cur = u64::from(event.ty);
        let prev = u64::from(state.prev[0]);

        match event.ty {
            ev::LP | ev::LB => tracker.paren_depth += 1,
            ev::RP | ev::RB => tracker.paren_depth = tracker.paren_depth.saturating_sub(1),
            _ => {}
        }
        if !matches!(event.ty, ev::COMMA | ev::DOT) {
            out.push(hash_feat(1, h0, cur, 0, 0));
            out.push(hash_feat(2, h0, prev, cur, 0));
        }
        if state.line_first == 0
            && !matches!(
                event.ty,
                ev::NL | ev::SEMI | ev::OPEN | ev::CLOSE | ev::COMMENT
            )
        {
            out.push(hash_feat(3, h1, h0, cur, 0));
        }
        if matches!(event.ty, ev::CALL | ev::METHOD) {
            out.push(hash_feat(4, u64::from(event.verb), h0, cur, 0));
        }
        if event.ty == ev::NAME && event.slot != u16::MAX {
            tracker.record_name(events, idx, &state, out);
        }
        state.step(event);
    }
}

/// Computes the 1024-bit HDC signature and distinct feature count for a function body.
pub fn function_signature_with_support(body: &str, lang: Lang) -> ([u64; SKETCH_WORDS], usize) {
    let events = lex_events(body, lang);
    let mut feats = Vec::with_capacity(events.len() * 2);
    extract_features(&events, lang, &mut feats);
    let mut acc = SignSketch::default();
    for &feat in &feats {
        acc.add(feat, 1);
    }
    feats.sort_unstable();
    feats.dedup();
    (acc.signature(), feats.len())
}

/// Computes the 1024-bit HDC signature for a single function body.
pub fn function_signature(body: &str, lang: Lang) -> [u64; SKETCH_WORDS] {
    function_signature_with_support(body, lang).0
}

fn detect_lang(path: &str) -> Option<Lang> {
    Lang::from_path(path).or_else(|| {
        path.to_ascii_lowercase()
            .ends_with(".go")
            .then_some(Lang::Ts)
    })
}

/// Detects near-duplicate functions inside a single file using 1024-bit HDC sign sketches.
pub fn find_hdc_clones(path: &str, text: &str) -> Vec<String> {
    if crate::testgate::is_test_path(path) {
        return Vec::new();
    }
    let Some(lang) = detect_lang(path) else {
        return Vec::new();
    };
    let lines = py::splitlines(text, false);
    let bodies = extract_function_bodies(&lines);
    if bodies.len() < 2 {
        return Vec::new();
    }

    let mut sketches: Vec<(String, usize, [u64; SKETCH_WORDS])> = Vec::new();
    for (shape, body_lines) in bodies {
        if shape.sloc < MIN_CLONE_SLOC {
            continue;
        }
        let joined = body_lines.join("\n");
        let (sig, distinct) = function_signature_with_support(&joined, lang);
        if distinct < MIN_DISTINCT_FEATURES {
            continue;
        }
        sketches.push((shape.name, shape.line, sig));
    }

    let mut findings = Vec::new();
    for left_idx in 0..sketches.len() {
        for right_idx in (left_idx + 1)..sketches.len() {
            let sim = signature_similarity(&sketches[left_idx].2, &sketches[right_idx].2);
            if sim < HDC_CLONE_THRESHOLD {
                continue;
            }
            let (ref right_name, right_line, _) = sketches[right_idx];
            let (ref left_name, left_line, _) = sketches[left_idx];
            let msg = format!(
                concat!(
                    "{}:{}: loki/hdc-clone: `{}` is a near-clone ",
                    "of `{}` (line {}, HDC sim {:.2}) ",
                    "| Fix: extract shared logic into one parameterized helper.",
                ),
                path, right_line, right_name, left_name, left_line, sim,
            );
            findings.push(msg);
            break;
        }
    }
    findings
}

const EXCLUDED_HELPER_DIRS: &[&str] = &[
    "examples",
    "benches",
    "benchmarks",
    "scripts",
    "docs",
    "migrations",
    "training",
    "mutants",
    "vendor",
    "node_modules",
    "dist",
    "build",
    "fixtures",
    "testdata",
];

const EXCLUDED_HELPER_NAMES: &[&str] = &[
    "main",
    "new",
    "default",
    "fmt",
    "from",
    "into",
    "try_from",
    "try_into",
    "clone",
    "eq",
    "ne",
    "cmp",
    "partial_cmp",
    "hash",
    "drop",
    "deref",
    "deref_mut",
    "as_ref",
    "as_mut",
    "index",
    "index_mut",
    "next",
    "size_hint",
    "serialize",
    "deserialize",
    "display",
    "debug",
    "run",
    "build",
    "init",
    "setup",
    "teardown",
    "get",
    "set",
    "read",
    "write",
    "open",
    "close",
    "send",
    "recv",
    "poll",
    "call",
    "apply",
    "handle",
    "process",
    "execute",
    "render",
    "to_string",
    "to_owned",
    "len",
    "is_empty",
    "store",
    "load",
];

fn is_test_source_path(path: &str) -> bool {
    crate::testgate::is_test_path(path) || crate::hook::is_test_path(path)
}

fn is_eligible_helper_file(path: &str) -> bool {
    let norm = path.replace('\\', "/");
    let norm = norm.trim_start_matches("./");
    if is_test_source_path(norm) {
        return false;
    }
    let lower = norm.to_ascii_lowercase();
    if lower.ends_with(".min.js") || lower.ends_with(".d.ts") {
        return false;
    }
    let dir_part = lower.rsplit_once('/').map_or("", |(d, _)| d);
    !dir_part
        .split('/')
        .any(|seg| EXCLUDED_HELPER_DIRS.contains(&seg))
}

// Distinguishes Rust char literals ('x', '\n') from lifetimes ('a, 'static).
fn rust_char_literal_end(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start) != Some(&b'\'') {
        return None;
    }
    if bytes.get(start + 1) == Some(&b'\\') {
        let rel = bytes[start + 2..]
            .iter()
            .take(6)
            .position(|&b| b == b'\'')?;
        return Some(start + 2 + rel + 1);
    }
    (bytes.get(start + 2) == Some(&b'\'')).then_some(start + 3)
}

fn scan_quoted_end(bytes: &[u8], start: usize, quote: u8) -> usize {
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i = (i + 2).min(bytes.len());
        } else if bytes[i] == quote {
            return i + 1;
        } else {
            i += 1;
        }
    }
    bytes.len()
}

fn strip_angle_groups(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut depth: usize = 0;
    let mut i = 0;
    while i < bytes.len() {
        if matches!(bytes[i], b'-' | b'=') && bytes.get(i + 1) == Some(&b'>') {
            i += 2;
            continue;
        }
        match bytes[i] {
            b'<' => depth += 1,
            b'>' => depth = depth.saturating_sub(1),
            b if depth == 0 => out.push(b as char),
            _ => {}
        }
        i += 1;
    }
    out
}

fn step_rust_block_comment(bytes: &[u8], pos: usize, depth: &mut usize) -> usize {
    let pair = (bytes[pos], bytes.get(pos + 1).copied());
    if pair == (b'/', Some(b'*')) {
        *depth += 1;
        return pos + 2;
    }
    if pair == (b'*', Some(b'/')) {
        *depth -= 1;
        return pos + 2;
    }
    pos + 1
}

fn strip_rust_line_for_braces(line: &str, block_depth: &mut usize) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < bytes.len() {
        if *block_depth > 0 {
            i = step_rust_block_comment(bytes, i, block_depth);
            continue;
        }
        let next_b = bytes.get(i + 1).copied();
        if bytes[i] == b'/' && next_b == Some(b'/') {
            break;
        }
        if bytes[i] == b'/' && next_b == Some(b'*') {
            *block_depth += 1;
            i += 2;
        } else if bytes[i] == b'"' {
            out.push(' ');
            i = scan_quoted_end(bytes, i, b'"');
        } else if let Some(next) = rust_char_literal_end(bytes, i) {
            out.push(' ');
            i = next;
        } else {
            out.push(bytes[i] as char);
            i += 1;
        }
    }
    out
}

fn starts_rust_impl(trimmed: &str) -> bool {
    let rest = trimmed
        .strip_prefix("unsafe")
        .filter(|s| s.starts_with(char::is_whitespace))
        .map_or(trimmed, str::trim_start);
    rest.strip_prefix("impl")
        .is_some_and(|after| after.is_empty() || after.starts_with([' ', '\t', '<']))
}

fn is_trait_impl_header(header: &str) -> bool {
    strip_angle_groups(header)
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .skip_while(|&w| w != "impl")
        .skip(1)
        .take_while(|&w| w != "where")
        .any(|w| w == "for")
}

#[derive(Default)]
struct RustTraitTracker {
    brace_depth: usize,
    block_depth: usize,
    trait_depths: Vec<usize>,
    pending_impl: bool,
    pending_buf: String,
}

impl RustTraitTracker {
    fn step_char(&mut self, ch: char) {
        if self.pending_impl {
            match ch {
                '{' => {
                    self.brace_depth += 1;
                    if is_trait_impl_header(&self.pending_buf) {
                        self.trait_depths.push(self.brace_depth);
                    }
                    self.pending_impl = false;
                    self.pending_buf.clear();
                }
                ';' => {
                    self.pending_impl = false;
                    self.pending_buf.clear();
                }
                _ => self.pending_buf.push(ch),
            }
            return;
        }
        if ch == '{' {
            self.brace_depth += 1;
        } else if ch == '}' {
            while self.trait_depths.last() == Some(&self.brace_depth) {
                self.trait_depths.pop();
            }
            self.brace_depth = self.brace_depth.saturating_sub(1);
        }
    }

    fn step_line(&mut self, raw: &str) -> bool {
        let was_in_trait = !self.trait_depths.is_empty();
        let cleaned = strip_rust_line_for_braces(raw, &mut self.block_depth);
        let trimmed = cleaned.trim();
        if !self.pending_impl && starts_rust_impl(trimmed) {
            self.pending_impl = true;
            self.pending_buf.clear();
        }
        for ch in cleaned.chars() {
            self.step_char(ch);
        }
        if self.pending_impl {
            self.pending_buf.push(' ');
        }
        was_in_trait || (!self.trait_depths.is_empty() && trimmed.contains("fn "))
    }
}

fn rust_trait_impl_lines(lines: &[&str]) -> Vec<bool> {
    let mut tracker = RustTraitTracker::default();
    lines.iter().map(|raw| tracker.step_line(raw)).collect()
}

fn collect_signature_header(body_lines: &[&str], lang: Lang) -> String {
    let mut header = String::new();
    for &raw in body_lines {
        let code = match lang {
            Lang::Py => raw.split('#').next().unwrap_or(raw),
            Lang::Ts | Lang::Rs => raw.split("//").next().unwrap_or(raw),
        };
        if !header.is_empty() {
            header.push(' ');
        }
        header.push_str(code.trim());
        let done = match lang {
            Lang::Py => code.trim_end().ends_with(':'),
            Lang::Ts | Lang::Rs => code.contains('{'),
        };
        if done {
            break;
        }
    }
    header
}

fn first_param_slice(sig: &str, skip_generics: bool) -> Option<String> {
    let owned;
    let view = if skip_generics {
        owned = strip_angle_groups(sig);
        owned.as_str()
    } else {
        sig
    };
    let rest = view.split_once('(')?.1;
    let end = rest.find([',', ')']).unwrap_or(rest.len());
    Some(rest[..end].trim().to_string())
}

fn leading_ident(s: &str) -> &str {
    let trimmed = s.trim_start();
    let len = trimmed
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
        .count();
    &trimmed[..len]
}

fn is_rust_self_receiver(param: &str) -> bool {
    let mut lhs = param.split(':').next().unwrap_or("").trim();
    while let Some(after) = lhs.strip_prefix("#[").and_then(|s| s.split_once(']')) {
        lhs = after.1.trim_start();
    }
    if let Some(after_ref) = lhs.strip_prefix('&') {
        lhs = after_ref.trim_start();
        if let Some(after_tick) = lhs.strip_prefix('\'') {
            lhs = after_tick[leading_ident(after_tick).len()..].trim_start();
        }
    }
    lhs = lhs
        .strip_prefix("mut")
        .filter(|s| s.starts_with(char::is_whitespace))
        .map_or(lhs, str::trim_start);
    lhs == "self"
}

fn line_uses_js_this(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            return false;
        }
        if matches!(b, b'"' | b'\'' | b'`') {
            i = scan_quoted_end(bytes, i, b);
            continue;
        }
        let boundary = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        if boundary && raw[i..].starts_with("this.") {
            return true;
        }
        i += 1;
    }
    false
}

fn is_instance_method(body_lines: &[&str], lang: Lang) -> bool {
    let sig = collect_signature_header(body_lines, lang);
    match lang {
        Lang::Py => first_param_slice(&sig, false)
            .is_some_and(|p| matches!(leading_ident(&p), "self" | "cls")),
        Lang::Rs => first_param_slice(&sig, true).is_some_and(|p| is_rust_self_receiver(&p)),
        Lang::Ts => {
            sig.starts_with("func (")
                || sig.starts_with("func(")
                || first_param_slice(&sig, true).is_some_and(|p| leading_ident(&p) == "this")
                || body_lines
                    .iter()
                    .skip(1)
                    .any(|line| line_uses_js_this(line))
        }
    }
}

fn is_eligible_helper_fn(
    name: &str,
    body_lines: &[&str],
    lang: Lang,
    in_rust_trait_impl: bool,
) -> bool {
    !in_rust_trait_impl
        && !(name.starts_with("__") && name.ends_with("__"))
        && !EXCLUDED_HELPER_NAMES.contains(&name)
        && !is_instance_method(body_lines, lang)
}

const ANCHOR_STOPWORDS: &[&str] = &[
    "acc",
    "and",
    "and_then",
    "any",
    "arg",
    "args",
    "as",
    "as_mut",
    "as_ref",
    "as_str",
    "async",
    "await",
    "bool",
    "boolean",
    "break",
    "buf",
    "case",
    "catch",
    "char",
    "class",
    "clone",
    "cls",
    "cnt",
    "collect",
    "const",
    "continue",
    "crate",
    "cur",
    "data",
    "def",
    "default",
    "delete",
    "dict",
    "elif",
    "else",
    "enum",
    "err",
    "except",
    "expect",
    "export",
    "f32",
    "f64",
    "false",
    "filter",
    "finally",
    "float",
    "fn",
    "for",
    "from",
    "func",
    "function",
    "get",
    "i16",
    "i32",
    "i64",
    "i8",
    "idx",
    "if",
    "impl",
    "import",
    "in",
    "instanceof",
    "int",
    "into",
    "into_iter",
    "is",
    "is_empty",
    "is_err",
    "is_none",
    "is_ok",
    "is_some",
    "isize",
    "item",
    "items",
    "iter",
    "key",
    "keys",
    "len",
    "let",
    "list",
    "loop",
    "map",
    "map_or",
    "match",
    "mod",
    "move",
    "mut",
    "new",
    "next",
    "nil",
    "none",
    "not",
    "null",
    "num",
    "number",
    "obj",
    "ok",
    "ok_or",
    "option",
    "or",
    "out",
    "pass",
    "prev",
    "pub",
    "push",
    "raise",
    "ref",
    "res",
    "result",
    "ret",
    "return",
    "row",
    "rows",
    "self",
    "set",
    "some",
    "static",
    "str",
    "string",
    "struct",
    "super",
    "switch",
    "temp",
    "this",
    "throw",
    "tmp",
    "to_owned",
    "to_string",
    "trait",
    "true",
    "try",
    "tuple",
    "type",
    "typeof",
    "u16",
    "u32",
    "u64",
    "u8",
    "undefined",
    "unwrap",
    "unwrap_or",
    "unwrap_or_else",
    "use",
    "usize",
    "val",
    "value",
    "values",
    "var",
    "vec",
    "void",
    "where",
    "while",
    "with",
    "yield",
];

fn is_anchor_stopword(tok: &str) -> bool {
    ANCHOR_STOPWORDS.binary_search(&tok).is_ok()
}

fn push_string_anchor(raw: &str, out: &mut Vec<String>) {
    let trimmed = raw.trim().to_ascii_lowercase();
    if !(3..=48).contains(&trimmed.len()) {
        return;
    }
    let alnum = trimmed.bytes().filter(u8::is_ascii_alphanumeric).count();
    let alpha = trimmed.bytes().filter(u8::is_ascii_alphabetic).count();
    if alnum >= 2 && alpha >= 1 {
        out.push(format!("str:{trimmed}"));
    }
}

struct AnchorScanner<'a> {
    raw: &'a str,
    lang: Lang,
    quotes: &'static [u8],
    pos: usize,
}

impl<'a> AnchorScanner<'a> {
    fn read_ident(&mut self, out: &mut Vec<String>) {
        let bytes = self.raw.as_bytes();
        let start = self.pos;
        let end = start + leading_ident(&self.raw[start..]).len();
        self.pos = end;
        let member = (start > 0 && bytes[start - 1] == b'.')
            || (start >= 2 && bytes[start - 2] == b':' && bytes[start - 1] == b':');
        let min_len = if member || bytes.get(end) == Some(&b'(') {
            2
        } else {
            3
        };
        let lower = self.raw[start..end].to_ascii_lowercase();
        if lower.trim_start_matches('_').len() >= min_len && !is_anchor_stopword(&lower) {
            out.push(lower);
        }
    }

    fn collect(mut self, out: &mut Vec<String>) {
        let bytes = self.raw.as_bytes();
        while self.pos < bytes.len() {
            let b = bytes[self.pos];
            let comment = if self.lang == Lang::Py {
                b == b'#'
            } else {
                b == b'/' && bytes.get(self.pos + 1) == Some(&b'/')
            };
            if comment {
                return;
            }
            if self.quotes.contains(&b) {
                let end = scan_quoted_end(bytes, self.pos, b);
                let inner_end =
                    end.saturating_sub(usize::from(end > self.pos + 1 && bytes[end - 1] == b));
                push_string_anchor(&self.raw[self.pos + 1..inner_end], out);
                self.pos = end;
            } else if self.lang == Lang::Rs
                && let Some(next) = rust_char_literal_end(bytes, self.pos)
            {
                self.pos = next;
            } else if b.is_ascii_alphabetic() || b == b'_' {
                self.read_ident(out);
            } else {
                self.pos += 1;
            }
        }
    }
}

fn extract_anchor_tokens(stmts: &[(usize, &str)], lang: Lang) -> Vec<String> {
    let quotes: &'static [u8] = match lang {
        Lang::Py => b"\"'",
        Lang::Ts => b"\"'`",
        Lang::Rs => b"\"",
    };
    let mut tokens = Vec::new();
    for &(_, raw) in stmts {
        AnchorScanner {
            raw,
            lang,
            quotes,
            pos: 0,
        }
        .collect(&mut tokens);
    }
    tokens.sort_unstable();
    tokens.dedup();
    tokens
}

fn shared_anchor_count(left: &[String], right: &[String]) -> usize {
    let (mut i, mut j, mut shared) = (0, 0, 0);
    while i < left.len() && j < right.len() {
        match left[i].cmp(&right[j]) {
            std::cmp::Ordering::Equal => {
                shared += 1;
                i += 1;
                j += 1;
            }
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
        }
    }
    shared
}

fn required_similarity_for_window(
    win_len: usize,
    win_anchors: &[String],
    helper: &HelperSketch,
) -> Option<f32> {
    if helper.stmt_count == 0 {
        return None;
    }
    let min_len = helper.stmt_count * 6 / 10;
    let max_len = (helper.stmt_count * 16).div_ceil(10);
    let max_diff = 6.max(helper.stmt_count / 2);
    if win_len < min_len || win_len > max_len || win_len.abs_diff(helper.stmt_count) > max_diff {
        return None;
    }
    let shared = shared_anchor_count(win_anchors, &helper.anchor_tokens);
    if shared >= INLINE_MIN_SHARED_ANCHORS {
        return Some(INLINE_REINVENTION_THRESHOLD);
    }
    let union = win_anchors.len() + helper.anchor_tokens.len() - shared;
    let jaccard = if union == 0 {
        0.0
    } else {
        shared as f32 / union as f32
    };
    (shared >= INLINE_FALLBACK_SHARED_ANCHORS && jaccard >= INLINE_FALLBACK_JACCARD)
        .then_some(INLINE_FALLBACK_SIMILARITY)
}

fn extract_body_statements<'a>(
    start_line: usize,
    body_lines: &[&'a str],
    lang: Lang,
) -> Vec<(usize, &'a str)> {
    let body_start = body_lines
        .iter()
        .position(|raw| match lang {
            Lang::Py => raw
                .split('#')
                .next()
                .unwrap_or(raw)
                .trim_end()
                .ends_with(':'),
            Lang::Ts | Lang::Rs => raw.split("//").next().unwrap_or(raw).contains('{'),
        })
        .map_or_else(|| 1.min(body_lines.len()), |idx| idx + 1);
    let mut stmts: Vec<(usize, &'a str)> = body_lines[body_start..]
        .iter()
        .enumerate()
        .filter_map(|(offset, &raw)| {
            let trimmed = raw.trim();
            let comment = if lang == Lang::Py {
                trimmed.starts_with('#')
            } else {
                trimmed.starts_with("//") || trimmed.starts_with("/*")
            };
            (!trimmed.is_empty() && !comment).then_some((start_line + body_start + offset, raw))
        })
        .collect();
    if lang != Lang::Py
        && stmts
            .last()
            .is_some_and(|(_, line)| matches!(line.trim(), "}" | "};"))
    {
        stmts.pop();
    }
    stmts
}

fn line_calls_symbol(line: &str, symbol: &str, lang: Lang) -> bool {
    let code = match lang {
        Lang::Py => line.split('#').next().unwrap_or(line),
        Lang::Ts | Lang::Rs => line.split("//").next().unwrap_or(line),
    };
    let sym = symbol.as_bytes();
    if sym.is_empty() || code.len() <= sym.len() {
        return false;
    }
    let bytes = code.as_bytes();
    let mut idx = 0;
    while let Some(rel) = code[idx..].find(symbol) {
        let pos = idx + rel;
        let end = pos + sym.len();
        let before_ok =
            pos == 0 || !(bytes[pos - 1].is_ascii_alphanumeric() || bytes[pos - 1] == b'_');
        let rest = &code[end..];
        let after_ok = rest.starts_with('(')
            || (lang == Lang::Rs && rest.starts_with("::<") && rest.contains('('));
        if before_ok && after_ok {
            return true;
        }
        idx = pos + 1;
    }
    false
}

fn join_statement_lines(stmts: &[(usize, &str)]) -> String {
    stmts
        .iter()
        .map(|(_, line)| *line)
        .collect::<Vec<_>>()
        .join("\n")
}

fn build_helper_sketch(
    file: &str,
    shape: crate::shape::FunctionShape,
    body_lines: &[&str],
    lang: Lang,
    in_trait: bool,
) -> Option<HelperSketch> {
    if !(INLINE_HELPER_MIN_SLOC..=INLINE_HELPER_MAX_SLOC).contains(&shape.sloc)
        || !is_eligible_helper_fn(&shape.name, body_lines, lang, in_trait)
    {
        return None;
    }
    let stmts = extract_body_statements(shape.line, body_lines, lang);
    let anchor_tokens = extract_anchor_tokens(&stmts, lang);
    if stmts.is_empty() || anchor_tokens.len() < INLINE_FALLBACK_SHARED_ANCHORS {
        return None;
    }
    let (signature, distinct_features) =
        function_signature_with_support(&join_statement_lines(&stmts), lang);
    (distinct_features >= INLINE_MIN_DISTINCT_FEATURES).then(|| HelperSketch {
        name: shape.name,
        file: file.to_string(),
        line: shape.line,
        sloc: shape.sloc,
        distinct_features,
        signature,
        lang,
        stmt_count: stmts.len(),
        anchor_tokens,
    })
}

/// Indexes eligible repo helper functions with `6..=40` SLOC and `>= 28` distinct HDC features.
pub fn index_helper_sketches(files: &[(String, String)]) -> Vec<HelperSketch> {
    let mut sketches = Vec::new();
    for (file, text) in files {
        let Some(lang) = (text.len() <= MAX_HELPER_FILE_BYTES && is_eligible_helper_file(file))
            .then(|| detect_lang(file))
            .flatten()
        else {
            continue;
        };
        let lines = py::splitlines(text, false);
        let trait_lines = (lang == Lang::Rs).then(|| rust_trait_impl_lines(&lines));
        let in_trait = |line: usize| {
            trait_lines
                .as_ref()
                .and_then(|flags| flags.get(line.saturating_sub(1)).copied())
                .unwrap_or(false)
        };
        sketches.extend(
            extract_function_bodies(&lines)
                .into_iter()
                .filter_map(|(shape, body)| {
                    let flagged = in_trait(shape.line);
                    build_helper_sketch(file, shape, body, lang, flagged)
                }),
        );
    }
    sketches
}

fn scan_window_against_helpers(
    target_fn: &str,
    window: &[(usize, &str)],
    lang: Lang,
    candidates: &[&HelperSketch],
    out: &mut Vec<InlineReinventionHit>,
) {
    let win_anchors = extract_anchor_tokens(window, lang);
    if win_anchors.len() < INLINE_FALLBACK_SHARED_ANCHORS {
        return;
    }
    let matched: Vec<(&HelperSketch, f32)> = candidates
        .iter()
        .filter_map(|&h| {
            required_similarity_for_window(window.len(), &win_anchors, h)
                .map(|min_sim| (h, min_sim))
        })
        .collect();
    if matched.is_empty() {
        return;
    }
    let (sig, distinct) = function_signature_with_support(&join_statement_lines(window), lang);
    if distinct < INLINE_MIN_DISTINCT_FEATURES {
        return;
    }
    let (start_line, end_line) = (window[0].0, window[window.len() - 1].0);
    out.extend(matched.into_iter().filter_map(|(helper, min_sim)| {
        let similarity = signature_similarity(&sig, &helper.signature);
        (similarity >= min_sim).then(|| InlineReinventionHit {
            target_fn: target_fn.to_string(),
            window_start_line: start_line,
            window_end_line: end_line,
            helper_name: helper.name.clone(),
            helper_file: helper.file.clone(),
            helper_line: helper.line,
            similarity,
        })
    }));
}

fn scan_function_windows(
    target_fn: &str,
    stmts: &[(usize, &str)],
    lang: Lang,
    candidates: &[&HelperSketch],
    out: &mut Vec<InlineReinventionHit>,
) {
    let max_win = INLINE_WINDOW_MAX_LINES.min(stmts.len());
    for win_len in INLINE_WINDOW_MIN_LINES..=max_win {
        for window in stmts.windows(win_len) {
            scan_window_against_helpers(target_fn, window, lang, candidates, out);
        }
    }
}

fn dedup_overlapping_hits(mut hits: Vec<InlineReinventionHit>) -> Vec<InlineReinventionHit> {
    hits.sort_by(|a, b| {
        b.similarity
            .total_cmp(&a.similarity)
            .then_with(|| {
                (b.window_end_line - b.window_start_line)
                    .cmp(&(a.window_end_line - a.window_start_line))
            })
            .then_with(|| a.window_start_line.cmp(&b.window_start_line))
            .then_with(|| a.helper_file.cmp(&b.helper_file))
            .then_with(|| a.helper_name.cmp(&b.helper_name))
    });
    let mut kept: Vec<InlineReinventionHit> = Vec::new();
    let mut seen_fns: HashSet<String> = HashSet::new();
    for hit in hits {
        if !seen_fns.insert(hit.target_fn.clone()) {
            continue;
        }
        kept.push(hit);
        if kept.len() >= MAX_INLINE_HITS_PER_FILE {
            break;
        }
    }
    kept.sort_by(|a, b| {
        a.window_start_line
            .cmp(&b.window_start_line)
            .then_with(|| a.window_end_line.cmp(&b.window_end_line))
            .then_with(|| a.target_fn.cmp(&b.target_fn))
            .then_with(|| a.helper_file.cmp(&b.helper_file))
            .then_with(|| a.helper_name.cmp(&b.helper_name))
    });
    kept
}

fn extract_unchanged_bodies(before: Option<&str>) -> HashSet<(String, String)> {
    before
        .map(|prev| {
            let prev_lines = py::splitlines(prev, false);
            extract_function_bodies(&prev_lines)
                .into_iter()
                .map(|(shape, body_lines)| (shape.name, body_lines.join("\n")))
                .collect()
        })
        .unwrap_or_default()
}

/// Finds sub-function statement windows (`8..=15` lines) resembling repo helpers in changed or added functions.
pub fn find_inline_reinventions_for_diff(
    path: &str,
    before: Option<&str>,
    after: &str,
    helpers: &[HelperSketch],
) -> Vec<InlineReinventionHit> {
    let Some(lang) = (!is_test_source_path(path))
        .then(|| detect_lang(path))
        .flatten()
    else {
        return Vec::new();
    };
    let eligible: Vec<&HelperSketch> = helpers
        .iter()
        .filter(|h| {
            h.file != path
                && h.lang == lang
                && h.distinct_features >= INLINE_MIN_DISTINCT_FEATURES
                && h.stmt_count > 0
                && h.anchor_tokens.len() >= INLINE_FALLBACK_SHARED_ANCHORS
        })
        .collect();
    if eligible.is_empty() {
        return Vec::new();
    }
    let unchanged = extract_unchanged_bodies(before);
    let lines = py::splitlines(after, false);
    let mut raw_hits = Vec::new();
    for (shape, body_lines) in extract_function_bodies(&lines) {
        let stmts = extract_body_statements(shape.line, body_lines, lang);
        if stmts.len() < INLINE_WINDOW_MIN_LINES
            || unchanged.contains(&(shape.name.clone(), body_lines.join("\n")))
        {
            continue;
        }
        let fn_anchors = extract_anchor_tokens(&stmts, lang);
        let candidates: Vec<&HelperSketch> = eligible
            .iter()
            .copied()
            .filter(|h| {
                shared_anchor_count(&fn_anchors, &h.anchor_tokens) >= INLINE_FALLBACK_SHARED_ANCHORS
                    && !stmts
                        .iter()
                        .any(|(_, line)| line_calls_symbol(line, &h.name, lang))
            })
            .collect();
        if !candidates.is_empty() {
            scan_function_windows(&shape.name, &stmts, lang, &candidates, &mut raw_hits);
        }
    }
    dedup_overlapping_hits(raw_hits)
}

/// Finds sub-function statement windows (`8..=15` lines) that resemble existing repo helpers.
pub fn find_inline_reinventions(
    path: &str,
    text: &str,
    helpers: &[HelperSketch],
) -> Vec<InlineReinventionHit> {
    find_inline_reinventions_for_diff(path, None, text, helpers)
}

/// Formats inline-reinvention hits as advisory-only Loki diagnostics.
pub fn format_inline_reinvention_advisories(
    path: &str,
    hits: &[InlineReinventionHit],
) -> Vec<String> {
    hits.iter()
        .map(|h| {
            format!(
                "{path}:{}: loki/inline-reinvention: lines {}-{} in `{}` resemble existing helper `{}` ({}:{}, sim {:.2}) | Advisory: consider reusing `{}`.",
                h.window_start_line,
                h.window_start_line,
                h.window_end_line,
                h.target_fn,
                h.helper_name,
                h.helper_file,
                h.helper_line,
                h.similarity,
                h.helper_name,
            )
        })
        .collect()
}

fn head_path_priority(path: &str, exclude_dir: Option<&str>) -> u8 {
    let dir = path.rsplit_once('/').map_or("", |(d, _)| d);
    if exclude_dir.is_some_and(|ed| dir == ed) {
        return 0;
    }
    let lower = path.to_ascii_lowercase();
    if lower.contains("util")
        || lower.contains("helper")
        || lower.contains("common")
        || lower.contains("shared")
    {
        1
    } else {
        2
    }
}

fn list_head_helper_paths(
    root: &Path,
    exclude_rel: &str,
    langs: &[Lang],
    deadline: Deadline,
) -> Vec<String> {
    if langs.is_empty() {
        return Vec::new();
    }
    let Ok(raw) = git_output(
        root,
        &["ls-tree", "-r", "--name-only", "-z", "HEAD"],
        deadline,
        None,
    ) else {
        return Vec::new();
    };
    let exclude_owned = exclude_rel.replace('\\', "/");
    let exclude_norm = exclude_owned.trim_start_matches("./");
    let exclude_dir =
        (!exclude_norm.is_empty()).then(|| exclude_norm.rsplit_once('/').map_or("", |(d, _)| d));
    let mut rels: Vec<String> = raw
        .split(|&b| b == 0)
        .filter(|entry| !entry.is_empty())
        .map(|entry| String::from_utf8_lossy(entry).into_owned())
        .filter(|rel| {
            rel != exclude_norm
                && is_eligible_helper_file(rel)
                && detect_lang(rel).is_some_and(|lang| langs.contains(&lang))
        })
        .collect();
    rels.sort_by(|a, b| {
        head_path_priority(a, exclude_dir)
            .cmp(&head_path_priority(b, exclude_dir))
            .then_with(|| a.cmp(b))
    });
    rels.truncate(MAX_HEAD_HELPER_FILES);
    rels
}

/// Loads helper sketches from committed `HEAD` tracked sources restricted to `langs`.
pub fn load_head_helper_sketches_for_langs(
    root: &Path,
    exclude_rel: &str,
    langs: &[Lang],
) -> Vec<HelperSketch> {
    let deadline = Deadline::after(4.0);
    let rels = list_head_helper_paths(root, exclude_rel, langs, deadline);
    if rels.is_empty() {
        return Vec::new();
    }
    let refs: Vec<&str> = rels.iter().map(String::as_str).collect();
    let Ok(mut blobs) = texts_at(root, "HEAD", &refs, deadline) else {
        return Vec::new();
    };
    let files: Vec<(String, String)> = rels
        .into_iter()
        .filter_map(|rel| {
            blobs
                .remove(&rel)
                .filter(|text| text.len() <= MAX_HELPER_FILE_BYTES)
                .map(|text| (rel, text))
        })
        .collect();
    index_helper_sketches(&files)
}

/// Loads helper sketches from committed `HEAD` tracked sources, excluding `exclude_rel` and tests.
pub fn load_head_helper_sketches(root: &Path, exclude_rel: &str) -> Vec<HelperSketch> {
    load_head_helper_sketches_for_langs(root, exclude_rel, &[Lang::Py, Lang::Ts, Lang::Rs])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renamed_near_clone() {
        let source = "\
def process_orders(records, limit):
    total = 0
    accepted = []
    for item in records:
        if item.amount <= 0:
            continue
        if item.amount > limit:
            continue
        total += item.amount
        accepted.append(item.id)
    return total, accepted

def process_invoices(entries, cap):
    running = 0
    kept = []
    for row in entries:
        if row.amount <= 0:
            continue
        if row.amount > cap:
            continue
        running += row.amount
        kept.append(row.id)
    return running, kept

def parse_header(raw_line):
    if ':' not in raw_line:
        raise ValueError('missing colon')
    key, value = raw_line.split(':', 1)
    key = key.strip().lower()
    value = value.strip()
    if not key:
        raise ValueError('empty key')
    if not value:
        raise ValueError('empty value')
    return {key: value}
";
        let hits = find_hdc_clones("billing.py", source);
        assert_eq!(hits.len(), 1, "expected exactly 1 clone pair: {hits:?}");
        assert!(hits[0].contains("process_invoices") && hits[0].contains("process_orders"));
    }

    #[test]
    fn incremental_add_and_remove_is_exact() {
        let mut sketch = SignSketch::default();
        let baseline = sketch.signature();
        sketch.add(0x1234_5678_9abc_def0, 1);
        sketch.add(0x1234_5678_9abc_def0, -1);
        assert_eq!(sketch.signature(), baseline);
    }

    const SAMPLE_HELPER_PY: &str = "\
def summarize_valid_orders(records, limit):
    total = 0
    accepted = []
    rejected = 0
    for item in records:
        if item.amount <= 0:
            rejected += 1
            continue
        if item.amount > limit:
            rejected += 1
            continue
        if item.status == 'void':
            continue
        total += item.amount
        accepted.append(item.id)
    return total, accepted, rejected
";

    const SAMPLE_INLINED_TARGET_PY: &str = "\
def handle_settlement_batch(batch, cfg, logger):
    logger.info('starting batch')
    batch_id = batch.id
    if not batch_id:
        raise ValueError('missing batch id')
    cap = cfg.max_amount
    currency = cfg.currency.upper()
    headers = {'batch': batch_id, 'currency': currency}
    running = 0
    kept = []
    skipped = 0
    for row in batch.entries:
        if row.amount <= 0:
            skipped += 1
            continue
        if row.amount > cap:
            skipped += 1
            continue
        if row.status == 'void':
            continue
        running += row.amount
        kept.append(row.id)
    report = {'headers': headers, 'sum': running, 'ids': kept, 'skipped': skipped}
    if running == 0:
        logger.warning('empty settlement')
        return report
    logger.info('finished batch')
    return report
";

    fn sample_helpers() -> Vec<HelperSketch> {
        index_helper_sketches(&[(
            "src/domain/helpers.py".to_string(),
            SAMPLE_HELPER_PY.to_string(),
        )])
    }

    #[test]
    fn inline_reinvention_catches_inlined_block_in_larger_function() {
        let helpers = sample_helpers();
        assert_eq!(helpers.len(), 1, "expected 1 indexed helper: {helpers:?}");
        assert!(helpers[0].distinct_features >= MIN_DISTINCT_FEATURES);

        let hits = find_inline_reinventions(
            "src/domain/settlement.py",
            SAMPLE_INLINED_TARGET_PY,
            &helpers,
        );
        assert_eq!(hits.len(), 1, "expected 1 deduplicated hit: {hits:?}");
        let hit = &hits[0];
        assert_eq!(
            (
                hit.target_fn.as_str(),
                hit.helper_name.as_str(),
                hit.helper_file.as_str(),
                hit.helper_line,
            ),
            (
                "handle_settlement_batch",
                "summarize_valid_orders",
                "src/domain/helpers.py",
                1,
            )
        );
        assert!(
            hit.similarity >= INLINE_REINVENTION_THRESHOLD
                && hit.window_start_line >= 9
                && hit.window_end_line <= 23,
            "unexpected hit bounds or similarity: {hit:?}"
        );

        let advisories = format_inline_reinvention_advisories("src/domain/settlement.py", &hits);
        let expected = format!(
            "src/domain/settlement.py:{}: loki/inline-reinvention: lines {}-{} in `handle_settlement_batch` resemble existing helper `summarize_valid_orders` (src/domain/helpers.py:1, sim {:.2}) | Advisory: consider reusing `summarize_valid_orders`.",
            hit.window_start_line, hit.window_start_line, hit.window_end_line, hit.similarity
        );
        assert_eq!(advisories, vec![expected]);
    }

    #[test]
    fn inline_reinvention_rejects_low_distinct_feature_boilerplate() {
        let assignments: String = (1..=10)
            .map(|i| format!("    cfg.field_{i} = {i}\n"))
            .collect();
        let helper_src = format!("def init_defaults(cfg):\n{assignments}");
        let extra: String = (1..=6)
            .map(|i| format!("    state.slot_{i} = {i}\n"))
            .collect();
        let target_src =
            format!("def setup_runner(cfg, state):\n{assignments}{extra}    return cfg\n");

        let (sig, distinct) = function_signature_with_support(&assignments, Lang::Py);
        assert!(
            distinct < MIN_DISTINCT_FEATURES,
            "boilerplate body must have < {MIN_DISTINCT_FEATURES} distinct features, got {distinct}"
        );
        assert!(index_helper_sketches(&[("src/boilerplate.py".into(), helper_src)]).is_empty());

        let synthetic = HelperSketch {
            name: "init_defaults".into(),
            file: "src/boilerplate.py".into(),
            line: 1,
            sloc: 11,
            distinct_features: INLINE_MIN_DISTINCT_FEATURES,
            signature: sig,
            lang: Lang::Py,
            stmt_count: 10,
            anchor_tokens: (1..=10).map(|i| format!("field_{i}")).collect(),
        };
        let hits = find_inline_reinventions("src/runner.py", &target_src, &[synthetic]);
        assert!(
            hits.is_empty(),
            "low-support window must produce 0 hits: {hits:?}"
        );
    }

    #[test]
    fn inline_reinvention_guardrails_skip_existing_calls_and_tests() {
        let helpers = sample_helpers();
        let reusing = SAMPLE_INLINED_TARGET_PY.replace(
            "logger.info('finished batch')",
            "extra = summarize_valid_orders(batch.entries, cap)",
        );
        assert!(
            find_inline_reinventions("src/domain/settlement.py", &reusing, &helpers).is_empty(),
            "target already calling helper must produce 0 hits"
        );
        assert!(
            find_inline_reinventions(
                "tests/test_settlement.py",
                SAMPLE_INLINED_TARGET_PY,
                &helpers
            )
            .is_empty(),
            "test path must produce 0 hits"
        );
    }

    #[test]
    fn load_head_helper_sketches_reads_committed_head_and_excludes_target() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let run_git = |args: &[&str]| {
            let status = std::process::Command::new("git")
                .args(args)
                .current_dir(root)
                .env("GIT_AUTHOR_NAME", "Test")
                .env("GIT_AUTHOR_EMAIL", "test@example.com")
                .env("GIT_COMMITTER_NAME", "Test")
                .env("GIT_COMMITTER_EMAIL", "test@example.com")
                .status()
                .expect("git should run");
            assert!(status.success(), "git {args:?} failed");
        };
        run_git(&["init", "-q"]);
        run_git(&["config", "user.name", "Test"]);
        run_git(&["config", "user.email", "test@example.com"]);
        std::fs::create_dir_all(root.join("src/domain")).unwrap();
        std::fs::write(root.join("src/domain/helpers.py"), SAMPLE_HELPER_PY).unwrap();
        std::fs::write(
            root.join("src/domain/settlement.py"),
            SAMPLE_INLINED_TARGET_PY,
        )
        .unwrap();
        run_git(&["add", "."]);
        run_git(&["commit", "-q", "-m", "init"]);

        let sketches = load_head_helper_sketches(root, "src/domain/settlement.py");
        assert_eq!(sketches.len(), 1);
        assert_eq!(
            (sketches[0].name.as_str(), sketches[0].file.as_str()),
            ("summarize_valid_orders", "src/domain/helpers.py")
        );
    }

    #[test]
    fn excludes_rust_trait_impls_entrypoints_and_non_helper_paths() {
        let rust_src = r#"
use std::fmt;

struct Suggestion {
    title: String,
    detail: String,
    score: usize,
}

impl fmt::Display for Suggestion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut emitted = 0usize;
        if self.title.is_empty() {
            return write!(f, "untitled");
        }
        if self.score == 0 {
            emitted += 1;
            return write!(f, "{}: {}", self.title, emitted);
        }
        if self.detail.is_empty() {
            return write!(f, "{} ({})", self.title, self.score);
        }
        write!(f, "{} - {} [{}]", self.title, self.detail, self.score)
    }
}

trait CustomReport {
    fn format_report(title: &str, detail: &str, score: usize) -> String;
}

impl CustomReport for Suggestion {
    fn format_report(title: &str, detail: &str, score: usize) -> String {
        let mut out = String::new();
        if title.is_empty() {
            out.push_str("untitled");
        } else if score == 0 {
            out.push_str("zero");
        } else if detail.is_empty() {
            out.push_str(title);
        } else {
            out.push_str(detail);
        }
        out
    }
}

fn main() {
    let mut total = 0usize;
    let mut accepted = Vec::new();
    for amount in [10usize, 20, 30] {
        if amount == 0 {
            continue;
        }
        if amount > 100 {
            continue;
        }
        total += amount;
        accepted.push(amount);
    }
    println!("{total}:{}", accepted.len());
}
"#;
        let trait_flags = rust_trait_impl_lines(&py::splitlines(rust_src, false));
        assert!(
            trait_flags.iter().any(|&f| f),
            "must detect trait impl lines"
        );

        let indexed = index_helper_sketches(&[
            ("src/suggestion.rs".into(), rust_src.into()),
            ("examples/bench_impact_jepa.rs".into(), rust_src.into()),
            ("examples/helper.py".into(), SAMPLE_HELPER_PY.into()),
            ("scripts/gen.py".into(), SAMPLE_HELPER_PY.into()),
            ("benches/perf.py".into(), SAMPLE_HELPER_PY.into()),
            ("fixtures/sample.py".into(), SAMPLE_HELPER_PY.into()),
            ("web/bundle.min.js".into(), "function foo() {}".into()),
            (
                "src/types.d.ts".into(),
                "export function foo(): void {}".into(),
            ),
        ]);
        assert!(
            indexed.is_empty(),
            "trait impls, main, and non-helper paths must not be indexed: {indexed:?}"
        );
    }

    #[test]
    fn excludes_instance_methods_and_dunders_across_languages() {
        let py_method = "\
class TokenRestrictions:
    def abbreviated(self, datasette):
        total = 0
        accepted = []
        rejected = 0
        for item in datasette.actions:
            if item.amount <= 0:
                rejected += 1
                continue
            if item.amount > 10:
                rejected += 1
                continue
            if item.status == 'void':
                continue
            total += item.amount
            accepted.append(item.id)
        return total, accepted, rejected

    def __repr__(self):
        return 'TokenRestrictions'
";
        let rs_method = r#"
impl Ledger {
    fn summarize_valid_orders(&self, records: &[Order], limit: i64) -> (i64, Vec<String>, usize) {
        let mut total = 0;
        let mut accepted = Vec::new();
        let mut rejected = 0;
        for item in records {
            if item.amount <= 0 {
                rejected += 1;
                continue;
            }
            if item.amount > limit {
                rejected += 1;
                continue;
            }
            if item.status == "void" {
                continue;
            }
            total += item.amount;
            accepted.push(item.id.clone());
        }
        (total, accepted, rejected)
    }
}
"#;
        let ts_method = "\
class Ledger {
    summarizeOrders(records, limit) {
        let total = 0;
        let accepted = [];
        let rejected = 0;
        for (const item of records) {
            if (item.amount <= 0) {
                rejected += 1;
                continue;
            }
            if (item.amount > limit) {
                rejected += 1;
                continue;
            }
            if (item.status === this.voidStatus) {
                continue;
            }
            total += item.amount;
            accepted.push(item.id);
        }
        return [total, accepted, rejected];
    }
}
";
        assert!(!is_eligible_helper_fn(
            "abbreviated",
            &py::splitlines(py_method, false)[1..],
            Lang::Py,
            false
        ));
        let indexed = index_helper_sketches(&[
            ("datasette/tokens.py".into(), py_method.into()),
            ("src/ledger.rs".into(), rs_method.into()),
            ("src/ledger.ts".into(), ts_method.into()),
        ]);
        assert!(
            indexed.is_empty(),
            "instance methods and dunders must not be indexed: {indexed:?}"
        );
    }

    #[test]
    fn rejects_unrelated_structural_collision_with_zero_domain_overlap() {
        let helpers = sample_helpers();
        let unrelated = "\
def parse_byte_range(header, max_bytes):
    offset = 0
    chunks = []
    errors = 0
    for part in header.segments:
        if part.length <= 0:
            errors += 1
            continue
        if part.length > max_bytes:
            errors += 1
            continue
        if part.encoding == 'chunked':
            continue
        offset += part.length
        chunks.append(part.span)
    return offset, chunks, errors
";
        let hits = find_inline_reinventions("src/http/range.py", unrelated, &helpers);
        assert!(
            hits.is_empty(),
            "structurally similar function with unrelated domain anchors must not be flagged: {hits:?}"
        );
    }

    #[test]
    fn diff_scoped_scan_skips_unchanged_functions_and_flags_new_ones() {
        let helpers = sample_helpers();
        let hits_unchanged = find_inline_reinventions_for_diff(
            "src/domain/settlement.py",
            Some(SAMPLE_INLINED_TARGET_PY),
            SAMPLE_INLINED_TARGET_PY,
            &helpers,
        );
        assert!(
            hits_unchanged.is_empty(),
            "unchanged function body must be skipped in diff scan: {hits_unchanged:?}"
        );

        let before = "def ping():\n    return 1\n";
        let hits_added = find_inline_reinventions_for_diff(
            "src/domain/settlement.py",
            Some(before),
            SAMPLE_INLINED_TARGET_PY,
            &helpers,
        );
        assert_eq!(
            hits_added.len(),
            1,
            "newly added reinvention must be flagged: {hits_added:?}"
        );
    }

    #[test]
    fn caps_hits_to_one_per_function_and_three_per_file() {
        let helpers = sample_helpers();
        let make_fn = |idx: usize| {
            format!(
                "def batch_worker_{idx}(batch, cap):\n\
                 \x20   running = 0\n\
                 \x20   kept = []\n\
                 \x20   skipped = 0\n\
                 \x20   for row in batch.entries:\n\
                 \x20       if row.amount <= 0:\n\
                 \x20           skipped += 1\n\
                 \x20           continue\n\
                 \x20       if row.amount > cap:\n\
                 \x20           skipped += 1\n\
                 \x20           continue\n\
                 \x20       if row.status == 'void':\n\
                 \x20           continue\n\
                 \x20       running += row.amount\n\
                 \x20       kept.append(row.id)\n\
                 \x20   return running, kept, skipped\n\n"
            )
        };
        let target: String = (0..5).map(make_fn).collect();
        let hits = find_inline_reinventions("src/domain/many.py", &target, &helpers);
        assert_eq!(
            hits.len(),
            MAX_INLINE_HITS_PER_FILE,
            "file must be capped at {MAX_INLINE_HITS_PER_FILE} hits: {hits:?}"
        );
        let unique_fns: HashSet<&str> = hits.iter().map(|h| h.target_fn.as_str()).collect();
        assert_eq!(
            unique_fns.len(),
            hits.len(),
            "at most 1 hit per target function"
        );
    }

    #[test]
    fn load_head_helper_sketches_for_langs_filters_languages_and_oversized_files() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let run_git = |args: &[&str]| {
            let status = std::process::Command::new("git")
                .args(args)
                .current_dir(root)
                .env("GIT_AUTHOR_NAME", "Test")
                .env("GIT_AUTHOR_EMAIL", "test@example.com")
                .env("GIT_COMMITTER_NAME", "Test")
                .env("GIT_COMMITTER_EMAIL", "test@example.com")
                .status()
                .expect("git should run");
            assert!(status.success(), "git {args:?} failed");
        };
        run_git(&["init", "-q"]);
        run_git(&["config", "user.name", "Test"]);
        run_git(&["config", "user.email", "test@example.com"]);
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/helpers.py"), SAMPLE_HELPER_PY).unwrap();
        let huge = format!(
            "{SAMPLE_HELPER_PY}\n# {}",
            "x".repeat(MAX_HELPER_FILE_BYTES + 1024)
        );
        std::fs::write(root.join("src/huge_helpers.py"), huge).unwrap();
        run_git(&["add", "."]);
        run_git(&["commit", "-q", "-m", "init"]);

        let rs_only = load_head_helper_sketches_for_langs(root, "", &[Lang::Rs]);
        assert!(
            rs_only.is_empty(),
            "rust-only load must skip python helpers"
        );

        let py_only = load_head_helper_sketches_for_langs(root, "", &[Lang::Py]);
        assert_eq!(
            py_only.len(),
            1,
            "oversized file must be skipped: {py_only:?}"
        );
        assert_eq!(py_only[0].file, "src/helpers.py");
    }

    #[test]
    fn static_js_helper_is_indexed_and_flagged_while_minified_is_excluded() {
        let create_token_js = r#"(() => {
  function makeElement(tag, className, text) {
    const node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (text !== undefined) {
      node.textContent = text;
    }
    return node;
  }
})();
"#;
        let api_explorer_js = r#"(() => {
  function makeElement(tag, className, text) {
    const el = document.createElement(tag);
    if (className) {
      el.className = className;
    }
    if (text !== undefined) {
      el.textContent = text;
    }
    return el;
  }
})();
"#;
        let helpers = index_helper_sketches(&[
            (
                "datasette/static/create-token.js".into(),
                create_token_js.into(),
            ),
            ("static/vendor.min.js".into(), create_token_js.into()),
        ]);
        assert!(
            helpers.iter().any(|h| {
                h.file == "datasette/static/create-token.js" && h.name == "makeElement"
            }),
            "static JS helper makeElement must be eligible and indexed: {helpers:?}"
        );
        assert!(
            !helpers.iter().any(|h| h.file == "static/vendor.min.js"),
            "minified static/vendor.min.js must remain excluded: {helpers:?}"
        );

        let full_hits = find_inline_reinventions(
            "datasette/static/api-explorer.js",
            api_explorer_js,
            &helpers,
        );
        assert_eq!(
            full_hits.len(),
            1,
            "duplicate makeElement must be flagged by find_inline_reinventions: {full_hits:?}"
        );
        assert_eq!(full_hits[0].target_fn, "makeElement");
        assert_eq!(full_hits[0].helper_name, "makeElement");
        assert_eq!(full_hits[0].helper_file, "datasette/static/create-token.js");

        let diff_hits = find_inline_reinventions_for_diff(
            "datasette/static/api-explorer.js",
            Some(
                "(() => {
  function init() { return 1; }
})();
",
            ),
            api_explorer_js,
            &helpers,
        );
        assert_eq!(
            diff_hits.len(),
            1,
            "duplicate makeElement must be flagged by find_inline_reinventions_for_diff: {diff_hits:?}"
        );
        assert_eq!(diff_hits[0].helper_name, "makeElement");
    }
}
