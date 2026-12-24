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
use std::path::Path;

/// Hypervector dimension in bits.
pub const SKETCH_BITS: usize = 1024;
/// Number of 64-bit words per binary signature (`128 B`).
pub const SKETCH_WORDS: usize = SKETCH_BITS / 64;

const MIN_CLONE_SLOC: usize = 10;
/// Minimum distinct structural features required to trust a 1024-bit SimHash signature.
pub const MIN_DISTINCT_FEATURES: usize = 24;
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
pub const INLINE_REINVENTION_THRESHOLD: f32 = 0.88;

const MAX_HEAD_HELPER_FILES: usize = 250;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperSketch {
    pub name: String,
    pub file: String,
    pub line: usize,
    pub sloc: usize,
    pub distinct_features: usize,
    pub signature: [u64; SKETCH_WORDS],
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

fn is_test_source_path(path: &str) -> bool {
    crate::testgate::is_test_path(path) || crate::hook::is_test_path(path)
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

/// Indexes non-test repo helper functions with `6..=40` SLOC and `>= 24` distinct HDC features.
pub fn index_helper_sketches(files: &[(String, String)]) -> Vec<HelperSketch> {
    let mut sketches = Vec::new();
    for (file, text) in files {
        let Some(lang) = (!is_test_source_path(file))
            .then(|| detect_lang(file))
            .flatten()
        else {
            continue;
        };
        let lines = py::splitlines(text, false);
        for (shape, body_lines) in extract_function_bodies(&lines) {
            if !(INLINE_HELPER_MIN_SLOC..=INLINE_HELPER_MAX_SLOC).contains(&shape.sloc) {
                continue;
            }
            let stmts = extract_body_statements(shape.line, body_lines, lang);
            if stmts.is_empty() {
                continue;
            }
            let (signature, distinct_features) =
                function_signature_with_support(&join_statement_lines(&stmts), lang);
            if distinct_features >= MIN_DISTINCT_FEATURES {
                sketches.push(HelperSketch {
                    name: shape.name,
                    file: file.clone(),
                    line: shape.line,
                    sloc: shape.sloc,
                    distinct_features,
                    signature,
                });
            }
        }
    }
    sketches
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
            let (sig, distinct) =
                function_signature_with_support(&join_statement_lines(window), lang);
            if distinct < MIN_DISTINCT_FEATURES {
                continue;
            }
            let start_line = window[0].0;
            let end_line = window[win_len - 1].0;
            out.extend(candidates.iter().filter_map(|helper| {
                let similarity = signature_similarity(&sig, &helper.signature);
                (similarity >= INLINE_REINVENTION_THRESHOLD).then(|| InlineReinventionHit {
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
    for hit in hits {
        let overlaps = kept.iter().any(|existing| {
            existing.target_fn == hit.target_fn
                && existing.helper_name == hit.helper_name
                && existing.window_start_line <= hit.window_end_line
                && hit.window_start_line <= existing.window_end_line
        });
        if !overlaps {
            kept.push(hit);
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

/// Finds sub-function statement windows (`8..=15` lines) that resemble existing repo helpers.
pub fn find_inline_reinventions(
    path: &str,
    text: &str,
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
                && h.distinct_features >= MIN_DISTINCT_FEATURES
                && detect_lang(&h.file).is_none_or(|hl| hl == lang)
        })
        .collect();
    if eligible.is_empty() {
        return Vec::new();
    }

    let lines = py::splitlines(text, false);
    let mut raw_hits = Vec::new();
    for (shape, body_lines) in extract_function_bodies(&lines) {
        let stmts = extract_body_statements(shape.line, body_lines, lang);
        if stmts.len() < INLINE_WINDOW_MIN_LINES {
            continue;
        }
        let candidates: Vec<&HelperSketch> = eligible
            .iter()
            .copied()
            .filter(|h| {
                !stmts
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

fn head_path_priority(path: &str, exclude_dir: &str) -> u8 {
    let dir = path.rsplit_once('/').map_or("", |(d, _)| d);
    if dir == exclude_dir {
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

fn list_head_helper_paths(root: &Path, exclude_rel: &str, deadline: Deadline) -> Vec<String> {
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
    let exclude_dir = exclude_norm.rsplit_once('/').map_or("", |(d, _)| d);
    let mut rels: Vec<String> = raw
        .split(|&b| b == 0)
        .filter(|entry| !entry.is_empty())
        .map(|entry| String::from_utf8_lossy(entry).into_owned())
        .filter(|rel| {
            rel != exclude_norm && !is_test_source_path(rel) && detect_lang(rel).is_some()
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

/// Loads helper sketches from committed `HEAD` tracked sources, excluding `exclude_rel` and tests.
pub fn load_head_helper_sketches(root: &Path, exclude_rel: &str) -> Vec<HelperSketch> {
    let deadline = Deadline::after(4.0);
    let rels = list_head_helper_paths(root, exclude_rel, deadline);
    if rels.is_empty() {
        return Vec::new();
    }
    let refs: Vec<&str> = rels.iter().map(String::as_str).collect();
    let Ok(mut blobs) = texts_at(root, "HEAD", &refs, deadline) else {
        return Vec::new();
    };
    let files: Vec<(String, String)> = rels
        .into_iter()
        .filter_map(|rel| blobs.remove(&rel).map(|text| (rel, text)))
        .collect();
    index_helper_sketches(&files)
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
            distinct_features: MIN_DISTINCT_FEATURES,
            signature: sig,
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
}
