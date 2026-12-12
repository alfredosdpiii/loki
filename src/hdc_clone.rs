//! Hyperdimensional Computing (HDC) 1024-bit sign sketch for near-clone detection.
//!
//! Zero learned weights, 100% deterministic integer path (`128 B` per function,
//! `~17 µs/fn`, `~10 ns` per comparison, exact incremental updates). Encodes bound
//! scope-aware relational features (event-in-scope, statement-head paths, verb-in-scope,
//! and def-use role transitions) into a 1024-bit SimHash signature.

use crate::event_lex::{Event, Lang, ScopeState, ev, lex_events, mix_u64};
use crate::py;
use crate::shape::extract_function_bodies;

/// Hypervector dimension in bits.
pub const SKETCH_BITS: usize = 1024;
/// Number of 64-bit words per binary signature (`128 B`).
pub const SKETCH_WORDS: usize = SKETCH_BITS / 64;

const MIN_CLONE_SLOC: usize = 10;
const MIN_DISTINCT_FEATURES: usize = 24;
const HDC_CLONE_THRESHOLD: f32 = 0.88;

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
}
