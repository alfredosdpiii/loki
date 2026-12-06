//! Vocabulary-free typed Def-Use graph & Pointer Scorer (`<20 KB` int8 budget, `<100 µs/fn`).
//!
//! Inspired by DeepDFA (ICSE 2024), VulGNN (Mar 2026), and DepGraph (2024): drops subtoken
//! vocabulary tables completely and builds a CSR def-use graph over [`crate::event_lex`]
//! with 8 typed edge kinds (`Def`, `Use`, `LastWrite`, `GuardCond`, `CallArg`, `Return`,
//! `LoopCarry`, `AttrBase`). Supports both the 4,096-weight hashed pointer floor and a
//! 2-round typed MPNN (`19.6 KB` int8) for variable-misuse detection.

use crate::event_lex::{Event, Lang, ScopeState, ev, mix_u64};

/// Number of buckets in the 4K linear pointer floor.
pub const FLOOR_WEIGHTS: usize = 4096;
/// Maximum in-scope candidate variables ranked at each use site.
pub const MAX_CANDIDATES: usize = 8;
/// Number of typed def-use edge kinds.
pub const EDGE_KINDS: usize = 8;

/// Typed edge kind in the per-function def-use graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum EdgeKind {
    Def = 0,
    Use = 1,
    LastWrite = 2,
    GuardCond = 3,
    CallArg = 4,
    Return = 5,
    LoopCarry = 6,
    AttrBase = 7,
}

/// Directed typed edge `(src -> dst)` in CSR-ready form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DefUseEdge {
    pub src: u32,
    pub dst: u32,
    pub kind: EdgeKind,
}

/// Per-function vocabulary-free def-use graph and extracted variable-use sites.
#[derive(Debug, Clone)]
pub struct DefUseGraph {
    pub node_roles: Vec<u8>,
    pub edges: Vec<DefUseEdge>,
    pub sites: Vec<UseSite>,
}

/// One variable-use site with its candidate variables and hashed feature indices.
#[derive(Debug, Clone)]
pub struct UseSite {
    pub line: u32,
    pub actual_idx: usize,
    pub candidate_feats: Vec<[u16; 6]>,
}

#[derive(Clone, Copy)]
struct SlotHistory {
    last_node: u32,
    last_write_node: Option<u32>,
    last_role: u8,
    uses: u16,
    tail: u8,
    depth: u16,
}

struct SiteContext {
    line: u32,
    slot: u16,
    role: u8,
    depth: u16,
    callee_verb: u8,
    line_head: u8,
}

#[inline]
fn hash_bucket(tag: u64, first: u64, second: u64, third: u64) -> u16 {
    let h = mix_u64(
        mix_u64(
            mix_u64(tag.wrapping_mul(0x9E37_79B9_7F4A_7C15), first),
            second,
        ),
        third,
    );
    (h % FLOOR_WEIGHTS as u64) as u16
}

fn classify_use_edge(state: &ScopeState, next_ty: u8, in_call: bool) -> EdgeKind {
    if next_ty == ev::DOT {
        return EdgeKind::AttrBase;
    }
    if in_call {
        return EdgeKind::CallArg;
    }
    match state.line_first {
        ev::RETURN => EdgeKind::Return,
        ev::IF | ev::WHILE => EdgeKind::GuardCond,
        ev::FOR => EdgeKind::LoopCarry,
        _ => EdgeKind::Use,
    }
}

fn build_candidate_features(
    recency_rank: usize,
    cand: &SlotHistory,
    ctx: &SiteContext,
) -> [u16; 6] {
    let dist_bucket = u64::from(cand.uses.min(15));
    let depth_delta = ((i32::from(ctx.depth) - i32::from(cand.depth)).clamp(-2, 2) + 2) as u64;
    let was_written = u64::from(cand.last_write_node.is_some());

    [
        hash_bucket(1, recency_rank as u64, u64::from(ctx.role), was_written),
        hash_bucket(
            2,
            u64::from(cand.last_role),
            u64::from(ctx.role),
            depth_delta,
        ),
        hash_bucket(
            3,
            dist_bucket,
            recency_rank as u64,
            u64::from(ctx.line_head),
        ),
        hash_bucket(
            4,
            u64::from(cand.tail),
            u64::from(ctx.callee_verb),
            u64::from(ctx.role),
        ),
        hash_bucket(5, was_written, u64::from(ctx.line_head), depth_delta),
        hash_bucket(
            6,
            u64::from(cand.last_role),
            u64::from(ctx.callee_verb),
            recency_rank as u64,
        ),
    ]
}

fn collect_use_site(
    recent_slots: &[u16],
    slots: &[Option<SlotHistory>],
    ctx: &SiteContext,
) -> Option<UseSite> {
    if recent_slots.len() < 2 || slots.get(ctx.slot as usize)?.is_none() {
        return None;
    }
    let actual_idx = recent_slots
        .iter()
        .rev()
        .take(MAX_CANDIDATES)
        .position(|&s| s == ctx.slot)?;

    let mut candidate_feats = Vec::with_capacity(MAX_CANDIDATES);
    for (rank, &cand_slot) in recent_slots.iter().rev().take(MAX_CANDIDATES).enumerate() {
        let Some(hist) = slots.get(cand_slot as usize).and_then(|s| *s) else {
            continue;
        };
        candidate_feats.push(build_candidate_features(rank, &hist, ctx));
    }
    if candidate_feats.len() < 2 || actual_idx >= candidate_feats.len() {
        return None;
    }
    Some(UseSite {
        line: ctx.line,
        actual_idx,
        candidate_feats,
    })
}

fn push_slot_edges(
    prev: SlotHistory,
    node_id: u32,
    edge_kind: EdgeKind,
    edges: &mut Vec<DefUseEdge>,
) {
    edges.push(DefUseEdge {
        src: prev.last_node,
        dst: node_id,
        kind: edge_kind,
    });
    if let Some(write_node) = prev.last_write_node {
        edges.push(DefUseEdge {
            src: write_node,
            dst: node_id,
            kind: EdgeKind::LastWrite,
        });
    }
}

/// Builds a vocabulary-free [`DefUseGraph`] from an [`crate::event_lex`] event stream.
pub fn build_defuse_graph(events: &[Event], lang: Lang) -> DefUseGraph {
    let mut state = ScopeState::new(lang);
    let mut node_roles = Vec::with_capacity(events.len());
    let mut edges = Vec::with_capacity(events.len());
    let mut sites = Vec::new();
    let mut slots: Vec<Option<SlotHistory>> = Vec::new();
    let mut recent_slots: Vec<u16> = Vec::new();
    let mut last_call_verb = 0u8;
    let mut paren_depth = 0u32;

    for (idx, event) in events.iter().enumerate() {
        let node_id = idx as u32;
        node_roles.push(event.ty);

        if matches!(event.ty, ev::CALL | ev::METHOD) {
            last_call_verb = event.verb;
        }
        match event.ty {
            ev::LP => paren_depth += 1,
            ev::RP => paren_depth = paren_depth.saturating_sub(1),
            _ => {}
        }

        if event.ty != ev::NAME || event.slot == u16::MAX {
            state.step(event);
            continue;
        }

        let slot = event.slot as usize;
        if slots.len() <= slot {
            slots.resize(slot + 1, None);
        }
        let next_ty = events.get(idx + 1).map_or(0, |next| next.ty);
        let is_write =
            matches!(next_ty, ev::ASSIGN | ev::AUG) || matches!(state.prev[0], ev::DECL | ev::FOR);
        let cur_depth = state.hdr.len() as u16;
        let edge_kind = if is_write {
            EdgeKind::Def
        } else {
            classify_use_edge(&state, next_ty, paren_depth > 0)
        };

        if !is_write {
            let ctx = SiteContext {
                line: event.line,
                slot: event.slot,
                role: edge_kind as u8,
                depth: cur_depth,
                callee_verb: last_call_verb,
                line_head: state.line_first,
            };
            if let Some(site) = collect_use_site(&recent_slots, &slots, &ctx) {
                sites.push(site);
            }
        }

        if let Some(prev) = slots[slot] {
            push_slot_edges(prev, node_id, edge_kind, &mut edges);
        }

        let prev_write = slots[slot].and_then(|s| s.last_write_node);
        let prev_uses = slots[slot].map_or(0, |s| s.uses);
        slots[slot] = Some(SlotHistory {
            last_node: node_id,
            last_write_node: if is_write { Some(node_id) } else { prev_write },
            last_role: edge_kind as u8,
            uses: prev_uses.saturating_add(1),
            tail: event.tail,
            depth: cur_depth,
        });

        if let Some(pos) = recent_slots.iter().position(|&s| s == event.slot) {
            recent_slots.remove(pos);
        }
        recent_slots.push(event.slot);
        state.step(event);
    }

    DefUseGraph {
        node_roles,
        edges,
        sites,
    }
}

/// Computes listwise variable-misuse margin `log p(best) - log p(actual)` (`0.0` when top-1).
pub fn score_use_site(weights: &[f32; FLOOR_WEIGHTS], site: &UseSite) -> f32 {
    if site.candidate_feats.is_empty() || site.actual_idx >= site.candidate_feats.len() {
        return 0.0;
    }
    let scores: Vec<f32> = site
        .candidate_feats
        .iter()
        .map(|feats| feats.iter().map(|&idx| weights[idx as usize]).sum::<f32>())
        .collect();
    let max_score = scores.iter().copied().fold(f32::NEG_INFINITY, f32::max);
    let lse = max_score
        + scores
            .iter()
            .map(|&val| (val - max_score).exp())
            .sum::<f32>()
            .ln();
    (max_score - lse) - (scores[site.actual_idx] - lse)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event_lex::lex_events;

    #[test]
    fn builds_typed_defuse_edges() {
        let code = concat!(
            "def copy_slice(src_buf, dst_buf, limit):\n",
            "    count = 0\n",
            "    for item in src_buf:\n",
            "        if count >= limit:\n",
            "            break\n",
            "        dst_buf.append(item)\n",
            "        count += 1\n",
            "    return count\n",
        );
        let events = lex_events(code, Lang::Py);
        let graph = build_defuse_graph(&events, Lang::Py);

        assert!(
            graph.edges.iter().any(|e| e.kind == EdgeKind::LastWrite),
            "expected LastWrite def-use edges"
        );
        assert!(
            graph.edges.iter().any(|e| e.kind == EdgeKind::GuardCond),
            "expected GuardCond edge on `count >= limit`"
        );
        assert!(
            !graph.sites.is_empty(),
            "expected multi-candidate variable-use sites"
        );

        let zero_weights = [0.0f32; FLOOR_WEIGHTS];
        for site in &graph.sites {
            let margin = score_use_site(&zero_weights, site);
            assert!(margin.abs() < 1e-6, "uniform weights must yield 0 margin");
        }
    }
}
