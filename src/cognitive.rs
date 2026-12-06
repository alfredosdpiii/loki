//! Multi-language 3-part Cognitive Load analyzer (`loki/cognitive-load`, `<25 µs/fn`, 0 weights).
//!
//! Goes beyond SonarSource Cognitive Complexity across Python, TypeScript/JS, and Rust using
//! [`crate::event_lex`]'s explicit `OPEN`/`CLOSE` scope stack and per-variable `slot` IDs:
//! 1. **Control-Flow Cognitive Complexity (`cog_cc`):** `+1 + nesting_depth` for `if`, `for`,
//!    `while`, `catch`, and ternary `?`; `+1` flat for `else`/`match`; `+1` per boolean
//!    operator sequence.
//! 2. **Peak Working-Memory Load (`peak_live_vars`):** exact interval sweep `[first_def, last_use]`
//!    over `event.slot` (Miller's Law: `> 7` simultaneously live locals overloads comprehension).
//! 3. **Mutation Density (`mutated_vars`):** count of distinct locals reassigned multiple times.

use std::collections::HashMap;

use crate::event_lex::{Event, Lang, ev, lex_events};
use crate::py;
use crate::shape::extract_function_bodies;

/// Default SonarSource-aligned threshold for control-flow cognitive complexity.
pub const DEFAULT_COGNITIVE_LIMIT: usize = 15;
/// Default Miller's-Law threshold for simultaneously live local variables.
pub const DEFAULT_LIVE_VARS_LIMIT: usize = 9;
const MIN_COGNITIVE_SLOC: usize = 10;

/// 3-part cognitive load summary for one function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CognitiveMetrics {
    pub control_flow: usize,
    pub peak_live_vars: usize,
    pub mutated_vars: usize,
}

fn measure_control_flow(events: &[Event]) -> usize {
    let mut score = 0usize;
    let mut nesting = 0usize;
    let mut block_increments: Vec<bool> = Vec::with_capacity(16);
    let mut pending_nest = false;
    let mut in_logic_run = false;
    let mut prev_ty = ev::BOS;

    for event in events {
        match event.ty {
            ev::IF | ev::FOR | ev::WHILE | ev::CATCH => {
                score += 1 + nesting;
                pending_nest = true;
                in_logic_run = false;
            }
            ev::QMARK => {
                score += 1 + nesting;
                in_logic_run = false;
            }
            ev::ELSE | ev::MATCH => {
                score += 1;
                pending_nest = event.ty == ev::MATCH;
                in_logic_run = false;
            }
            ev::LOGIC => {
                let is_unary = matches!(
                    prev_ty,
                    ev::BOS | ev::IF | ev::WHILE | ev::LP | ev::ASSIGN | ev::RETURN | ev::COMMA
                );
                let is_new_run = !is_unary && !in_logic_run;
                score += usize::from(is_new_run);
                in_logic_run = in_logic_run || is_new_run;
            }
            ev::OPEN => {
                nesting += usize::from(pending_nest);
                block_increments.push(pending_nest);
                pending_nest = false;
                in_logic_run = false;
            }
            ev::CLOSE => {
                let popped = usize::from(block_increments.pop().unwrap_or(false));
                nesting = nesting.saturating_sub(popped);
                in_logic_run = false;
            }
            ev::NL | ev::SEMI | ev::COLON | ev::COMMA | ev::RP => {
                in_logic_run = false;
            }
            _ => {}
        }
        prev_ty = event.ty;
    }
    score
}

fn measure_working_memory(events: &[Event]) -> (usize, usize) {
    let mut spans: HashMap<u16, (usize, usize)> = HashMap::new();
    let mut writes: HashMap<u16, usize> = HashMap::new();

    for (idx, event) in events.iter().enumerate() {
        if event.ty != ev::NAME || event.slot == u16::MAX {
            continue;
        }
        spans
            .entry(event.slot)
            .and_modify(|(_, last)| *last = idx)
            .or_insert((idx, idx));

        let next_ty = events.get(idx + 1).map_or(0, |next| next.ty);
        if matches!(next_ty, ev::ASSIGN | ev::AUG) {
            *writes.entry(event.slot).or_insert(0) += 1;
        }
    }

    let mut deltas: Vec<(usize, i32)> = Vec::with_capacity(spans.len() * 2);
    for (first, last) in spans.into_values() {
        if last > first {
            deltas.push((first, 1));
            deltas.push((last + 1, -1));
        }
    }
    deltas.sort_unstable_by_key(|&(pos, delta)| (pos, delta));

    let mut active = 0i32;
    let mut peak = 0i32;
    for (_, delta) in deltas {
        active += delta;
        if active > peak {
            peak = active;
        }
    }

    let mutated = writes.into_values().filter(|&count| count >= 2).count();
    (peak.max(0) as usize, mutated)
}

/// Computes the 3-part [`CognitiveMetrics`] for an event stream.
pub fn analyze_cognitive_load(events: &[Event]) -> CognitiveMetrics {
    let control_flow = measure_control_flow(events);
    let (peak_live_vars, mutated_vars) = measure_working_memory(events);
    CognitiveMetrics {
        control_flow,
        peak_live_vars,
        mutated_vars,
    }
}

/// Advisory check flagging functions with high cognitive complexity or working-memory overload.
pub fn check_cognitive_load(path: &str, text: &str) -> Vec<String> {
    let Some(lang) = Lang::from_path(path) else {
        return Vec::new();
    };
    if crate::testgate::is_test_path(path) {
        return Vec::new();
    }
    let lines = py::splitlines(text, false);
    let mut findings = Vec::new();

    for (shape, body_lines) in extract_function_bodies(&lines) {
        if shape.sloc < MIN_COGNITIVE_SLOC {
            continue;
        }
        let body = body_lines.join("\n");
        let events = lex_events(&body, lang);
        let metrics = analyze_cognitive_load(&events);
        if metrics.control_flow <= DEFAULT_COGNITIVE_LIMIT
            && metrics.peak_live_vars <= DEFAULT_LIVE_VARS_LIMIT
        {
            continue;
        }
        let msg = format!(
            concat!(
                "{}:{}: loki/cognitive-load: `{}` has cognitive complexity {} (limit {}), ",
                "peak live locals {} (limit {}), {} mutated locals ",
                "| Fix: flatten nested blocks into early guards and narrow variable lifetimes.",
            ),
            path,
            shape.line,
            shape.name,
            metrics.control_flow,
            DEFAULT_COGNITIVE_LIMIT,
            metrics.peak_live_vars,
            DEFAULT_LIVE_VARS_LIMIT,
            metrics.mutated_vars,
        );
        findings.push(msg);
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_vs_flat_guards() {
        let nested = concat!(
            "def nested_work(items, cfg):\n",
            "    total = 0\n",
            "    for item in items:\n",
            "        if item.active:\n",
            "            for child in item.children:\n",
            "                if child.ok and child.ready:\n",
            "                    try:\n",
            "                        total += child.value\n",
            "                    except ValueError:\n",
            "                        total = 0\n",
            "    return total\n",
        );
        let flat = concat!(
            "def flat_guards(a, b, c, d, e):\n",
            "    if not a:\n",
            "        return 0\n",
            "    if not b:\n",
            "        return 1\n",
            "    if not c:\n",
            "        return 2\n",
            "    if not d:\n",
            "        return 3\n",
            "    if not e:\n",
            "        return 4\n",
            "    return 5\n",
        );
        let m_nested = analyze_cognitive_load(&lex_events(nested, Lang::Py));
        let m_flat = analyze_cognitive_load(&lex_events(flat, Lang::Py));
        assert!(
            m_nested.control_flow > m_flat.control_flow * 2,
            "nested ({}) must heavily outscore flat ({})",
            m_nested.control_flow,
            m_flat.control_flow
        );
        assert!(m_nested.mutated_vars >= 1);
    }

    #[test]
    fn detects_working_memory_overload() {
        let wide_live = concat!(
            "def too_many_live(src):\n",
            "    v1 = src[0]\n",
            "    v2 = src[1]\n",
            "    v3 = src[2]\n",
            "    v4 = src[3]\n",
            "    v5 = src[4]\n",
            "    v6 = src[5]\n",
            "    v7 = src[6]\n",
            "    v8 = src[7]\n",
            "    v9 = src[8]\n",
            "    v10 = src[9]\n",
            "    return v1 + v2 + v3 + v4 + v5 + v6 + v7 + v8 + v9 + v10\n",
        );
        let hits = check_cognitive_load("mem.py", wide_live);
        assert_eq!(
            hits.len(),
            1,
            "expected working-memory overload hit: {hits:?}"
        );
        assert!(
            hits[0].contains("peak live locals 11") || hits[0].contains("peak live locals 10"),
            "expected >=10 live locals: {hits:?}"
        );
    }
}
