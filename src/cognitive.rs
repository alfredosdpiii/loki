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

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

use crate::event_lex::{Event, Lang, ev, lex_events};
use crate::py;
use crate::shape::{FunctionShape, extract_function_bodies};

/// Default SonarSource-aligned threshold for control-flow cognitive complexity.
pub const DEFAULT_COGNITIVE_LIMIT: usize = 15;
/// Default Miller's-Law threshold for simultaneously live local variables.
pub const DEFAULT_LIVE_VARS_LIMIT: usize = 9;
/// Maximum distinct imported modules before flagging concept overload.
pub const DEFAULT_IMPORT_FANOUT_LIMIT: usize = 14;
const MIN_COGNITIVE_SLOC: usize = 10;
const MIN_SHALLOW_PUBLIC_FNS: usize = 5;
const MAX_SHALLOW_MEAN_SLOC: f32 = 3.5;
const MAX_PASSTHROUGH_SLOC: usize = 3;
const MIN_INDIRECTION_HOPS: usize = 2;
const MAX_TINY_MODULE_SLOC: usize = 80;
const MIN_TINY_SIBLINGS: usize = 4;
const MAX_SIBLING_SCAN: usize = 64;
const MAX_CONDUCTANCE_FILES: usize = 32;
const MAX_CONDUCTANCE_THRESHOLD: f64 = 0.50;
const MAX_MERGED_SLOC: usize = 600;
const SHARED_KERNEL_FAN_IN: usize = 4;
const MAX_DEEP_MODULE_EXPORTS: usize = 4;
const MIN_DEEP_SLOC_PER_EXPORT: usize = 20;
const MIN_GRAB_BAG_FILE_SLOC: usize = 250;
const MIN_SUBSYSTEM_SLOC: usize = 40;
const MIN_DISCONNECTED_SUBSYSTEMS: usize = 3;
const MONOLITHIC_TEST_SLOC: usize = 400;
const MIN_PROD_MODULES_FOR_TEST_SPLIT: usize = 5;

/// 3-part cognitive load summary for one function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CognitiveMetrics {
    pub control_flow: usize,
    pub peak_live_vars: usize,
    pub mutated_vars: usize,
}

fn measure_control_flow(events: &[Event], lang: Lang) -> usize {
    let mut score = 0usize;
    let mut nesting = 0usize;
    let mut block_increments: Vec<bool> = Vec::with_capacity(16);
    let mut pending_nest = false;
    let mut in_logic_run = false;
    let mut prev_ty = ev::BOS;

    for event in events {
        match event.ty {
            ev::IF if prev_ty == ev::ELSE && lang != Lang::Py => {
                in_logic_run = false;
            }
            ev::IF | ev::FOR | ev::WHILE | ev::CATCH => {
                score += 1 + nesting;
                pending_nest = true;
                in_logic_run = false;
            }
            ev::QMARK => {
                if lang != Lang::Rs {
                    score += 1 + nesting;
                }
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
        if event.ty != ev::COMMENT {
            prev_ty = event.ty;
        }
    }
    score
}

fn is_annotated_assign(events: &[Event], idx: usize) -> bool {
    if events.get(idx + 1).map_or(0, |next| next.ty) != ev::COLON {
        return false;
    }
    let mut nest = 0usize;
    for event in &events[idx + 2..] {
        match event.ty {
            ev::LP | ev::LB => nest += 1,
            ev::RP | ev::RB if nest > 0 => nest -= 1,
            ev::ASSIGN if nest == 0 => return true,
            ev::NAME | ev::SEMI | ev::NL | ev::OPEN | ev::CLOSE | ev::RP if nest == 0 => {
                return false;
            }
            _ => {}
        }
    }
    false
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
        if next_ty == ev::AUG {
            *writes.entry(event.slot).or_insert(0) += 2;
        } else if next_ty == ev::ASSIGN || is_annotated_assign(events, idx) {
            *writes.entry(event.slot).or_insert(0) += 1;
        }
    }

    let mut deltas: Vec<(usize, i32)> = Vec::with_capacity(spans.len() * 2);
    for (slot, (first, last)) in spans {
        if last > first {
            let weight = if writes.get(&slot).copied().unwrap_or(0) >= 2 {
                2
            } else {
                1
            };
            deltas.push((first, weight));
            deltas.push((last + 1, -weight));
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

/// Computes the 3-part [`CognitiveMetrics`] for a language-tagged event stream.
pub fn analyze_cognitive_load_for(events: &[Event], lang: Lang) -> CognitiveMetrics {
    let control_flow = measure_control_flow(events, lang);
    let (peak_live_vars, mutated_vars) = measure_working_memory(events);
    CognitiveMetrics {
        control_flow,
        peak_live_vars,
        mutated_vars,
    }
}

/// Computes the 3-part [`CognitiveMetrics`] for an event stream.
pub fn analyze_cognitive_load(events: &[Event]) -> CognitiveMetrics {
    analyze_cognitive_load_for(events, Lang::Py)
}

fn is_barrel_or_root(path: &str) -> bool {
    let base = path.rsplit('/').next().unwrap_or(path);
    matches!(
        base,
        "mod.rs" | "lib.rs" | "main.rs" | "index.ts" | "index.js" | "types.ts" | "cli.py"
    ) || base == concat!("__", "init__.py")
}

fn is_public_fn(lang: Lang, shape: &FunctionShape, body_lines: &[&str]) -> bool {
    let header = body_lines.first().copied().unwrap_or("").trim();
    match lang {
        Lang::Py => !shape.name.starts_with('_'),
        Lang::Rs => header.starts_with("pub ") && !header.starts_with("pub(crate)"),
        Lang::Ts => header.starts_with("export "),
    }
}

/// Flags Ousterhout shallow modules (`>= 5` public functions averaging `<= 3.5` SLOC each).
fn check_shallow_module(
    path: &str,
    lang: Lang,
    bodies: &[(FunctionShape, &[&str])],
) -> Option<String> {
    if is_barrel_or_root(path) {
        return None;
    }
    let mut pub_count = 0usize;
    let mut pub_sloc_sum = 0usize;
    for (shape, lines) in bodies {
        if is_public_fn(lang, shape, lines) {
            pub_count += 1;
            pub_sloc_sum += shape.sloc;
        }
    }
    if pub_count < MIN_SHALLOW_PUBLIC_FNS {
        return None;
    }
    let mean_sloc = pub_sloc_sum as f32 / pub_count as f32;
    (mean_sloc <= MAX_SHALLOW_MEAN_SLOC).then(|| {
        format!(
            concat!(
                "{}:1: loki/shallow-module: exposes {} public functions averaging {:.1} SLOC ",
                "(shallow interface-to-implementation ratio) ",
                "| Fix: consolidate thin wrappers into a deeper module with a narrower API.",
            ),
            path, pub_count, mean_sloc,
        )
    })
}

fn parse_py_import(trimmed: &str) -> Option<String> {
    if let Some(rest) = trimmed.strip_prefix("from ") {
        let target = rest.split_whitespace().next()?;
        if target.starts_with('.') {
            return None;
        }
        let root = target.split('.').next()?;
        return (root != "__future__").then(|| root.to_string());
    }
    let rest = trimmed.strip_prefix("import ")?;
    let target = rest.split([',', ' ']).next()?;
    let root = target.split('.').next()?;
    (root != "__future__").then(|| root.to_string())
}

fn parse_import_module(lang: Lang, line: &str) -> Option<String> {
    let trimmed = line.trim();
    match lang {
        Lang::Py => parse_py_import(trimmed),
        Lang::Rs => {
            let rest = trimmed.strip_prefix("use ")?;
            let path = rest.split([';', '{', ' ']).next()?;
            let mut segs = path.split("::");
            let first = segs.next()?;
            if matches!(first, "crate" | "super" | "self") {
                return segs.next().map(|s| format!("{first}::{s}"));
            }
            Some(first.to_string())
        }
        Lang::Ts => {
            if !trimmed.starts_with("import ") {
                return None;
            }
            let after_from = trimmed.split(" from ").nth(1)?;
            let quote = after_from.trim().chars().next()?;
            if quote != '\'' && quote != '"' {
                return None;
            }
            let inner = after_from.trim().strip_prefix(quote)?;
            let spec = inner.split(quote).next()?;
            Some(spec.to_string())
        }
    }
}

/// Flags files importing `> 14` distinct modules (concept overload / high change amplification).
fn check_concept_overload(path: &str, lang: Lang, lines: &[&str]) -> Option<String> {
    if is_barrel_or_root(path) {
        return None;
    }
    let mut modules = BTreeSet::new();
    for line in lines {
        if let Some(module) = parse_import_module(lang, line)
            && !module.is_empty()
        {
            modules.insert(module);
        }
    }
    (modules.len() > DEFAULT_IMPORT_FANOUT_LIMIT).then(|| {
        format!(
            concat!(
                "{}:1: loki/concept-overload: imports {} distinct modules (limit {}) ",
                "| Fix: split unrelated responsibilities or hide dependencies behind a deeper boundary.",
            ),
            path,
            modules.len(),
            DEFAULT_IMPORT_FANOUT_LIMIT,
        )
    })
}

fn single_delegate_target(body_lines: &[&str]) -> Option<String> {
    let mut code_lines = body_lines.iter().skip(1).filter(|line| {
        let t = line.trim();
        !t.is_empty() && !t.starts_with('#') && !t.starts_with("//") && t != "{" && t != "}"
    });
    let only = code_lines.next()?.trim();
    if code_lines.next().is_some() {
        return None;
    }
    let expr = only
        .strip_prefix("return ")
        .unwrap_or(only)
        .trim()
        .trim_end_matches(';');
    let open = expr.find('(')?;
    if !expr.ends_with(')') {
        return None;
    }
    let callee_path = expr[..open].trim();
    let ident = callee_path.rsplit(['.', ':']).next()?.trim();
    let valid = !ident.is_empty()
        && ident
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_');
    valid.then(|| ident.to_string())
}

/// Flags multi-hop pass-through delegation chains (`A -> B -> C`) that add mental stack hops.
fn check_indirection_chains(path: &str, bodies: &[(FunctionShape, &[&str])]) -> Vec<String> {
    let mut delegates: BTreeMap<String, (usize, String)> = BTreeMap::new();
    for (shape, lines) in bodies {
        if shape.sloc > MAX_PASSTHROUGH_SLOC {
            continue;
        }
        if let Some(target) = single_delegate_target(lines)
            && target != shape.name
        {
            delegates.insert(shape.name.clone(), (shape.line, target));
        }
    }

    let mut findings = Vec::new();
    for (start, (line, first_hop)) in &delegates {
        let mut chain = vec![start.as_str(), first_hop.as_str()];
        let mut cursor = first_hop.as_str();
        while let Some((_, next)) = delegates.get(cursor) {
            if chain.contains(&next.as_str()) {
                break;
            }
            chain.push(next.as_str());
            cursor = next.as_str();
            if chain.len() > 8 {
                break;
            }
        }
        if chain.len() - 1 < MIN_INDIRECTION_HOPS {
            continue;
        }
        let msg = format!(
            concat!(
                "{}:{}: loki/indirection-chain: pass-through relay `{}` spans {} hops ",
                "with zero logic | Fix: collapse intermediate wrappers and call `{}` directly.",
            ),
            path,
            line,
            chain.join(" -> "),
            chain.len() - 1,
            cursor,
        );
        findings.push(msg);
    }
    findings
}

/// Advisory check flagging function-level and architectural cognitive load (nesting, live locals,
/// shallow modules, concept overload, and multi-hop indirection chains).
pub fn check_cognitive_load(path: &str, text: &str) -> Vec<String> {
    let Some(lang) = Lang::from_path(path) else {
        return Vec::new();
    };
    if crate::testgate::is_test_path(path) {
        return Vec::new();
    }
    let lines = py::splitlines(text, false);
    let bodies = extract_function_bodies(&lines);
    let mut findings = Vec::new();

    if let Some(hit) = check_shallow_module(path, lang, &bodies) {
        findings.push(hit);
    }
    if let Some(hit) = check_concept_overload(path, lang, &lines) {
        findings.push(hit);
    }
    findings.extend(check_indirection_chains(path, &bodies));

    for (shape, body_lines) in &bodies {
        if shape.sloc < MIN_COGNITIVE_SLOC {
            continue;
        }
        let body = body_lines.join("\n");
        let events = lex_events(&body, lang);
        let metrics = analyze_cognitive_load_for(&events, lang);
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

fn is_exempt_small_module(file_name: &str) -> bool {
    matches!(
        file_name,
        "__init__.py"
            | "__main__.py"
            | "main.py"
            | "launch.py"
            | "cli.py"
            | "errors.py"
            | "types.py"
            | "models.py"
            | "mod.rs"
            | "lib.rs"
            | "main.rs"
            | "index.ts"
            | "index.tsx"
            | "index.js"
            | "index.jsx"
    )
}

fn count_source_sloc(text: &str) -> usize {
    text.lines()
        .filter(|line| {
            let trimmed = line.trim();
            !trimmed.is_empty() && !trimmed.starts_with('#') && !trimmed.starts_with("//")
        })
        .count()
}

fn is_tiny_sibling_module(sibling: &Path, target: &Path, lang: Lang) -> bool {
    if !sibling.is_file() || sibling == target {
        return false;
    }
    let Some(name) = sibling.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if is_exempt_small_module(name)
        || crate::testgate::is_test_path(name)
        || Lang::from_path(name) != Some(lang)
    {
        return false;
    }
    let Ok(content) = std::fs::read_to_string(sibling) else {
        return false;
    };
    (1..=MAX_TINY_MODULE_SLOC).contains(&count_source_sloc(&content))
}

/// Flags creating a new small (`<= 80` SLOC) sibling module inside a directory that already has
/// `>= 4` small sibling modules, preventing cross-file helper shredding.
pub fn check_package_fragmentation(
    root: &Path,
    rel: &str,
    before: &str,
    after: &str,
) -> Option<String> {
    if !before.is_empty() || crate::testgate::is_test_path(rel) {
        return None;
    }
    let lang = Lang::from_path(rel)?;
    let target = root.join(rel);
    if is_exempt_small_module(target.file_name()?.to_str()?) {
        return None;
    }
    let sloc = count_source_sloc(after);
    if !(1..=MAX_TINY_MODULE_SLOC).contains(&sloc) {
        return None;
    }
    let mut candidates: Vec<std::path::PathBuf> = std::fs::read_dir(target.parent()?)
        .ok()?
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.is_file() && path != &target)
        .collect();
    candidates.sort();
    let tiny_siblings = candidates
        .into_iter()
        .take(MAX_SIBLING_SCAN)
        .filter(|path| is_tiny_sibling_module(path, &target, lang))
        .count();
    if tiny_siblings < MIN_TINY_SIBLINGS {
        return None;
    }
    Some(format!(
        concat!(
            "{}:1: loki/package-fragmentation: new {}-SLOC module added to a package ",
            "with {} existing small sibling modules (<={} SLOC) | Fix: fold related code ",
            "into an existing module instead of creating another small sibling file.",
        ),
        rel, sloc, tiny_siblings, MAX_TINY_MODULE_SLOC,
    ))
}

struct ModuleNode {
    file_name: String,
    stem: String,
    sloc: usize,
    public_exports: usize,
    defs: BTreeSet<String>,
    refs: BTreeSet<String>,
    imported_stems: BTreeSet<String>,
}

struct CouplingGraph {
    cross: Vec<Vec<usize>>,
    internal: Vec<usize>,
    fan_in: Vec<usize>,
    out_degree: Vec<usize>,
}

fn take_ident(rest: &str) -> Option<String> {
    let name: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    (name.len() >= 3 && !name.starts_with("__")).then_some(name)
}

fn extract_py_def_name(trimmed: &str) -> Option<String> {
    let rest = trimmed
        .strip_prefix("def ")
        .or_else(|| trimmed.strip_prefix("async def "))
        .or_else(|| trimmed.strip_prefix("class "))?;
    take_ident(rest)
}

fn strip_rs_vis(trimmed: &str) -> (&str, bool) {
    if let Some(rest) = trimmed.strip_prefix("pub ") {
        return (rest.trim_start(), true);
    }
    if let Some(rest) = trimmed.strip_prefix("pub(")
        && let Some((_, after)) = rest.split_once(')')
    {
        return (after.trim_start(), true);
    }
    (trimmed, false)
}

fn extract_rs_def(trimmed: &str) -> Option<(String, bool)> {
    let (mut rest, is_pub) = strip_rs_vis(trimmed);
    for prefix in ["async ", "unsafe "] {
        if let Some(after) = rest.strip_prefix(prefix) {
            rest = after.trim_start();
        }
    }
    if let Some(after) = rest.strip_prefix("const fn ") {
        return take_ident(after).map(|name| (name, is_pub));
    }
    for kw in [
        "fn ", "struct ", "enum ", "trait ", "type ", "const ", "static ",
    ] {
        if let Some(after) = rest.strip_prefix(kw) {
            return take_ident(after).map(|name| (name, is_pub));
        }
    }
    None
}

fn extract_ts_def(trimmed: &str) -> Option<(String, bool)> {
    let (mut rest, is_pub) = match trimmed.strip_prefix("export ") {
        Some(after) => (after.trim_start(), true),
        None => (trimmed, false),
    };
    for prefix in ["default ", "declare ", "async ", "abstract "] {
        if let Some(after) = rest.strip_prefix(prefix) {
            rest = after.trim_start();
        }
    }
    for kw in [
        "function ",
        "class ",
        "interface ",
        "type ",
        "enum ",
        "const ",
        "let ",
        "var ",
    ] {
        if let Some(after) = rest.strip_prefix(kw) {
            return take_ident(after).map(|name| (name, is_pub));
        }
    }
    None
}

fn extract_top_level_def(lang: Lang, trimmed: &str) -> Option<(String, bool)> {
    match lang {
        Lang::Py => extract_py_def_name(trimmed).map(|name| {
            let is_pub = !name.starts_with('_');
            (name, is_pub)
        }),
        Lang::Rs => extract_rs_def(trimmed),
        Lang::Ts => extract_ts_def(trimmed),
    }
}

fn add_line_tokens(line: &str, skip_name: Option<&str>, out: &mut BTreeSet<String>) {
    let tokens = line
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|tok| tok.len() >= 3 && !tok.starts_with("__"));
    for tok in tokens {
        if skip_name != Some(tok) {
            out.insert(tok.to_string());
        }
    }
}

fn push_py_import_names(chunk: &str, stems: &mut BTreeSet<String>) {
    for part in chunk.trim_matches(|c| c == '(' || c == ')').split(',') {
        let name = part
            .split(" as ")
            .next()
            .unwrap_or("")
            .trim()
            .trim_matches(|c| c == '(' || c == ')');
        if !name.is_empty() && name != "*" && !name.starts_with('#') {
            stems.insert(name.to_string());
        }
    }
}

fn parse_py_from_import(
    rest: &str,
    pkg_name: &str,
    pkg_dot: &str,
    stems: &mut BTreeSet<String>,
) -> bool {
    let Some((mod_part, sym_part)) = rest.split_once(" import ") else {
        return false;
    };
    let target = mod_part.trim();
    if target == "." || target == pkg_name {
        push_py_import_names(sym_part, stems);
        return sym_part.contains('(') && !sym_part.contains(')');
    }
    let sub = target
        .strip_prefix('.')
        .or_else(|| target.strip_prefix(pkg_dot));
    if let Some(stem) = sub
        .and_then(|s| s.split('.').next())
        .filter(|s| !s.is_empty())
    {
        stems.insert(stem.to_string());
    }
    false
}

fn push_py_bare_imports(rest: &str, pkg_dot: &str, stems: &mut BTreeSet<String>) {
    for item in rest.split(',') {
        let target = item.split(" as ").next().unwrap_or("").trim();
        let stem = target
            .strip_prefix(pkg_dot)
            .unwrap_or(target)
            .split('.')
            .next()
            .unwrap_or("");
        if !stem.is_empty() {
            stems.insert(stem.to_string());
        }
    }
}

fn collect_py_imported_stems(source: &str, pkg_name: &str) -> BTreeSet<String> {
    let mut stems = BTreeSet::new();
    let mut in_paren_list = false;
    let pkg_dot = format!("{pkg_name}.");
    for line in source.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        if trimmed.is_empty() {
            continue;
        }
        if in_paren_list {
            push_py_import_names(trimmed, &mut stems);
            in_paren_list = !trimmed.contains(')');
        } else if let Some(rest) = trimmed.strip_prefix("from ") {
            in_paren_list = parse_py_from_import(rest, pkg_name, &pkg_dot, &mut stems);
        } else if let Some(rest) = trimmed.strip_prefix("import ") {
            push_py_bare_imports(rest, &pkg_dot, &mut stems);
        }
    }
    stems
}

fn push_rs_use_stems(path: &str, stems: &mut BTreeSet<String>) {
    if let Some(inner) = path.strip_prefix('{') {
        for item in inner.split('}').next().unwrap_or("").split(',') {
            let head = item.split(" as ").next().unwrap_or("");
            let stem = head.split("::").next().unwrap_or("").trim();
            if !stem.is_empty() {
                stems.insert(stem.to_string());
            }
        }
        return;
    }
    let first = path.split([',', ';', '{', ' ']).next().unwrap_or("");
    let stem = first.split("::").next().unwrap_or("");
    if !stem.is_empty() {
        stems.insert(stem.to_string());
    }
}

fn collect_rs_imported_stems(source: &str, pkg_name: &str) -> BTreeSet<String> {
    let mut stems = BTreeSet::new();
    let pkg_prefix = format!("{pkg_name}::");
    for line in source.lines() {
        let (after_vis, _) = strip_rs_vis(line.trim());
        let Some(rest) = after_vis.strip_prefix("use ") else {
            continue;
        };
        let body = rest.trim().trim_end_matches(';').trim();
        let Some(after_root) = body
            .strip_prefix("super::")
            .or_else(|| body.strip_prefix("self::"))
            .or_else(|| body.strip_prefix("crate::"))
        else {
            continue;
        };
        let path = after_root.strip_prefix(&pkg_prefix).unwrap_or(after_root);
        push_rs_use_stems(path, &mut stems);
    }
    stems
}

const TS_EXTENSIONS: &[&str] = &[".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"];

fn extract_ts_rel_stem(line: &str) -> Option<String> {
    let trimmed = line.trim();
    if !trimmed.starts_with("import ") && !trimmed.starts_with("export ") {
        return None;
    }
    let after_from = trimmed.split(" from ").nth(1)?.trim();
    let quote = after_from
        .chars()
        .next()
        .filter(|&q| q == '\'' || q == '"')?;
    let spec = after_from.strip_prefix(quote)?.split(quote).next()?;
    let rel = spec.strip_prefix("./").filter(|r| !r.contains('/'))?;
    let stem = TS_EXTENSIONS
        .iter()
        .find_map(|ext| rel.strip_suffix(ext))
        .unwrap_or(rel);
    (!stem.is_empty()).then(|| stem.to_string())
}

fn collect_ts_imported_stems(source: &str) -> BTreeSet<String> {
    source.lines().filter_map(extract_ts_rel_stem).collect()
}

fn collect_imported_stems(lang: Lang, source: &str, pkg_name: &str) -> BTreeSet<String> {
    match lang {
        Lang::Py => collect_py_imported_stems(source, pkg_name),
        Lang::Rs => collect_rs_imported_stems(source, pkg_name),
        Lang::Ts => collect_ts_imported_stems(source),
    }
}

fn is_comment_line(lang: Lang, trimmed: &str) -> bool {
    match lang {
        Lang::Py => trimmed.starts_with('#'),
        Lang::Rs | Lang::Ts => trimmed.starts_with("//") || trimmed.starts_with("/*"),
    }
}

fn extract_module_defs_and_refs(
    lang: Lang,
    source: &str,
) -> (usize, BTreeSet<String>, BTreeSet<String>) {
    let mut public_exports = 0usize;
    let mut defs = BTreeSet::new();
    let mut refs = BTreeSet::new();
    for line in source.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || is_comment_line(lang, trimmed) {
            continue;
        }
        if lang == Lang::Rs && trimmed.starts_with("#[cfg(test)]") {
            break;
        }
        let is_top = !line.starts_with(' ') && !line.starts_with('\t');
        if is_top && let Some((name, is_pub)) = extract_top_level_def(lang, trimmed) {
            public_exports += usize::from(is_pub);
            add_line_tokens(trimmed, Some(&name), &mut refs);
            defs.insert(name);
            continue;
        }
        add_line_tokens(trimmed, None, &mut refs);
    }
    (public_exports, defs, refs)
}

fn is_package_module_file(path: &Path, lang: Lang) -> bool {
    path.is_file()
        && path.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
            Lang::from_path(n) == Some(lang)
                && !n.starts_with("__")
                && !matches!(
                    n,
                    "mod.rs"
                        | "lib.rs"
                        | "main.rs"
                        | "index.ts"
                        | "index.tsx"
                        | "index.js"
                        | "index.jsx"
                )
                && !crate::testgate::is_test_path(n)
        })
}

fn build_module_node(
    path: &Path,
    target: &Path,
    after: &str,
    lang: Lang,
    pkg_name: &str,
) -> Option<ModuleNode> {
    let file_name = path.file_name()?.to_str()?.to_string();
    let stem = path.file_stem()?.to_str()?.to_string();
    let src = if path == target {
        after.to_string()
    } else {
        std::fs::read_to_string(path).unwrap_or_default()
    };
    let (public_exports, defs, refs) = extract_module_defs_and_refs(lang, &src);
    Some(ModuleNode {
        file_name,
        stem,
        sloc: count_source_sloc(&src),
        public_exports,
        defs,
        refs,
        imported_stems: collect_imported_stems(lang, &src, pkg_name),
    })
}

fn collect_package_modules(
    root: &Path,
    rel: &str,
    after: &str,
    lang: Lang,
) -> Option<(usize, Vec<ModuleNode>)> {
    let target = root.join(rel);
    let parent = target.parent()?;
    let pkg_name = parent.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let mut paths: Vec<std::path::PathBuf> = std::fs::read_dir(parent)
        .ok()?
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| is_package_module_file(path, lang))
        .collect();
    if !paths.contains(&target) {
        paths.push(target.clone());
    }
    paths.sort();
    paths.truncate(MAX_CONDUCTANCE_FILES);

    let target_idx = paths.iter().position(|path| path == &target)?;
    let nodes = paths
        .iter()
        .filter_map(|path| build_module_node(path, &target, after, lang, pkg_name))
        .collect();
    Some((target_idx, nodes))
}

fn count_shared_defs(refs: &BTreeSet<String>, defs: &BTreeSet<String>) -> usize {
    defs.iter().filter(|d| refs.contains(*d)).count()
}

fn build_coupling_matrix(nodes: &[ModuleNode]) -> CouplingGraph {
    let count = nodes.len();
    let mut graph = CouplingGraph {
        cross: vec![vec![0usize; count]; count],
        internal: nodes
            .iter()
            .map(|node| count_shared_defs(&node.refs, &node.defs))
            .collect(),
        fan_in: vec![0usize; count],
        out_degree: vec![0usize; count],
    };
    for (i, src) in nodes.iter().enumerate() {
        for (j, dst) in nodes.iter().enumerate() {
            if i == j || !src.imported_stems.contains(&dst.stem) {
                continue;
            }
            graph.out_degree[i] += 1;
            let hits = count_shared_defs(&src.refs, &dst.defs);
            if hits > 0 {
                graph.cross[i][j] += hits;
                graph.cross[j][i] += hits;
                graph.fan_in[j] += 1;
            }
        }
    }
    graph
}

fn best_merge_neighbor<'a>(
    idx: usize,
    nodes: &'a [ModuleNode],
    cross: &[Vec<usize>],
    vols: &[usize],
) -> Option<&'a str> {
    let total_edges = (vols.iter().sum::<usize>() / 2) as i64;
    let vol_self = vols[idx] as i64;
    (0..nodes.len())
        .filter(|&j| {
            j != idx && cross[idx][j] > 0 && nodes[idx].sloc + nodes[j].sloc <= MAX_MERGED_SLOC
        })
        .filter_map(|j| {
            let gain = 2 * total_edges * (cross[idx][j] as i64) - vol_self * (vols[j] as i64);
            (gain > 0).then_some((gain, nodes[j].file_name.as_str()))
        })
        .max_by_key(|(gain, _)| *gain)
        .map(|(_, name)| name)
}

fn is_python_entrypoint(source: &str) -> bool {
    source.lines().any(|line| {
        let trimmed = line.trim();
        trimmed.starts_with("if __name__") && trimmed.contains("__main__")
    })
}

fn is_deep_module(node: &ModuleNode) -> bool {
    (1..=MAX_DEEP_MODULE_EXPORTS).contains(&node.public_exports)
        && node.sloc >= node.public_exports * MIN_DEEP_SLOC_PER_EXPORT
}

/// Graph conductance `phi(M)` + local Newman modularity `delta-Q(A, B)` check.
/// Flags over-split modules (`phi > 0.50`) coupled via real imports, exempting pure leaf modules
/// (`out_degree == 0`), deep modules (`<= 4` exports, `>= 20` SLOC/export), and shared kernels.
pub fn check_module_conductance(root: &Path, rel: &str, after: &str) -> Option<String> {
    let lang = Lang::from_path(rel)?;
    if crate::testgate::is_test_path(rel) {
        return None;
    }
    let file_name = Path::new(rel).file_name()?.to_str()?;
    if is_exempt_small_module(file_name) || (lang == Lang::Py && is_python_entrypoint(after)) {
        return None;
    }
    let (idx, nodes) = collect_package_modules(root, rel, after, lang)?;
    if nodes.len() < 3 || is_deep_module(&nodes[idx]) {
        return None;
    }
    let graph = build_coupling_matrix(&nodes);
    if graph.out_degree[idx] == 0 || graph.fan_in[idx] >= SHARED_KERNEL_FAN_IN {
        return None;
    }
    let vols: Vec<usize> = (0..nodes.len())
        .map(|i| 2 * graph.internal[i] + graph.cross[i].iter().sum::<usize>())
        .collect();
    let cut: usize = graph.cross[idx].iter().sum();
    let denom = vols[idx].min(vols.iter().sum::<usize>().saturating_sub(vols[idx]));
    if cut == 0 || denom == 0 {
        return None;
    }
    let phi = cut as f64 / denom as f64;
    if phi <= MAX_CONDUCTANCE_THRESHOLD {
        return None;
    }
    let neighbor = best_merge_neighbor(idx, &nodes, &graph.cross, &vols)?;
    Some(format!(
        concat!(
            "{}:1: loki/module-conductance: module boundary conductance is {:.2} (>0.50) ",
            "with strongest coupling to `{}` (delta-Q > 0) | Fix: fold `{}` into `{}` ",
            "to form a deeper cohesive module.",
        ),
        rel, phi, neighbor, file_name, neighbor,
    ))
}

struct TopUnit {
    name: String,
    sloc: usize,
    refs: BTreeSet<String>,
}

const STDLIB_TYPE_NAMES: &[&str] = &[
    "Optional",
    "Any",
    "List",
    "Dict",
    "Set",
    "Tuple",
    "Union",
    "Callable",
    "Sequence",
    "Mapping",
    "MutableMapping",
    "Iterable",
    "Iterator",
    "Generator",
    "AsyncIterator",
    "Awaitable",
    "Coroutine",
    "Type",
    "TypeVar",
    "Generic",
    "Protocol",
    "TypedDict",
    "NamedTuple",
    "Literal",
    "Final",
    "ClassVar",
    "Annotated",
    "Path",
    "PurePath",
    "Enum",
    "IntEnum",
    "StrEnum",
    "Flag",
    "ABC",
    "Decimal",
    "UUID",
    "Date",
    "DateTime",
    "TimeDelta",
    "Pattern",
    "Match",
    "TextIO",
    "BinaryIO",
    "Option",
    "Result",
    "Vec",
    "String",
    "Box",
    "Arc",
    "Cell",
    "RefCell",
    "Mutex",
    "RwLock",
    "HashMap",
    "HashSet",
    "BTreeMap",
    "BTreeSet",
    "VecDeque",
    "Cow",
    "Pin",
    "PhantomData",
    "PathBuf",
    "OsString",
    "OsStr",
    "Duration",
    "Instant",
    "Promise",
    "Record",
    "Array",
    "Map",
    "WeakMap",
    "WeakSet",
    "Partial",
    "Required",
    "Readonly",
    "Pick",
    "Omit",
    "Exclude",
    "Extract",
    "ReturnType",
    "Parameters",
    "Awaited",
    "RegExp",
    "Buffer",
    "Uint8Array",
    "URL",
    "Headers",
    "Response",
    "Request",
    "True",
    "False",
    "None",
    "Self",
];

fn is_domain_type_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_uppercase()
        && bytes.iter().any(u8::is_ascii_lowercase)
        && !is_exception_symbol(name)
        && !STDLIB_TYPE_NAMES.contains(&name)
}

fn extract_py_type_alias(trimmed: &str) -> Option<String> {
    if let Some(rest) = trimmed.strip_prefix("type ") {
        return take_ident(rest);
    }
    let lhs = trimmed.split_once('=')?.0.trim();
    if lhs.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') && is_domain_type_name(lhs) {
        return Some(lhs.to_string());
    }
    None
}

fn extract_top_level_units_py(source: &str) -> Vec<TopUnit> {
    let mut units: Vec<TopUnit> = Vec::new();
    for line in source.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let is_top = !line.starts_with(' ') && !line.starts_with('\t');
        if is_top
            && let Some(name) =
                extract_py_def_name(trimmed).or_else(|| extract_py_type_alias(trimmed))
        {
            let mut refs = BTreeSet::new();
            add_line_tokens(trimmed, Some(&name), &mut refs);
            units.push(TopUnit {
                name,
                sloc: 1,
                refs,
            });
            continue;
        }
        if !is_top && let Some(cur) = units.last_mut() {
            cur.sloc += 1;
            add_line_tokens(trimmed, None, &mut cur.refs);
        }
    }
    units
}

fn extract_brace_unit_header(lang: Lang, trimmed: &str, idx: usize) -> Option<(String, bool)> {
    if let Some((name, _)) = extract_top_level_def(lang, trimmed) {
        return Some((name, false));
    }
    if lang == Lang::Rs && (trimmed.starts_with("impl ") || trimmed.starts_with("impl<")) {
        return Some((format!("impl#{idx}"), true));
    }
    None
}

fn append_brace_unit_line(
    lang: Lang,
    line: &str,
    trimmed: &str,
    brace_depth: usize,
    units: &mut Vec<TopUnit>,
) {
    let is_top = brace_depth == 0 && !line.starts_with(' ') && !line.starts_with('\t');
    if is_top
        && let Some((name, keep_all_tokens)) = extract_brace_unit_header(lang, trimmed, units.len())
    {
        let mut refs = BTreeSet::new();
        let skip = (!keep_all_tokens).then_some(name.as_str());
        add_line_tokens(trimmed, skip, &mut refs);
        units.push(TopUnit {
            name,
            sloc: 1,
            refs,
        });
        return;
    }
    if !is_top && let Some(cur) = units.last_mut() {
        cur.sloc += 1;
        add_line_tokens(trimmed, None, &mut cur.refs);
    }
}

fn extract_top_level_units_brace(lang: Lang, source: &str) -> Vec<TopUnit> {
    let mut units: Vec<TopUnit> = Vec::new();
    let mut brace_depth = 0usize;
    for line in source.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || is_comment_line(lang, trimmed) {
            continue;
        }
        if lang == Lang::Rs && trimmed.starts_with("#[cfg(test)]") {
            break;
        }
        append_brace_unit_line(lang, line, trimmed, brace_depth, &mut units);
        let opens = trimmed.bytes().filter(|&b| b == b'{').count();
        let closes = trimmed.bytes().filter(|&b| b == b'}').count();
        brace_depth = brace_depth.saturating_add(opens).saturating_sub(closes);
    }
    units
}

fn extract_top_level_units(lang: Lang, source: &str) -> Vec<TopUnit> {
    match lang {
        Lang::Py => extract_top_level_units_py(source),
        Lang::Rs | Lang::Ts => extract_top_level_units_brace(lang, source),
    }
}

fn extract_imported_domain_types(lang: Lang, source: &str) -> BTreeSet<String> {
    let mut types = BTreeSet::new();
    for line in source.lines() {
        let trimmed = line.trim();
        let is_import = match lang {
            Lang::Py => trimmed.starts_with("from "),
            Lang::Rs => trimmed.starts_with("use ") || trimmed.starts_with("pub use "),
            Lang::Ts => trimmed.starts_with("import "),
        };
        if !is_import {
            continue;
        }
        for tok in trimmed.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
            if is_domain_type_name(tok) {
                types.insert(tok.to_string());
            }
        }
    }
    types
}

fn unit_adjacency(units: &[TopUnit], imported_types: &BTreeSet<String>) -> Vec<Vec<usize>> {
    let name_to_idx: HashMap<&str, usize> = units
        .iter()
        .enumerate()
        .map(|(idx, u)| (u.name.as_str(), idx))
        .collect();
    let mut adj = vec![Vec::new(); units.len()];
    let mut type_holders: HashMap<&str, Vec<usize>> = HashMap::new();

    for (i, unit) in units.iter().enumerate() {
        for tok in &unit.refs {
            if let Some(&j) = name_to_idx.get(tok.as_str())
                && j != i
            {
                adj[i].push(j);
                adj[j].push(i);
            }
            if imported_types.contains(tok.as_str()) {
                type_holders.entry(tok.as_str()).or_default().push(i);
            }
        }
    }

    for holders in type_holders.into_values() {
        for pair in holders.windows(2) {
            adj[pair[0]].push(pair[1]);
            adj[pair[1]].push(pair[0]);
        }
    }
    adj
}

fn component_summary(
    start: usize,
    units: &[TopUnit],
    adj: &[Vec<usize>],
    seen: &mut [bool],
) -> (usize, String) {
    let mut stack = vec![start];
    seen[start] = true;
    let mut total_sloc = 0usize;
    let mut lead = (&units[start].name, units[start].sloc);
    while let Some(cur) = stack.pop() {
        total_sloc += units[cur].sloc;
        if units[cur].sloc > lead.1 {
            lead = (&units[cur].name, units[cur].sloc);
        }
        for &next in &adj[cur] {
            if !seen[next] {
                seen[next] = true;
                stack.push(next);
            }
        }
    }
    (total_sloc, lead.0.clone())
}

fn substantial_islands(units: &[TopUnit], imported_types: &BTreeSet<String>) -> Vec<String> {
    let adj = unit_adjacency(units, imported_types);
    let mut seen = vec![false; units.len()];
    let mut islands = Vec::new();
    for idx in 0..units.len() {
        if !seen[idx] {
            let (comp_sloc, name) = component_summary(idx, units, &adj, &mut seen);
            if comp_sloc >= MIN_SUBSYSTEM_SLOC {
                islands.push(name);
            }
        }
    }
    islands
}

/// LCOM4 intra-file grab-bag detector: flags large (`>= 250` SLOC) files that mix
/// `>= 3` substantial (`>= 40` SLOC) disconnected subsystems (the dual of `module-conductance`).
pub fn check_file_grab_bag(rel: &str, source: &str) -> Option<String> {
    let lang = Lang::from_path(rel)?;
    if crate::testgate::is_test_path(rel) {
        return None;
    }
    let sloc = count_source_sloc(source);
    if sloc < MIN_GRAB_BAG_FILE_SLOC {
        return None;
    }
    let units = extract_top_level_units(lang, source);
    if units.len() < MIN_DISCONNECTED_SUBSYSTEMS {
        return None;
    }
    let imported_types = extract_imported_domain_types(lang, source);
    let islands = substantial_islands(&units, &imported_types);
    if islands.len() < MIN_DISCONNECTED_SUBSYSTEMS {
        return None;
    }
    Some(format!(
        concat!(
            "{}:1: loki/file-grab-bag: {}-SLOC file mixes {} disconnected subsystems ({}) ",
            "| Fix: split unrelated responsibilities into separate cohesive modules.",
        ),
        rel,
        sloc,
        islands.len(),
        islands.join(", "),
    ))
}

fn is_base_layer_stem(stem: &str) -> bool {
    matches!(
        stem,
        "errors"
            | "exceptions"
            | "types"
            | "models"
            | "model"
            | "values"
            | "nodes"
            | "consts"
            | "syntax"
            | "ast"
    )
}

fn is_exception_symbol(sym: &str) -> bool {
    sym.ends_with("Error") || sym.ends_with("Exception")
}

fn stray_peer_import_finding(
    dir: &Path,
    rel: &str,
    pkg_name: &str,
    own_imports: &BTreeMap<String, Vec<String>>,
    peer: &str,
    syms: &[String],
) -> Option<String> {
    if is_base_layer_stem(peer) || syms.is_empty() {
        return None;
    }
    if syms.iter().all(|s| is_exception_symbol(s)) {
        return Some(format!(
            concat!(
                "{}:1: loki/stray-layer-import: imports only exception class(es) ({}) ",
                "from non-error module `{}.py` | Fix: move shared exceptions into a small ",
                "leaf `errors.py` module (exempt from small-module checks).",
            ),
            rel,
            syms.join(", "),
            peer,
        ));
    }
    if syms.len() != 1 {
        return None;
    }
    let peer_src = std::fs::read_to_string(dir.join(format!("{peer}.py"))).ok()?;
    let peer_imports = sibling_imports_map(&peer_src, pkg_name);
    let base = own_imports
        .keys()
        .find(|k| *k != peer && peer_imports.contains_key(*k))?;
    Some(format!(
        concat!(
            "{}:1: loki/stray-layer-import: imports single symbol `{}` across peer ",
            "module `{}.py` while both depend on `{}.py` | Fix: move `{}` into `{}.py` ",
            "or a shared lower layer.",
        ),
        rel, syms[0], peer, base, syms[0], base,
    ))
}

fn parse_sibling_from_import(trimmed: &str, pkg_name: &str) -> Option<(String, Vec<String>)> {
    let rest = trimmed.strip_prefix("from ")?;
    let (mod_part, sym_part) = rest.split_once(" import ")?;
    let mod_trimmed = mod_part.trim();
    let stem = if let Some(rel) = mod_trimmed.strip_prefix('.') {
        (!rel.is_empty() && !rel.contains('.')).then_some(rel)?
    } else {
        let sub = mod_trimmed.strip_prefix(&format!("{pkg_name}."))?;
        (!sub.is_empty() && !sub.contains('.')).then_some(sub)?
    };
    let syms: Vec<String> = sym_part
        .trim_matches(|c| c == '(' || c == ')')
        .split(',')
        .filter_map(|s| {
            let name = s.split(" as ").next()?.trim();
            (!name.is_empty() && name != "*").then(|| name.to_string())
        })
        .collect();
    (!syms.is_empty()).then(|| (stem.to_string(), syms))
}

fn sibling_imports_map(source: &str, pkg_name: &str) -> BTreeMap<String, Vec<String>> {
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for line in source.lines() {
        if let Some((stem, syms)) = parse_sibling_from_import(line.trim(), pkg_name) {
            map.entry(stem).or_default().extend(syms);
        }
    }
    map
}

/// Flags importing a single helper symbol across peer layers (`cache.py -> validate.py`) when
/// both modules already share a common lower-layer sibling (e.g. `pipefile.py`).
pub fn check_stray_layer_import(root: &Path, rel: &str, after: &str) -> Vec<String> {
    if !rel.ends_with(".py") || crate::testgate::is_test_path(rel) {
        return Vec::new();
    }
    let target = root.join(rel);
    let Some(dir) = target.parent() else {
        return Vec::new();
    };
    let Some(pkg_name) = dir.file_name().and_then(|n| n.to_str()) else {
        return Vec::new();
    };
    let own_imports = sibling_imports_map(after, pkg_name);
    own_imports
        .iter()
        .filter_map(|(peer, syms)| {
            stray_peer_import_finding(dir, rel, pkg_name, &own_imports, peer, syms)
        })
        .collect()
}

fn count_py_files_in(dir: &Path, want_tests: bool) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                    n.ends_with(".py")
                        && !n.starts_with("__")
                        && crate::testgate::is_test_path(n) == want_tests
                })
        })
        .count()
}

/// Advisory check flagging a single monolithic (`> 400` SLOC) test file covering a multi-module
/// (`>= 5` production files) Python codebase.
pub fn check_monolithic_test_file(root: &Path, rel: &str, after: &str) -> Option<String> {
    if !rel.ends_with(".py") || !crate::testgate::is_test_path(rel) {
        return None;
    }
    let sloc = count_source_sloc(after);
    if sloc <= MONOLITHIC_TEST_SLOC {
        return None;
    }
    let target = root.join(rel);
    let test_dir = target.parent()?;
    if count_py_files_in(test_dir, true) > 1 {
        return None;
    }
    let prod_count: usize = std::fs::read_dir(root)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_dir()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| !n.starts_with('.') && !crate::testgate::is_test_path(n))
        })
        .map(|pkg| count_py_files_in(&pkg, false))
        .sum();
    if prod_count < MIN_PROD_MODULES_FOR_TEST_SPLIT {
        return None;
    }
    Some(format!(
        concat!(
            "{}:1: loki/monolithic-test-file: single {}-SLOC test file covers {} production ",
            "modules | Fix: split tests by subsystem and add negative/corrupt-input edge cases.",
        ),
        rel, sloc, prod_count,
    ))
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

    #[test]
    fn architectural_cognitive_load() {
        let mut src = String::new();
        for idx in 0..16 {
            src.push_str(&format!("import mod_{idx}\n"));
        }
        src.push_str(concat!(
            "def handle_a(x):\n    return handle_b(x)\n",
            "def handle_b(x):\n    return handle_c(x)\n",
            "def handle_c(x):\n    return x + 1\n",
            "def get_name(x):\n    return x.name\n",
            "def get_kind(x):\n    return x.kind\n",
        ));

        let hits = check_cognitive_load("facade.py", &src);
        assert!(
            hits.iter().any(|h| h.contains("loki/shallow-module")),
            "expected shallow-module hit: {hits:?}"
        );
        assert!(
            hits.iter().any(|h| h.contains("loki/concept-overload")),
            "expected concept-overload hit: {hits:?}"
        );
        assert!(
            hits.iter().any(|h| h.contains("loki/indirection-chain")
                && h.contains("handle_a -> handle_b -> handle_c")),
            "expected indirection-chain hit: {hits:?}"
        );
    }

    #[test]
    fn flags_fifth_tiny_sibling() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pkg = dir.path().join("pkg");
        std::fs::create_dir_all(&pkg).expect("mkdir");
        for name in ["a.py", "b.py", "c.py", "d.py"] {
            std::fs::write(pkg.join(name), "def helper(x):\n    return x + 1\n").expect("write");
        }
        let new_small = "def another(x):\n    return x * 2\n";
        let hit = check_package_fragmentation(dir.path(), "pkg/e.py", "", new_small);
        assert!(
            hit.as_deref()
                .is_some_and(|m| m.contains("loki/package-fragmentation:")),
            "{hit:?}"
        );
        let edit_existing =
            check_package_fragmentation(dir.path(), "pkg/a.py", "x = 1\n", new_small);
        assert!(edit_existing.is_none());
    }

    #[test]
    fn conductance_names_merge_target() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pkg = dir.path().join("pkg");
        std::fs::create_dir_all(&pkg).expect("mkdir");
        let cache_src = concat!(
            "from .cachestore import load_entry, make_key, save_entry\n",
            "def cache_root():\n    return '/tmp'\n",
            "def read_cache():\n    return load_entry(make_key())\n",
            "def write_cache():\n    return save_entry(make_key())\n",
        );
        std::fs::write(pkg.join("cache.py"), cache_src).expect("write cache");
        let lexer_src = concat!(
            "def scan_a():\n    return scan_b()\n",
            "def scan_b():\n    return scan_a()\n",
        );
        std::fs::write(pkg.join("lexer.py"), lexer_src).expect("write lexer");
        let store = concat!(
            "from .cache import cache_root\n",
            "def make_key():\n    return cache_root()\n",
            "def load_entry(k):\n    return k\n",
            "def save_entry(k):\n    return k\n",
        );
        std::fs::write(pkg.join("cachestore.py"), store).expect("write store");
        let hit = check_module_conductance(dir.path(), "pkg/cachestore.py", store);
        assert!(
            hit.as_deref()
                .is_some_and(|m| m.contains("loki/module-conductance:") && m.contains("cache.py")),
            "{hit:?}"
        );
        let entrypoint = format!("{store}\nif __name__ == \"__main__\":\n    pass\n");
        assert!(
            check_module_conductance(dir.path(), "pkg/backup_scheduler.py", &entrypoint).is_none()
        );
    }

    #[test]
    fn flags_disconnected_grab_bag_file() {
        let mut src = String::new();
        for name in ["load_config", "run_subprocess", "parse_cli"] {
            src.push_str(&format!("def {name}(val):\n"));
            for step in 0..90 {
                src.push_str(&format!("    x_{step} = val + {step}\n"));
            }
            src.push_str("    return x_0\n\n");
        }
        let hit = check_file_grab_bag("pkg/runner.py", &src);
        assert!(
            hit.as_deref()
                .is_some_and(|m| m.contains("loki/file-grab-bag:") && m.contains("3 disconnected")),
            "{hit:?}"
        );
    }

    #[test]
    fn flags_stray_import_and_big_test() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pkg = dir.path().join("piperun");
        let tests = dir.path().join("tests");
        std::fs::create_dir_all(&pkg).expect("mkdir pkg");
        std::fs::create_dir_all(&tests).expect("mkdir tests");
        for name in [
            "pipefile.py",
            "lexer.py",
            "expr.py",
            "interp.py",
            "runner.py",
        ] {
            std::fs::write(pkg.join(name), "def run():\n    return 1\n").expect("write");
        }
        std::fs::write(
            pkg.join("validate.py"),
            "from .pipefile import Task\ndef declared_names(t):\n    return []\n",
        )
        .expect("write validate");
        let cache = "from .pipefile import Task\nfrom .validate import declared_names\n";
        let stray = check_stray_layer_import(dir.path(), "piperun/cache.py", cache);
        assert!(
            stray
                .iter()
                .any(|m| m.contains("loki/stray-layer-import:") && m.contains("pipefile.py")),
            "{stray:?}"
        );

        let cache_err = "from piperun.lexer import CacheError, InvalidPipeError\n";
        let err_stray = check_stray_layer_import(dir.path(), "piperun/cache.py", cache_err);
        assert!(
            err_stray
                .iter()
                .any(|m| m.contains("loki/stray-layer-import:") && m.contains("errors.py")),
            "{err_stray:?}"
        );
        let ok_err = "from piperun.errors import CacheError, InvalidPipeError\n";
        assert!(check_stray_layer_import(dir.path(), "piperun/cache.py", ok_err).is_empty());
        let ok_mixed = "from piperun.lexer import Lexer, PipeSyntaxError\n";
        assert!(check_stray_layer_import(dir.path(), "piperun/parser.py", ok_mixed).is_empty());

        let big_test = "def test_case():\n    assert True\n".repeat(210);
        std::fs::write(tests.join("test_all.py"), &big_test).expect("write test");
        let mono = check_monolithic_test_file(dir.path(), "tests/test_all.py", &big_test);
        assert!(
            mono.as_deref()
                .is_some_and(|m| m.contains("loki/monolithic-test-file:")),
            "{mono:?}"
        );
    }
}
