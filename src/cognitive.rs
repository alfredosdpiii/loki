//! Multi-language 3-part Cognitive Load analyzer (`loki/cognitive-load`, `<25 µs/fn`, 0 weights).
//!
//! Goes beyond SonarSource Cognitive Complexity across Python, TypeScript/JS, and Rust using
//! [`crate::event_lex`]'s explicit `OPEN`/`CLOSE` scope stack and per-variable `slot` IDs:
//! 1. **Control-Flow Cognitive Complexity (`cog_cc`):** `+1 + nesting_depth` for `if`, `for`,
//!    `while`, `catch`, and ternary `?`; `+1` flat for `else`/`match`; `+1` per boolean
//!    operator sequence.
//! 2. **Peak Working-Memory Load (`peak_live_vars`):** exact interval sweep `[first_def, last_use]`
//!    over `event.slot`, reported as context; only control flow gates the finding.
//! 3. **Mutation Density (`mutated_vars`):** count of distinct locals reassigned multiple times.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;

use crate::event_lex::{Event, Lang, ev, lex_events};
use crate::py;
use crate::shape::{FunctionShape, extract_function_bodies};

/// Default SonarSource-aligned threshold for control-flow cognitive complexity.
pub const DEFAULT_COGNITIVE_LIMIT: usize = 15;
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
    let mut bare_uses: HashSet<u16> = HashSet::new();

    for (idx, event) in events.iter().enumerate() {
        if event.ty != ev::NAME || event.slot == u16::MAX {
            continue;
        }
        spans
            .entry(event.slot)
            .and_modify(|(_, last)| *last = idx)
            .or_insert((idx, idx));

        let next_ty = events.get(idx + 1).map_or(0, |next| next.ty);
        if next_ty != ev::DOT {
            bare_uses.insert(event.slot);
        }
        if next_ty == ev::AUG || next_ty == ev::ASSIGN || is_annotated_assign(events, idx) {
            *writes.entry(event.slot).or_insert(0) += 1;
        }
    }

    // A name only ever seen as `name.attr` and never bound here is a module or global prefix
    // (`tarfile.open`, `os.path`), not a local the reader has to track.
    let mut deltas: Vec<(usize, i32)> = Vec::with_capacity(spans.len() * 2);
    for (slot, (first, last)) in spans {
        if last > first && bare_uses.contains(&slot) {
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

fn is_stdlib_module(lang: Lang, module: &str) -> bool {
    match lang {
        Lang::Py => matches!(
            module,
            "__future__"
                | "typing"
                | "dataclasses"
                | "pathlib"
                | "datetime"
                | "zoneinfo"
                | "argparse"
                | "collections"
                | "enum"
                | "functools"
                | "itertools"
                | "json"
                | "os"
                | "sys"
                | "re"
                | "math"
                | "io"
                | "tarfile"
                | "hashlib"
                | "shutil"
                | "tempfile"
                | "subprocess"
                | "logging"
                | "time"
                | "contextlib"
                | "abc"
                | "copy"
                | "csv"
                | "glob"
                | "fnmatch"
                | "stat"
                | "struct"
                | "uuid"
                | "unittest"
        ),
        Lang::Rs => matches!(module, "std" | "core" | "alloc"),
        Lang::Ts => module.starts_with("node:"),
    }
}

/// Flags files importing `> 14` distinct non-stdlib modules (concept overload / high change
/// amplification).
fn check_concept_overload(path: &str, lang: Lang, lines: &[&str]) -> Option<String> {
    if is_barrel_or_root(path) {
        return None;
    }
    let mut modules = BTreeSet::new();
    for line in lines {
        if let Some(module) = parse_import_module(lang, line)
            && !module.is_empty()
            && !is_stdlib_module(lang, &module)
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
        if metrics.control_flow <= DEFAULT_COGNITIVE_LIMIT {
            continue;
        }
        let msg = format!(
            concat!(
                "{}:{}: loki/cognitive-load: `{}` has cognitive complexity {} (limit {}), ",
                "peak live locals {}, {} mutated locals ",
                "| Fix: flatten nested blocks into early guards and narrow variable lifetimes.",
            ),
            path,
            shape.line,
            shape.name,
            metrics.control_flow,
            DEFAULT_COGNITIVE_LIMIT,
            metrics.peak_live_vars,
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

const MIN_FRAG_CALLABLE_DEFS: usize = 12;
const MAX_MICRO_SLOC: usize = 6;
const MAX_MICRO_CC: usize = 2;
const MAX_FRAG_PASSTHROUGH_SLOC: usize = 5;
const MIN_MICRO_FRACTION: f64 = 0.30;
const MIN_PASSTHROUGH_COUNT: usize = 4;
const MIN_DEEP_CALL_DEPTH_P95: usize = 4;
const MIN_DEEP_MICRO_COUNT: usize = 6;

/// Cumulative file-level micro-fragmentation and pass-through ratio report.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct FileFragmentation {
    pub callable_defs: usize,
    pub single_use_micro: Vec<String>,
    pub pass_throughs: Vec<String>,
    pub call_depth_p95: usize,
    pub micro_fraction: f64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum FragLang {
    Py,
    Ts,
    Rs,
    Go,
}

impl FragLang {
    fn from_path(path: &str) -> Option<Self> {
        let lower = path.to_ascii_lowercase();
        if lower.ends_with(".py") {
            Some(Self::Py)
        } else if lower.ends_with(".rs") {
            Some(Self::Rs)
        } else if lower.ends_with(".go") {
            Some(Self::Go)
        } else if lower.ends_with(".ts")
            || lower.ends_with(".tsx")
            || lower.ends_with(".js")
            || lower.ends_with(".jsx")
            || lower.ends_with(".mjs")
            || lower.ends_with(".cjs")
        {
            Some(Self::Ts)
        } else {
            None
        }
    }
}

#[derive(Debug, Clone)]
struct FragCallable {
    name: String,
    start_idx: usize,
    end_idx: usize,
    sig_end_idx: usize,
    inline_body: String,
    sloc: usize,
    cc: usize,
    params: Vec<String>,
    is_private: bool,
    is_exempt: bool,
}

struct FragSpan {
    name: String,
    start_idx: usize,
    end_idx: usize,
    sig_end_idx: usize,
    inline_body: String,
    is_private: bool,
    is_exempt: bool,
}

impl FragCallable {
    fn from_span(cleaned: &[String], raw_params: &str, lang: FragLang, span: FragSpan) -> Self {
        let sloc = cleaned[span.start_idx..span.end_idx]
            .iter()
            .filter(|line| {
                let t = line.trim();
                !t.is_empty() && !matches!(t, "{" | "}" | "};" | "),")
            })
            .count();
        let body_cc: usize = cleaned[span.sig_end_idx + 1..span.end_idx]
            .iter()
            .map(|l| line_branch_delta(l, lang))
            .sum();
        Self {
            name: span.name,
            start_idx: span.start_idx,
            end_idx: span.end_idx,
            sig_end_idx: span.sig_end_idx,
            cc: 1 + line_branch_delta(&span.inline_body, lang) + body_cc,
            inline_body: span.inline_body,
            sloc,
            params: parse_params(raw_params, lang),
            is_private: span.is_private,
            is_exempt: span.is_exempt,
        }
    }
}

fn is_frag_ident(s: &str) -> bool {
    let bytes = s.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
}

struct LineCleaner {
    lang: FragLang,
    in_block_comment: bool,
    py_triple: Option<u8>,
}

impl LineCleaner {
    fn new(lang: FragLang) -> Self {
        Self {
            lang,
            in_block_comment: false,
            py_triple: None,
        }
    }

    fn consume_quoted(bytes: &[u8], start: usize, quote: u8, out: &mut String) -> usize {
        out.push(quote as char);
        let mut i = start + 1;
        while i < bytes.len() && bytes[i] != quote {
            let escaped = quote != b'`' && bytes[i] == b'\\' && i + 1 < bytes.len();
            out.push_str(if escaped { "  " } else { " " });
            i += if escaped { 2 } else { 1 };
        }
        if i < bytes.len() {
            out.push(quote as char);
            i += 1;
        }
        i
    }

    fn step_state(&mut self, bytes: &[u8], i: usize, out: &mut String) -> Option<usize> {
        if let Some(q) = self.py_triple {
            if bytes[i..].starts_with(&[q, q, q]) {
                self.py_triple = None;
                out.push_str("   ");
                return Some(i + 3);
            }
            out.push(' ');
            return Some(i + 1);
        }
        if self.in_block_comment {
            if bytes[i..].starts_with(b"*/") {
                self.in_block_comment = false;
                out.push_str("  ");
                return Some(i + 2);
            }
            out.push(' ');
            return Some(i + 1);
        }
        None
    }

    fn step_py(&mut self, bytes: &[u8], i: usize, out: &mut String) -> Option<usize> {
        let b = bytes[i];
        if b == b'#' {
            return Some(bytes.len());
        }
        if (b == b'"' || b == b'\'') && bytes[i..].starts_with(&[b, b, b]) {
            self.py_triple = Some(b);
            out.push_str("   ");
            return Some(i + 3);
        }
        if b == b'"' || b == b'\'' {
            return Some(Self::consume_quoted(bytes, i, b, out));
        }
        None
    }

    fn step_clike(&mut self, raw: &str, i: usize, out: &mut String) -> Option<usize> {
        let bytes = raw.as_bytes();
        if bytes[i..].starts_with(b"//") {
            return Some(bytes.len());
        }
        if bytes[i..].starts_with(b"/*") {
            self.in_block_comment = true;
            out.push_str("  ");
            return Some(i + 2);
        }
        let b = bytes[i];
        if self.lang == FragLang::Rs
            && b == b'\''
            && let Some(end) = crate::color::rust_lifetime_end(bytes, i)
        {
            out.push_str(&raw[i..end]);
            return Some(end);
        }
        if b == b'"'
            || b == b'\''
            || (matches!(self.lang, FragLang::Ts | FragLang::Go) && b == b'`')
        {
            return Some(Self::consume_quoted(bytes, i, b, out));
        }
        None
    }

    fn clean_line(&mut self, raw: &str) -> String {
        let bytes = raw.as_bytes();
        let mut out = String::with_capacity(raw.len());
        let mut i = 0usize;
        while i < bytes.len() {
            if let Some(next) = self.step_state(bytes, i, &mut out) {
                i = next;
                continue;
            }
            let next = if self.lang == FragLang::Py {
                self.step_py(bytes, i, &mut out)
            } else {
                self.step_clike(raw, i, &mut out)
            };
            if let Some(n) = next {
                i = n;
                continue;
            }
            let Some(ch) = raw[i..].chars().next() else {
                break;
            };
            out.push(ch);
            i += ch.len_utf8();
        }
        out
    }
}

fn split_top_level_commas(s: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depths = [0usize; 4];
    let mut start = 0usize;
    let bytes = s.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'(' => depths[0] += 1,
            b')' => depths[0] = depths[0].saturating_sub(1),
            b'[' => depths[1] += 1,
            b']' => depths[1] = depths[1].saturating_sub(1),
            b'{' => depths[2] += 1,
            b'}' => depths[2] = depths[2].saturating_sub(1),
            b'<' => depths[3] += 1,
            b'>' if i > 0 && !matches!(bytes[i - 1], b'=' | b'-') => {
                depths[3] = depths[3].saturating_sub(1);
            }
            b',' if depths == [0; 4] => {
                parts.push(s[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    let tail = s[start..].trim();
    if !tail.is_empty() {
        parts.push(tail);
    }
    parts
}

fn find_matching_paren(text: &str, open_idx: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (offset, &b) in text.as_bytes()[open_idx..].iter().enumerate() {
        if b == b'(' {
            depth += 1;
        } else if b == b')' {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return Some(open_idx + offset);
            }
        }
    }
    None
}

fn parse_one_param(piece: &str, lang: FragLang) -> Option<String> {
    let trimmed = piece.trim();
    if trimmed.is_empty() || trimmed == "/" || trimmed == "*" {
        return None;
    }
    let name = match lang {
        FragLang::Py => {
            let ident = trimmed
                .split('=')
                .next()?
                .split(':')
                .next()?
                .trim()
                .trim_start_matches('*')
                .trim();
            if matches!(ident, "self" | "cls") {
                return None;
            }
            ident
        }
        FragLang::Ts => {
            let ident = trimmed
                .split('=')
                .next()?
                .split(':')
                .next()?
                .trim()
                .trim_start_matches("public ")
                .trim_start_matches("private ")
                .trim_start_matches("protected ")
                .trim_start_matches("readonly ")
                .trim_start_matches("...")
                .trim_end_matches('?')
                .trim();
            if ident == "this" {
                return None;
            }
            ident
        }
        FragLang::Rs => {
            let base = trimmed.split(':').next()?.trim();
            if matches!(base, "self" | "&self" | "&mut self" | "mut self") {
                return None;
            }
            let ident = base
                .trim_start_matches("mut ")
                .trim_start_matches("ref ")
                .trim();
            if ident == "_" {
                return None;
            }
            ident
        }
        FragLang::Go => {
            let ident = trimmed.split_whitespace().next()?.trim();
            if ident == "_" {
                return None;
            }
            ident
        }
    };
    is_frag_ident(name).then(|| name.to_string())
}

fn parse_params(raw_params: &str, lang: FragLang) -> Vec<String> {
    split_top_level_commas(raw_params)
        .into_iter()
        .filter_map(|piece| parse_one_param(piece, lang))
        .collect()
}

fn collect_signature(
    cleaned: &[String],
    start_idx: usize,
    open_col: usize,
) -> Option<(String, usize, String)> {
    let mut joined = String::new();
    let mut depth = 0usize;
    for (idx, line) in cleaned.iter().enumerate().skip(start_idx) {
        let slice = if idx == start_idx {
            &line[open_col..]
        } else {
            line.as_str()
        };
        for (pos, ch) in slice.char_indices() {
            match ch {
                '(' => {
                    if depth > 0 {
                        joined.push('(');
                    }
                    depth += 1;
                }
                ')' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return Some((joined, idx, slice[pos + 1..].to_string()));
                    }
                    joined.push(')');
                }
                _ if depth > 0 => joined.push(ch),
                _ => {}
            }
        }
        joined.push(' ');
    }
    None
}

fn count_word_occurrences(text: &str, word: &str) -> usize {
    let bytes = text.as_bytes();
    let wbytes = word.as_bytes();
    if wbytes.is_empty() || bytes.len() < wbytes.len() {
        return 0;
    }
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut count = 0usize;
    let mut i = 0usize;
    while i + wbytes.len() <= bytes.len() {
        if &bytes[i..i + wbytes.len()] == wbytes {
            let left_ok = i == 0 || !is_word(bytes[i - 1]);
            let right_ok = i + wbytes.len() == bytes.len() || !is_word(bytes[i + wbytes.len()]);
            if left_ok && right_ok {
                count += 1;
                i += wbytes.len();
                continue;
            }
        }
        i += 1;
    }
    count
}

fn line_branch_delta(text: &str, lang: FragLang) -> usize {
    let t = text.trim();
    if t.is_empty() {
        return 0;
    }
    match lang {
        FragLang::Py => {
            ["if", "elif", "for", "while", "except", "and", "or"]
                .iter()
                .map(|w| count_word_occurrences(t, w))
                .sum::<usize>()
                + usize::from(t.starts_with("case ") && !t.starts_with("case _"))
        }
        FragLang::Ts => {
            let bytes = t.as_bytes();
            let ternaries = bytes
                .iter()
                .enumerate()
                .filter(|&(i, &b)| {
                    b == b'?'
                        && (i == 0 || bytes[i - 1] != b'?')
                        && !bytes
                            .get(i + 1)
                            .is_some_and(|&n| matches!(n, b'?' | b'.' | b':'))
                })
                .count();
            ["if", "for", "while", "catch", "case"]
                .iter()
                .map(|w| count_word_occurrences(t, w))
                .sum::<usize>()
                + t.matches("&&").count()
                + t.matches("||").count()
                + ternaries
        }
        FragLang::Rs => {
            ["if", "for", "while"]
                .iter()
                .map(|w| count_word_occurrences(t, w))
                .sum::<usize>()
                + t.matches("&&").count()
                + t.matches("||").count()
                + usize::from(t.contains("=>") && !t.starts_with("_ =>"))
        }
        FragLang::Go => {
            ["if", "for", "case"]
                .iter()
                .map(|w| count_word_occurrences(t, w))
                .sum::<usize>()
                + t.matches("&&").count()
                + t.matches("||").count()
        }
    }
}

fn strip_py_line_comment(raw: &str) -> &str {
    let bytes = raw.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if quote.is_some() && b == b'\\' && i + 1 < bytes.len() {
            i += 2;
            continue;
        }
        if quote == Some(b) {
            quote = None;
        } else if quote.is_none() && (b == b'"' || b == b'\'') {
            quote = Some(b);
        } else if quote.is_none() && b == b'#' {
            return &raw[..i];
        }
        i += 1;
    }
    raw
}

fn is_py_dunder_all_assign(cleaned_line: &str) -> bool {
    let Some(rest) = cleaned_line.trim_start().strip_prefix("__all__") else {
        return false;
    };
    if rest
        .as_bytes()
        .first()
        .is_some_and(|&b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return false;
    }
    let rest = rest.trim_start();
    let rhs = if let Some(annot) = rest.strip_prefix(':') {
        annot.split_once('=').map(|(_, r)| r)
    } else {
        rest.strip_prefix('=')
    };
    rhs.is_some_and(|r| !r.starts_with('='))
}

fn parse_py_dunder_all(lines: &[&str], cleaned: &[String]) -> Option<BTreeSet<String>> {
    let assign_idx = cleaned
        .iter()
        .position(|line| is_py_dunder_all_assign(line))?;
    let first = strip_py_line_comment(lines[assign_idx]);
    let mut buf = String::from(first.split_once("__all__")?.1.split_once('=')?.1);
    for raw in &lines[assign_idx + 1..] {
        buf.push('\n');
        buf.push_str(strip_py_line_comment(raw));
    }
    let after = buf.trim_start();
    let close = match after.as_bytes().first()? {
        b'[' => after.find(']')?,
        b'(' => after.find(')')?,
        _ => return None,
    };
    let mut exports = BTreeSet::new();
    for token in after[1..close].split([',', '\n', '\r']) {
        let name = token.trim().trim_matches(['"', '\'']);
        if is_frag_ident(name) {
            exports.insert(name.to_string());
        }
    }
    Some(exports)
}

fn py_line_indent(raw: &str) -> usize {
    raw.bytes()
        .take_while(|&b| b == b' ' || b == b'\t')
        .map(|b| if b == b'\t' { 4 } else { 1 })
        .sum()
}

fn has_exempt_py_decorator(
    lines: &[&str],
    cleaned: &[String],
    def_idx: usize,
    indent: usize,
) -> bool {
    let mut d = def_idx;
    while d > 0 {
        d -= 1;
        let dt = cleaned[d].trim();
        if dt.is_empty() {
            continue;
        }
        if !dt.starts_with('@') || py_line_indent(lines[d]) != indent {
            break;
        }
        if matches!(dt, "@property" | "@override" | "@abstractmethod")
            || dt.ends_with(".setter")
            || dt.ends_with(".deleter")
        {
            return true;
        }
    }
    false
}

fn is_py_entrypoint_name(name: &str) -> bool {
    matches!(name, "main" | "cli" | "run" | "app" | "handler") || name.starts_with("test_")
}

fn parse_py_def_at(
    lines: &[&str],
    cleaned: &[String],
    idx: usize,
    is_method: bool,
    explicit_all: Option<&BTreeSet<String>>,
) -> Option<FragCallable> {
    let rest = cleaned[idx]
        .trim()
        .strip_prefix("async def ")
        .or_else(|| cleaned[idx].trim().strip_prefix("def "))?;
    let name = rest[..rest.find('(')?].trim();
    if !is_frag_ident(name) {
        return None;
    }
    let (raw_params, sig_end_idx, sig_tail) =
        collect_signature(cleaned, idx, cleaned[idx].find('(')?)?;
    let inline_body = sig_tail
        .split_once(':')
        .map(|(_, body)| body.trim().to_string())
        .unwrap_or_default();
    let indent = py_line_indent(lines[idx]);
    let end_idx = if inline_body.is_empty() {
        (sig_end_idx + 1..lines.len())
            .find(|&j| !cleaned[j].trim().is_empty() && py_line_indent(lines[j]) <= indent)
            .unwrap_or(lines.len())
    } else {
        sig_end_idx + 1
    };
    let is_dunder = name.starts_with("__") && name.ends_with("__") && name.len() >= 4;
    let is_private = if is_method {
        name.starts_with('_') && !is_dunder
    } else {
        explicit_all.map_or(!is_dunder && !is_py_entrypoint_name(name), |all| {
            !all.contains(name)
        })
    };
    let is_exempt = is_dunder || has_exempt_py_decorator(lines, cleaned, idx, indent);
    Some(FragCallable::from_span(
        cleaned,
        &raw_params,
        FragLang::Py,
        FragSpan {
            name: name.to_string(),
            start_idx: idx,
            end_idx,
            sig_end_idx,
            inline_body,
            is_private,
            is_exempt,
        },
    ))
}

fn extract_py_callables(lines: &[&str], cleaned: &[String]) -> Vec<FragCallable> {
    let explicit_all = parse_py_dunder_all(lines, cleaned);
    let mut out = Vec::new();
    let mut class_indents: Vec<usize> = Vec::new();
    let mut i = 0usize;

    while i < lines.len() {
        let trimmed = cleaned[i].trim();
        if trimmed.is_empty() {
            i += 1;
            continue;
        }
        let indent = py_line_indent(lines[i]);
        while class_indents.last().is_some_and(|&ci| indent <= ci) {
            class_indents.pop();
        }
        if trimmed.starts_with("class ") {
            class_indents.push(indent);
            i += 1;
            continue;
        }
        if let Some(c) = parse_py_def_at(
            lines,
            cleaned,
            i,
            !class_indents.is_empty(),
            explicit_all.as_ref(),
        ) {
            i = c.end_idx;
            out.push(c);
        } else {
            i += 1;
        }
    }
    out
}

fn update_brace_depth(depth: usize, line: &str) -> usize {
    let opens = line.bytes().filter(|&b| b == b'{').count();
    let closes = line.bytes().filter(|&b| b == b'}').count();
    (depth + opens).saturating_sub(closes)
}

fn find_brace_block_end(cleaned: &[String], start_idx: usize) -> Option<(usize, usize)> {
    let mut depth = 0usize;
    let mut open_line = None;
    for (idx, line) in cleaned.iter().enumerate().skip(start_idx) {
        for b in line.bytes() {
            if b == b'{' {
                open_line.get_or_insert(idx);
                depth += 1;
            } else if b == b'}' && open_line.is_some() {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return open_line.map(|ol| (ol, idx + 1));
                }
            }
        }
    }
    None
}

fn single_line_brace_body(cleaned: &[String], open_line: usize, end_idx: usize) -> String {
    let Some(open) = cleaned[open_line].find('{') else {
        return String::new();
    };
    let after = &cleaned[open_line][open + 1..];
    if end_idx == open_line + 1 {
        after
            .rfind('}')
            .map_or(after, |c| &after[..c])
            .trim()
            .to_string()
    } else {
        after.trim().to_string()
    }
}

fn parse_ts_named_exports(cleaned: &[String]) -> BTreeSet<String> {
    let mut exports = BTreeSet::new();
    for line in cleaned {
        let Some(rest) = line.trim().strip_prefix("export ") else {
            continue;
        };
        let Some(after_brace) = rest.trim_start().strip_prefix('{') else {
            continue;
        };
        let Some(close) = after_brace.find('}') else {
            continue;
        };
        for part in after_brace[..close].split(',') {
            let ident = part.split(" as ").next().unwrap_or("").trim();
            if is_frag_ident(ident) {
                exports.insert(ident.to_string());
            }
        }
    }
    exports
}

struct BraceMeta<'a> {
    name: &'a str,
    start_idx: usize,
    sig_end_idx: usize,
    raw_params: &'a str,
    lang: FragLang,
    is_private: bool,
    is_exempt: bool,
}

impl FragCallable {
    fn from_brace(cleaned: &[String], meta: BraceMeta<'_>) -> Option<Self> {
        let (open_line, end_idx) = find_brace_block_end(cleaned, meta.sig_end_idx)?;
        let inline_body = single_line_brace_body(cleaned, open_line, end_idx);
        Some(Self::from_span(
            cleaned,
            meta.raw_params,
            meta.lang,
            FragSpan {
                name: meta.name.to_string(),
                start_idx: meta.start_idx,
                end_idx,
                sig_end_idx: open_line,
                inline_body,
                is_private: meta.is_private,
                is_exempt: meta.is_exempt,
            },
        ))
    }
}

fn parse_ts_arrow_decl(
    cleaned: &[String],
    start_idx: usize,
    rest: &str,
    is_private: bool,
) -> Option<FragCallable> {
    let (lhs, rhs) = rest
        .strip_prefix("const ")
        .or_else(|| rest.strip_prefix("let "))
        .or_else(|| rest.strip_prefix("var "))?
        .split_once('=')?;
    let name = lhs.split(':').next()?.trim();
    let is_fn_expr = rhs
        .trim_start()
        .strip_prefix("async ")
        .unwrap_or(rhs.trim_start())
        .trim_start()
        .starts_with("function");
    let is_arrow = rhs
        .trim_start()
        .strip_prefix("async ")
        .unwrap_or(rhs.trim_start())
        .trim_start()
        .starts_with('(')
        && cleaned[start_idx].contains("=>");
    if !is_frag_ident(name) || (!is_arrow && !is_fn_expr) {
        return None;
    }
    let open_col = cleaned[start_idx].find('=')?
        + cleaned[start_idx][cleaned[start_idx].find('=')?..].find('(')?;
    let (raw_params, sig_end_idx, sig_tail) = collect_signature(cleaned, start_idx, open_col)?;
    if sig_tail.contains('{') || is_fn_expr {
        return FragCallable::from_brace(
            cleaned,
            BraceMeta {
                name,
                start_idx,
                sig_end_idx,
                raw_params: &raw_params,
                lang: FragLang::Ts,
                is_private,
                is_exempt: false,
            },
        );
    }
    Some(FragCallable::from_span(
        cleaned,
        &raw_params,
        FragLang::Ts,
        FragSpan {
            name: name.to_string(),
            start_idx,
            end_idx: sig_end_idx + 1,
            sig_end_idx,
            inline_body: sig_tail.split_once("=>")?.1.trim().to_string(),
            is_private,
            is_exempt: false,
        },
    ))
}

fn parse_ts_top_fn(
    cleaned: &[String],
    start_idx: usize,
    named_exports: &BTreeSet<String>,
) -> Option<FragCallable> {
    let line = cleaned[start_idx].trim();
    let exported = line.starts_with("export ");
    let mut rest = line.strip_prefix("export ").unwrap_or(line).trim_start();
    rest = rest.strip_prefix("default ").unwrap_or(rest).trim_start();
    rest = rest.strip_prefix("async ").unwrap_or(rest).trim_start();
    let Some(after_fn) = rest.strip_prefix("function ") else {
        let candidate = rest
            .strip_prefix("const ")
            .or_else(|| rest.strip_prefix("let "))
            .or_else(|| rest.strip_prefix("var "))?
            .split(['=', ':'])
            .next()?
            .trim();
        let is_private = !exported && !named_exports.contains(candidate);
        return parse_ts_arrow_decl(cleaned, start_idx, rest, is_private);
    };
    let name = after_fn.trim_start().split(['(', '<', ' ']).next()?.trim();
    if !is_frag_ident(name) {
        return None;
    }
    let (raw_params, sig_end_idx, _) =
        collect_signature(cleaned, start_idx, cleaned[start_idx].find('(')?)?;
    FragCallable::from_brace(
        cleaned,
        BraceMeta {
            name,
            start_idx,
            sig_end_idx,
            raw_params: &raw_params,
            lang: FragLang::Ts,
            is_private: !exported && !named_exports.contains(name),
            is_exempt: false,
        },
    )
}

fn strip_ts_method_modifiers(mut rest: &str) -> (&str, bool, bool) {
    let mut is_priv = false;
    let mut is_exempt = false;
    for _ in 0..8 {
        if let Some(r) = rest
            .strip_prefix("private ")
            .or_else(|| rest.strip_prefix("protected "))
        {
            is_priv = true;
            rest = r.trim_start();
        } else if let Some(r) = rest
            .strip_prefix("override ")
            .or_else(|| rest.strip_prefix("get "))
            .or_else(|| rest.strip_prefix("set "))
        {
            is_exempt = true;
            rest = r.trim_start();
        } else if let Some(r) = rest
            .strip_prefix("public ")
            .or_else(|| rest.strip_prefix("static "))
            .or_else(|| rest.strip_prefix("async "))
            .or_else(|| rest.strip_prefix("readonly "))
        {
            rest = r.trim_start();
        } else {
            break;
        }
    }
    (rest, is_priv, is_exempt)
}

fn parse_ts_class_method(cleaned: &[String], start_idx: usize) -> Option<FragCallable> {
    let (rest, mod_priv, mod_exempt) = strip_ts_method_modifiers(cleaned[start_idx].trim());
    let raw_name = rest[..rest.find('(')?].split('<').next()?.trim();
    let name = raw_name.trim_start_matches('#');
    if !is_frag_ident(name)
        || matches!(
            name,
            "if" | "for" | "while" | "switch" | "catch" | "return" | "new" | "super"
        )
    {
        return None;
    }
    let (raw_params, sig_end_idx, sig_tail) =
        collect_signature(cleaned, start_idx, cleaned[start_idx].find('(')?)?;
    if sig_tail.trim_end().ends_with(';') && !sig_tail.contains('{') {
        return None;
    }
    FragCallable::from_brace(
        cleaned,
        BraceMeta {
            name,
            start_idx,
            sig_end_idx,
            raw_params: &raw_params,
            lang: FragLang::Ts,
            is_private: mod_priv || raw_name.starts_with('#') || name.starts_with('_'),
            is_exempt: mod_exempt || name == "constructor",
        },
    )
}

fn extract_ts_callables(cleaned: &[String]) -> Vec<FragCallable> {
    let named_exports = parse_ts_named_exports(cleaned);
    let mut out = Vec::new();
    let mut brace_depth = 0usize;
    let mut class_depths: Vec<usize> = Vec::new();
    let mut i = 0usize;

    while i < cleaned.len() {
        let trimmed = cleaned[i].trim();
        if trimmed.is_empty() {
            i += 1;
            continue;
        }
        let is_class = [
            "class ",
            "export class ",
            "export default class ",
            "abstract class ",
            "export abstract class ",
        ]
        .iter()
        .any(|p| trimmed.starts_with(p));
        if is_class && trimmed.contains('{') {
            brace_depth = update_brace_depth(brace_depth, trimmed);
            class_depths.push(brace_depth);
            i += 1;
            continue;
        }
        let parsed = if brace_depth == 0 {
            parse_ts_top_fn(cleaned, i, &named_exports)
        } else if class_depths.last().copied() == Some(brace_depth) {
            parse_ts_class_method(cleaned, i)
        } else {
            None
        };
        if let Some(c) = parsed {
            let next_i = c.end_idx;
            for line in &cleaned[i..next_i] {
                brace_depth = update_brace_depth(brace_depth, line);
            }
            out.push(c);
            i = next_i;
        } else {
            brace_depth = update_brace_depth(brace_depth, trimmed);
            i += 1;
        }
        while class_depths.last().is_some_and(|&d| brace_depth < d) {
            class_depths.pop();
        }
    }
    out
}

fn is_rust_trait_impl_header(header: &str) -> bool {
    let mut stripped = String::with_capacity(header.len());
    let mut angle = 0usize;
    let bytes = header.as_bytes();
    for (i, ch) in header.char_indices() {
        if ch == '<' {
            angle += 1;
        } else if ch == '>' && i > 0 && !matches!(bytes[i - 1], b'-' | b'=') {
            angle = angle.saturating_sub(1);
        } else if angle == 0 {
            stripped.push(ch);
        }
    }
    count_word_occurrences(&stripped, "for") > 0
}

fn strip_rs_fn_qualifiers(trimmed: &str) -> (bool, &str) {
    let (is_pub, mut rest) = if let Some(r) = trimmed.strip_prefix("pub(") {
        let after = r.split_once(')').map_or(r, |(_, tail)| tail.trim_start());
        (true, after)
    } else if let Some(r) = trimmed.strip_prefix("pub ") {
        (true, r.trim_start())
    } else {
        (false, trimmed)
    };
    for _ in 0..6 {
        if let Some(r) = rest
            .strip_prefix("default ")
            .or_else(|| rest.strip_prefix("const "))
            .or_else(|| rest.strip_prefix("async "))
            .or_else(|| rest.strip_prefix("unsafe "))
        {
            rest = r.trim_start();
        } else if let Some(after_ext) = rest.strip_prefix("extern ") {
            let a = after_ext.trim_start();
            rest = a
                .strip_prefix('"')
                .and_then(|s| s.split_once('"').map(|(_, tail)| tail.trim_start()))
                .unwrap_or(a);
        } else {
            break;
        }
    }
    (is_pub, rest)
}

fn parse_rs_fn_at(
    cleaned: &[String],
    start_idx: usize,
    in_trait_impl: bool,
) -> Option<FragCallable> {
    let (is_pub, rest) = strip_rs_fn_qualifiers(cleaned[start_idx].trim());
    let name = rest
        .strip_prefix("fn ")?
        .trim_start()
        .split(['(', '<', ' '])
        .next()?
        .trim();
    if !is_frag_ident(name) {
        return None;
    }
    let fn_pos = cleaned[start_idx].find("fn ")?;
    let (raw_params, sig_end_idx, sig_tail) = collect_signature(
        cleaned,
        start_idx,
        fn_pos + cleaned[start_idx][fn_pos..].find('(')?,
    )?;
    let mut bracket_depth = 0usize;
    let first_delim = sig_tail
        .bytes()
        .chain(cleaned[sig_end_idx + 1..].iter().flat_map(|l| l.bytes()))
        .find(|&b| match b {
            b'[' => {
                bracket_depth += 1;
                false
            }
            b']' => {
                bracket_depth = bracket_depth.saturating_sub(1);
                false
            }
            b'{' | b';' => bracket_depth == 0,
            _ => false,
        });
    if first_delim != Some(b'{') {
        return None;
    }
    let is_exempt = in_trait_impl
        || matches!(
            name,
            "new" | "default" | "from" | "try_from" | "into" | "try_into" | "fmt" | "drop" | "main"
        );
    FragCallable::from_brace(
        cleaned,
        BraceMeta {
            name,
            start_idx,
            sig_end_idx,
            raw_params: &raw_params,
            lang: FragLang::Rs,
            is_private: !is_pub && !in_trait_impl,
            is_exempt,
        },
    )
}

fn consume_rs_impl_header(cleaned: &[String], start_idx: usize) -> Option<(usize, bool)> {
    let mut header = String::new();
    for (j, line) in cleaned.iter().enumerate().skip(start_idx) {
        header.push_str(line.trim());
        header.push(' ');
        if line.contains('{') {
            return Some((j + 1, is_rust_trait_impl_header(&header)));
        }
        if line.contains(';') {
            return None;
        }
    }
    None
}

fn extract_rs_callables(cleaned: &[String]) -> Vec<FragCallable> {
    let mut out = Vec::new();
    let mut brace_depth = 0usize;
    let mut impl_stack: Vec<(usize, bool)> = Vec::new();
    let mut i = 0usize;

    while i < cleaned.len() {
        let trimmed = cleaned[i].trim();
        if trimmed == "#[cfg(test)]" {
            break;
        }
        if brace_depth == 0
            && (trimmed.starts_with("impl ")
                || trimmed.starts_with("impl<")
                || trimmed.starts_with("unsafe impl "))
            && let Some((next_i, is_trait)) = consume_rs_impl_header(cleaned, i)
        {
            for line in &cleaned[i..next_i] {
                brace_depth = update_brace_depth(brace_depth, line);
            }
            if brace_depth > 0 {
                impl_stack.push((brace_depth, is_trait));
            }
            i = next_i;
            continue;
        }

        let top_impl = impl_stack.last().copied();
        let can_fn = brace_depth == 0 || top_impl.is_some_and(|(d, _)| d == brace_depth);
        let in_trait = top_impl.is_some_and(|(d, t)| d == brace_depth && t);
        if can_fn && let Some(c) = parse_rs_fn_at(cleaned, i, in_trait) {
            let next_i = c.end_idx;
            for line in &cleaned[i..next_i] {
                brace_depth = update_brace_depth(brace_depth, line);
            }
            out.push(c);
            i = next_i;
        } else {
            brace_depth = update_brace_depth(brace_depth, trimmed);
            i += 1;
        }
        while impl_stack.last().is_some_and(|&(d, _)| brace_depth < d) {
            impl_stack.pop();
        }
    }
    out
}

fn parse_go_fn_at(cleaned: &[String], start_idx: usize) -> Option<FragCallable> {
    let line = &cleaned[start_idx];
    let mut cursor = line.find("func ")? + "func ".len();
    cursor = line.len() - line[cursor..].trim_start().len();
    if line.as_bytes().get(cursor) == Some(&b'(') {
        cursor = find_matching_paren(line, cursor)? + 1;
    }
    let after_recv = line[cursor..].trim_start();
    cursor = line.len() - after_recv.len();
    let name = after_recv.split(['(', '[', ' ']).next()?.trim();
    if !is_frag_ident(name) {
        return None;
    }
    let open_col = cursor + name.len() + line[cursor + name.len()..].find('(')?;
    let (raw_params, sig_end_idx, _) = collect_signature(cleaned, start_idx, open_col)?;
    let is_private = name
        .as_bytes()
        .first()
        .is_some_and(|b| b.is_ascii_lowercase() || *b == b'_');
    let is_exempt = matches!(
        name,
        "init"
            | "main"
            | "new"
            | "default"
            | "from"
            | "String"
            | "Error"
            | "Read"
            | "Write"
            | "Close"
            | "Len"
            | "Less"
            | "Swap"
            | "ServeHTTP"
            | "MarshalJSON"
            | "UnmarshalJSON"
    );
    FragCallable::from_brace(
        cleaned,
        BraceMeta {
            name,
            start_idx,
            sig_end_idx,
            raw_params: &raw_params,
            lang: FragLang::Go,
            is_private,
            is_exempt,
        },
    )
}

fn extract_go_callables(cleaned: &[String]) -> Vec<FragCallable> {
    let mut out = Vec::new();
    let mut brace_depth = 0usize;
    let mut i = 0usize;
    while i < cleaned.len() {
        let trimmed = cleaned[i].trim();
        if brace_depth == 0
            && trimmed.starts_with("func ")
            && let Some(c) = parse_go_fn_at(cleaned, i)
        {
            let next_i = c.end_idx;
            for line in &cleaned[i..next_i] {
                brace_depth = update_brace_depth(brace_depth, line);
            }
            out.push(c);
            i = next_i;
            continue;
        }
        brace_depth = update_brace_depth(brace_depth, trimmed);
        i += 1;
    }
    out
}

fn iter_idents(text: &str) -> Vec<(usize, usize, &str)> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            out.push((start, i, &text[start..i]));
        } else {
            i += 1;
        }
    }
    out
}

struct FragGraph {
    name_to_indices: HashMap<String, Vec<usize>>,
    effective_in_degree: Vec<usize>,
    is_recursive: Vec<bool>,
    passed_as_callback: Vec<bool>,
    edges: Vec<BTreeSet<usize>>,
}

impl FragGraph {
    fn new(callables: &[FragCallable]) -> Self {
        let n = callables.len();
        let mut name_to_indices: HashMap<String, Vec<usize>> = HashMap::new();
        for (idx, c) in callables.iter().enumerate() {
            name_to_indices.entry(c.name.clone()).or_default().push(idx);
        }
        Self {
            name_to_indices,
            effective_in_degree: vec![0; n],
            is_recursive: vec![false; n],
            passed_as_callback: vec![false; n],
            edges: vec![BTreeSet::new(); n],
        }
    }

    fn mark_args_as_callbacks(&mut self, args: &str) {
        let abytes = args.as_bytes();
        for (_, a_end, arg_ident) in iter_idents(args) {
            if abytes[a_end..].iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'(') {
                continue;
            }
            if let Some(indices) = self.name_to_indices.get(arg_ident) {
                for &idx in indices {
                    self.passed_as_callback[idx] = true;
                }
            }
        }
    }

    fn mark_callbacks(&mut self, text: &str) {
        const COMBINATORS: [&str; 14] = [
            "sort",
            "sorted",
            "sort_by",
            "sort_by_key",
            "sort_unstable_by",
            "sort_unstable_by_key",
            "map",
            "flat_map",
            "flatMap",
            "filter",
            "filter_map",
            "spawn",
            "spawn_blocking",
            "SortFunc",
        ];
        let bytes = text.as_bytes();
        for (_, end, ident) in iter_idents(text) {
            if !COMBINATORS.contains(&ident) && ident != "Slice" {
                continue;
            }
            let open = bytes[end..]
                .iter()
                .position(|b| !b.is_ascii_whitespace())
                .map(|off| end + off)
                .filter(|&p| bytes[p] == b'(');
            let Some(open_idx) = open else {
                continue;
            };
            if let Some(close_idx) = find_matching_paren(text, open_idx) {
                self.mark_args_as_callbacks(&text[open_idx + 1..close_idx]);
            }
        }
    }

    fn record_edge(&mut self, owner: Option<usize>, target: usize, is_call: bool) {
        if owner == Some(target) {
            if is_call {
                self.is_recursive[target] = true;
            }
            return;
        }
        self.effective_in_degree[target] += 1;
        if let Some(u) = owner {
            self.edges[u].insert(target);
        }
    }

    fn scan_text(&mut self, text: &str, owner: Option<usize>, owner_params: &[String]) {
        self.mark_callbacks(text);
        let bytes = text.as_bytes();
        for (start, end, ident) in iter_idents(text) {
            if owner_params.iter().any(|p| p == ident) {
                continue;
            }
            let Some(targets) = self.name_to_indices.get(ident).cloned() else {
                continue;
            };
            let next_pos = bytes[end..]
                .iter()
                .position(|b| !b.is_ascii_whitespace())
                .map(|off| end + off);
            let is_call = next_pos.is_some_and(|p| bytes[p] == b'(');
            let prev_ch = bytes[..start]
                .iter()
                .rev()
                .find(|b| !b.is_ascii_whitespace())
                .copied();
            let is_lhs =
                next_pos.is_some_and(|p| bytes[p] == b'=' && bytes.get(p + 1) != Some(&b'='));
            let is_val_ref = !is_lhs
                && prev_ch != Some(b'.')
                && matches!(
                    prev_ch,
                    Some(b':' | b',' | b'[' | b'{' | b'(' | b'=' | b'>')
                );
            if is_call || is_val_ref {
                for t in targets {
                    self.record_edge(owner, t, is_call);
                }
            }
        }
    }

    fn link_static_tables(
        &mut self,
        text: &str,
        owner: usize,
        tables: &HashMap<String, BTreeSet<usize>>,
    ) {
        for (table_name, targets) in tables {
            if count_word_occurrences(text, table_name) == 0 {
                continue;
            }
            for &t in targets {
                if t != owner {
                    self.edges[owner].insert(t);
                }
            }
        }
    }

    fn mark_mutual_recursion(&mut self) {
        let n = self.edges.len();
        for start in 0..n {
            if self.is_recursive[start] {
                continue;
            }
            let mut stack: Vec<usize> = self.edges[start].iter().copied().collect();
            let mut visited = vec![false; n];
            while let Some(curr) = stack.pop() {
                if curr == start {
                    self.is_recursive[start] = true;
                    break;
                }
                if visited[curr] {
                    continue;
                }
                visited[curr] = true;
                stack.extend(
                    self.edges[curr]
                        .iter()
                        .copied()
                        .filter(|&nxt| !visited[nxt]),
                );
            }
        }
    }

    fn call_depth_p95(&self) -> usize {
        if self.edges.is_empty() {
            return 0;
        }
        let (scc_of, sccs) = TarjanState::run(&self.edges);
        let scc_depth = condensed_dag_depths(&self.edges, &scc_of, &sccs, 32);
        let mut depths: Vec<usize> = scc_of.iter().map(|&cid| scc_depth[cid]).collect();
        depths.sort_unstable();
        let idx = (depths.len() * 95)
            .div_ceil(100)
            .saturating_sub(1)
            .min(depths.len() - 1);
        depths[idx]
    }
}

fn condensed_dag_depths(
    edges: &[BTreeSet<usize>],
    scc_of: &[usize],
    sccs: &[Vec<usize>],
    cap: usize,
) -> Vec<usize> {
    let mut scc_depth = vec![0usize; sccs.len()];
    for (cid, members) in sccs.iter().enumerate() {
        let best = members
            .iter()
            .flat_map(|&u| edges[u].iter().copied())
            .filter_map(|v| {
                let target = scc_of[v];
                (target != cid).then(|| 1 + scc_depth[target])
            })
            .max()
            .unwrap_or(0);
        scc_depth[cid] = best.min(cap);
    }
    scc_depth
}

struct TarjanState {
    index: Vec<usize>,
    lowlink: Vec<usize>,
    on_stack: Vec<bool>,
    stack: Vec<usize>,
    scc_of: Vec<usize>,
    sccs: Vec<Vec<usize>>,
    next_index: usize,
}

impl TarjanState {
    fn new(n: usize) -> Self {
        Self {
            index: vec![usize::MAX; n],
            lowlink: vec![0; n],
            on_stack: vec![false; n],
            stack: Vec::with_capacity(n),
            scc_of: vec![usize::MAX; n],
            sccs: Vec::new(),
            next_index: 0,
        }
    }

    fn visit_node(&mut self, u: usize, edges: &[BTreeSet<usize>]) -> (usize, Vec<usize>, usize) {
        let idx = self.next_index;
        self.next_index += 1;
        self.index[u] = idx;
        self.lowlink[u] = idx;
        self.stack.push(u);
        self.on_stack[u] = true;
        (u, edges[u].iter().copied().collect(), 0)
    }

    fn finish_node(&mut self, u: usize) {
        if self.lowlink[u] != self.index[u] {
            return;
        }
        let cid = self.sccs.len();
        let mut members = Vec::new();
        while let Some(w) = self.stack.pop() {
            self.on_stack[w] = false;
            self.scc_of[w] = cid;
            members.push(w);
            if w == u {
                break;
            }
        }
        self.sccs.push(members);
    }

    fn step_frame(
        &mut self,
        frames: &mut Vec<(usize, Vec<usize>, usize)>,
        edges: &[BTreeSet<usize>],
    ) {
        let Some((u, neighbors, edge_i)) = frames.last_mut() else {
            return;
        };
        let u = *u;
        if let Some(&v) = neighbors.get(*edge_i) {
            *edge_i += 1;
            if self.index[v] == usize::MAX {
                frames.push(self.visit_node(v, edges));
            } else if self.on_stack[v] {
                self.lowlink[u] = self.lowlink[u].min(self.index[v]);
            }
            return;
        }
        self.finish_node(u);
        let u_low = self.lowlink[u];
        frames.pop();
        if let Some((parent, _, _)) = frames.last() {
            self.lowlink[*parent] = self.lowlink[*parent].min(u_low);
        }
    }

    fn run(edges: &[BTreeSet<usize>]) -> (Vec<usize>, Vec<Vec<usize>>) {
        let mut st = Self::new(edges.len());
        let mut frames = Vec::new();
        for start in 0..edges.len() {
            if st.index[start] != usize::MAX {
                continue;
            }
            frames.push(st.visit_node(start, edges));
            while !frames.is_empty() {
                st.step_frame(&mut frames, edges);
            }
        }
        (st.scc_of, st.sccs)
    }
}

fn parse_table_header(t: &str) -> Option<(String, &str, usize)> {
    let (lhs_raw, rhs) = t.split_once('=')?;
    if rhs.starts_with('=') {
        return None;
    }
    let lhs = lhs_raw
        .trim()
        .trim_start_matches("pub ")
        .trim_start_matches("export ")
        .trim_start_matches("const ")
        .trim_start_matches("static ")
        .trim_start_matches("let ")
        .trim_start_matches("var ")
        .split(':')
        .next()?
        .trim();
    let rhs_t = rhs.trim();
    let opens = rhs_t
        .bytes()
        .filter(|b| matches!(b, b'{' | b'[' | b'('))
        .count();
    let closes = rhs_t
        .bytes()
        .filter(|b| matches!(b, b'}' | b']' | b')'))
        .count();
    (is_frag_ident(lhs) && opens > 0)
        .then(|| (lhs.to_string(), rhs_t, opens.saturating_sub(closes)))
}

fn collect_static_tables(
    cleaned: &[String],
    line_owner: &[Option<usize>],
    name_to_indices: &HashMap<String, Vec<usize>>,
) -> HashMap<String, BTreeSet<usize>> {
    let mut tables: HashMap<String, BTreeSet<usize>> = HashMap::new();
    let mut active: Option<(String, usize)> = None;

    for (idx, line) in cleaned.iter().enumerate() {
        if line_owner[idx].is_some() {
            active = None;
            continue;
        }
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let (table_name, scan_slice) = if let Some((ref name, ref mut depth)) = active {
            let opens = t
                .bytes()
                .filter(|b| matches!(b, b'{' | b'[' | b'('))
                .count();
            let closes = t
                .bytes()
                .filter(|b| matches!(b, b'}' | b']' | b')'))
                .count();
            *depth = depth.saturating_add(opens).saturating_sub(closes);
            let out_name = name.clone();
            if *depth == 0 {
                active = None;
            }
            (out_name, t)
        } else if let Some((name, rhs_t, depth)) = parse_table_header(t) {
            if depth > 0 {
                active = Some((name.clone(), depth));
            }
            (name, rhs_t)
        } else {
            continue;
        };
        let entry = tables.entry(table_name).or_default();
        for (_, _, ident) in iter_idents(scan_slice) {
            if let Some(indices) = name_to_indices.get(ident) {
                entry.extend(indices.iter().copied());
            }
        }
    }
    tables.retain(|_, v| !v.is_empty());
    tables
}

fn has_passthrough_blocker(body: &str) -> bool {
    const WORDS: [&str; 9] = [
        "with", "defer", "using", "try", "except", "catch", "throw", "raise", "as",
    ];
    const SUBSTRS: [&str; 20] = [
        ".map_err(",
        ".ok_or(",
        ".ok_or_else(",
        ".unwrap_or(",
        ".unwrap_or_else(",
        ".context(",
        ".with_context(",
        "fmt.Errorf(",
        "errors.Wrap(",
        ".into()",
        ".try_into()",
        "From::from(",
        "TryFrom::try_from(",
        ".to_string()",
        ".to_owned()",
        ".to_vec()",
        ".parse(",
        "strconv.",
        "Array.from(",
        "Object.fromEntries(",
    ];
    WORDS.iter().any(|w| count_word_occurrences(body, w) > 0)
        || SUBSTRS.iter().any(|s| body.contains(s))
}

fn is_frag_pass_through(callable: &FragCallable, cleaned: &[String]) -> bool {
    if callable.sloc > MAX_FRAG_PASSTHROUGH_SLOC || callable.cc != 1 || callable.is_exempt {
        return false;
    }
    let mut parts: Vec<&str> = Vec::new();
    if !callable.inline_body.trim().is_empty() {
        parts.push(callable.inline_body.trim());
    }
    parts.extend(
        cleaned[callable.sig_end_idx + 1..callable.end_idx]
            .iter()
            .map(|l| l.trim())
            .filter(|t| !t.is_empty() && !matches!(*t, "{" | "}" | "};")),
    );
    let joined = parts.join(" ");
    let trimmed = joined.trim().trim_end_matches(';').trim();
    if trimmed.is_empty() || trimmed.contains(';') || has_passthrough_blocker(trimmed) {
        return false;
    }
    let no_ret = trimmed.strip_prefix("return ").unwrap_or(trimmed).trim();
    let expr = no_ret
        .strip_prefix("await ")
        .unwrap_or(no_ret)
        .trim()
        .trim_end_matches('?')
        .trim_end_matches(".await")
        .trim();

    let Some(open) = expr.find('(') else {
        return false;
    };
    let Some(close) = find_matching_paren(expr, open) else {
        return false;
    };
    if close + 1 != expr.len() {
        return false;
    }
    let callee_path = expr[..open].trim();
    let callee_name = callee_path.rsplit(['.', ':']).next().unwrap_or("").trim();
    let valid_callee = !callee_path.is_empty()
        && callee_path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'<' | b'>'))
        && is_frag_ident(callee_name)
        && callee_name != callable.name
        && !matches!(
            callee_name,
            "int"
                | "str"
                | "float"
                | "bool"
                | "list"
                | "dict"
                | "tuple"
                | "set"
                | "Number"
                | "String"
                | "Boolean"
        );
    let args_str = expr[open + 1..close].trim();
    if !valid_callee || args_str.contains('(') {
        return false;
    }
    let args = split_top_level_commas(args_str);
    if callable.params.is_empty() {
        return args.is_empty();
    }
    let forwarded = callable
        .params
        .iter()
        .filter(|param| {
            args.iter().any(|arg| {
                let val = arg.split('=').next_back().unwrap_or(arg).trim();
                let core = val
                    .trim_start_matches("&mut ")
                    .trim_start_matches('&')
                    .trim_start_matches("**")
                    .trim_start_matches('*')
                    .trim_start_matches("...")
                    .trim_end_matches("...")
                    .trim();
                core == param.as_str()
            })
        })
        .count();
    forwarded * 5 >= callable.params.len() * 4
}

/// Analyzes cumulative file-level micro-fragmentation and pass-through ratio across
/// Python, TypeScript/JS, Rust, and Go.
pub fn analyze_file_fragmentation(
    path: &str,
    source: &str,
    test_refs: &BTreeSet<String>,
) -> FileFragmentation {
    let Some(lang) = FragLang::from_path(path) else {
        return FileFragmentation::default();
    };
    let lines = py::splitlines(source, false);
    let mut cleaner = LineCleaner::new(lang);
    let cleaned: Vec<String> = lines.iter().map(|raw| cleaner.clean_line(raw)).collect();
    let callables = match lang {
        FragLang::Py => extract_py_callables(&lines, &cleaned),
        FragLang::Ts => extract_ts_callables(&cleaned),
        FragLang::Rs => extract_rs_callables(&cleaned),
        FragLang::Go => extract_go_callables(&cleaned),
    };
    if callables.is_empty() {
        return FileFragmentation::default();
    }

    let mut line_owner: Vec<Option<usize>> = vec![None; lines.len()];
    for (idx, c) in callables.iter().enumerate() {
        for slot in &mut line_owner[c.start_idx..c.end_idx] {
            *slot = Some(idx);
        }
    }

    let mut graph = FragGraph::new(&callables);
    let tables = collect_static_tables(&cleaned, &line_owner, &graph.name_to_indices);

    for (idx, c) in callables.iter().enumerate() {
        if !c.inline_body.is_empty() {
            graph.scan_text(&c.inline_body, Some(idx), &c.params);
            graph.link_static_tables(&c.inline_body, idx, &tables);
        }
        for line in &cleaned[c.sig_end_idx + 1..c.end_idx] {
            graph.scan_text(line, Some(idx), &c.params);
            graph.link_static_tables(line, idx, &tables);
        }
    }
    for (line_idx, line) in cleaned.iter().enumerate() {
        if line_owner[line_idx].is_none() {
            graph.scan_text(line, None, &[]);
        }
    }
    graph.mark_mutual_recursion();

    let single_use_micro: Vec<String> = callables
        .iter()
        .enumerate()
        .filter(|&(idx, c)| {
            c.is_private
                && !c.is_exempt
                && graph.effective_in_degree[idx] == 1
                && c.sloc <= MAX_MICRO_SLOC
                && c.cc <= MAX_MICRO_CC
                && !graph.is_recursive[idx]
                && !graph.passed_as_callback[idx]
                && !test_refs.contains(&c.name)
        })
        .map(|(_, c)| c.name.clone())
        .collect();
    let pass_throughs: Vec<String> = callables
        .iter()
        .filter(|c| is_frag_pass_through(c, &cleaned))
        .map(|c| c.name.clone())
        .collect();

    let callable_defs = callables.len();
    let micro_fraction = single_use_micro.len() as f64 / callable_defs as f64;
    FileFragmentation {
        callable_defs,
        single_use_micro,
        pass_throughs,
        call_depth_p95: graph.call_depth_p95(),
        micro_fraction,
    }
}

/// Checks for cumulative file-level micro-fragmentation and pass-through wrapper spam
/// (`loki/micro-fragmentation`).
pub fn check_file_fragmentation(
    path: &str,
    source: &str,
    test_refs: &BTreeSet<String>,
) -> Option<String> {
    let report = analyze_file_fragmentation(path, source, test_refs);
    let triggered = report.callable_defs >= MIN_FRAG_CALLABLE_DEFS
        && (report.micro_fraction >= MIN_MICRO_FRACTION
            || report.pass_throughs.len() >= MIN_PASSTHROUGH_COUNT
            || (report.call_depth_p95 >= MIN_DEEP_CALL_DEPTH_P95
                && report.single_use_micro.len() >= MIN_DEEP_MICRO_COUNT));
    if !triggered {
        return None;
    }

    let inline_list = if !report.single_use_micro.is_empty() {
        report.single_use_micro.join(", ")
    } else {
        report.pass_throughs.join(", ")
    };
    let pt_note = if !report.pass_throughs.is_empty() && !report.single_use_micro.is_empty() {
        format!("; pass-throughs: {}", report.pass_throughs.join(", "))
    } else {
        String::new()
    };

    Some(format!(
        "{path}:1: loki/micro-fragmentation: {} callables with {} single-use micro-helpers ({:.0}%), {} pass-throughs, p95 call depth {} | Fix: inline single-caller helpers back into call sites: {inline_list}{pt_note}.",
        report.callable_defs,
        report.single_use_micro.len(),
        report.micro_fraction * 100.0,
        report.pass_throughs.len(),
        report.call_depth_p95,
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
    fn wide_live_locals_are_measured_but_do_not_gate() {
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
        let metrics = analyze_cognitive_load(&lex_events(wide_live, Lang::Py));
        assert!(
            metrics.peak_live_vars >= 10,
            "expected >=10 live locals: {metrics:?}"
        );
        assert!(
            check_cognitive_load("mem.py", wide_live).is_empty(),
            "live locals alone must not gate a flat function"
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
