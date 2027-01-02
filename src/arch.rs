//! Declarative architecture layer boundaries (`loki/arch-boundary`, `loki/arch-boundary-transitive`),
//! banned package policies (`loki/banned-package`), and JS/TS devDependency-in-prod checks
//! (`loki/js-dev-dep-in-prod`) configured in `.loki/loki.json`.
//!
//! Covers both `dependency-cruiser` (JS/TS boundaries, tsconfig path aliases, devDependencies in
//! prod) and `import-linter` (ordered `layers`, sibling `independence`, `protected` modules, and
//! transitive import-chain enforcement via `RepoGraph`) in pure Rust with zero external deps.

use crate::config::Config;
use crate::graph_jepa::RepoGraph;
use crate::py;
use crate::scope_guard::matches_glob;
use crate::testgate::is_test_path;
use serde_json::Value;
use std::collections::{BTreeSet, HashSet, VecDeque};
use std::path::Path;

const MAX_TRANSITIVE_DEPTH: usize = 6;
const MAX_TRANSITIVE_VISITED: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForbidImportRule {
    pub from: String,
    pub to: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BannedPackageRule {
    pub package: String,
    pub replacement: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectedModuleRule {
    pub module: String,
    pub allowed_importers: Vec<String>,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchFinding {
    pub line: usize,
    pub rule: &'static str,
    pub message: String,
}

#[derive(Debug, Clone, Default)]
struct ArchRules {
    forbid: Vec<ForbidImportRule>,
    banned: Vec<BannedPackageRule>,
    layers: Vec<Vec<String>>,
    independence: Vec<Vec<String>>,
    protected: Vec<ProtectedModuleRule>,
}

impl ArchRules {
    fn from_config(config: &Config) -> Self {
        Self {
            forbid: forbid_import_rules(config),
            banned: banned_package_rules(config),
            layers: layer_contracts(config),
            independence: independence_contracts(config),
            protected: protected_module_rules(config),
        }
    }

    fn has_boundary_rules(&self) -> bool {
        !self.forbid.is_empty()
            || !self.layers.is_empty()
            || !self.independence.is_empty()
            || !self.protected.is_empty()
    }

    fn is_empty(&self) -> bool {
        !self.has_boundary_rules() && self.banned.is_empty()
    }
}

#[derive(Debug, Clone)]
struct TsPathAlias {
    prefix: String,
    suffix: String,
    targets: Vec<String>,
}

fn parse_forbid_rule(item: &Value) -> Option<ForbidImportRule> {
    let obj = item.as_object()?;
    let from = obj.get("from")?.as_str()?.to_string();
    let to = obj.get("to")?.as_str()?.to_string();
    let reason = obj
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or("forbidden architectural dependency")
        .to_string();
    Some(ForbidImportRule { from, to, reason })
}

fn parse_banned_rule(item: &Value) -> Option<BannedPackageRule> {
    let obj = item.as_object()?;
    let package = obj.get("package")?.as_str()?.to_string();
    let replacement = obj
        .get("use")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let reason = obj
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or("banned package")
        .to_string();
    Some(BannedPackageRule {
        package,
        replacement,
        reason,
    })
}

fn parse_protected_rule(item: &Value) -> Option<ProtectedModuleRule> {
    let obj = item.as_object()?;
    let module = obj.get("module")?.as_str()?.to_string();
    let allowed_importers = obj
        .get("allowed_importers")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default();
    let reason = obj
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or("protected module may only be imported by allowed callers")
        .to_string();
    Some(ProtectedModuleRule {
        module,
        allowed_importers,
        reason,
    })
}

fn parse_string_groups(raw: Option<&Value>) -> Vec<Vec<String>> {
    let Some(arr) = raw.and_then(Value::as_array) else {
        return Vec::new();
    };
    if arr.iter().all(|v| v.is_string()) {
        let flat: Vec<String> = arr
            .iter()
            .filter_map(Value::as_str)
            .map(String::from)
            .collect();
        return flat.into_iter().map(|s| vec![s]).collect();
    }
    arr.iter()
        .filter_map(|item| {
            if let Some(s) = item.as_str() {
                Some(vec![s.to_string()])
            } else {
                item.as_array().map(|inner| {
                    inner
                        .iter()
                        .filter_map(Value::as_str)
                        .map(String::from)
                        .collect::<Vec<_>>()
                })
            }
        })
        .filter(|g| !g.is_empty())
        .collect()
}

/// Parses `architecture.forbid_imports` rules from `.loki/loki.json`.
pub fn forbid_import_rules(config: &Config) -> Vec<ForbidImportRule> {
    config
        .get("architecture")
        .and_then(|a| a.get("forbid_imports"))
        .and_then(Value::as_array)
        .map(|items| items.iter().filter_map(parse_forbid_rule).collect())
        .unwrap_or_default()
}

/// Parses `architecture.banned_packages` rules from `.loki/loki.json`.
pub fn banned_package_rules(config: &Config) -> Vec<BannedPackageRule> {
    config
        .get("architecture")
        .and_then(|a| a.get("banned_packages"))
        .and_then(Value::as_array)
        .map(|items| items.iter().filter_map(parse_banned_rule).collect())
        .unwrap_or_default()
}

/// Parses ordered top-to-bottom `architecture.layers` tiers from `.loki/loki.json`.
/// Lower tiers cannot import higher tiers (directly or transitively).
pub fn layer_contracts(config: &Config) -> Vec<Vec<String>> {
    parse_string_groups(config.get("architecture").and_then(|a| a.get("layers")))
}

/// Parses `architecture.independence` sibling groups from `.loki/loki.json`.
/// Members within the same group cannot import each other (directly or transitively).
pub fn independence_contracts(config: &Config) -> Vec<Vec<String>> {
    let raw = config
        .get("architecture")
        .and_then(|a| a.get("independence"));
    let Some(arr) = raw.and_then(Value::as_array) else {
        return Vec::new();
    };
    if arr.iter().all(|v| v.is_string()) {
        let group: Vec<String> = arr
            .iter()
            .filter_map(Value::as_str)
            .map(String::from)
            .collect();
        return if group.len() >= 2 {
            vec![group]
        } else {
            Vec::new()
        };
    }
    arr.iter()
        .filter_map(Value::as_array)
        .map(|inner| {
            inner
                .iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect::<Vec<_>>()
        })
        .filter(|g| g.len() >= 2)
        .collect()
}

/// Parses `architecture.protected` rules from `.loki/loki.json`.
pub fn protected_module_rules(config: &Config) -> Vec<ProtectedModuleRule> {
    config
        .get("architecture")
        .and_then(|a| a.get("protected"))
        .and_then(Value::as_array)
        .map(|items| items.iter().filter_map(parse_protected_rule).collect())
        .unwrap_or_default()
}

fn extract_quoted(text: &str) -> Option<&str> {
    for quote in ['"', '\''] {
        if let Some((_, rest)) = text.split_once(quote)
            && let Some((inner, _)) = rest.split_once(quote)
        {
            return Some(inner);
        }
    }
    None
}

fn extract_import_target(trimmed: &str) -> Option<String> {
    if let Some(rest) = trimmed.strip_prefix("from ")
        && let Some((module, _)) = rest.split_once(" import ")
    {
        return Some(module.trim().to_string());
    }
    if let Some(rest) = trimmed.strip_prefix("import ") {
        if let Some(quoted) = extract_quoted(rest) {
            return Some(quoted.to_string());
        }
        let first = rest.split([',', ' ']).next()?.trim();
        return (!first.is_empty()).then(|| first.to_string());
    }
    if let Some(rest) = trimmed.strip_prefix("export ")
        && rest.contains(" from ")
        && let Some(quoted) = extract_quoted(rest)
    {
        return Some(quoted.to_string());
    }
    if trimmed.contains("require(")
        && let Some((_, rest)) = trimmed.split_once("require(")
        && let Some(quoted) = extract_quoted(rest)
    {
        return Some(quoted.to_string());
    }
    if let Some(rest) = trimmed.strip_prefix("use ") {
        let module = rest.trim_end_matches(';').split("::{").next()?.trim();
        return Some(module.replace("::", "/"));
    }
    let rest = trimmed.strip_prefix("alias ")?;
    let module = rest.split([',', ' ']).next()?.trim();
    (!module.is_empty()).then(|| module.to_string())
}

fn strip_json_comments(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for line in raw.lines() {
        let mut in_str = false;
        let mut esc = false;
        let bytes = line.as_bytes();
        let mut cut = line.len();
        let mut i = 0;
        while i < bytes.len() {
            let b = bytes[i];
            if esc {
                esc = false;
            } else if b == b'\\' && in_str {
                esc = true;
            } else if b == b'"' {
                in_str = !in_str;
            } else if !in_str && b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                cut = i;
                break;
            }
            i += 1;
        }
        out.push_str(&line[..cut]);
        out.push('\n');
    }
    out
}

fn load_tsconfig_paths(root: &Path) -> Vec<TsPathAlias> {
    let Ok(raw) = std::fs::read_to_string(root.join("tsconfig.json")) else {
        return Vec::new();
    };
    let clean = strip_json_comments(&raw);
    let Ok(doc) = serde_json::from_str::<Value>(&clean) else {
        return Vec::new();
    };
    let Some(co) = doc.get("compilerOptions").and_then(Value::as_object) else {
        return Vec::new();
    };
    let base_url = co
        .get("baseUrl")
        .and_then(Value::as_str)
        .unwrap_or(".")
        .trim_start_matches("./")
        .trim_end_matches('/');
    let Some(paths) = co.get("paths").and_then(Value::as_object) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (pat, val) in paths {
        let Some(arr) = val.as_array() else {
            continue;
        };
        let targets: Vec<String> = arr
            .iter()
            .filter_map(Value::as_str)
            .map(|t| {
                let clean_t = t.trim_start_matches("./");
                if base_url.is_empty() || base_url == "." {
                    clean_t.to_string()
                } else {
                    format!("{base_url}/{clean_t}")
                }
            })
            .collect();
        if targets.is_empty() {
            continue;
        }
        let (prefix, suffix) = match pat.split_once('*') {
            Some((pre, suf)) => (pre.to_string(), suf.to_string()),
            None => (pat.clone(), String::new()),
        };
        out.push(TsPathAlias {
            prefix,
            suffix,
            targets,
        });
    }
    out
}

fn resolve_tsconfig_alias(import_target: &str, aliases: &[TsPathAlias]) -> Option<String> {
    for alias in aliases {
        if alias.suffix.is_empty() && !alias.prefix.ends_with('/') && import_target == alias.prefix
        {
            return alias.targets.first().cloned();
        }
        if let Some(rest) = import_target.strip_prefix(&alias.prefix)
            && let Some(mid) = rest.strip_suffix(&alias.suffix)
            && let Some(first) = alias.targets.first()
        {
            return Some(first.replace('*', mid));
        }
    }
    None
}

fn resolve_relative_import(relative: &str, import_target: &str) -> String {
    if !import_target.starts_with("./") && !import_target.starts_with("../") {
        return import_target.to_string();
    }
    let mut parts: Vec<&str> = relative.split('/').collect();
    parts.pop();
    for seg in import_target.split('/') {
        if seg == "." || seg.is_empty() {
            continue;
        }
        if seg == ".." {
            parts.pop();
        } else {
            parts.push(seg);
        }
    }
    parts.join("/")
}

fn resolve_import_target(relative: &str, import_target: &str, aliases: &[TsPathAlias]) -> String {
    if let Some(aliased) = resolve_tsconfig_alias(import_target, aliases) {
        return aliased;
    }
    resolve_relative_import(relative, import_target)
}

fn matches_path_or_module(path: &str, pattern: &str) -> bool {
    let norm_path = path
        .trim_start_matches("./")
        .replace('.', "/")
        .replace("::", "/");
    let raw_path = path.trim_start_matches("./");
    if matches_glob(pattern, raw_path)
        || py::fnmatch(raw_path, pattern)
        || py::fnmatch(&norm_path, pattern)
    {
        return true;
    }
    if pattern.contains('*') || pattern.contains('?') {
        return false;
    }
    let norm_pat = pattern.trim_start_matches("./").trim_matches('/');
    if norm_pat.is_empty() {
        return false;
    }
    let dotted_pat = norm_pat.replace('.', "/");
    raw_path == dotted_pat
        || raw_path.starts_with(&format!("{dotted_pat}/"))
        || norm_path == dotted_pat
        || norm_path.starts_with(&format!("{dotted_pat}/"))
        || raw_path.contains(&format!("/{dotted_pat}/"))
        || norm_path.contains(&format!("/{dotted_pat}/"))
}

fn matches_target_resolved(resolved: &str, pattern: &str) -> bool {
    let norm_import = resolved.replace('.', "/").replace("::", "/");
    let norm_pattern = pattern.trim_matches('*').trim_matches('/');
    py::fnmatch(resolved, pattern)
        || py::fnmatch(&norm_import, pattern)
        || matches_glob(pattern, resolved)
        || (!norm_pattern.is_empty() && norm_import.contains(norm_pattern))
}

fn matches_package(import_target: &str, pkg: &str) -> bool {
    import_target == pkg
        || import_target.starts_with(&format!("{pkg}."))
        || import_target.starts_with(&format!("{pkg}/"))
        || import_target.starts_with(&format!("{pkg}::"))
}

fn tier_index(path: &str, layers: &[Vec<String>]) -> Option<usize> {
    layers
        .iter()
        .position(|tier| tier.iter().any(|pat| matches_path_or_module(path, pat)))
}

fn boundary_violation(source: &str, target: &str, rules: &ArchRules) -> Option<String> {
    for rule in &rules.forbid {
        if matches_path_or_module(source, &rule.from)
            && (matches_target_resolved(target, &rule.to)
                || matches_path_or_module(target, &rule.to))
        {
            return Some(format!(
                "`{source}` cannot import `{target}` ({})",
                rule.reason
            ));
        }
    }

    if let (Some(src_tier), Some(tgt_tier)) =
        (tier_index(source, &rules.layers), tier_index(target, &rules.layers))
        && src_tier > tgt_tier
    {
        return Some(format!(
            "layer violation: `{source}` (tier {src_tier}) cannot depend on higher layer `{target}` (tier {tgt_tier})"
        ));
    }

    for group in &rules.independence {
        let src_idx = group.iter().position(|pat| matches_path_or_module(source, pat));
        let tgt_idx = group.iter().position(|pat| matches_path_or_module(target, pat));
        if let (Some(si), Some(ti)) = (src_idx, tgt_idx)
            && si != ti
        {
            return Some(format!(
                "independence violation: `{source}` ({}) cannot depend on sibling `{target}` ({})",
                group[si], group[ti]
            ));
        }
    }

    for rule in &rules.protected {
        let hits_module = matches_path_or_module(target, &rule.module);
        if !hits_module || matches_path_or_module(source, &rule.module) {
            continue;
        }
        let allowed = rule
            .allowed_importers
            .iter()
            .any(|pat| matches_path_or_module(source, pat));
        if !allowed {
            return Some(format!(
                "protected module `{}` cannot be imported by `{source}` ({})",
                rule.module, rule.reason
            ));
        }
    }

    None
}

fn find_graph_node(graph: &RepoGraph, resolved: &str) -> Option<String> {
    if graph.nodes.contains_key(resolved) {
        return Some(resolved.to_string());
    }
    let slash = resolved.replace('.', "/").replace("::", "/");
    let candidates = [
        slash.clone(),
        format!("{slash}.py"),
        format!("{slash}/__init__.py"),
        format!("{slash}.ts"),
        format!("{slash}.tsx"),
        format!("{slash}.js"),
        format!("{slash}.jsx"),
        format!("{slash}/index.ts"),
        format!("{slash}/index.js"),
        format!("{slash}.rs"),
        format!("{slash}/mod.rs"),
    ];
    for cand in candidates {
        if graph.nodes.contains_key(&cand) {
            return Some(cand);
        }
    }
    graph
        .nodes
        .keys()
        .find(|k| {
            let no_ext = k.rsplit_once('.').map_or(k.as_str(), |(base, _)| base);
            no_ext == slash || no_ext.ends_with(&format!("/{slash}"))
        })
        .cloned()
}

fn find_transitive_violation(
    graph: &RepoGraph,
    source: &str,
    start_node: &str,
    rules: &ArchRules,
) -> Option<(String, Vec<String>)> {
    let mut queue: VecDeque<(String, Vec<String>)> = VecDeque::new();
    let mut visited: HashSet<String> = HashSet::new();
    visited.insert(source.to_string());
    visited.insert(start_node.to_string());
    queue.push_back((
        start_node.to_string(),
        vec![source.to_string(), start_node.to_string()],
    ));

    while let Some((cur, path)) = queue.pop_front() {
        if path.len() > MAX_TRANSITIVE_DEPTH + 1 || visited.len() > MAX_TRANSITIVE_VISITED {
            continue;
        }
        let Some(node) = graph.nodes.get(&cur) else {
            continue;
        };
        for next in &node.out_edges {
            if !visited.insert(next.clone()) {
                continue;
            }
            let mut next_path = path.clone();
            next_path.push(next.clone());
            if let Some(reason) = boundary_violation(source, next, rules) {
                return Some((reason, next_path));
            }
            queue.push_back((next.clone(), next_path));
        }
    }
    None
}

fn is_js_ts_source(relative: &str) -> bool {
    matches!(
        Path::new(relative).extension().and_then(|e| e.to_str()),
        Some("js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs")
    )
}

fn normalize_npm_package_name(spec: &str) -> Option<String> {
    if spec.starts_with('.') || spec.starts_with('/') || spec.starts_with("node:") {
        return None;
    }
    if let Some(rest) = spec.strip_prefix('@') {
        let mut parts = rest.split('/');
        let scope = parts.next()?;
        let pkg = parts.next()?;
        return Some(format!("@{scope}/{pkg}"));
    }
    spec.split('/').next().map(String::from)
}

fn load_dev_only_npm_packages(root: &Path, relative: &str) -> HashSet<String> {
    let mut cur = root.join(relative).parent().map(Path::to_path_buf);
    let mut pkg_json_path = None;
    while let Some(dir) = cur {
        let cand = dir.join("package.json");
        if cand.is_file() {
            pkg_json_path = Some(cand);
            break;
        }
        if dir == root {
            break;
        }
        cur = dir.parent().map(Path::to_path_buf);
    }
    let Some(path) = pkg_json_path else {
        return HashSet::new();
    };
    let Ok(raw) = std::fs::read_to_string(path) else {
        return HashSet::new();
    };
    let Ok(doc) = serde_json::from_str::<Value>(&raw) else {
        return HashSet::new();
    };
    let mut prod: HashSet<String> = HashSet::new();
    for key in ["dependencies", "peerDependencies", "optionalDependencies"] {
        if let Some(obj) = doc.get(key).and_then(Value::as_object) {
            prod.extend(obj.keys().cloned());
        }
    }
    let mut dev_only: HashSet<String> = HashSet::new();
    if let Some(obj) = doc.get("devDependencies").and_then(Value::as_object) {
        for name in obj.keys() {
            if !prod.contains(name) {
                dev_only.insert(name.clone());
            }
        }
    }
    dev_only
}

struct ArchCheckCtx<'a> {
    rules: &'a ArchRules,
    aliases: &'a [TsPathAlias],
    dev_only_npm: &'a HashSet<String>,
    graph: Option<&'a RepoGraph>,
}

fn check_single_import(
    relative: &str,
    raw_target: &str,
    line: usize,
    ctx: &ArchCheckCtx<'_>,
    out: &mut Vec<ArchFinding>,
) {
    let resolved = resolve_import_target(relative, raw_target, ctx.aliases);
    let was_aliased = resolved != raw_target && !raw_target.starts_with('.');

    if let Some(msg) = boundary_violation(relative, &resolved, ctx.rules) {
        out.push(ArchFinding {
            line,
            rule: "loki/arch-boundary",
            message: msg,
        });
    } else if ctx.rules.has_boundary_rules()
        && let Some(g) = ctx.graph
        && let Some(start_node) = find_graph_node(g, &resolved)
        && let Some((reason, chain)) =
            find_transitive_violation(g, relative, &start_node, ctx.rules)
    {
        out.push(ArchFinding {
            line,
            rule: "loki/arch-boundary-transitive",
            message: format!("{reason} via import chain `{}`", chain.join(" -> ")),
        });
    }

    for rule in &ctx.rules.banned {
        if !matches_package(raw_target, &rule.package) {
            continue;
        }
        let fix = if rule.replacement.is_empty() {
            "remove this dependency".to_string()
        } else {
            format!("replace with `{}`", rule.replacement)
        };
        out.push(ArchFinding {
            line,
            rule: "loki/banned-package",
            message: format!("banned package `{}` ({}); {fix}", rule.package, rule.reason),
        });
    }

    if !ctx.dev_only_npm.is_empty()
        && !was_aliased
        && let Some(pkg) = normalize_npm_package_name(raw_target)
        && ctx.dev_only_npm.contains(&pkg)
    {
        out.push(ArchFinding {
            line,
            rule: "loki/js-dev-dep-in-prod",
            message: format!(
                "production module `{relative}` imports devDependency `{pkg}` | Fix: move `{pkg}` to `dependencies` or remove test/build-only import from production code."
            ),
        });
    }
}

/// Checks newly added import lines against `architecture` contracts (`forbid_imports`,
/// `banned_packages`, `layers`, `independence`, `protected`), tsconfig path aliases,
/// transitive `RepoGraph` reachability, and JS/TS `devDependencies` in production code.
pub fn check_architecture_with_root(
    root: &Path,
    config: &Config,
    relative: &str,
    before: &str,
    after: &str,
) -> Vec<ArchFinding> {
    let rules = ArchRules::from_config(config);
    let dev_only_npm = if is_js_ts_source(relative) && !is_test_path(relative) {
        load_dev_only_npm_packages(root, relative)
    } else {
        HashSet::new()
    };
    if rules.is_empty() && dev_only_npm.is_empty() {
        return Vec::new();
    }

    let old_lines: BTreeSet<&str> = py::splitlines(before, false)
        .into_iter()
        .map(str::trim)
        .collect();
    let new_imports: Vec<(usize, String)> = py::splitlines(after, false)
        .into_iter()
        .enumerate()
        .filter_map(|(idx, raw)| {
            let trimmed = raw.trim();
            if old_lines.contains(trimmed) {
                return None;
            }
            extract_import_target(trimmed).map(|target| (idx + 1, target))
        })
        .collect();
    if new_imports.is_empty() {
        return Vec::new();
    }

    let aliases = if is_js_ts_source(relative) {
        load_tsconfig_paths(root)
    } else {
        Vec::new()
    };
    let graph = rules
        .has_boundary_rules()
        .then(|| RepoGraph::load_or_build(root));

    let ctx = ArchCheckCtx {
        rules: &rules,
        aliases: &aliases,
        dev_only_npm: &dev_only_npm,
        graph: graph.as_ref(),
    };
    let mut findings = Vec::new();
    for (line, target) in new_imports {
        check_single_import(relative, &target, line, &ctx, &mut findings);
    }
    findings
}

/// Checks newly added import lines against `architecture` rules without repo-root graph context.
pub fn check_architecture(
    config: &Config,
    relative: &str,
    before: &str,
    after: &str,
) -> Vec<ArchFinding> {
    let rules = ArchRules::from_config(config);
    if rules.is_empty() {
        return Vec::new();
    }

    let old_lines: BTreeSet<&str> = py::splitlines(before, false)
        .into_iter()
        .map(str::trim)
        .collect();
    let empty_dev = HashSet::new();
    let ctx = ArchCheckCtx {
        rules: &rules,
        aliases: &[],
        dev_only_npm: &empty_dev,
        graph: None,
    };
    let mut findings = Vec::new();

    for (idx, raw) in py::splitlines(after, false).into_iter().enumerate() {
        let trimmed = raw.trim();
        if old_lines.contains(trimmed) {
            continue;
        }
        let Some(target) = extract_import_target(trimmed) else {
            continue;
        };
        check_single_import(relative, &target, idx + 1, &ctx, &mut findings);
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn enforces_arch_rules() {
        let cfg: Config = serde_json::from_value(json!({
            "architecture": {
                "forbid_imports": [
                    {"from": "src/ui/**", "to": "src/db/**", "reason": "UI must call services"}
                ],
                "banned_packages": [
                    {"package": "requests", "use": "httpx", "reason": "use async client"}
                ]
            }
        }))
        .unwrap();

        let ts = "import { pool } from '../db/client';\n";
        let hits = check_architecture(&cfg, "src/ui/Billing.tsx", "", ts);
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert_eq!(hits[0].rule, "loki/arch-boundary");
        assert!(hits[0].message.contains("UI must call services"));

        let py_src = "import requests\n";
        let py_hits = check_architecture(&cfg, "src/api/fetch.py", "", py_src);
        assert_eq!(py_hits.len(), 1, "{py_hits:?}");
        assert_eq!(py_hits[0].rule, "loki/banned-package");
        assert!(py_hits[0].message.contains("replace with `httpx`"));
    }

    #[test]
    fn enforces_layers_independence_protected_and_transitive_chains() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        std::fs::create_dir_all(root.join("src/api")).unwrap();
        std::fs::create_dir_all(root.join("src/shared")).unwrap();
        std::fs::create_dir_all(root.join("src/db")).unwrap();
        std::fs::create_dir_all(root.join("src/billing")).unwrap();
        std::fs::create_dir_all(root.join("src/auth")).unwrap();
        std::fs::write(root.join("src/db/repo.py"), "def query(): return 1\n").unwrap();
        std::fs::write(
            root.join("src/shared/helper.py"),
            "from src.db.repo import query\ndef run(): return query()\n",
        )
        .unwrap();
        std::fs::write(root.join("src/api/routes.py"), "def endpoint(): return 1\n").unwrap();

        let cfg: Config = serde_json::from_value(json!({
            "architecture": {
                "layers": ["src/api", "src/service", "src/db"],
                "independence": [["src/billing", "src/auth"]],
                "protected": [
                    {"module": "src/db/repo", "allowed_importers": ["src/service/**"], "reason": "go through service layer"}
                ]
            }
        }))
        .unwrap();

        // 1. Transitive protected-module violation: api -> shared/helper -> db/repo
        let api_edit = "from src.shared.helper import run\ndef endpoint(): return run()\n";
        let trans_hits = check_architecture_with_root(root, &cfg, "src/api/routes.py", "", api_edit);
        assert!(
            trans_hits.iter().any(|h| h.rule == "loki/arch-boundary-transitive"
                && h.message.contains("src/api/routes.py -> src/shared/helper.py -> src/db/repo.py")),
            "expected transitive chain violation: {trans_hits:?}"
        );

        // 2. Lower layer importing higher layer (db -> api)
        let db_edit = "from src.api.routes import endpoint\n";
        let layer_hits = check_architecture(&cfg, "src/db/repo.py", "", db_edit);
        assert!(
            layer_hits
                .iter()
                .any(|h| h.rule == "loki/arch-boundary" && h.message.contains("layer violation")),
            "{layer_hits:?}"
        );

        // 3. Independent siblings importing each other (billing -> auth)
        let sib_edit = "from src.auth.tokens import verify\n";
        let sib_hits = check_architecture(&cfg, "src/billing/invoice.py", "", sib_edit);
        assert!(
            sib_hits.iter().any(|h| h.rule == "loki/arch-boundary"
                && h.message.contains("independence violation")),
            "{sib_hits:?}"
        );
    }

    #[test]
    fn resolves_tsconfig_aliases_and_flags_js_dev_deps_in_prod() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        std::fs::create_dir_all(root.join("src/ui")).unwrap();
        std::fs::write(
            root.join("package.json"),
            r#"{"dependencies": {"zod": "^3.0.0"}, "devDependencies": {"vitest": "^2.0.0", "@testing-library/react": "^16.0.0"}}"#,
        )
        .unwrap();
        std::fs::write(
            root.join("tsconfig.json"),
            "// path aliases\n{\"compilerOptions\": {\"baseUrl\": \".\", \"paths\": {\"@db/*\": [\"src/db/*\"]}}}\n",
        )
        .unwrap();

        let cfg: Config = serde_json::from_value(json!({
            "architecture": {
                "forbid_imports": [
                    {"from": "src/ui/**", "to": "src/db/**", "reason": "UI cannot import DB"}
                ]
            }
        }))
        .unwrap();

        let prod_ts = concat!(
            "import { z } from 'zod';\n",
            "import { expect } from 'vitest';\n",
            "import { pool } from '@db/pool';\n",
        );
        let hits = check_architecture_with_root(root, &cfg, "src/ui/Page.tsx", "", prod_ts);
        assert!(
            hits.iter().any(|h| h.rule == "loki/js-dev-dep-in-prod" && h.message.contains("vitest")),
            "expected devDependency violation: {hits:?}"
        );
        assert!(
            hits.iter().any(|h| h.rule == "loki/arch-boundary" && h.message.contains("UI cannot import DB")),
            "expected tsconfig alias boundary violation: {hits:?}"
        );

        // Test files ARE allowed to import devDependencies
        let test_hits = check_architecture_with_root(root, &cfg, "src/ui/Page.test.tsx", "", "import { expect } from 'vitest';\n");
        assert!(
            !test_hits.iter().any(|h| h.rule == "loki/js-dev-dep-in-prod"),
            "test files must allow devDeps: {test_hits:?}"
        );
    }
}
