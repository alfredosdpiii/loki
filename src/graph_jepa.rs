//! Wave 3 (Code-JEPA v3 / Graph-JEPA): cross-file and call-graph anomaly detection.
//!
//! Captures horizontal pass-through wrapper sprawl, module fragmentation, and architectural
//! drift across a repository's internal import/call graph using a 16-D module feature vector,
//! a 48-D 1-hop neighborhood context `[mean(N_out), mean(N_in), mean(Siblings)]`, and a
//! lightweight pure-Rust MLP (3,284 floats) cached in `.loki/graph.json` (120s TTL).

use crate::py;
use crate::shape::{
    FileShapeDistribution, FunctionShape, extract_shapes, file_distribution, file_shape_vector,
};
use crate::symbols::extract_file_symbols;
use regex::Regex;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::sync::LazyLock;

pub const NODE_DIM: usize = 16;
pub const GRAPH_CTX_DIM: usize = 48;
pub const GRAPH_HIDDEN_CTX: usize = 32;
pub const GRAPH_HIDDEN_TGT: usize = 24;
pub const GRAPH_LATENT_DIM: usize = 12;
pub const GRAPH_ANOMALY_THRESHOLD: f64 = 3.0;
const CACHE_TTL_SECS: u64 = 120;

const SKIP_DIRS: [&str; 9] = [
    ".git",
    ".loki",
    "node_modules",
    "target",
    "_build",
    ".venv",
    "venv",
    "vendor",
    "dist",
];

const BARREL_BASENAMES: [&str; 7] = [
    "mod.rs",
    "lib.rs",
    "__init__.py",
    "index.ts",
    "index.js",
    "index.tsx",
    "index.mjs",
];

const JS_EXTS: [&str; 6] = ["ts", "tsx", "js", "jsx", "mjs", "cjs"];

static JS_REL_IMPORT: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"(?:(?:import|export)\b[^'"]*\bfrom\s*|require\s*\(\s*)['"](\.\.?/[^'"]+)['"]"#)
        .ok()
});
static PY_REL_IMPORT: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"^\s*from\s+(\.+)([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)?\s+import\s+(.+)$").ok()
});
static RUST_MOD_DECL: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([a-zA-Z_]\w*)\s*;").ok());
static RUST_USE_INTERNAL: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"^\s*(?:pub(?:\([^)]*\))?\s+)?use\s+(crate|super)::([a-zA-Z_]\w*(?:::[a-zA-Z_]\w*)*)",
    )
    .ok()
});
static IDENT_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\b([A-Za-z_][A-Za-z0-9_]*)\b").ok());

/// Detailed per-module metrics and canonical 16-D feature vector.
#[derive(Debug, Clone)]
pub struct NodeMetrics {
    pub features: [f32; NODE_DIM],
    pub dist: FileShapeDistribution,
    pub out_edges: Vec<String>,
    pub in_edges: Vec<String>,
    pub sibling_count: usize,
    pub same_dir_edge_ratio: f64,
    pub export_ratio: f64,
    pub external_call_density: f64,
    pub passthrough_fn_ratio: f64,
    pub reexport_ratio: f64,
    pub single_caller_ratio: f64,
}

#[derive(Debug, Clone)]
pub struct CachedNode {
    pub features: [f32; NODE_DIM],
    pub out_edges: Vec<String>,
    pub in_edges: Vec<String>,
    pub exports: Vec<String>,
    pub refs: Vec<String>,
}

/// Cached repository import/symbol graph stored at `.loki/graph.json`.
#[derive(Debug, Clone)]
pub struct RepoGraph {
    pub nodes: BTreeMap<String, CachedNode>,
    pub repo_mean: [f32; NODE_DIM],
}

struct DenseLayer {
    in_dim: usize,
    out_dim: usize,
    w: Vec<f32>,
    b: Vec<f32>,
}

impl DenseLayer {
    fn from_json(v: &Value) -> Option<Self> {
        let in_dim = v.get("in")?.as_u64()? as usize;
        let out_dim = v.get("out")?.as_u64()? as usize;
        let w: Vec<f32> = v
            .get("w")?
            .as_array()?
            .iter()
            .filter_map(|x| x.as_f64().map(|f| f as f32))
            .collect();
        let b: Vec<f32> = v
            .get("b")?
            .as_array()?
            .iter()
            .filter_map(|x| x.as_f64().map(|f| f as f32))
            .collect();
        (w.len() == in_dim * out_dim && b.len() == out_dim).then_some(Self {
            in_dim,
            out_dim,
            w,
            b,
        })
    }

    fn forward(&self, x: &[f32]) -> Vec<f32> {
        let mut y = self.b.clone();
        for o in 0..self.out_dim {
            let row = &self.w[o * self.in_dim..(o + 1) * self.in_dim];
            y[o] += row.iter().zip(x).map(|(w, x)| w * x).sum::<f32>();
        }
        y
    }

    fn param_count(&self) -> usize {
        self.w.len() + self.b.len()
    }
}

/// Pure-Rust Graph-JEPA MLP (`ctx: 48->32->12`, `ema: 16->24->12`, `pred: 12->24->12`, 3,284 floats).
pub struct GraphJepaModel {
    ctx_mean: Vec<f32>,
    ctx_std: Vec<f32>,
    tgt_mean: Vec<f32>,
    tgt_std: Vec<f32>,
    ctx_l1: DenseLayer,
    ctx_l2: DenseLayer,
    ema_l1: DenseLayer,
    ema_l2: DenseLayer,
    pred_l1: DenseLayer,
    pred_l2: DenseLayer,
    clean_centroid: Vec<f32>,
    val_mean: f32,
    val_std: f32,
    prior_mean: f32,
    prior_std: f32,
}

impl GraphJepaModel {
    #[expect(
        clippy::should_implement_trait,
        reason = "returns Option<Self> for embedded JSON weight loading"
    )]
    pub fn from_str(raw: &str) -> Option<Self> {
        let v: Value = serde_json::from_str(raw).ok()?;
        let arr = |k: &str| -> Option<Vec<f32>> {
            Some(
                v.get(k)?
                    .as_array()?
                    .iter()
                    .filter_map(|x| x.as_f64().map(|f| f as f32))
                    .collect(),
            )
        };
        let ctx_mean = arr("ctx_mean")?;
        let ctx_std = arr("ctx_std")?;
        let tgt_mean = arr("tgt_mean")?;
        let tgt_std = arr("tgt_std")?;
        let clean_centroid = arr("clean_centroid")?;
        if ctx_mean.len() != GRAPH_CTX_DIM
            || ctx_std.len() != GRAPH_CTX_DIM
            || tgt_mean.len() != NODE_DIM
            || tgt_std.len() != NODE_DIM
            || clean_centroid.len() != GRAPH_LATENT_DIM
        {
            return None;
        }
        let ctx_l1 = DenseLayer::from_json(v.get("ctx_l1")?)?;
        let ctx_l2 = DenseLayer::from_json(v.get("ctx_l2")?)?;
        let ema_l1 = DenseLayer::from_json(v.get("ema_l1")?)?;
        let ema_l2 = DenseLayer::from_json(v.get("ema_l2")?)?;
        let pred_l1 = DenseLayer::from_json(v.get("pred_l1")?)?;
        let pred_l2 = DenseLayer::from_json(v.get("pred_l2")?)?;
        if ctx_l1.in_dim != GRAPH_CTX_DIM
            || ctx_l2.out_dim != GRAPH_LATENT_DIM
            || ema_l1.in_dim != NODE_DIM
            || ema_l2.out_dim != GRAPH_LATENT_DIM
            || pred_l1.in_dim != GRAPH_LATENT_DIM
            || pred_l2.out_dim != GRAPH_LATENT_DIM
        {
            return None;
        }
        Some(Self {
            ctx_mean,
            ctx_std,
            tgt_mean,
            tgt_std,
            ctx_l1,
            ctx_l2,
            ema_l1,
            ema_l2,
            pred_l1,
            pred_l2,
            clean_centroid,
            val_mean: v.get("val_mean")?.as_f64()? as f32,
            val_std: v.get("val_std")?.as_f64()?.max(1e-4) as f32,
            prior_mean: v.get("prior_mean")?.as_f64()? as f32,
            prior_std: v.get("prior_std")?.as_f64()?.max(1e-4) as f32,
        })
    }

    pub fn from_path(path: &Path) -> Option<Self> {
        let raw = std::fs::read_to_string(path).ok()?;
        Self::from_str(&raw)
    }

    pub fn param_count(&self) -> usize {
        self.ctx_l1.param_count()
            + self.ctx_l2.param_count()
            + self.ema_l1.param_count()
            + self.ema_l2.param_count()
            + self.pred_l1.param_count()
            + self.pred_l2.param_count()
    }

    fn silu(x: &[f32]) -> Vec<f32> {
        x.iter().map(|&v| v / (1.0 + (-v).exp())).collect()
    }

    /// Encodes a 16-D target module vector into the 12-D EMA latent space (`z_e`).
    pub fn embed_target(&self, tgt: &[f32; NODE_DIM]) -> Vec<f32> {
        let t: Vec<f32> = (0..NODE_DIM)
            .map(|i| ((tgt[i] - self.tgt_mean[i]) / self.tgt_std[i].max(1e-4)).clamp(-8.0, 8.0))
            .collect();
        self.ema_l2.forward(&Self::silu(&self.ema_l1.forward(&t)))
    }

    /// Predicts the 12-D target latent (`z_p`) from a 48-D 1-hop context vector.
    pub fn predict_context(&self, ctx: &[f32; GRAPH_CTX_DIM]) -> Vec<f32> {
        let c: Vec<f32> = (0..GRAPH_CTX_DIM)
            .map(|i| ((ctx[i] - self.ctx_mean[i]) / self.ctx_std[i].max(1e-4)).clamp(-8.0, 8.0))
            .collect();
        let zc = self.ctx_l2.forward(&Self::silu(&self.ctx_l1.forward(&c)));
        self.pred_l2
            .forward(&Self::silu(&self.pred_l1.forward(&zc)))
    }

    /// Returns `(ctx_z, prior_z)` in standard deviations above clean human calibration.
    pub fn score(&self, ctx: &[f32; GRAPH_CTX_DIM], tgt: &[f32; NODE_DIM]) -> (f64, f64) {
        let zp = self.predict_context(ctx);
        let ze = self.embed_target(tgt);
        let ctx_dist = zp
            .iter()
            .zip(&ze)
            .map(|(a, b)| (a - b).powi(2))
            .sum::<f32>()
            .sqrt();
        let prior_dist = ze
            .iter()
            .zip(&self.clean_centroid)
            .map(|(a, b)| (a - b).powi(2))
            .sum::<f32>()
            .sqrt();
        let ctx_z = ((ctx_dist - self.val_mean) / self.val_std).max(0.0);
        let prior_z = ((prior_dist - self.prior_mean) / self.prior_std).max(0.0);
        (f64::from(ctx_z), f64::from(prior_z))
    }
}

const EMBEDDED_GRAPH_WEIGHTS: &str = include_str!("../vendor/shape/graph_jepa_weights.json");

static DEFAULT_MODEL: LazyLock<Option<GraphJepaModel>> =
    LazyLock::new(|| GraphJepaModel::from_str(EMBEDDED_GRAPH_WEIGHTS));

/// Returns the embedded default Graph-JEPA model (`vendor/shape/graph_jepa_weights.json`).
pub fn default_model() -> Option<&'static GraphJepaModel> {
    DEFAULT_MODEL.as_ref()
}

pub fn load_model(root: &Path) -> Option<GraphJepaModel> {
    let repo_weights = root.join("vendor/shape/graph_jepa_weights.json");
    if repo_weights.is_file() {
        return GraphJepaModel::from_path(&repo_weights);
    }
    None
}

fn normalize_rel(path: &Path) -> String {
    let mut parts: Vec<String> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Normal(p) => parts.push(p.to_string_lossy().into_owned()),
            Component::ParentDir => {
                parts.pop();
            }
            _ => {}
        }
    }
    parts.join("/")
}

fn parent_dir(rel_path: &str) -> &str {
    match rel_path.rsplit_once('/') {
        Some((dir, _)) => dir,
        None => "",
    }
}

pub fn is_test_or_ignored(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    SKIP_DIRS
        .iter()
        .any(|dir| lower.starts_with(&format!("{dir}/")) || lower.contains(&format!("/{dir}/")))
        || lower.contains("/test")
        || lower.starts_with("test/")
        || lower.starts_with("tests/")
        || lower.starts_with("test_")
        || lower.contains("_test.")
        || lower.contains(".test.")
        || lower.contains(".spec.")
        || lower.contains("fixtures/")
}

fn is_supported_source(rel_path: &str) -> bool {
    let lower = rel_path.to_ascii_lowercase();
    lower.ends_with(".rs")
        || lower.ends_with(".py")
        || JS_EXTS
            .iter()
            .any(|ext| lower.ends_with(&format!(".{ext}")))
}

/// Hard zero-FP exemption gate for barrel/index files, test paths, empty modules, and type-only modules.
pub fn is_exempt_module(rel_path: &str, dist: &FileShapeDistribution, reexport_ratio: f64) -> bool {
    let base = rel_path
        .rsplit_once('/')
        .map_or(rel_path, |(_, b)| b)
        .to_ascii_lowercase();
    let is_barrel = BARREL_BASENAMES.iter().any(|b| *b == base);
    is_test_or_ignored(rel_path)
        || is_barrel
        || dist.fn_count == 0
        || (reexport_ratio >= 0.5 && dist.fn_count <= 2)
        || (dist.fn_count <= 1 && dist.type_defs >= 1)
}

const MAX_GRAPH_WALK_FILES: usize = 4_000;
const MAX_UNTRACKED_DIR_FILES: usize = 100;
const MAX_UNTRACKED_GRAPH_FILES: usize = 200;

fn collect_git_source_files(root: &Path) -> Option<Vec<String>> {
    if !root.join(".git").exists() {
        return None;
    }
    let deadline = crate::proc::Deadline::after(5.0);
    let cached = crate::git::git_output(root, &["ls-files", "--cached"], deadline, None).ok()?;
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for rel in String::from_utf8_lossy(&cached).lines() {
        if !rel.is_empty()
            && is_supported_source(rel)
            && !is_test_or_ignored(rel)
            && root.join(rel).is_file()
        {
            seen.insert(rel.to_string());
        }
    }
    if let Ok(others) = crate::git::git_output(
        root,
        &["ls-files", "--others", "--exclude-standard"],
        deadline,
        None,
    ) {
        let mut by_top: HashMap<String, Vec<String>> = HashMap::new();
        for rel in String::from_utf8_lossy(&others).lines() {
            if !rel.is_empty() && is_supported_source(rel) && !is_test_or_ignored(rel) {
                let top = rel.split_once('/').map_or(".", |(d, _)| d).to_string();
                by_top.entry(top).or_default().push(rel.to_string());
            }
        }
        let mut added = 0usize;
        for (top, paths) in by_top {
            if top != "." && paths.len() > MAX_UNTRACKED_DIR_FILES {
                continue;
            }
            for rel in paths {
                if added >= MAX_UNTRACKED_GRAPH_FILES {
                    break;
                }
                if root.join(&rel).is_file() && seen.insert(rel) {
                    added += 1;
                }
            }
        }
    }
    if seen.is_empty() {
        None
    } else {
        Some(seen.into_iter().collect())
    }
}

fn collect_source_files(root: &Path, dir: &Path, out: &mut Vec<String>) {
    if out.len() >= MAX_GRAPH_WALK_FILES {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if out.len() >= MAX_GRAPH_WALK_FILES {
            break;
        }
        let path = entry.path();
        let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if SKIP_DIRS.contains(&name) {
            continue;
        }
        if path.is_dir() {
            // Skip nested git repositories dropped inside the workspace.
            if path != root && path.join(".git").exists() {
                continue;
            }
            collect_source_files(root, &path, out);
            continue;
        }
        let Ok(rel) = path.strip_prefix(root) else {
            continue;
        };
        let rel_str = normalize_rel(rel);
        if !rel_str.is_empty() && is_supported_source(&rel_str) && !is_test_or_ignored(&rel_str) {
            out.push(rel_str);
        }
    }
}

fn resolve_if_exists(root: &Path, candidate: &Path) -> Option<String> {
    if !candidate.is_file() {
        return None;
    }
    let rel = candidate.strip_prefix(root).ok()?;
    let norm = normalize_rel(rel);
    (!norm.is_empty()).then_some(norm)
}

fn resolve_js_target(root: &Path, base_dir: &Path, spec: &str) -> Option<String> {
    let raw = base_dir.join(spec);
    if let Some(hit) = resolve_if_exists(root, &raw) {
        return Some(hit);
    }
    let stripped = spec
        .strip_suffix(".js")
        .or_else(|| spec.strip_suffix(".mjs"))
        .or_else(|| spec.strip_suffix(".cjs"))
        .unwrap_or(spec);
    let stem = base_dir.join(stripped);
    for ext in JS_EXTS {
        if let Some(hit) = resolve_if_exists(root, &stem.with_extension(ext)) {
            return Some(hit);
        }
    }
    for ext in JS_EXTS {
        if let Some(hit) = resolve_if_exists(root, &stem.join(format!("index.{ext}"))) {
            return Some(hit);
        }
    }
    None
}

fn resolve_py_targets(
    root: &Path,
    base_dir: &Path,
    dots: usize,
    module: &str,
    imported_tail: &str,
) -> Vec<String> {
    let mut dir = base_dir.to_path_buf();
    for _ in 1..dots {
        let Some(parent) = dir.parent() else {
            return Vec::new();
        };
        dir = parent.to_path_buf();
    }
    let mut out = Vec::new();
    if !module.is_empty() {
        let rel: PathBuf = module.split('.').collect();
        let target = dir.join(rel);
        if let Some(hit) = resolve_if_exists(root, &target.with_extension("py"))
            .or_else(|| resolve_if_exists(root, &target.join("__init__.py")))
        {
            out.push(hit);
        }
        return out;
    }
    for part in imported_tail.split(',') {
        let name = part
            .trim()
            .trim_matches(|c| c == '(' || c == ')')
            .split_whitespace()
            .next()
            .unwrap_or("");
        if name.is_empty() || name == "*" {
            continue;
        }
        let target = dir.join(name);
        if let Some(hit) = resolve_if_exists(root, &target.with_extension("py"))
            .or_else(|| resolve_if_exists(root, &target.join("__init__.py")))
        {
            out.push(hit);
        }
    }
    if out.is_empty()
        && let Some(hit) = resolve_if_exists(root, &dir.join("__init__.py"))
    {
        out.push(hit);
    }
    out
}

fn resolve_rust_mod(root: &Path, file_path: &Path, mod_name: &str) -> Option<String> {
    let dir = file_path.parent()?;
    if let Some(hit) = resolve_if_exists(root, &dir.join(format!("{mod_name}.rs")))
        .or_else(|| resolve_if_exists(root, &dir.join(mod_name).join("mod.rs")))
    {
        return Some(hit);
    }
    if let Some(stem) = file_path.file_stem().and_then(|s| s.to_str()) {
        let sub = dir.join(stem);
        if let Some(hit) = resolve_if_exists(root, &sub.join(format!("{mod_name}.rs")))
            .or_else(|| resolve_if_exists(root, &sub.join(mod_name).join("mod.rs")))
        {
            return Some(hit);
        }
    }
    None
}

fn rust_crate_src_dir(root: &Path, file_path: &Path) -> PathBuf {
    let mut cur = file_path.parent();
    while let Some(dir) = cur {
        if dir.file_name().and_then(|s| s.to_str()) == Some("src") {
            return dir.to_path_buf();
        }
        if dir == root {
            break;
        }
        cur = dir.parent();
    }
    let candidate = root.join("src");
    if candidate.is_dir() {
        candidate
    } else {
        root.to_path_buf()
    }
}

fn resolve_rust_use(root: &Path, file_path: &Path, anchor: &str, segs: &str) -> Option<String> {
    let parts: Vec<&str> = segs.split("::").filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return None;
    }
    let base_dir = if anchor == "crate" {
        rust_crate_src_dir(root, file_path)
    } else {
        let dir = file_path.parent()?;
        let is_mod_file = matches!(
            file_path.file_name().and_then(|s| s.to_str()),
            Some("mod.rs" | "lib.rs" | "main.rs")
        );
        if is_mod_file {
            dir.parent().unwrap_or(dir).to_path_buf()
        } else {
            dir.to_path_buf()
        }
    };
    for len in (1..=parts.len()).rev() {
        let mut target = base_dir.clone();
        for p in &parts[..len] {
            target.push(p);
        }
        if let Some(hit) = resolve_if_exists(root, &target.with_extension("rs"))
            .or_else(|| resolve_if_exists(root, &target.join("mod.rs")))
        {
            return Some(hit);
        }
    }
    None
}

fn collect_js_edges(
    root: &Path,
    base_dir: &Path,
    rel_path: &str,
    raw: &str,
    edges: &mut BTreeSet<String>,
) {
    let Some(re) = JS_REL_IMPORT.as_ref() else {
        return;
    };
    for caps in re.captures_iter(raw) {
        let Some(spec) = caps.get(1).map(|m| m.as_str()) else {
            continue;
        };
        if let Some(target) = resolve_js_target(root, base_dir, spec)
            && target != rel_path
        {
            edges.insert(target);
        }
    }
}

fn collect_rust_edges(
    root: &Path,
    file_path: &Path,
    rel_path: &str,
    raw: &str,
    edges: &mut BTreeSet<String>,
) {
    if let Some(caps) = RUST_MOD_DECL.as_ref().and_then(|re| re.captures(raw))
        && let Some(name) = caps.get(1).map(|m| m.as_str())
        && let Some(target) = resolve_rust_mod(root, file_path, name)
        && target != rel_path
    {
        edges.insert(target);
    }
    if let Some(caps) = RUST_USE_INTERNAL.as_ref().and_then(|re| re.captures(raw))
        && let (Some(anchor), Some(segs)) = (
            caps.get(1).map(|m| m.as_str()),
            caps.get(2).map(|m| m.as_str()),
        )
        && let Some(target) = resolve_rust_use(root, file_path, anchor, segs)
        && target != rel_path
    {
        edges.insert(target);
    }
}

fn resolve_py_abs_module(root: &Path, module: &str) -> Option<String> {
    let clean = module.trim().trim_start_matches('.');
    if clean.is_empty() {
        return None;
    }
    let rel: PathBuf = clean.split('.').collect();
    for base in [root.to_path_buf(), root.join("src")] {
        let target = base.join(&rel);
        if let Some(hit) = resolve_if_exists(root, &target.with_extension("py"))
            .or_else(|| resolve_if_exists(root, &target.join("__init__.py")))
        {
            return Some(hit);
        }
    }
    None
}

fn collect_py_edges(
    root: &Path,
    base_dir: &Path,
    rel_path: &str,
    raw: &str,
    edges: &mut BTreeSet<String>,
) {
    if let Some(caps) = PY_REL_IMPORT.as_ref().and_then(|re| re.captures(raw)) {
        let dots = caps.get(1).map_or(1, |m| m.as_str().len());
        let module = caps.get(2).map_or("", |m| m.as_str());
        let tail = caps.get(3).map_or("", |m| m.as_str());
        for target in resolve_py_targets(root, base_dir, dots, module, tail) {
            if target != rel_path {
                edges.insert(target);
            }
        }
        return;
    }
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("from ")
        && let Some((module, tail)) = rest.split_once(" import ")
        && !module.trim().starts_with('.')
    {
        if let Some(hit) = resolve_py_abs_module(root, module) {
            if hit != rel_path {
                edges.insert(hit);
            }
            return;
        }
        for part in tail.split(',') {
            let sym = part
                .trim()
                .trim_matches(|c| c == '(' || c == ')')
                .split_whitespace()
                .next()
                .unwrap_or("");
            if !sym.is_empty()
                && sym != "*"
                && let Some(hit) = resolve_py_abs_module(root, &format!("{}.{sym}", module.trim()))
                && hit != rel_path
            {
                edges.insert(hit);
            }
        }
    } else if let Some(rest) = trimmed.strip_prefix("import ") {
        for part in rest.split(',') {
            let module = part.split_whitespace().next().unwrap_or("").trim();
            if let Some(hit) = resolve_py_abs_module(root, module)
                && hit != rel_path
            {
                edges.insert(hit);
            }
        }
    }
}

/// Resolves internal file edges `rel_path -> target` for Python, JS/TS, and Rust.
pub fn resolve_internal_edges(root: &Path, rel_path: &str, text: &str) -> Vec<String> {
    let file_path = root.join(rel_path);
    let Some(base_dir) = file_path.parent() else {
        return Vec::new();
    };
    let lower = rel_path.to_ascii_lowercase();
    let is_js = JS_EXTS
        .iter()
        .any(|ext| lower.ends_with(&format!(".{ext}")));
    let is_py = lower.ends_with(".py");
    let is_rs = lower.ends_with(".rs");

    let mut edges = BTreeSet::new();
    for raw in py::splitlines(text, false) {
        if raw.trim() == "#[cfg(test)]" {
            break;
        }
        if is_js {
            collect_js_edges(root, base_dir, rel_path, raw, &mut edges);
        } else if is_py {
            collect_py_edges(root, base_dir, rel_path, raw, &mut edges);
        } else if is_rs {
            collect_rust_edges(root, &file_path, rel_path, raw, &mut edges);
        }
    }
    edges.into_iter().collect()
}

fn extract_ident_prefix(rest: &str) -> Option<String> {
    let end = rest
        .bytes()
        .position(|b| !(b.is_ascii_alphanumeric() || b == b'_'))
        .unwrap_or(rest.len());
    let ident = &rest[..end];
    let first = ident.bytes().next()?;
    if (first.is_ascii_alphabetic() || first == b'_') && !ident.starts_with('_') {
        Some(ident.to_string())
    } else {
        None
    }
}

/// Extracts exported symbols using `crate::symbols::extract_file_symbols` plus short exported
/// top-level function/type identifiers so short wrapper names are tracked in call-graph coupling.
fn extract_exported_symbols(rel_path: &str, text: &str) -> Vec<String> {
    let mut syms: BTreeSet<String> = extract_file_symbols(rel_path, text)
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    let lower = rel_path.to_ascii_lowercase();
    let is_py = lower.ends_with(".py");
    let is_rs = lower.ends_with(".rs");
    let is_js = JS_EXTS
        .iter()
        .any(|ext| lower.ends_with(&format!(".{ext}")));

    for raw in py::splitlines(text, false) {
        let indent = raw.len() - raw.trim_start().len();
        let trimmed = raw.trim();
        if trimmed == "#[cfg(test)]" {
            break;
        }
        let rest = if is_py && indent == 0 {
            trimmed
                .strip_prefix("async def ")
                .or_else(|| trimmed.strip_prefix("def "))
                .or_else(|| trimmed.strip_prefix("class "))
        } else if is_rs && indent == 0 {
            trimmed
                .strip_prefix("pub async fn ")
                .or_else(|| trimmed.strip_prefix("pub fn "))
                .or_else(|| trimmed.strip_prefix("pub struct "))
                .or_else(|| trimmed.strip_prefix("pub enum "))
                .or_else(|| trimmed.strip_prefix("pub trait "))
        } else if is_js {
            trimmed
                .strip_prefix("export async function ")
                .or_else(|| trimmed.strip_prefix("export function "))
                .or_else(|| trimmed.strip_prefix("export class "))
                .or_else(|| trimmed.strip_prefix("export const "))
                .or_else(|| trimmed.strip_prefix("export type "))
                .or_else(|| trimmed.strip_prefix("export interface "))
        } else {
            None
        };
        if let Some(after) = rest
            && let Some(ident) = extract_ident_prefix(after)
        {
            syms.insert(ident);
        }
    }
    syms.into_iter().collect()
}

fn is_reexport_line(trimmed: &str) -> bool {
    trimmed.starts_with("pub use ")
        || trimmed.starts_with("export * from ")
        || (trimmed.starts_with("export {") && trimmed.contains(" from "))
        || (trimmed.starts_with("export type {") && trimmed.contains(" from "))
        || trimmed.starts_with("__all__")
}

fn is_import_line(trimmed: &str) -> bool {
    trimmed.starts_with("import ")
        || trimmed.starts_with("from ")
        || trimmed.starts_with("use ")
        || trimmed.starts_with("pub use ")
        || trimmed.starts_with("mod ")
        || trimmed.starts_with("pub mod ")
        || (trimmed.starts_with("export ") && trimmed.contains(" from "))
}

fn compute_reexport_ratio(lines: &[&str]) -> f64 {
    let mut non_blank = 0usize;
    let mut reexports = 0usize;
    for raw in lines {
        let trimmed = raw.trim();
        if trimmed == "#[cfg(test)]" {
            break;
        }
        if trimmed.is_empty()
            || trimmed.starts_with("//")
            || trimmed.starts_with('#')
            || trimmed.starts_with("/*")
            || trimmed.starts_with('*')
        {
            continue;
        }
        non_blank += 1;
        if is_reexport_line(trimmed) {
            reexports += 1;
        }
    }
    if non_blank == 0 {
        0.0
    } else {
        reexports as f64 / non_blank as f64
    }
}

fn collect_identifier_refs(lines: &[&str], vocab: &HashSet<String>) -> Vec<String> {
    if vocab.is_empty() {
        return Vec::new();
    }
    let Some(re) = IDENT_RE.as_ref() else {
        return Vec::new();
    };
    let mut found = BTreeSet::new();
    for raw in lines {
        let trimmed = raw.trim();
        if trimmed == "#[cfg(test)]" {
            break;
        }
        if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with('#') {
            continue;
        }
        for caps in re.captures_iter(trimmed) {
            if let Some(m) = caps.get(1) {
                let ident = m.as_str();
                if vocab.contains(ident) {
                    found.insert(ident.to_string());
                }
            }
        }
    }
    found.into_iter().collect()
}

fn mean_feature_vec(vecs: &[[f32; NODE_DIM]], fallback: &[f32; NODE_DIM]) -> [f32; NODE_DIM] {
    if vecs.is_empty() {
        return *fallback;
    }
    let mut out = [0.0f32; NODE_DIM];
    let n = vecs.len() as f32;
    for v in vecs {
        for (o, &x) in out.iter_mut().zip(v) {
            *o += x / n;
        }
    }
    out
}

struct NodeInputs<'a> {
    rel_path: &'a str,
    lines: &'a [&'a str],
    dist: &'a FileShapeDistribution,
    shapes: &'a [FunctionShape],
    out_edges: &'a [String],
    in_edges: &'a [String],
    sibling_count: usize,
    exports: &'a [String],
    out_symbols: &'a HashSet<String>,
    sym_caller_count: &'a HashMap<String, usize>,
}

fn build_node_metrics(inp: &NodeInputs<'_>) -> NodeMetrics {
    let shape6 = file_shape_vector(inp.dist);
    let out_deg = inp.out_edges.len();
    let in_deg = inp.in_edges.len();
    let fan_ratio = out_deg as f64 / (in_deg + out_deg + 1) as f64;

    let dir = parent_dir(inp.rel_path);
    let total_edges = out_deg + in_deg;
    let same_dir_edges = inp
        .out_edges
        .iter()
        .chain(inp.in_edges.iter())
        .filter(|e| parent_dir(e) == dir)
        .count();
    let same_dir_edge_ratio = if total_edges == 0 {
        0.0
    } else {
        same_dir_edges as f64 / total_edges as f64
    };

    let denom_decls = (inp.dist.fn_count + inp.dist.type_defs).max(1) as f64;
    let export_ratio = (inp.exports.len() as f64 / denom_decls).min(4.0);

    let mut total_sloc = 0usize;
    let mut external_calls = 0usize;
    let mut passthroughs = 0usize;
    if let Some(re) = IDENT_RE.as_ref() {
        for raw in inp.lines {
            let trimmed = raw.trim();
            if trimmed == "#[cfg(test)]" {
                break;
            }
            if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with('#') {
                continue;
            }
            total_sloc += 1;
            if is_import_line(trimmed) || inp.out_symbols.is_empty() {
                continue;
            }
            external_calls += re
                .captures_iter(trimmed)
                .filter(|c| {
                    c.get(1)
                        .is_some_and(|m| inp.out_symbols.contains(m.as_str()))
                })
                .count();
        }
        if !inp.out_symbols.is_empty() {
            for (idx, shape) in inp.shapes.iter().enumerate() {
                if shape.sloc > 5 || shape.cc > 1 {
                    continue;
                }
                let start = shape.line.saturating_sub(1);
                let next_start = inp
                    .shapes
                    .get(idx + 1)
                    .map(|s| s.line.saturating_sub(1))
                    .unwrap_or(inp.lines.len());
                let end = next_start
                    .min(start.saturating_add(shape.sloc + 4))
                    .min(inp.lines.len());
                let calls_out = inp.lines.get(start..end).is_some_and(|slice| {
                    slice.iter().enumerate().any(|(offset, raw)| {
                        let trimmed = raw.trim();
                        if offset == 0 && !trimmed.contains('{') && !trimmed.contains("=>") {
                            return false;
                        }
                        re.captures_iter(trimmed).any(|caps| {
                            caps.get(1).is_some_and(|m| {
                                let ident = m.as_str();
                                ident != shape.name && inp.out_symbols.contains(ident)
                            })
                        })
                    })
                });
                if calls_out {
                    passthroughs += 1;
                }
            }
        }
    }

    let external_call_density = external_calls as f64 / total_sloc.max(1) as f64;
    let passthrough_fn_ratio = if inp.dist.fn_count == 0 {
        0.0
    } else {
        passthroughs as f64 / inp.dist.fn_count as f64
    };
    let reexport_ratio = compute_reexport_ratio(inp.lines);
    let single_caller_ratio = if inp.exports.is_empty() {
        0.0
    } else {
        let single = inp
            .exports
            .iter()
            .filter(|sym| inp.sym_caller_count.get(*sym).copied().unwrap_or(0) <= 1)
            .count();
        single as f64 / inp.exports.len() as f64
    };

    let mut features = [0.0f32; NODE_DIM];
    features[0..6].copy_from_slice(&shape6);
    features[6] = (1.0 + out_deg as f32).ln();
    features[7] = (1.0 + in_deg as f32).ln();
    features[8] = fan_ratio as f32;
    features[9] = same_dir_edge_ratio as f32;
    features[10] = (1.0 + inp.sibling_count as f32).ln();
    features[11] = export_ratio as f32;
    features[12] = external_call_density as f32;
    features[13] = passthrough_fn_ratio as f32;
    features[14] = reexport_ratio as f32;
    features[15] = single_caller_ratio as f32;

    NodeMetrics {
        features,
        dist: inp.dist.clone(),
        out_edges: inp.out_edges.to_vec(),
        in_edges: inp.in_edges.to_vec(),
        sibling_count: inp.sibling_count,
        same_dir_edge_ratio,
        export_ratio,
        external_call_density,
        passthrough_fn_ratio,
        reexport_ratio,
        single_caller_ratio,
    }
}

impl RepoGraph {
    /// Scans `root`, resolves internal edges and exported symbols, and computes 16-D node vectors.
    pub fn build(root: &Path) -> Self {
        let mut files = collect_git_source_files(root).unwrap_or_else(|| {
            let mut walked = Vec::new();
            collect_source_files(root, root, &mut walked);
            walked
        });
        files.sort();

        struct RawFile {
            rel: String,
            text: String,
            dist: FileShapeDistribution,
            shapes: Vec<FunctionShape>,
            out_edges: Vec<String>,
            exports: Vec<String>,
        }

        let mut raw_files: Vec<RawFile> = Vec::with_capacity(files.len());
        let mut in_map: HashMap<String, Vec<String>> = HashMap::new();
        let mut dir_counts: HashMap<String, usize> = HashMap::new();
        let mut exports_by_file: HashMap<String, Vec<String>> = HashMap::new();
        let mut all_exported_vocab: HashSet<String> = HashSet::new();

        for rel in files {
            let Ok(text) = std::fs::read_to_string(root.join(&rel)) else {
                continue;
            };
            let dist = file_distribution(&text);
            let shapes = extract_shapes(&text);
            let out_edges = resolve_internal_edges(root, &rel, &text);
            let exports = extract_exported_symbols(&rel, &text);
            for target in &out_edges {
                in_map.entry(target.clone()).or_default().push(rel.clone());
            }
            *dir_counts.entry(parent_dir(&rel).to_string()).or_insert(0) += 1;
            for sym in &exports {
                all_exported_vocab.insert(sym.clone());
            }
            exports_by_file.insert(rel.clone(), exports.clone());
            raw_files.push(RawFile {
                rel,
                text,
                dist,
                shapes,
                out_edges,
                exports,
            });
        }

        let mut refs_by_file: HashMap<String, Vec<String>> =
            HashMap::with_capacity(raw_files.len());
        let mut sym_caller_count: HashMap<String, usize> = HashMap::new();
        for rf in &raw_files {
            let lines = py::splitlines(&rf.text, false);
            let refs = collect_identifier_refs(&lines, &all_exported_vocab);
            let own_exports: HashSet<&str> = rf.exports.iter().map(String::as_str).collect();
            for sym in &refs {
                if !own_exports.contains(sym.as_str()) {
                    *sym_caller_count.entry(sym.clone()).or_insert(0) += 1;
                }
            }
            refs_by_file.insert(rf.rel.clone(), refs);
        }

        let mut nodes: BTreeMap<String, CachedNode> = BTreeMap::new();
        let mut all_vecs: Vec<[f32; NODE_DIM]> = Vec::with_capacity(raw_files.len());

        for rf in &raw_files {
            let lines = py::splitlines(&rf.text, false);
            let in_edges = in_map.get(&rf.rel).cloned().unwrap_or_default();
            let dir = parent_dir(&rf.rel);
            let sibling_count = dir_counts.get(dir).copied().unwrap_or(1).saturating_sub(1);

            let mut out_symbols = HashSet::new();
            for target in &rf.out_edges {
                if let Some(syms) = exports_by_file.get(target) {
                    for s in syms {
                        out_symbols.insert(s.clone());
                    }
                }
            }

            let metrics = build_node_metrics(&NodeInputs {
                rel_path: &rf.rel,
                lines: &lines,
                dist: &rf.dist,
                shapes: &rf.shapes,
                out_edges: &rf.out_edges,
                in_edges: &in_edges,
                sibling_count,
                exports: &rf.exports,
                out_symbols: &out_symbols,
                sym_caller_count: &sym_caller_count,
            });
            all_vecs.push(metrics.features);
            nodes.insert(
                rf.rel.clone(),
                CachedNode {
                    features: metrics.features,
                    out_edges: rf.out_edges.clone(),
                    in_edges,
                    exports: rf.exports.clone(),
                    refs: refs_by_file.remove(&rf.rel).unwrap_or_default(),
                },
            );
        }

        let repo_mean = mean_feature_vec(&all_vecs, &[0.0; NODE_DIM]);
        Self { nodes, repo_mean }
    }

    pub fn to_json_string(&self) -> Option<String> {
        let mut nodes_map = Map::new();
        for (rel, node) in &self.nodes {
            nodes_map.insert(
                rel.clone(),
                json!({
                    "f": node.features.to_vec(),
                    "out": node.out_edges,
                    "in": node.in_edges,
                    "exp": node.exports,
                    "refs": node.refs,
                }),
            );
        }
        let payload = json!({
            "version": 1,
            "repo_mean": self.repo_mean.to_vec(),
            "nodes": nodes_map,
        });
        serde_json::to_string(&payload).ok()
    }

    pub fn from_json_str(raw: &str) -> Option<Self> {
        let v: Value = serde_json::from_str(raw).ok()?;
        let mean_arr = v.get("repo_mean")?.as_array()?;
        if mean_arr.len() != NODE_DIM {
            return None;
        }
        let mut repo_mean = [0.0f32; NODE_DIM];
        for (dst, src) in repo_mean.iter_mut().zip(mean_arr) {
            *dst = src.as_f64()? as f32;
        }
        let nodes_obj = v.get("nodes")?.as_object()?;
        let mut nodes = BTreeMap::new();
        for (rel, item) in nodes_obj {
            let f_arr = item.get("f")?.as_array()?;
            if f_arr.len() != NODE_DIM {
                continue;
            }
            let mut features = [0.0f32; NODE_DIM];
            for (dst, src) in features.iter_mut().zip(f_arr) {
                *dst = src.as_f64().unwrap_or(0.0) as f32;
            }
            let str_vec = |k: &str| -> Vec<String> {
                item.get(k)
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|x| x.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default()
            };
            nodes.insert(
                rel.clone(),
                CachedNode {
                    features,
                    out_edges: str_vec("out"),
                    in_edges: str_vec("in"),
                    exports: str_vec("exp"),
                    refs: str_vec("refs"),
                },
            );
        }
        Some(Self { nodes, repo_mean })
    }

    pub fn save_cache(&self, root: &Path) -> std::io::Result<()> {
        let loki_dir = root.join(".loki");
        std::fs::create_dir_all(&loki_dir)?;
        if let Some(encoded) = self.to_json_string() {
            std::fs::write(loki_dir.join("graph.json"), encoded)?;
        }
        Ok(())
    }

    pub fn load_cache_any_age(root: &Path) -> Option<Self> {
        let cache = root.join(".loki").join("graph.json");
        let raw = std::fs::read_to_string(&cache).ok()?;
        Self::from_json_str(&raw)
    }

    pub fn load_cache(root: &Path) -> Option<Self> {
        let cache = root.join(".loki").join("graph.json");
        let meta = std::fs::metadata(&cache).ok()?;
        let modified = meta.modified().ok()?;
        if !modified
            .elapsed()
            .is_ok_and(|age| age.as_secs() < CACHE_TTL_SECS)
        {
            return None;
        }
        let raw = std::fs::read_to_string(&cache).ok()?;
        Self::from_json_str(&raw)
    }

    /// Incrementally patches only `rel_path`'s outgoing edges, exported symbols, refs,
    /// 16-D features, and affected target `in_edges` deltas in-place (`O(deg)` vs full rebuild).
    pub fn update_file(&mut self, root: &Path, rel_path: &str, text: &str) {
        let new_out = resolve_internal_edges(root, rel_path, text);
        let new_exports = extract_exported_symbols(rel_path, text);

        let (old_out, existing_in) = self
            .nodes
            .get(rel_path)
            .map(|n| (n.out_edges.clone(), n.in_edges.clone()))
            .unwrap_or_default();

        let old_set: HashSet<&str> = old_out.iter().map(String::as_str).collect();
        let new_set: HashSet<&str> = new_out.iter().map(String::as_str).collect();

        for removed in old_set.difference(&new_set) {
            if let Some(target) = self.nodes.get_mut(*removed) {
                target.in_edges.retain(|src| src != rel_path);
            }
        }
        for added in new_set.difference(&old_set) {
            if let Some(target) = self.nodes.get_mut(*added)
                && !target.in_edges.iter().any(|src| src == rel_path)
            {
                target.in_edges.push(rel_path.to_string());
            }
        }

        let metrics = self.node_metrics(root, rel_path, text);
        let mut vocab: HashSet<String> = new_exports.iter().cloned().collect();
        for (other_rel, node) in &self.nodes {
            if other_rel != rel_path {
                for sym in &node.exports {
                    vocab.insert(sym.clone());
                }
            }
        }
        let lines = py::splitlines(text, false);
        let refs = collect_identifier_refs(&lines, &vocab);

        self.nodes.insert(
            rel_path.to_string(),
            CachedNode {
                features: metrics.features,
                out_edges: new_out,
                in_edges: existing_in,
                exports: new_exports,
                refs,
            },
        );

        let all_vecs: Vec<[f32; NODE_DIM]> = self.nodes.values().map(|n| n.features).collect();
        self.repo_mean = mean_feature_vec(&all_vecs, &[0.0; NODE_DIM]);
    }

    /// Loads `.loki/graph.json` when present and patches `rel_path` incrementally, falling back
    /// to a full `RepoGraph::build` only on cold start.
    pub fn load_or_update(root: &Path, rel_path: &str, text: &str) -> Self {
        let mut graph = if let Some(mut cached) = Self::load_cache_any_age(root) {
            cached.update_file(root, rel_path, text);
            cached
        } else {
            Self::build(root)
        };
        if !graph.nodes.contains_key(rel_path) {
            graph.update_file(root, rel_path, text);
        }
        if root.join(".loki").is_dir() {
            let _ = graph.save_cache(root);
        }
        graph
    }

    /// Loads `.loki/graph.json` when fresh (<120s TTL), otherwise builds and persists when `.loki/` exists.
    pub fn load_or_build(root: &Path) -> Self {
        if let Some(cached) = Self::load_cache(root) {
            return cached;
        }
        let built = Self::build(root);
        let loki_dir = root.join(".loki");
        if loki_dir.is_dir() {
            let _ = built.save_cache(root);
        }
        built
    }

    /// Computes live 16-D `NodeMetrics` for an edited `(rel_path, text)` against this graph.
    pub fn node_metrics(&self, root: &Path, rel_path: &str, text: &str) -> NodeMetrics {
        let lines = py::splitlines(text, false);
        let dist = file_distribution(text);
        let shapes = extract_shapes(text);
        let out_edges = resolve_internal_edges(root, rel_path, text);
        let exports = extract_exported_symbols(rel_path, text);

        let in_edges = self
            .nodes
            .get(rel_path)
            .map(|n| n.in_edges.clone())
            .unwrap_or_default();

        let dir = parent_dir(rel_path);
        let sibling_count = self
            .nodes
            .keys()
            .filter(|k| k.as_str() != rel_path && parent_dir(k) == dir)
            .count();

        let mut out_symbols = HashSet::new();
        for target in &out_edges {
            if let Some(node) = self.nodes.get(target) {
                for s in &node.exports {
                    out_symbols.insert(s.clone());
                }
            } else if let Ok(target_text) = std::fs::read_to_string(root.join(target)) {
                for s in extract_exported_symbols(target, &target_text) {
                    out_symbols.insert(s);
                }
            }
        }

        let mut sym_caller_count: HashMap<String, usize> = HashMap::new();
        let own_exports: HashSet<&str> = exports.iter().map(String::as_str).collect();
        if !own_exports.is_empty() {
            for (other_rel, node) in &self.nodes {
                if other_rel == rel_path {
                    continue;
                }
                for r in &node.refs {
                    if own_exports.contains(r.as_str()) {
                        *sym_caller_count.entry(r.clone()).or_insert(0) += 1;
                    }
                }
            }
        }

        build_node_metrics(&NodeInputs {
            rel_path,
            lines: &lines,
            dist: &dist,
            shapes: &shapes,
            out_edges: &out_edges,
            in_edges: &in_edges,
            sibling_count,
            exports: &exports,
            out_symbols: &out_symbols,
            sym_caller_count: &sym_caller_count,
        })
    }

    /// Builds the 48-D 1-hop context `[mean(N_out), mean(N_in), mean(Siblings)]` with repo-mean fallback.
    pub fn context_vector(&self, rel_path: &str, out_edges: &[String]) -> [f32; GRAPH_CTX_DIM] {
        let out_vecs: Vec<[f32; NODE_DIM]> = out_edges
            .iter()
            .filter_map(|t| self.nodes.get(t).map(|n| n.features))
            .collect();
        let in_vecs: Vec<[f32; NODE_DIM]> = self
            .nodes
            .get(rel_path)
            .map(|n| {
                n.in_edges
                    .iter()
                    .filter_map(|src| self.nodes.get(src).map(|m| m.features))
                    .collect()
            })
            .unwrap_or_default();
        let dir = parent_dir(rel_path);
        let sib_vecs: Vec<[f32; NODE_DIM]> = self
            .nodes
            .iter()
            .filter(|(k, _)| k.as_str() != rel_path && parent_dir(k) == dir)
            .map(|(_, n)| n.features)
            .collect();

        let m_out = mean_feature_vec(&out_vecs, &self.repo_mean);
        let m_in = mean_feature_vec(&in_vecs, &self.repo_mean);
        let m_sib = mean_feature_vec(&sib_vecs, &self.repo_mean);

        let mut ctx = [0.0f32; GRAPH_CTX_DIM];
        ctx[0..NODE_DIM].copy_from_slice(&m_out);
        ctx[NODE_DIM..2 * NODE_DIM].copy_from_slice(&m_in);
        ctx[2 * NODE_DIM..3 * NODE_DIM].copy_from_slice(&m_sib);
        ctx
    }
}

fn is_horizontal_fragmentation(m: &NodeMetrics) -> bool {
    m.dist.tiny_fn_ratio >= 0.6
        && m.dist.fn_count >= 4
        && m.out_edges.len() >= 2
        && m.in_edges.len() <= 2
        && m.same_dir_edge_ratio >= 0.5
        && (m.single_caller_ratio >= 0.7 || m.passthrough_fn_ratio >= 0.25)
}

fn is_passthrough_sprawl(m: &NodeMetrics) -> bool {
    m.passthrough_fn_ratio >= 0.5
        && m.dist.median_sloc <= 6.0
        && m.dist.fn_count >= 3
        && m.in_edges.len() <= 3
}

fn directional_smell(m: &NodeMetrics, model_z: Option<f64>) -> Option<&'static str> {
    if is_passthrough_sprawl(m) {
        return Some("pass-through wrapper sprawl");
    }
    if is_horizontal_fragmentation(m) {
        return Some("horizontal module fragmentation");
    }
    let out_deg = m.out_edges.len();
    let fan_ratio = f64::from(m.features[8]);
    if out_deg >= 5 && fan_ratio >= 0.75 && model_z.is_none_or(|z| z >= 2.0) {
        return Some("architectural import drift");
    }
    None
}

fn heuristic_energy(m: &NodeMetrics) -> f64 {
    let mut score = 0.0f64;
    if is_passthrough_sprawl(m) {
        let s = 2.0 + 3.0 * m.passthrough_fn_ratio + (m.dist.fn_count as f64 / 4.0).min(2.0);
        score = score.max(s);
    }
    if is_horizontal_fragmentation(m) {
        let coupling = m.same_dir_edge_ratio.max(m.single_caller_ratio);
        let s = 1.5 + 2.5 * m.dist.tiny_fn_ratio + 1.5 * coupling;
        score = score.max(s);
    }
    let out_deg = m.out_edges.len();
    let fan_ratio = f64::from(m.features[8]);
    if out_deg >= 5 && fan_ratio >= 0.75 {
        let s = 1.5 + (out_deg as f64 - 4.0) * 0.6 + 2.0 * fan_ratio;
        score = score.max(s);
    }
    score
}

/// Per-module 4-way ablation breakdown comparing rules alone, rules+context, rules+prior,
/// and the full Graph-JEPA model (plus ungated raw model z-scores).
#[derive(Debug, Clone)]
pub struct ScoreBreakdown {
    pub rel_path: String,
    pub exempt: bool,
    pub in_edges: usize,
    pub out_edges: usize,
    pub heuristic_smell: Option<&'static str>,
    pub model_smell: Option<&'static str>,
    pub heuristic_energy: f64,
    pub ctx_z: Option<f64>,
    pub prior_z: Option<f64>,
    pub rules_only_flagged: bool,
    pub rules_plus_ctx_flagged: bool,
    pub rules_plus_prior_flagged: bool,
    pub full_model_flagged: bool,
    pub raw_ctx_flagged: bool,
    pub raw_prior_flagged: bool,
}

/// Evaluates a single module across all 4 ablation variants (`rules_only`, `rules+ctx`,
/// `rules+prior`, `full_model`) without altering production scoring behavior.
pub fn score_module_ablation(
    root: &Path,
    graph: &RepoGraph,
    rel_path: &str,
    text: &str,
    model: Option<&GraphJepaModel>,
) -> ScoreBreakdown {
    let metrics = graph.node_metrics(root, rel_path, text);
    let exempt = is_exempt_module(rel_path, &metrics.dist, metrics.reexport_ratio);
    if exempt {
        return ScoreBreakdown {
            rel_path: rel_path.to_string(),
            exempt: true,
            in_edges: metrics.in_edges.len(),
            out_edges: metrics.out_edges.len(),
            heuristic_smell: None,
            model_smell: None,
            heuristic_energy: 0.0,
            ctx_z: None,
            prior_z: None,
            rules_only_flagged: false,
            rules_plus_ctx_flagged: false,
            rules_plus_prior_flagged: false,
            full_model_flagged: false,
            raw_ctx_flagged: false,
            raw_prior_flagged: false,
        };
    }

    let heur_e = heuristic_energy(&metrics);
    let heuristic_smell = directional_smell(&metrics, None);
    let (ctx_z, prior_z) = match model {
        Some(m) => {
            let ctx = graph.context_vector(rel_path, &metrics.out_edges);
            let (cz, pz) = m.score(&ctx, &metrics.features);
            (Some(cz), Some(pz))
        }
        None => (None, None),
    };
    let cz = ctx_z.unwrap_or(0.0);
    let pz = prior_z.unwrap_or(0.0);
    let combined_z = model.map(|_| cz.max(pz));
    let model_smell = directional_smell(&metrics, combined_z);
    let ctx_smell = directional_smell(&metrics, ctx_z);
    let prior_smell = directional_smell(&metrics, prior_z);

    let rules_only_flagged = heuristic_smell.is_some() && heur_e >= GRAPH_ANOMALY_THRESHOLD;
    let rules_plus_ctx_flagged = ctx_smell.is_some() && heur_e.max(cz) >= GRAPH_ANOMALY_THRESHOLD;
    let rules_plus_prior_flagged =
        prior_smell.is_some() && heur_e.max(pz) >= GRAPH_ANOMALY_THRESHOLD;
    let full_model_flagged =
        model_smell.is_some() && heur_e.max(cz).max(pz) >= GRAPH_ANOMALY_THRESHOLD;

    ScoreBreakdown {
        rel_path: rel_path.to_string(),
        exempt: false,
        in_edges: metrics.in_edges.len(),
        out_edges: metrics.out_edges.len(),
        heuristic_smell,
        model_smell,
        heuristic_energy: heur_e,
        ctx_z,
        prior_z,
        rules_only_flagged,
        rules_plus_ctx_flagged,
        rules_plus_prior_flagged,
        full_model_flagged,
        raw_ctx_flagged: ctx_z.is_some_and(|z| z >= GRAPH_ANOMALY_THRESHOLD),
        raw_prior_flagged: prior_z.is_some_and(|z| z >= GRAPH_ANOMALY_THRESHOLD),
    }
}

/// Scores a single module against `graph` and optional `model`, returning `(energy, smell, metrics)`.
pub fn score_module(
    root: &Path,
    graph: &RepoGraph,
    rel_path: &str,
    text: &str,
    model: Option<&GraphJepaModel>,
) -> (f64, Option<&'static str>, NodeMetrics) {
    let metrics = graph.node_metrics(root, rel_path, text);
    if is_exempt_module(rel_path, &metrics.dist, metrics.reexport_ratio) {
        return (0.0, None, metrics);
    }
    let ctx = graph.context_vector(rel_path, &metrics.out_edges);
    if let Some(m) = model {
        let (ctx_z, prior_z) = m.score(&ctx, &metrics.features);
        let smell = directional_smell(&metrics, Some(ctx_z.max(prior_z)));
        if smell.is_none() {
            return (0.0, None, metrics);
        }
        return (
            ctx_z.max(prior_z).max(heuristic_energy(&metrics)),
            smell,
            metrics,
        );
    }
    let smell = directional_smell(&metrics, None);
    if smell.is_none() {
        return (0.0, None, metrics);
    }
    (heuristic_energy(&metrics), smell, metrics)
}

fn format_anomaly(rel_path: &str, smell: &str, energy: f64, m: &NodeMetrics) -> String {
    let pass_pct = (m.passthrough_fn_ratio * 100.0).round() as usize;
    let tiny_pct = (m.dist.tiny_fn_ratio * 100.0).round() as usize;
    format!(
        "{rel_path}:1: loki/graph-anomaly: {smell} (energy={energy:.2}, passthrough={pass_pct}%, tiny={tiny_pct}%, out={}, in={})",
        m.out_edges.len(),
        m.in_edges.len()
    )
}

fn reconstruct_package_path<'a>(
    parent: &HashMap<&'a str, Option<&'a str>>,
    mut cursor: &'a str,
    goal: &'a str,
) -> Vec<&'a str> {
    let mut path = vec![goal, cursor];
    while let Some(Some(prev)) = parent.get(cursor) {
        path.push(prev);
        cursor = prev;
    }
    path.reverse();
    path
}

fn find_package_path<'a>(
    pkg_edges: &HashMap<&'a str, BTreeSet<&'a str>>,
    start: &'a str,
    goal: &'a str,
) -> Option<Vec<&'a str>> {
    use std::collections::VecDeque;
    let mut queue = VecDeque::from([start]);
    let mut parent: HashMap<&'a str, Option<&'a str>> = HashMap::from([(start, None)]);

    while let Some(curr) = queue.pop_front() {
        let Some(neighbors) = pkg_edges.get(curr) else {
            continue;
        };
        for &next in neighbors {
            if next == goal {
                return Some(reconstruct_package_path(&parent, curr, goal));
            }
            if !parent.contains_key(next) {
                parent.insert(next, Some(curr));
                queue.push_back(next);
            }
        }
    }
    None
}

/// Multi-scale (package/directory-level) erosion check: detects newly introduced cross-package
/// dependency cycles (`pkg_a -> pkg_b -> ... -> pkg_a`) and emits `loki/package-cycle`.
pub fn check_package_erosion(
    graph: &RepoGraph,
    rel_path: &str,
    before_out: &[String],
    after_out: &[String],
) -> Option<String> {
    let my_pkg = parent_dir(rel_path);
    if my_pkg.is_empty() {
        return None;
    }

    let before_pkgs: HashSet<&str> = before_out
        .iter()
        .map(|t| parent_dir(t))
        .filter(|&p| !p.is_empty() && p != my_pkg)
        .collect();
    let new_target_pkgs: BTreeSet<&str> = after_out
        .iter()
        .map(|t| parent_dir(t))
        .filter(|&p| !p.is_empty() && p != my_pkg && !before_pkgs.contains(p))
        .collect();
    if new_target_pkgs.is_empty() {
        return None;
    }

    let mut pkg_edges: HashMap<&str, BTreeSet<&str>> = HashMap::new();
    for (node_rel, node) in &graph.nodes {
        if node_rel == rel_path {
            continue;
        }
        let src_pkg = parent_dir(node_rel);
        if src_pkg.is_empty() {
            continue;
        }
        for target in &node.out_edges {
            let dst_pkg = parent_dir(target);
            if !dst_pkg.is_empty() && dst_pkg != src_pkg {
                pkg_edges.entry(src_pkg).or_default().insert(dst_pkg);
            }
        }
    }

    for target_pkg in new_target_pkgs {
        if let Some(return_path) = find_package_path(&pkg_edges, target_pkg, my_pkg) {
            let mut cycle = Vec::with_capacity(return_path.len() + 1);
            cycle.push(my_pkg);
            cycle.extend(return_path);
            let chain = cycle.join(" -> ");
            return Some(format!(
                concat!(
                    "{}:1: loki/package-cycle: cross-package dependency cycle ",
                    "introduced ({}) — break the cycle by extracting shared ",
                    "types or inverting the dependency"
                ),
                rel_path, chain
            ));
        }
    }
    None
}

/// Checks `rel_path` (under `root`) for cross-file/call-graph anomalies (`loki/graph-anomaly`).
pub fn check_graph_anomaly(root: &Path, rel_path: &str, text: &str) -> Option<String> {
    check_graph_and_package(root, rel_path, None, text)
        .into_iter()
        .find(|n| n.contains("loki/graph-anomaly:"))
}

/// Diff-gated variant: emits `loki/graph-anomaly` only when `after >= 3.0` and `after >= before + 1.0`.
pub fn check_graph_anomaly_diff(
    root: &Path,
    rel_path: &str,
    before: &str,
    after: &str,
) -> Option<String> {
    check_graph_and_package(root, rel_path, Some(before), after)
        .into_iter()
        .find(|n| n.contains("loki/graph-anomaly:"))
}

/// Runs both incremental module-level Graph-JEPA and package-level cycle erosion checks in a
/// single `.loki/graph.json` patch pass.
pub fn check_graph_and_package(
    root: &Path,
    rel_path: &str,
    before: Option<&str>,
    after: &str,
) -> Vec<String> {
    let graph = RepoGraph::load_or_update(root, rel_path, after);
    let local_model = load_model(root);
    let model = local_model.as_ref().or(DEFAULT_MODEL.as_ref());
    let mut notes = Vec::new();

    let (after_e, smell, metrics) = score_module(root, &graph, rel_path, after, model);
    let emit_anomaly = match before.filter(|b| !b.is_empty()) {
        Some(prev) => {
            let (before_e, _, _) = score_module(root, &graph, rel_path, prev, model);
            after_e >= GRAPH_ANOMALY_THRESHOLD && after_e >= before_e + 1.0
        }
        None => after_e >= GRAPH_ANOMALY_THRESHOLD,
    };
    if emit_anomaly && let Some(smell) = smell {
        notes.push(format_anomaly(rel_path, smell, after_e, &metrics));
    }

    let before_out = before
        .filter(|b| !b.is_empty())
        .map(|b| resolve_internal_edges(root, rel_path, b))
        .unwrap_or_default();
    if let Some(cycle_note) =
        check_package_erosion(&graph, rel_path, &before_out, &metrics.out_edges)
    {
        notes.push(cycle_note);
    }
    notes
}

/// Extracts clean non-test, non-barrel `(48-D context, 16-D target)` training pairs from `root`.
pub fn extract_training_samples(root: &Path) -> Vec<([f32; GRAPH_CTX_DIM], [f32; NODE_DIM])> {
    let graph = RepoGraph::build(root);
    let mut out = Vec::new();
    for (rel, node) in &graph.nodes {
        let Ok(text) = std::fs::read_to_string(root.join(rel)) else {
            continue;
        };
        let dist = file_distribution(&text);
        let lines = py::splitlines(&text, false);
        let reexport_ratio = compute_reexport_ratio(&lines);
        if is_exempt_module(rel, &dist, reexport_ratio) {
            continue;
        }
        let dir = parent_dir(rel);
        let has_neighbor = !node.out_edges.is_empty()
            || !node.in_edges.is_empty()
            || graph.nodes.keys().any(|k| k != rel && parent_dir(k) == dir);
        if !has_neighbor {
            continue;
        }
        let ctx = graph.context_vector(rel, &node.out_edges);
        out.push((ctx, node.features));
    }
    out
}
