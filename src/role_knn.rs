//! Role-matched standardized 16-D k-NN retrieval and Mondrian conformal abstention
//! (Phase 2 of `research.md` §6).
//!
//! Instead of comparing every file against one global centroid, classifies each module into a
//! structural role (`Facade`, `Orchestrator`, `Adapter`, `CoreLogic`), retrieves comparable
//! same-role peers from a repo-capped reference gallery (`D_gallery`), highlights the top
//! differing features, and calibrates per-stratum thresholds via split-conformal quantiles on
//! disjoint calibration repositories (`D_cal`) with explicit abstention on sparse strata.

use crate::graph_jepa::{NODE_DIM, NodeMetrics};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::OnceLock;

pub const FEATURE_NAMES: [&str; NODE_DIM] = [
    "fn_count",
    "tiny_fn_ratio",
    "median_sloc",
    "mean_params",
    "type_density",
    "type_defs",
    "out_degree",
    "in_degree",
    "fan_ratio",
    "same_dir_edge_ratio",
    "sibling_count",
    "export_ratio",
    "external_call_density",
    "passthrough_fn_ratio",
    "reexport_ratio",
    "single_caller_ratio",
];

const DEFAULT_K: usize = 3;
const MIN_SCALE_IQR: f64 = 0.25;
const DEFAULT_MIN_PEERS: usize = 10;
const DEFAULT_MIN_REPOS: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LangFamily {
    Rust,
    Python,
    TsJs,
    Other,
}

impl LangFamily {
    pub fn from_path(rel_path: &str) -> Self {
        let lower = rel_path.to_ascii_lowercase();
        if lower.ends_with(".rs") {
            Self::Rust
        } else if lower.ends_with(".py") {
            Self::Python
        } else if [".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"]
            .iter()
            .any(|ext| lower.ends_with(ext))
        {
            Self::TsJs
        } else {
            Self::Other
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModuleRole {
    Facade,
    Orchestrator,
    Adapter,
    CoreLogic,
}

impl ModuleRole {
    pub fn label(self) -> &'static str {
        match self {
            Self::Facade => "facade",
            Self::Orchestrator => "orchestrator",
            Self::Adapter => "adapter",
            Self::CoreLogic => "core",
        }
    }
}

/// Deterministically classifies a module into a structural role from its path and metrics.
pub fn classify_role(rel_path: &str, metrics: &NodeMetrics) -> ModuleRole {
    let lower = rel_path.to_ascii_lowercase();
    let fan_ratio = f64::from(metrics.features[8]);
    if metrics.in_edges.len() >= 3 || metrics.reexport_ratio >= 0.35 || lower.contains("facade") {
        return ModuleRole::Facade;
    }
    if metrics.out_edges.len() >= 5 && fan_ratio >= 0.65 {
        return ModuleRole::Orchestrator;
    }
    const ADAPTER_HINTS: [&str; 8] = [
        "adapter",
        "client",
        "handler",
        "route",
        "middleware",
        "cli",
        "hook",
        "transport",
    ];
    if ADAPTER_HINTS.iter().any(|hint| lower.contains(hint)) {
        return ModuleRole::Adapter;
    }
    ModuleRole::CoreLogic
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Stratum {
    pub lang: Option<LangFamily>,
    pub role: ModuleRole,
}

/// A single reference module stored in the `D_gallery` peer index.
#[derive(Debug, Clone)]
pub struct GalleryEntry {
    pub repo: String,
    pub rel_path: String,
    pub lang: LangFamily,
    pub role: ModuleRole,
    pub features: [f32; NODE_DIM],
}

/// Robust median/IQR feature scaler fitted strictly on `D_gallery`.
#[derive(Debug, Clone)]
pub struct RobustScaler {
    pub median: [f64; NODE_DIM],
    pub scale: [f64; NODE_DIM],
}

impl RobustScaler {
    pub fn fit(samples: &[[f32; NODE_DIM]]) -> Self {
        let mut median = [0.0f64; NODE_DIM];
        let mut scale = [1.0f64; NODE_DIM];
        if samples.is_empty() {
            return Self { median, scale };
        }
        for dim in 0..NODE_DIM {
            let mut vals: Vec<f64> = samples.iter().map(|s| f64::from(s[dim])).collect();
            vals.sort_by(f64::total_cmp);
            median[dim] = percentile_sorted(&vals, 0.50);
            let q25 = percentile_sorted(&vals, 0.25);
            let q75 = percentile_sorted(&vals, 0.75);
            scale[dim] = (q75 - q25).max(MIN_SCALE_IQR);
        }
        Self { median, scale }
    }

    pub fn transform(&self, raw: &[f32; NODE_DIM]) -> [f64; NODE_DIM] {
        let mut out = [0.0f64; NODE_DIM];
        for dim in 0..NODE_DIM {
            out[dim] =
                ((f64::from(raw[dim]) - self.median[dim]) / self.scale[dim]).clamp(-8.0, 8.0);
        }
        out
    }
}

fn percentile_sorted(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len().saturating_sub(1)) as f64 * p.clamp(0.0, 1.0)).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn l2_norm_dist(lhs: &[f64; NODE_DIM], rhs: &[f64; NODE_DIM]) -> f64 {
    let sq: f64 = lhs.iter().zip(rhs).map(|(&a, &b)| (a - b).powi(2)).sum();
    sq.sqrt()
}

/// A retrieved comparable peer module with its standardized distance.
#[derive(Debug, Clone)]
pub struct PeerMatch {
    pub repo: String,
    pub rel_path: String,
    pub distance: f64,
}

/// Top concrete feature difference between the query module and its closest peer.
#[derive(Debug, Clone)]
pub struct FeatureDelta {
    pub feature: &'static str,
    pub delta_z: f64,
    pub query_val: f32,
    pub peer_val: f32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbstainReason {
    InsufficientPeers,
    UncalibratedStratum,
}

#[derive(Debug, Clone)]
pub enum RoleVerdict {
    Abstain {
        reason: AbstainReason,
        role: ModuleRole,
    },
    Covered {
        role: ModuleRole,
        score: f64,
        threshold: f64,
        peers: Vec<PeerMatch>,
    },
    Anomalous {
        role: ModuleRole,
        score: f64,
        threshold: f64,
        peers: Vec<PeerMatch>,
        top_deltas: Vec<FeatureDelta>,
    },
}

/// Role-indexed `D_gallery` + Mondrian conformal thresholds fitted on disjoint `D_cal`.
#[derive(Debug, Clone)]
pub struct RoleKnnModel {
    entries: Vec<GalleryEntry>,
    scaler: RobustScaler,
    scaled_features: Vec<[f64; NODE_DIM]>,
    quantiles: BTreeMap<Stratum, f64>,
    min_peers: usize,
    min_repos: usize,
    k: usize,
}

impl RoleKnnModel {
    /// Fits the robust scaler and peer gallery strictly on `gallery_entries` (`D_gallery`).
    /// Caps each repo at `max_per_repo` modules so no single large repo dominates.
    pub fn fit_gallery(gallery_entries: &[GalleryEntry], max_per_repo: usize) -> Self {
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        let mut entries = Vec::new();
        for item in gallery_entries {
            let slot = counts.entry(item.repo.as_str()).or_insert(0);
            if *slot >= max_per_repo {
                continue;
            }
            *slot += 1;
            entries.push(item.clone());
        }

        let raw_vecs: Vec<[f32; NODE_DIM]> = entries.iter().map(|e| e.features).collect();
        let scaler = RobustScaler::fit(&raw_vecs);
        let scaled_features: Vec<[f64; NODE_DIM]> = entries
            .iter()
            .map(|e| scaler.transform(&e.features))
            .collect();

        Self {
            entries,
            scaler,
            scaled_features,
            quantiles: BTreeMap::new(),
            min_peers: DEFAULT_MIN_PEERS,
            min_repos: DEFAULT_MIN_REPOS,
            k: DEFAULT_K,
        }
    }

    pub fn with_support_bounds(mut self, min_peers: usize, min_repos: usize) -> Self {
        self.min_peers = min_peers;
        self.min_repos = min_repos;
        self
    }

    fn candidate_indices(&self, stratum: Stratum, exclude_repo: Option<&str>) -> Vec<usize> {
        self.entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| {
                entry.role == stratum.role
                    && stratum.lang.is_none_or(|lang| entry.lang == lang)
                    && exclude_repo.is_none_or(|repo| entry.repo != repo)
            })
            .map(|(idx, _)| idx)
            .collect()
    }

    fn has_support(&self, indices: &[usize]) -> bool {
        if indices.len() < self.min_peers {
            return false;
        }
        let repos: BTreeSet<&str> = indices
            .iter()
            .map(|&idx| self.entries[idx].repo.as_str())
            .collect();
        repos.len() >= self.min_repos
    }

    fn resolve_stratum(
        &self,
        lang: LangFamily,
        role: ModuleRole,
        exclude_repo: Option<&str>,
    ) -> Option<(Stratum, Vec<usize>)> {
        let fine = Stratum {
            lang: Some(lang),
            role,
        };
        let fine_idx = self.candidate_indices(fine, exclude_repo);
        if self.has_support(&fine_idx) {
            return Some((fine, fine_idx));
        }
        None
    }

    /// Queries top-k same-role peers and returns `(stratum, mean_k_dist, peers, top_deltas)`.
    pub fn query_peers(
        &self,
        lang: LangFamily,
        role: ModuleRole,
        features: &[f32; NODE_DIM],
        exclude_repo: Option<&str>,
    ) -> Option<(Stratum, f64, Vec<PeerMatch>, Vec<FeatureDelta>)> {
        let (stratum, indices) = self.resolve_stratum(lang, role, exclude_repo)?;
        let q_scaled = self.scaler.transform(features);

        let mut scored: Vec<(usize, f64)> = indices
            .into_iter()
            .map(|idx| (idx, l2_norm_dist(&q_scaled, &self.scaled_features[idx])))
            .collect();
        scored.sort_by(|lhs, rhs| lhs.1.total_cmp(&rhs.1));
        scored.truncate(self.k.max(1));

        let mean_dist = scored.iter().map(|(_, d)| *d).sum::<f64>() / scored.len().max(1) as f64;
        let peers: Vec<PeerMatch> = scored
            .iter()
            .map(|&(idx, distance)| PeerMatch {
                repo: self.entries[idx].repo.clone(),
                rel_path: self.entries[idx].rel_path.clone(),
                distance,
            })
            .collect();

        let top_deltas = scored
            .first()
            .map(|&(best_idx, _)| {
                top_feature_deltas(
                    features,
                    &q_scaled,
                    &self.entries[best_idx].features,
                    &self.scaled_features[best_idx],
                )
            })
            .unwrap_or_default();

        Some((stratum, mean_dist, peers, top_deltas))
    }

    /// Calibrates Mondrian split-conformal quantiles on disjoint `cal_entries` (`D_cal`) at
    /// miscoverage rate `alpha` (e.g. `0.05` for 95% coverage).
    pub fn calibrate_mondrian(&mut self, cal_entries: &[GalleryEntry], alpha: f64) {
        let mut by_stratum: BTreeMap<Stratum, Vec<f64>> = BTreeMap::new();
        for item in cal_entries {
            let Some((stratum, dist, _, _)) =
                self.query_peers(item.lang, item.role, &item.features, Some(&item.repo))
            else {
                continue;
            };
            by_stratum.entry(stratum).or_default().push(dist);
            let clustered = Stratum {
                lang: None,
                role: item.role,
            };
            if stratum != clustered {
                by_stratum.entry(clustered).or_default().push(dist);
            }
        }

        self.quantiles.clear();
        for (stratum, mut scores) in by_stratum {
            if scores.is_empty() {
                continue;
            }
            scores.sort_by(f64::total_cmp);
            let n = scores.len();
            let rank = (((n + 1) as f64) * (1.0 - alpha.clamp(0.001, 0.5))).ceil() as usize;
            let idx = rank.saturating_sub(1).min(n - 1);
            self.quantiles.insert(stratum, scores[idx]);
        }
    }

    /// Evaluates a query module using role-matched k-NN + Mondrian conformal abstention.
    pub fn evaluate(
        &self,
        lang: LangFamily,
        role: ModuleRole,
        features: &[f32; NODE_DIM],
        exclude_repo: Option<&str>,
    ) -> RoleVerdict {
        let Some((stratum, score, peers, top_deltas)) =
            self.query_peers(lang, role, features, exclude_repo)
        else {
            return RoleVerdict::Abstain {
                reason: AbstainReason::InsufficientPeers,
                role,
            };
        };

        let Some(&threshold) = self.quantiles.get(&stratum) else {
            return RoleVerdict::Abstain {
                reason: AbstainReason::UncalibratedStratum,
                role,
            };
        };

        if score > threshold {
            RoleVerdict::Anomalous {
                role,
                score,
                threshold,
                peers,
                top_deltas,
            }
        } else {
            RoleVerdict::Covered {
                role,
                score,
                threshold,
                peers,
            }
        }
    }
}

fn top_feature_deltas(
    query_raw: &[f32; NODE_DIM],
    query_scaled: &[f64; NODE_DIM],
    peer_raw: &[f32; NODE_DIM],
    peer_scaled: &[f64; NODE_DIM],
) -> Vec<FeatureDelta> {
    let mut deltas: Vec<FeatureDelta> = (0..NODE_DIM)
        .map(|dim| FeatureDelta {
            feature: FEATURE_NAMES[dim],
            delta_z: query_scaled[dim] - peer_scaled[dim],
            query_val: query_raw[dim],
            peer_val: peer_raw[dim],
        })
        .collect();
    deltas.sort_by(|lhs, rhs| rhs.delta_z.abs().total_cmp(&lhs.delta_z.abs()));
    deltas.truncate(3);
    deltas
}

/// Formats a concise plain-English explanation comparing an anomalous file to its closest peer.
pub fn format_role_explanation(rel_path: &str, verdict: &RoleVerdict) -> Option<String> {
    let RoleVerdict::Anomalous {
        role,
        score,
        threshold,
        peers,
        top_deltas,
    } = verdict
    else {
        return None;
    };
    let peer_desc = peers
        .first()
        .map(|p| format!("{}/{}", p.repo, p.rel_path))
        .unwrap_or_else(|| "comparable peer".into());
    let delta_desc: Vec<String> = top_deltas
        .iter()
        .take(2)
        .map(|d| format!("{} ({:+.1}σ)", d.feature, d.delta_z))
        .collect();
    let role_label = role.label();
    let deltas = delta_desc.join(", ");
    Some(format!(
        concat!(
            "{}:1: loki/role-outlier: {} outlier ",
            "(d={:.2} > q={:.2}) vs peer {} — {}"
        ),
        rel_path, role_label, score, threshold, peer_desc, deltas
    ))
}

fn lang_tag(lang: LangFamily) -> &'static str {
    match lang {
        LangFamily::Rust => "rs",
        LangFamily::Python => "py",
        LangFamily::TsJs => "ts",
        LangFamily::Other => "other",
    }
}

fn parse_lang_tag(tag: &str) -> Option<LangFamily> {
    match tag {
        "rs" => Some(LangFamily::Rust),
        "py" => Some(LangFamily::Python),
        "ts" => Some(LangFamily::TsJs),
        "other" => Some(LangFamily::Other),
        _ => None,
    }
}

fn parse_role_tag(tag: &str) -> Option<ModuleRole> {
    match tag {
        "facade" => Some(ModuleRole::Facade),
        "orchestrator" => Some(ModuleRole::Orchestrator),
        "adapter" => Some(ModuleRole::Adapter),
        "core" => Some(ModuleRole::CoreLogic),
        _ => None,
    }
}

fn parse_f32_vec(val: &Value) -> Option<[f32; NODE_DIM]> {
    let arr = val.as_array()?;
    if arr.len() != NODE_DIM {
        return None;
    }
    let mut out = [0.0f32; NODE_DIM];
    for (slot, item) in out.iter_mut().zip(arr) {
        *slot = item.as_f64()? as f32;
    }
    Some(out)
}

fn parse_f64_vec(val: &Value) -> Option<[f64; NODE_DIM]> {
    let arr = val.as_array()?;
    if arr.len() != NODE_DIM {
        return None;
    }
    let mut out = [0.0f64; NODE_DIM];
    for (slot, item) in out.iter_mut().zip(arr) {
        *slot = item.as_f64()?;
    }
    Some(out)
}

impl RoleKnnModel {
    /// Serializes the calibrated gallery and Mondrian thresholds to compact JSON.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        let entries: Vec<Value> = self
            .entries
            .iter()
            .map(|e| {
                let feats: Vec<f64> = e
                    .features
                    .iter()
                    .map(|&v| (f64::from(v) * 10_000.0).round() / 10_000.0)
                    .collect();
                json!([e.repo, e.rel_path, lang_tag(e.lang), e.role.label(), feats])
            })
            .collect();
        let quantiles: Vec<Value> = self
            .quantiles
            .iter()
            .map(|(s, &q)| json!([s.lang.map(lang_tag), s.role.label(), q]))
            .collect();
        let payload = json!({
            "min_peers": self.min_peers,
            "min_repos": self.min_repos,
            "k": self.k,
            "median": self.scaler.median,
            "scale": self.scaler.scale,
            "quantiles": quantiles,
            "entries": entries,
        });
        serde_json::to_string(&payload)
    }

    /// Loads a calibrated gallery from JSON and rebuilds scaled peer vectors.
    pub fn from_json(raw: &str) -> Option<Self> {
        let val: Value = serde_json::from_str(raw).ok()?;
        let median = parse_f64_vec(val.get("median")?)?;
        let scale = parse_f64_vec(val.get("scale")?)?;
        let scaler = RobustScaler { median, scale };
        let min_peers = val.get("min_peers")?.as_u64()? as usize;
        let min_repos = val.get("min_repos")?.as_u64()? as usize;
        let k = val.get("k")?.as_u64()? as usize;

        let mut entries = Vec::new();
        for item in val.get("entries")?.as_array()? {
            let row = item.as_array()?;
            if row.len() != 5 {
                return None;
            }
            entries.push(GalleryEntry {
                repo: row[0].as_str()?.to_string(),
                rel_path: row[1].as_str()?.to_string(),
                lang: parse_lang_tag(row[2].as_str()?)?,
                role: parse_role_tag(row[3].as_str()?)?,
                features: parse_f32_vec(&row[4])?,
            });
        }

        let mut quantiles = BTreeMap::new();
        for item in val.get("quantiles")?.as_array()? {
            let row = item.as_array()?;
            if row.len() != 3 {
                return None;
            }
            let lang = match row[0].as_str() {
                Some(tag) => Some(parse_lang_tag(tag)?),
                None => None,
            };
            let role = parse_role_tag(row[1].as_str()?)?;
            let threshold = row[2].as_f64()?;
            quantiles.insert(Stratum { lang, role }, threshold);
        }

        let scaled_features = entries
            .iter()
            .map(|entry| scaler.transform(&entry.features))
            .collect();
        Some(Self {
            entries,
            scaler,
            scaled_features,
            quantiles,
            min_peers,
            min_repos,
            k,
        })
    }
}

const EMBEDDED_GALLERY_JSON: &str = include_str!("role_gallery_data.json");

/// Returns the embedded calibrated role-kNN gallery, parsed lazily once per process.
pub fn embedded_model() -> Option<&'static RoleKnnModel> {
    static MODEL: OnceLock<Option<RoleKnnModel>> = OnceLock::new();
    MODEL
        .get_or_init(|| RoleKnnModel::from_json(EMBEDDED_GALLERY_JSON))
        .as_ref()
}

/// Advisory post-write check comparing a production module against role-matched peers.
/// Abstains silently (`None`) on test files, small/type-only files, and uncalibrated languages.
pub fn check_role_outlier(root: &Path, rel_path: &str, source: &str) -> Option<String> {
    if crate::hook::is_test_path(rel_path) || source.lines().count() < 20 {
        return None;
    }
    let lang = LangFamily::from_path(rel_path);
    if lang == LangFamily::Other {
        return None;
    }
    let model = embedded_model()?;
    let graph = crate::graph_jepa::RepoGraph::load_or_update(root, rel_path, source);
    let metrics = graph.node_metrics(root, rel_path, source);
    if crate::graph_jepa::is_exempt_module(rel_path, &metrics.dist, metrics.reexport_ratio) {
        return None;
    }
    let role = classify_role(rel_path, &metrics);
    let repo_name = root.file_name().and_then(|n| n.to_str());
    let verdict = model.evaluate(lang, role, &metrics.features, repo_name);
    format_role_explanation(rel_path, &verdict)
}
