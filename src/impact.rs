//! Deterministic `<5 ms` change-impact ranker (Phase 1 of `research.md` §6).
//!
//! Ranks the top callers and tests most likely affected by an edit using three cheap,
//! auditable signals:
//! 1. Reverse imports (1-hop & 2-hop `RepoGraph` callers + exported-symbol refs)
//! 2. Recency-weighted git co-change history (excluding bulk/reformat commits)
//! 3. Path & test-stem proximity
//!
//! Designed strictly for prioritization ("inspect/run these first"), never to skip tests.

use crate::graph_jepa::RepoGraph;
use crate::testgate;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;

const MAX_COCHANGE_COMMIT_FILES: usize = 20;
const COCHANGE_DECAY_COMMITS: f64 = 40.0;
const MIN_IMPACT_SCORE: f64 = 0.08;

/// Weighting strategy for change-impact ranking (supports clean ablation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImpactMode {
    ReverseImportsOnly,
    CochangeOnly,
    PathOnly,
    Combined,
}

/// A single ranked caller or test suggested for inspection.
#[derive(Debug, Clone, PartialEq)]
pub struct ImpactSuggestion {
    pub path: String,
    pub score: f64,
    pub is_test: bool,
    pub reasons: Vec<&'static str>,
}

/// Recency-weighted historical co-change matrix built from chronological git commits.
#[derive(Debug, Clone, Default)]
pub struct CochangeIndex {
    file_weight: HashMap<String, f64>,
    pair_weight: HashMap<String, HashMap<String, f64>>,
}

impl CochangeIndex {
    /// Builds a co-change index from commits ordered newest-first (`age_idx = 0` is latest).
    pub fn from_commits(commits: &[Vec<String>]) -> Self {
        let mut index = Self::default();
        for (age_idx, files) in commits.iter().enumerate() {
            index.record_commit(files, age_idx);
        }
        index
    }

    /// Records one commit's touched files with exponential recency decay.
    pub fn record_commit(&mut self, files: &[String], age_idx: usize) {
        let unique: Vec<&str> = files
            .iter()
            .map(String::as_str)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if unique.len() < 2 || unique.len() > MAX_COCHANGE_COMMIT_FILES {
            return;
        }
        let decay = (-(age_idx as f64) / COCHANGE_DECAY_COMMITS).exp();
        let size_norm = (unique.len() as f64).sqrt();
        let weight = decay / size_norm;

        for &src in &unique {
            *self.file_weight.entry(src.to_string()).or_insert(0.0) += weight;
            let row = self.pair_weight.entry(src.to_string()).or_default();
            for &dst in &unique {
                if dst != src {
                    *row.entry(dst.to_string()).or_insert(0.0) += weight;
                }
            }
        }
    }

    /// Conditional co-change strength `P(candidate | edited)` in `[0.0, 1.0]`.
    pub fn score(&self, edited: &str, candidate: &str) -> f64 {
        let Some(&denom) = self.file_weight.get(edited) else {
            return 0.0;
        };
        if denom <= 1e-12 {
            return 0.0;
        }
        let pair = self
            .pair_weight
            .get(edited)
            .and_then(|row| row.get(candidate))
            .copied()
            .unwrap_or(0.0);
        (pair / denom).clamp(0.0, 1.0)
    }

    /// Returns all files that have historically co-changed with `edited`.
    pub fn neighbors(&self, edited: &str) -> Vec<String> {
        self.pair_weight
            .get(edited)
            .map(|row| row.keys().cloned().collect())
            .unwrap_or_default()
    }
}

fn parent_dir(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(dir, _)| dir)
}

fn file_stem_lower(path: &str) -> String {
    Path::new(path)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
}

fn stem_tokens(stem: &str) -> HashSet<String> {
    stem.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|tok| {
            tok.len() >= 3 && !matches!(*tok, "test" | "tests" | "spec" | "index" | "mod")
        })
        .map(str::to_ascii_lowercase)
        .collect()
}

fn path_proximity_score(edited: &str, candidate: &str) -> (f64, bool) {
    let edited_stem = file_stem_lower(edited);
    let cand_stem = file_stem_lower(candidate);
    let cand_is_test = testgate::is_test_path(candidate);

    if cand_is_test && !edited_stem.is_empty() && edited_stem.len() >= 3 {
        let exact_test = cand_stem == format!("test_{edited_stem}")
            || cand_stem == format!("{edited_stem}_test")
            || cand_stem == format!("{edited_stem}.test")
            || cand_stem == format!("{edited_stem}.spec")
            || cand_stem.contains(&edited_stem);
        if exact_test {
            return (0.90, true);
        }
    }

    let mut score = 0.0;
    if !parent_dir(edited).is_empty() && parent_dir(edited) == parent_dir(candidate) {
        score += 0.25;
    }

    let edited_toks = stem_tokens(&edited_stem);
    let cand_toks = stem_tokens(&cand_stem);
    if !edited_toks.is_empty() && !cand_toks.is_empty() {
        let shared = edited_toks.intersection(&cand_toks).count();
        let union = edited_toks.union(&cand_toks).count().max(1);
        score += 0.40 * (shared as f64 / union as f64);
    }
    (score.clamp(0.0, 1.0), false)
}

fn reverse_import_scores(graph: &RepoGraph, edited: &str) -> HashMap<String, (f64, &'static str)> {
    let mut scores: HashMap<String, (f64, &'static str)> = HashMap::new();
    let Some(node) = graph.nodes.get(edited) else {
        return scores;
    };

    for caller in &node.in_edges {
        if caller != edited {
            scores.insert(caller.clone(), (1.0, "direct-caller"));
        }
    }

    let hop1: Vec<String> = scores.keys().cloned().collect();
    for mid in hop1 {
        let Some(mid_node) = graph.nodes.get(&mid) else {
            continue;
        };
        for caller2 in &mid_node.in_edges {
            if caller2 != edited && !scores.contains_key(caller2) {
                scores.insert(caller2.clone(), (0.45, "2-hop-caller"));
            }
        }
    }

    if !node.exports.is_empty() {
        let exports: HashSet<&str> = node.exports.iter().map(String::as_str).collect();
        for (other, other_node) in &graph.nodes {
            if other == edited {
                continue;
            }
            let refs_export = other_node
                .refs
                .iter()
                .any(|sym| exports.contains(sym.as_str()));
            if refs_export {
                let entry = scores.entry(other.clone()).or_insert((0.0, "symbol-ref"));
                entry.0 = (entry.0 + 0.25).min(1.0);
            }
        }
    }
    scores
}

fn collect_candidates(
    graph: &RepoGraph,
    cochange: &CochangeIndex,
    all_files: &[String],
    edited: &str,
) -> BTreeSet<String> {
    let mut pool = BTreeSet::new();
    for path in all_files {
        if path != edited {
            pool.insert(path.clone());
        }
    }
    for path in graph.nodes.keys() {
        if path != edited {
            pool.insert(path.clone());
        }
    }
    for path in cochange.neighbors(edited) {
        if path != edited {
            pool.insert(path);
        }
    }
    pool
}

/// Ranks the top `limit` callers and tests most likely impacted by editing `edited`.
pub fn rank_impact(
    graph: &RepoGraph,
    cochange: &CochangeIndex,
    all_files: &[String],
    edited: &str,
    limit: usize,
    mode: ImpactMode,
) -> Vec<ImpactSuggestion> {
    let rev_scores = reverse_import_scores(graph, edited);
    let pool = collect_candidates(graph, cochange, all_files, edited);
    let mut ranked: Vec<ImpactSuggestion> = Vec::new();

    for cand in pool {
        let (rev_score, rev_reason) = rev_scores.get(&cand).copied().unwrap_or((0.0, ""));
        let co_score = cochange.score(edited, &cand);
        let (path_score, is_test_match) = path_proximity_score(edited, &cand);

        let score = match mode {
            ImpactMode::ReverseImportsOnly => rev_score,
            ImpactMode::CochangeOnly => co_score,
            ImpactMode::PathOnly => path_score,
            ImpactMode::Combined => 0.50 * rev_score + 0.35 * co_score + 0.15 * path_score,
        };
        if score < MIN_IMPACT_SCORE {
            continue;
        }

        let mut reasons = Vec::new();
        if rev_score > 0.0 && mode != ImpactMode::CochangeOnly && mode != ImpactMode::PathOnly {
            reasons.push(rev_reason);
        }
        if co_score > 0.0 && mode != ImpactMode::ReverseImportsOnly && mode != ImpactMode::PathOnly
        {
            reasons.push("co-change");
        }
        if is_test_match
            && mode != ImpactMode::ReverseImportsOnly
            && mode != ImpactMode::CochangeOnly
        {
            reasons.push("test-match");
        } else if path_score > 0.0 && reasons.is_empty() {
            reasons.push("same-dir");
        }

        ranked.push(ImpactSuggestion {
            is_test: testgate::is_test_path(&cand),
            path: cand,
            score,
            reasons,
        });
    }

    ranked.sort_by(|lhs, rhs| {
        rhs.score
            .total_cmp(&lhs.score)
            .then_with(|| lhs.path.cmp(&rhs.path))
    });
    ranked.truncate(limit);
    ranked
}

/// Formats a concise 1-line change-impact suggestion for an agent.
pub fn format_impact_hint(edited: &str, suggestions: &[ImpactSuggestion]) -> Option<String> {
    if suggestions.is_empty() {
        return None;
    }
    let items: Vec<String> = suggestions
        .iter()
        .map(|s| format!("{} ({})", s.path, s.reasons.join(", ")))
        .collect();
    Some(format!(
        "loki[impact] {edited} -> inspect/test next: {}",
        items.join("; ")
    ))
}

/// Parses `git log --name-only --pretty=format:---COMMIT---` output into commit file lists
/// (newest-first).
pub fn parse_git_log_commits(raw: &str) -> Vec<Vec<String>> {
    let mut commits = Vec::new();
    let mut current: Vec<String> = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed == "---COMMIT---" {
            if !current.is_empty() {
                commits.push(std::mem::take(&mut current));
            }
            continue;
        }
        if !trimmed.is_empty() {
            current.push(trimmed.to_string());
        }
    }
    if !current.is_empty() {
        commits.push(current);
    }
    commits
}

/// Summarizes Recall@K and Hit@K across evaluation queries.
#[derive(Debug, Clone, Copy, Default)]
pub struct EvalMetrics {
    pub queries: usize,
    pub hit_at_k: usize,
    pub recall_sum: f64,
    pub mrr_sum: f64,
}

impl EvalMetrics {
    pub fn record(&mut self, suggestions: &[ImpactSuggestion], truth: &BTreeSet<String>) {
        if truth.is_empty() {
            return;
        }
        self.queries += 1;
        let mut hits = 0usize;
        let mut first_rank: Option<usize> = None;
        for (idx, item) in suggestions.iter().enumerate() {
            if !truth.contains(&item.path) {
                continue;
            }
            hits += 1;
            first_rank = first_rank.or(Some(idx + 1));
        }
        if hits > 0 {
            self.hit_at_k += 1;
        }
        self.recall_sum += hits as f64 / truth.len().min(suggestions.len().max(1)) as f64;
        if let Some(rank) = first_rank {
            self.mrr_sum += 1.0 / rank as f64;
        }
    }

    pub fn hit_rate(&self) -> f64 {
        self.hit_at_k as f64 * 100.0 / self.queries.max(1) as f64
    }

    pub fn mean_recall(&self) -> f64 {
        self.recall_sum * 100.0 / self.queries.max(1) as f64
    }

    pub fn mrr(&self) -> f64 {
        self.mrr_sum / self.queries.max(1) as f64
    }
}

/// Helper to load recent git commits directly from a repository on disk.
pub fn load_recent_commits(root: &Path, max_commits: usize) -> Vec<Vec<String>> {
    let limit = max_commits.to_string();
    let out = std::process::Command::new("git")
        .args([
            "log",
            "-n",
            &limit,
            "--name-only",
            "--pretty=format:---COMMIT---",
        ])
        .current_dir(root)
        .output();
    let Ok(output) = out else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    parse_git_log_commits(&String::from_utf8_lossy(&output.stdout))
}

/// Helper mapping each file to its top-3 suggestions (for batch diagnostics).
pub fn batch_rank(
    graph: &RepoGraph,
    cochange: &CochangeIndex,
    files: &[String],
    limit: usize,
) -> BTreeMap<String, Vec<ImpactSuggestion>> {
    files
        .iter()
        .map(|f| {
            (
                f.clone(),
                rank_impact(graph, cochange, files, f, limit, ImpactMode::Combined),
            )
        })
        .collect()
}
