//! Input-keyed verification cache in shadow mode (Bazel-inspired action digest).
//!
//! Keys deterministic analyzer results by `(analyzer, tool_version, command, policy_bytes,
//! source_path, source_bytes, transitive_inputs)`. In [`CacheMode::Shadow`] (default), every
//! proposed cache hit is re-executed and compared against the fresh answer to enforce a strict
//! zero-stale-pass invariant before any cache skip is permitted.

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const CACHE_TTL_SECS: u64 = 24 * 60 * 60;
const MAX_CACHE_ENTRIES: usize = 512;

/// Operating mode for the analyzer cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheMode {
    /// Looks up the cache, still runs the fresh analyzer, and records agreement vs mismatch.
    Shadow,
    /// Returns cached results on hit without re-running the analyzer.
    Active,
}

/// Complete set of inputs that determine a deterministic analyzer's output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionInputs {
    pub analyzer: String,
    pub tool_version: String,
    pub command: Vec<String>,
    pub policy_bytes: Vec<u8>,
    pub source_path: String,
    pub source_bytes: Vec<u8>,
    pub transitive_inputs: BTreeMap<String, Vec<u8>>,
}

/// Outcome of a single cached/shadowed analyzer execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheStatus {
    Miss,
    ShadowAgree,
    ShadowMismatch { cached: Vec<String> },
    ActiveHit,
    Uncacheable,
}

/// Result returned by [`ShadowCache::run_checked`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedRun {
    pub key: String,
    pub status: CacheStatus,
    pub findings: Vec<String>,
}

/// Aggregate shadow-mode verification telemetry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CacheStats {
    pub hits: usize,
    pub misses: usize,
    pub shadow_agreements: usize,
    pub shadow_mismatches: usize,
    pub stale_passes: usize,
}

fn feed_field(hasher: &mut Sha256, tag: &[u8], bytes: &[u8]) {
    hasher.update(tag);
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

/// Computes a deterministic SHA-256 action key over all analyzer inputs.
pub fn action_key(inputs: &ActionInputs) -> String {
    let mut hasher = Sha256::new();
    feed_field(&mut hasher, b"analyzer", inputs.analyzer.as_bytes());
    feed_field(&mut hasher, b"version", inputs.tool_version.as_bytes());
    for arg in &inputs.command {
        feed_field(&mut hasher, b"cmd", arg.as_bytes());
    }
    feed_field(&mut hasher, b"policy", &inputs.policy_bytes);
    feed_field(&mut hasher, b"path", inputs.source_path.as_bytes());
    feed_field(&mut hasher, b"source", &inputs.source_bytes);
    for (dep_path, dep_bytes) in &inputs.transitive_inputs {
        feed_field(&mut hasher, b"dep_path", dep_path.as_bytes());
        feed_field(&mut hasher, b"dep_body", dep_bytes);
    }
    let digest = hasher.finalize();
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone)]
struct CacheEntry {
    updated_at: u64,
    findings: Vec<String>,
}

/// Persistent JSON-backed shadow cache stored at `.loki/analyzer-cache.json`.
#[derive(Debug, Clone)]
pub struct ShadowCache {
    mode: CacheMode,
    entries: BTreeMap<String, CacheEntry>,
    pub stats: CacheStats,
}

impl ShadowCache {
    pub fn new(mode: CacheMode) -> Self {
        Self {
            mode,
            entries: BTreeMap::new(),
            stats: CacheStats::default(),
        }
    }

    pub fn load(root: &Path, mode: CacheMode) -> Self {
        let mut cache = Self::new(mode);
        let path = root.join(".loki").join("analyzer-cache.json");
        let Ok(raw) = std::fs::read_to_string(path) else {
            return cache;
        };
        let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&raw) else {
            return cache;
        };
        let now = now_unix_secs();
        for (key, val) in map {
            let updated_at = val.get("updated_at").and_then(Value::as_u64).unwrap_or(0);
            if now.saturating_sub(updated_at) > CACHE_TTL_SECS {
                continue;
            }
            let Some(arr) = val.get("findings").and_then(Value::as_array) else {
                continue;
            };
            let findings: Vec<String> = arr
                .iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect();
            cache.entries.insert(
                key,
                CacheEntry {
                    updated_at,
                    findings,
                },
            );
        }
        cache
    }

    pub fn save(&self, root: &Path) -> std::io::Result<()> {
        let loki_dir = root.join(".loki");
        std::fs::create_dir_all(&loki_dir)?;
        let mut map = Map::new();
        for (key, entry) in self.entries.iter().take(MAX_CACHE_ENTRIES) {
            map.insert(
                key.clone(),
                json!({
                    "updated_at": entry.updated_at,
                    "findings": entry.findings,
                }),
            );
        }
        let encoded =
            serde_json::to_string_pretty(&Value::Object(map)).map_err(std::io::Error::other)?;
        let path = loki_dir.join("analyzer-cache.json");
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, encoded)?;
        std::fs::rename(&tmp, &path)
    }

    fn store(&mut self, key: String, findings: Vec<String>) {
        self.entries.insert(
            key,
            CacheEntry {
                updated_at: now_unix_secs(),
                findings,
            },
        );
    }

    fn verify_shadow(&mut self, key: &str, cached: Vec<String>, fresh: &[String]) -> CacheStatus {
        if fresh == cached {
            self.stats.shadow_agreements += 1;
            return CacheStatus::ShadowAgree;
        }
        self.stats.shadow_mismatches += 1;
        if cached.is_empty() && !fresh.is_empty() {
            self.stats.stale_passes += 1;
        }
        self.store(key.to_string(), fresh.to_vec());
        CacheStatus::ShadowMismatch { cached }
    }

    /// Runs `run_fresh` under input-keyed caching.
    ///
    /// - If `run_fresh` returns `Err(e)` (timeout, unavailable tool, partial run), nothing is
    ///   cached and `Err(e)` is propagated.
    /// - In [`CacheMode::Shadow`], a cached entry is always verified against `run_fresh`; any
    ///   disagreement increments `shadow_mismatches` (and `stale_passes` when cache claimed pass
    ///   but fresh found violations).
    pub fn run_checked<E, F>(&mut self, inputs: &ActionInputs, run_fresh: F) -> Result<CachedRun, E>
    where
        F: FnOnce() -> Result<Vec<String>, E>,
    {
        let key = action_key(inputs);
        let Some(cached_findings) = self.entries.get(&key).map(|e| e.findings.clone()) else {
            self.stats.misses += 1;
            let fresh = run_fresh()?;
            self.store(key.clone(), fresh.clone());
            return Ok(CachedRun {
                key,
                status: CacheStatus::Miss,
                findings: fresh,
            });
        };

        self.stats.hits += 1;
        if self.mode == CacheMode::Active {
            return Ok(CachedRun {
                key,
                status: CacheStatus::ActiveHit,
                findings: cached_findings,
            });
        }

        let fresh = run_fresh()?;
        let status = self.verify_shadow(&key, cached_findings, &fresh);
        Ok(CachedRun {
            key,
            status,
            findings: fresh,
        })
    }
}
