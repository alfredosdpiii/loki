//! Multi-agent `flock`-backed TTL file leases (`loki claim`/`release`), `.jj/`/`mergiraf`
//! detection, and opt-in formal/DST oracle trigger heuristics (`quint`, `shuttle`, `kani`, `eugene`).

use serde_json::{Map, Value, json};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const LEASES_REL_PATH: &str = ".loki/leases.json";
const LEASES_LOCK_REL_PATH: &str = ".loki/leases.lock";
pub const DEFAULT_LEASE_TTL_SECS: u64 = 30 * 60;

/// One active advisory file lease held by an agent session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseEntry {
    pub path: String,
    pub session_id: String,
    pub expires_at: u64,
}

/// Detected VCS / merge driver / opt-in formal & DST verification capabilities in a repo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoCapabilities {
    pub has_jujutsu: bool,
    pub has_mergiraf: bool,
    pub formal_triggers: Vec<String>,
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn normalize_rel(path: &str) -> String {
    path.trim()
        .replace('\\', "/")
        .trim_start_matches("./")
        .to_string()
}

fn read_leases_locked(path: &Path) -> Map<String, Value> {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return Map::new();
    };
    serde_json::from_str::<Value>(&raw)
        .ok()
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
}

fn write_leases_atomic(path: &Path, map: &Map<String, Value>) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("json.tmp");
    let body =
        serde_json::to_string_pretty(&Value::Object(map.clone())).map_err(std::io::Error::other)?;
    std::fs::write(&tmp, body.as_bytes())?;
    std::fs::rename(&tmp, path)
}

fn prune_expired(map: &mut Map<String, Value>, now: u64) {
    map.retain(|_, val| {
        val.get("expires_at")
            .and_then(Value::as_u64)
            .is_some_and(|exp| exp > now)
    });
}

fn acquire_lease_lock(root: &Path) -> Result<std::fs::File, String> {
    let lock_path = root.join(LEASES_LOCK_REL_PATH);
    if let Some(parent) = lock_path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("failed creating .loki dir: {e}"))?;
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|e| format!("failed opening lease lockfile: {e}"))?;
    file.lock()
        .map_err(|e| format!("failed locking leases.lock: {e}"))?;
    Ok(file)
}

/// Claims advisory TTL leases on `paths` for `session_id`; errors if another live session holds one.
pub fn claim_paths(
    root: &Path,
    session_id: &str,
    paths: &[String],
    ttl_secs: u64,
) -> Result<Vec<LeaseEntry>, String> {
    let _guard = acquire_lease_lock(root)?;
    let lease_file = root.join(LEASES_REL_PATH);
    let now = now_unix_secs();
    let mut map = read_leases_locked(&lease_file);
    prune_expired(&mut map, now);

    for raw in paths {
        let key = normalize_rel(raw);
        if let Some(existing) = map.get(&key) {
            let owner = existing
                .get("session_id")
                .and_then(Value::as_str)
                .unwrap_or("");
            if !owner.is_empty() && owner != session_id {
                return Err(format!(
                    "{key}:1: loki/lease-conflict: file is currently leased by session `{owner}` \
                     | Fix: coordinate with `{owner}` or wait for lease expiry before editing."
                ));
            }
        }
    }

    let expires_at = now.saturating_add(ttl_secs);
    let mut claimed = Vec::new();
    for raw in paths {
        let key = normalize_rel(raw);
        map.insert(
            key.clone(),
            json!({ "session_id": session_id, "expires_at": expires_at }),
        );
        claimed.push(LeaseEntry {
            path: key,
            session_id: session_id.to_string(),
            expires_at,
        });
    }
    write_leases_atomic(&lease_file, &map).map_err(|e| format!("failed writing leases: {e}"))?;
    Ok(claimed)
}

/// Releases all leases held by `session_id` (or only `paths` if non-empty).
pub fn release_paths(root: &Path, session_id: &str, paths: &[String]) -> Result<usize, String> {
    let _guard = acquire_lease_lock(root)?;
    let lease_file = root.join(LEASES_REL_PATH);
    let now = now_unix_secs();
    let mut map = read_leases_locked(&lease_file);
    prune_expired(&mut map, now);

    let before = map.len();
    let filter_set: Vec<String> = paths.iter().map(|p| normalize_rel(p)).collect();
    map.retain(|key, val| {
        let owner = val.get("session_id").and_then(Value::as_str).unwrap_or("");
        if owner != session_id {
            return true;
        }
        !filter_set.is_empty() && !filter_set.contains(key)
    });
    let removed = before.saturating_sub(map.len());
    write_leases_atomic(&lease_file, &map).map_err(|e| format!("failed writing leases: {e}"))?;
    Ok(removed)
}

/// Lists all active (non-expired) leases in `root`.
pub fn list_active_leases(root: &Path) -> Vec<LeaseEntry> {
    let now = now_unix_secs();
    let mut map = read_leases_locked(&root.join(LEASES_REL_PATH));
    prune_expired(&mut map, now);
    map.into_iter()
        .map(|(path, val)| LeaseEntry {
            path,
            session_id: val
                .get("session_id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            expires_at: val.get("expires_at").and_then(Value::as_u64).unwrap_or(0),
        })
        .collect()
}

/// Returns a conflict message if another active session holds a lease on `path`.
pub fn check_lease_conflict(root: &Path, path: &str, session_id: &str) -> Option<String> {
    let key = normalize_rel(path);
    for lease in list_active_leases(root) {
        if lease.path == key && lease.session_id != session_id {
            return Some(format!(
                "{key}:1: loki/lease-conflict: file is leased by active session `{}` \
                 | Fix: avoid parallel edits to `{key}` or release the lease first.",
                lease.session_id
            ));
        }
    }
    None
}

fn find_files_with_suffix(root: &Path, suffix: &str) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for dir_name in ["specs", "formal", "quint", "src", "migrations"] {
        let dir = root.join(dir_name);
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten().take(40) {
            let p = entry.path();
            if p.to_string_lossy().ends_with(suffix) {
                found.push(p);
            }
        }
    }
    found
}

/// Detects `.jj/`, `mergiraf`, and opt-in formal/DST triggers (`quint`, `shuttle`, `kani`, `eugene`).
pub fn detect_capabilities(root: &Path, changed_files: &[String]) -> RepoCapabilities {
    let has_jujutsu = root.join(".jj").is_dir();
    let has_mergiraf = crate::proc::which("mergiraf").is_some();
    let mut triggers = Vec::new();

    if !find_files_with_suffix(root, ".qnt").is_empty() {
        triggers.push("quint run --max-samples=1000".to_string());
    }
    let touched_migration = changed_files
        .iter()
        .any(|p| p.contains("migrations/") || p.ends_with(".sql"));
    if touched_migration && crate::proc::which("eugene").is_some() {
        triggers.push("eugene lint".to_string());
    }
    for rel in changed_files.iter().take(20) {
        if !rel.ends_with(".rs") {
            continue;
        }
        let Ok(src) = std::fs::read_to_string(root.join(rel)) else {
            continue;
        };
        if src.contains("#[cfg(shuttle)]") && !triggers.iter().any(|t| t.contains("shuttle")) {
            triggers.push("cargo test --features shuttle".to_string());
        }
        if src.contains("#[kani::proof]") && !triggers.iter().any(|t| t.contains("kani")) {
            triggers.push("cargo kani".to_string());
        }
    }

    RepoCapabilities {
        has_jujutsu,
        has_mergiraf,
        formal_triggers: triggers,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claims_blocks_conflicting_session_and_releases() {
        let dir = tempfile::tempdir().expect("tempdir");
        let claimed = claim_paths(
            dir.path(),
            "agent-a",
            &["src/orders.rs".into()],
            DEFAULT_LEASE_TTL_SECS,
        )
        .expect("claim");
        assert_eq!(claimed.len(), 1);

        let conflict = check_lease_conflict(dir.path(), "src/orders.rs", "agent-b");
        assert!(
            conflict
                .as_deref()
                .is_some_and(|m| m.contains("loki/lease-conflict"))
        );
        assert!(check_lease_conflict(dir.path(), "src/orders.rs", "agent-a").is_none());

        let err = claim_paths(
            dir.path(),
            "agent-b",
            &["src/orders.rs".into()],
            DEFAULT_LEASE_TTL_SECS,
        )
        .unwrap_err();
        assert!(err.contains("loki/lease-conflict"));

        let removed = release_paths(dir.path(), "agent-a", &[]).expect("release");
        assert_eq!(removed, 1);
        assert!(check_lease_conflict(dir.path(), "src/orders.rs", "agent-b").is_none());
    }

    #[test]
    fn detects_jujutsu_and_quint_oracles() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join(".jj")).expect("mkdir .jj");
        std::fs::create_dir_all(dir.path().join("specs")).expect("mkdir specs");
        std::fs::write(dir.path().join("specs/outbox.qnt"), "module outbox {}\n").expect("qnt");

        let caps = detect_capabilities(dir.path(), &[]);
        assert!(caps.has_jujutsu);
        assert!(caps.formal_triggers.iter().any(|t| t.contains("quint run")));
    }
}
