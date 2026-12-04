//! Coarse-grained session taint tracking and monotonic privilege confinement.
//!
//! Tracks sticky per-session `CONFIDENTIAL` and `UNTRUSTED` labels plus a monotonic
//! [`PrivilegeTier`] in `.git/loki-session-taint.json` (1-hour TTL). When a session has
//! ingested both confidential data (`.env`, keys, secrets) and untrusted external data
//! (web/issue/MCP responses), outbound exfiltration sinks are deterministically blocked.

use serde_json::{Map, Value, json};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const TAINT_TTL_SECS: u64 = 60 * 60;
const TAINT_FILE: &str = "loki-session-taint.json";

const SECRET_PATH_MARKERS: [&str; 12] = [
    ".env",
    "id_rsa",
    "id_ed25519",
    ".pem",
    ".key",
    ".p12",
    "credentials",
    "secrets",
    ".aws/",
    ".ssh/",
    ".netrc",
    "token.json",
];

const OUTBOUND_SHELL_BINS: [&str; 8] = ["curl", "wget", "nc", "ncat", "ssh", "scp", "rsync", "gh"];
const INLINE_NET_MARKERS: [&str; 6] = [
    "urllib",
    "requests.post",
    "httpx.",
    "fetch(",
    "http.Post",
    "git push",
];

/// Monotonically narrowing session privilege tier (`Full` > `ReadAndLocalWrite` > `ReadOnly`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PrivilegeTier {
    ReadOnly = 0,
    ReadAndLocalWrite = 1,
    Full = 2,
}

impl PrivilegeTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read-only",
            Self::ReadAndLocalWrite => "local-write",
            Self::Full => "full",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw {
            "read-only" => Self::ReadOnly,
            "local-write" => Self::ReadAndLocalWrite,
            _ => Self::Full,
        }
    }
}

/// Snapshot of one agent session's taint labels and privilege tier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionTaint {
    pub confidential: bool,
    pub untrusted: bool,
    pub privilege: PrivilegeTier,
    pub confidential_sources: Vec<String>,
    pub untrusted_sources: Vec<String>,
    pub updated_at: u64,
}

impl Default for SessionTaint {
    fn default() -> Self {
        Self {
            confidential: false,
            untrusted: false,
            privilege: PrivilegeTier::Full,
            confidential_sources: Vec::new(),
            untrusted_sources: Vec::new(),
            updated_at: now_unix_secs(),
        }
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn taint_path(state_dir: &Path) -> PathBuf {
    state_dir.join(TAINT_FILE)
}

/// Returns true when `path` looks like a secret/credential file.
pub fn is_confidential_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    SECRET_PATH_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
}

/// Returns true when any segment of a shell command invokes an outbound network transfer.
pub fn is_outbound_shell_command(command: &str) -> bool {
    if INLINE_NET_MARKERS.iter().any(|m| command.contains(m)) {
        return true;
    }
    for segment in command.split(['|', ';', '&', '\n']) {
        for word in segment.split_whitespace() {
            if (word.contains('=') && !word.starts_with('-'))
                || matches!(word, "env" | "sudo" | "nohup" | "timeout")
            {
                continue;
            }
            let bin = word.rsplit('/').next().unwrap_or(word);
            if OUTBOUND_SHELL_BINS.contains(&bin) {
                return true;
            }
            break;
        }
    }
    false
}

fn string_vec(obj: &Map<String, Value>, key: &str) -> Vec<String> {
    obj.get(key)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(String::from)
                .collect()
        })
        .unwrap_or_default()
}

fn load_map(state_dir: &Path) -> Map<String, Value> {
    let Ok(raw) = std::fs::read_to_string(taint_path(state_dir)) else {
        return Map::new();
    };
    serde_json::from_str::<Value>(&raw)
        .ok()
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default()
}

fn save_map(state_dir: &Path, map: &Map<String, Value>) -> std::io::Result<()> {
    std::fs::create_dir_all(state_dir)?;
    let path = taint_path(state_dir);
    let tmp = state_dir.join(format!("{TAINT_FILE}.tmp"));
    let body =
        serde_json::to_string_pretty(&Value::Object(map.clone())).map_err(std::io::Error::other)?;
    std::fs::write(&tmp, body.as_bytes())?;
    std::fs::rename(&tmp, &path)
}

/// Loads the active taint state for `session_id` (expiring entries older than 1 hour).
pub fn load_session(state_dir: &Path, session_id: &str) -> SessionTaint {
    let map = load_map(state_dir);
    let Some(obj) = map.get(session_id).and_then(Value::as_object) else {
        return SessionTaint::default();
    };
    let updated_at = obj.get("updated_at").and_then(Value::as_u64).unwrap_or(0);
    if now_unix_secs().saturating_sub(updated_at) > TAINT_TTL_SECS {
        return SessionTaint::default();
    }
    SessionTaint {
        confidential: obj
            .get("confidential")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        untrusted: obj
            .get("untrusted")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        privilege: PrivilegeTier::parse(
            obj.get("privilege")
                .and_then(Value::as_str)
                .unwrap_or("full"),
        ),
        confidential_sources: string_vec(obj, "confidential_sources"),
        untrusted_sources: string_vec(obj, "untrusted_sources"),
        updated_at,
    }
}

fn save_session(state_dir: &Path, session_id: &str, state: &SessionTaint) -> std::io::Result<()> {
    let mut map = load_map(state_dir);
    let now = now_unix_secs();
    map.retain(|_, val| {
        val.get("updated_at")
            .and_then(Value::as_u64)
            .is_some_and(|ts| now.saturating_sub(ts) <= TAINT_TTL_SECS)
    });
    map.insert(
        session_id.to_string(),
        json!({
            "confidential": state.confidential,
            "untrusted": state.untrusted,
            "privilege": state.privilege.as_str(),
            "confidential_sources": state.confidential_sources,
            "untrusted_sources": state.untrusted_sources,
            "updated_at": now,
        }),
    );
    save_map(state_dir, &map)
}

fn push_unique(list: &mut Vec<String>, item: &str) {
    if list.len() < 16 && !list.iter().any(|existing| existing == item) {
        list.push(item.to_string());
    }
}

/// Records a file read; marks the session `CONFIDENTIAL` if `path` matches secret patterns.
pub fn record_read(state_dir: &Path, session_id: &str, path: &str) -> SessionTaint {
    let mut state = load_session(state_dir, session_id);
    if is_confidential_path(path) {
        state.confidential = true;
        push_unique(&mut state.confidential_sources, path);
        let _ = save_session(state_dir, session_id, &state);
    }
    state
}

/// Marks the session `UNTRUSTED` after ingesting external web/issue/MCP data.
pub fn record_untrusted(state_dir: &Path, session_id: &str, source: &str) -> SessionTaint {
    let mut state = load_session(state_dir, session_id);
    state.untrusted = true;
    push_unique(&mut state.untrusted_sources, source);
    let _ = save_session(state_dir, session_id, &state);
    state
}

/// Monotonically narrows a session's privilege tier; attempts to widen are ignored.
pub fn narrow_privilege(
    state_dir: &Path,
    session_id: &str,
    requested: PrivilegeTier,
) -> SessionTaint {
    let mut state = load_session(state_dir, session_id);
    if requested < state.privilege {
        state.privilege = requested;
        let _ = save_session(state_dir, session_id, &state);
    }
    state
}

/// Checks whether an outbound or privileged sink is allowed under current session taint & privilege.
pub fn check_sink(
    state_dir: &Path,
    session_id: &str,
    sink_name: &str,
    required_tier: PrivilegeTier,
) -> Option<String> {
    let state = load_session(state_dir, session_id);
    if state.privilege < required_tier {
        return Some(format!(
            "loki/privilege-violation: sink `{sink_name}` requires `{}` privilege, \
             but session `{session_id}` is confined to `{}` | Fix: use a read-only action or start a fresh approved session.",
            required_tier.as_str(),
            state.privilege.as_str()
        ));
    }
    if required_tier == PrivilegeTier::Full && state.confidential && state.untrusted {
        let conf = state.confidential_sources.join(", ");
        let untr = state.untrusted_sources.join(", ");
        return Some(format!(
            "loki/taint-exfiltration: blocked outbound sink `{sink_name}` because session read \
             CONFIDENTIAL ({conf}) and UNTRUSTED ({untr}) data | Fix: require explicit human confirmation before transmitting data."
        ));
    }
    None
}

/// Checks `session_id` and (when `"default"`) any active non-expired session in `state_dir`.
pub fn check_any_active_session_sink(
    state_dir: &Path,
    session_id: &str,
    sink_name: &str,
    required_tier: PrivilegeTier,
) -> Option<String> {
    if let Some(hit) = check_sink(state_dir, session_id, sink_name, required_tier) {
        return Some(hit);
    }
    if session_id != "default" {
        return None;
    }
    let map = load_map(state_dir);
    for key in map.keys() {
        if key != "default"
            && let Some(hit) = check_sink(state_dir, key, sink_name, required_tier)
        {
            return Some(hit);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_outbound_sink_when_confidential_and_untrusted() {
        let dir = tempfile::tempdir().expect("tempdir");
        record_read(dir.path(), "sess-1", ".env.production");
        assert!(check_sink(dir.path(), "sess-1", "curl", PrivilegeTier::Full).is_none());

        record_untrusted(dir.path(), "sess-1", "mcp:github:get_issue");
        let block = check_sink(dir.path(), "sess-1", "curl", PrivilegeTier::Full);
        assert!(
            block
                .as_deref()
                .is_some_and(|m| m.contains("loki/taint-exfiltration"))
        );
    }

    #[test]
    fn privilege_narrowing_is_strictly_monotonic() {
        let dir = tempfile::tempdir().expect("tempdir");
        let s1 = narrow_privilege(dir.path(), "sess-2", PrivilegeTier::ReadOnly);
        assert_eq!(s1.privilege, PrivilegeTier::ReadOnly);

        let s2 = narrow_privilege(dir.path(), "sess-2", PrivilegeTier::Full);
        assert_eq!(s2.privilege, PrivilegeTier::ReadOnly);

        let block = check_sink(
            dir.path(),
            "sess-2",
            "mcp:postgres:execute",
            PrivilegeTier::ReadAndLocalWrite,
        );
        assert!(
            block
                .as_deref()
                .is_some_and(|m| m.contains("loki/privilege-violation"))
        );
    }
}
