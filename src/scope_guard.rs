//! Task-scope budget & over-engineering scope-creep guard (`loki/scope-creep`, `loki scope`).
//!
//! Targets the over-engineering finding from `arXiv:2612.04613` (81% of excess patch size is
//! scope creep into unrelated files):
//! - **Explicit task scope (`loki scope set [--strict] GLOB...`):** pins allowed file globs in
//!   `<git-dir>/loki-scope.json`. Edits outside the scope emit `loki/scope-creep` (blocking
//!   when `--strict`, advisory otherwise).
//! - **Implicit scope-creep detection:** when an active edit session jumps to a new top-level
//!   directory with zero `RepoGraph` import edge and zero TARMAQ co-change edge to previously
//!   edited files, emits an advisory `loki/scope-creep` nudge.

use crate::pre_pr::ChurnBreakdown;
use crate::testgate::is_test_path;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const SCOPE_FILE: &str = "loki-scope.json";
const IMPLICIT_WINDOW_SECS: u64 = 30 * 60;

/// Active task scope stored in `<git-dir>/loki-scope.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskScope {
    pub globs: Vec<String>,
    pub strict: bool,
    pub updated_at: u64,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn scope_path(state_dir: &Path) -> PathBuf {
    state_dir.join(SCOPE_FILE)
}

/// Resolves the repository state directory (`.git` dir when inside git, else `.loki`).
pub fn state_dir_for(root: &Path) -> PathBuf {
    let deadline = crate::proc::Deadline::after(2.0);
    if let Ok(raw) = crate::git::git_output(root, &["rev-parse", "--git-dir"], deadline, None) {
        let text = String::from_utf8_lossy(&raw).trim().to_string();
        if !text.is_empty() {
            let p = PathBuf::from(&text);
            return if p.is_absolute() { p } else { root.join(p) };
        }
    }
    root.join(".loki")
}

/// Persists an explicit task scope allowlist in `state_dir`.
pub fn save_scope(state_dir: &Path, globs: &[String], strict: bool) -> std::io::Result<TaskScope> {
    let scope = TaskScope {
        globs: globs.to_vec(),
        strict,
        updated_at: now_secs(),
    };
    let doc = json!({
        "globs": scope.globs,
        "strict": scope.strict,
        "updated_at": scope.updated_at,
    });
    std::fs::create_dir_all(state_dir)?;
    std::fs::write(
        scope_path(state_dir),
        serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".into()),
    )?;
    Ok(scope)
}

/// Loads the active explicit task scope, if any.
pub fn load_scope(state_dir: &Path) -> Option<TaskScope> {
    let raw = std::fs::read_to_string(scope_path(state_dir)).ok()?;
    let val: Value = serde_json::from_str(&raw).ok()?;
    let globs: Vec<String> = val
        .get("globs")
        .and_then(Value::as_array)?
        .iter()
        .filter_map(Value::as_str)
        .map(String::from)
        .collect();
    if globs.is_empty() {
        return None;
    }
    let strict = val.get("strict").and_then(Value::as_bool).unwrap_or(false);
    let updated_at = val.get("updated_at").and_then(Value::as_u64).unwrap_or(0);
    Some(TaskScope {
        globs,
        strict,
        updated_at,
    })
}

/// Clears any active explicit task scope.
pub fn clear_scope(state_dir: &Path) -> bool {
    let path = scope_path(state_dir);
    if path.exists() {
        std::fs::remove_file(path).is_ok()
    } else {
        false
    }
}

/// Simple deterministic glob matcher supporting `*`, `**`, and `?` over POSIX paths.
pub fn matches_glob(pattern: &str, path: &str) -> bool {
    let pat = pattern.trim().trim_start_matches("./");
    let target = path.trim().trim_start_matches("./");
    if pat == target || pat == "*" || pat == "**" {
        return true;
    }
    if let Some(prefix) = pat.strip_suffix("/**") {
        return target == prefix || target.starts_with(&format!("{prefix}/"));
    }
    if let Some(prefix) = pat.strip_suffix('/') {
        return target.starts_with(&format!("{prefix}/"));
    }
    glob_match_bytes(pat.as_bytes(), target.as_bytes())
}

fn glob_match_bytes(pat: &[u8], text: &[u8]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;
    while ti < text.len() {
        if pi < pat.len() && (pat[pi] == b'?' || pat[pi] == text[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pat.len() && pat[pi] == b'*' {
            let double = pi + 1 < pat.len() && pat[pi + 1] == b'*';
            star_pi = Some(if double { pi + 2 } else { pi + 1 });
            star_ti = ti;
            pi = if double { pi + 2 } else { pi + 1 };
        } else if let Some(sp) = star_pi {
            star_ti += 1;
            ti = star_ti;
            pi = sp;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == b'*' {
        pi += 1;
    }
    pi == pat.len()
}

fn top_dir(path: &str) -> &str {
    let clean = path.trim_start_matches("./");
    clean.split_once('/').map_or(".", |(d, _)| d)
}

fn recent_session_prod_files(state_dir: &Path, current: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let Ok(raw) = std::fs::read_to_string(state_dir.join("loki-edit-history.jsonl")) else {
        return out;
    };
    let cutoff = now_secs().saturating_sub(IMPLICIT_WINDOW_SECS);
    for line in raw.lines() {
        let Ok(val) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let ts = val.get("ts").and_then(Value::as_u64).unwrap_or(0);
        if ts < cutoff {
            continue;
        }
        if let Some(p) = val.get("path").and_then(Value::as_str)
            && p != current
            && !is_test_path(p)
        {
            out.insert(p.to_string());
        }
    }
    out
}

/// Evaluates whether editing `rel_path` drifts outside the explicit task scope or silently
/// jumps to an unrelated top-level directory. Returns `(blocking, advisory)`.
pub fn check_scope_creep(
    root: &Path,
    state_dir: &Path,
    rel_path: &str,
) -> (Vec<String>, Vec<String>) {
    let clean = rel_path.trim_start_matches("./");
    if let Some(scope) = load_scope(state_dir) {
        let allowed = scope.globs.iter().any(|g| matches_glob(g, clean));
        if !allowed {
            let msg = format!(
                "{clean}:1: loki/scope-creep: file is outside active task scope [{}] \
                 | Fix: keep edits within task scope or run `loki scope set` to widen it.",
                scope.globs.join(", ")
            );
            return if scope.strict {
                (vec![msg], Vec::new())
            } else {
                (Vec::new(), vec![msg])
            };
        }
        return (Vec::new(), Vec::new());
    }

    // Implicit scope-creep advisory for production files jumping across unrelated top-level dirs.
    if is_test_path(clean) {
        return (Vec::new(), Vec::new());
    }
    let prior = recent_session_prod_files(state_dir, clean);
    if prior.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let cur_top = top_dir(clean);
    if cur_top == "." || prior.iter().any(|p| top_dir(p) == cur_top) {
        return (Vec::new(), Vec::new());
    }
    // Check if RepoGraph connects cur <-> any prior file
    let graph = crate::graph_jepa::RepoGraph::load_or_build(root);
    let graph_linked = prior.iter().any(|p| {
        graph
            .nodes
            .get(clean)
            .is_some_and(|n| n.out_edges.contains(p) || n.in_edges.contains(p))
            || graph.nodes.get(p).is_some_and(|n| {
                n.out_edges.iter().any(|e| e == clean) || n.in_edges.iter().any(|e| e == clean)
            })
    });
    if graph_linked {
        return (Vec::new(), Vec::new());
    }
    // Check TARMAQ historical co-change
    let commits = crate::conventions::load_repo_commits(root, 200);
    let prior_vec: Vec<String> = prior.iter().cloned().collect();
    let cochanged = crate::conventions::tarmaq_query(&commits, &prior_vec, 12)
        .iter()
        .any(|r| r.path == clean);
    if cochanged {
        return (Vec::new(), Vec::new());
    }
    let prior_dirs: Vec<&str> = prior
        .iter()
        .map(|p| top_dir(p))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    (
        Vec::new(),
        vec![format!(
            "{clean}:1: loki/scope-creep: edit enters top-level directory `{cur_top}/` with no import or co-change link \
             to active task directories [{}] | Fix: verify this change is strictly required for the current task.",
            prior_dirs.join(", ")
        )],
    )
}

/// Advisory over-engineering check when a tiny production fix spawns massive test churn.
pub fn check_overengineering_test_ratio(churn: &ChurnBreakdown) -> Option<String> {
    if churn.prod_loc == 0 || churn.prod_loc > 30 || churn.test_loc <= 250 {
        return None;
    }
    Some(format!(
        "loki/overengineered-diff: small production change ({} LOC) accompanied by {} LOC of test churn \
         | Fix: keep regression tests focused on the changed behavior rather than broad unsolicited suites.",
        churn.prod_loc, churn.test_loc
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_scope_blocks_strict_and_warns_advisory() {
        let dir = tempfile::tempdir().expect("tempdir");
        save_scope(dir.path(), &["src/auth/**".into()], true).expect("save");
        let (b1, w1) = check_scope_creep(dir.path(), dir.path(), "src/auth/login.py");
        assert!(b1.is_empty() && w1.is_empty());

        let (b2, w2) = check_scope_creep(dir.path(), dir.path(), "src/billing/invoice.py");
        assert_eq!(b2.len(), 1);
        assert!(w2.is_empty());
        assert!(b2[0].contains("loki/scope-creep"));

        save_scope(dir.path(), &["src/auth/**".into()], false).expect("save advisory");
        let (b3, w3) = check_scope_creep(dir.path(), dir.path(), "src/billing/invoice.py");
        assert!(b3.is_empty());
        assert_eq!(w3.len(), 1);
        assert!(clear_scope(dir.path()));
        assert!(load_scope(dir.path()).is_none());
    }

    #[test]
    fn flags_overengineered_small_fix_test_ratio() {
        let churn = ChurnBreakdown {
            prod_files: 1,
            prod_loc: 8,
            test_files: 2,
            test_loc: 320,
            ..Default::default()
        };
        let note = check_overengineering_test_ratio(&churn).expect("should warn");
        assert!(note.contains("loki/overengineered-diff"));
    }
}
