//! Pathfinder (OOPSLA 2025) + Silhouette (FAST 2025) crash-prefix durability verifier.
//!
//! 1. **Silhouette `2CP` pruning:** Skips persistence functions already bracketed by
//!    `temp_file -> fsync -> atomic_rename` (`os.replace` / `rename` / `persist`).
//! 2. **Pathfinder crash-prefix reduction:** Materializes 3 representative crash images
//!    (`ZeroTruncated`, `TornHalfWrite`, `UnflushedStale`) for any unprotected write target
//!    and checks whether the application's loader recovers cleanly without crashing.

use std::path::{Path, PathBuf};

use crate::proc;
use crate::py;
use crate::shape::extract_function_bodies;

const WRITE_SINKS: [&str; 7] = [
    ".write_text(",
    ".write_bytes(",
    "json.dump(",
    "std::fs::write(",
    "fs::write(",
    "writeFileSync(",
    "open(",
];

const ATOMIC_MARKERS: [&str; 5] = [
    "os.replace(",
    "os.rename(",
    ".persist(",
    "fs::rename(",
    "renameSync(",
];

const FSYNC_MARKERS: [&str; 3] = ["os.fsync(", ".sync_all(", "fsyncSync("];

/// Representative crash-prefix state synthesized by Pathfinder reduction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrashPrefixKind {
    ZeroTruncated,
    TornHalfWrite,
    UnflushedStale,
}

impl CrashPrefixKind {
    /// Human-readable label for diagnostics.
    pub fn label(self) -> &'static str {
        match self {
            CrashPrefixKind::ZeroTruncated => "0-byte truncated (post-O_TRUNC crash)",
            CrashPrefixKind::TornHalfWrite => "50% torn-write prefix",
            CrashPrefixKind::UnflushedStale => "pre-fsync stale state",
        }
    }
}

/// One materialized crash-prefix artifact on disk.
#[derive(Debug, Clone)]
pub struct CrashImage {
    pub kind: CrashPrefixKind,
    pub path: PathBuf,
}

fn has_direct_write_sink(body: &str) -> bool {
    for sink in WRITE_SINKS {
        if !body.contains(sink) {
            continue;
        }
        if sink != "open(" {
            return true;
        }
        if body.contains("\"w\"")
            || body.contains("'w'")
            || body.contains("\"wb\"")
            || body.contains("'wb'")
        {
            return true;
        }
    }
    false
}

/// Silhouette `2CP` check: true when a persistence function uses temp + fsync + atomic rename.
pub fn is_atomic_write_protected(body: &str) -> bool {
    let has_rename = ATOMIC_MARKERS.iter().any(|marker| body.contains(marker));
    let has_fsync = FSYNC_MARKERS.iter().any(|marker| body.contains(marker));
    has_rename && has_fsync
}

/// Flags persistence functions that write directly to disk without temp + fsync + atomic rename.
pub fn check_unprotected_persistence(path: &str, text: &str) -> Vec<String> {
    if crate::testgate::is_test_path(path) {
        return Vec::new();
    }
    let lines = py::splitlines(text, false);
    let mut findings = Vec::new();

    for (shape, body_lines) in extract_function_bodies(&lines) {
        let body = body_lines.join("\n");
        if !has_direct_write_sink(&body) || is_atomic_write_protected(&body) {
            continue;
        }
        let msg = format!(
            concat!(
                "{}:{}: loki/non-atomic-write: `{}` writes persistent state directly without ",
                "tmp -> fsync -> atomic rename (crash mid-write leaves 0-byte or torn file) ",
                "| Fix: write to a sibling temp file, fsync, then atomically replace target.",
            ),
            path, shape.line, shape.name,
        );
        findings.push(msg);
    }
    findings
}

/// Materializes the 3 Pathfinder crash-prefix images inside `scratch_dir`.
pub fn materialize_crash_prefixes(
    scratch_dir: &Path,
    filename: &str,
    old_bytes: &[u8],
    new_bytes: &[u8],
) -> std::io::Result<Vec<CrashImage>> {
    let half = new_bytes.len() / 2;
    let specs: [(CrashPrefixKind, &str, &[u8]); 3] = [
        (CrashPrefixKind::ZeroTruncated, "zero", b""),
        (CrashPrefixKind::TornHalfWrite, "torn", &new_bytes[..half]),
        (CrashPrefixKind::UnflushedStale, "stale", old_bytes),
    ];

    let mut images = Vec::with_capacity(3);
    for (kind, sub, bytes) in specs {
        let subdir = scratch_dir.join(sub);
        std::fs::create_dir_all(&subdir)?;
        let target = subdir.join(filename);
        std::fs::write(&target, bytes)?;
        images.push(CrashImage { kind, path: target });
    }
    Ok(images)
}

/// Runs `loader_cmd` (with `{file}` replaced by each crash image path) as a zero-FP oracle.
pub fn probe_loader_crash_prefixes(
    cwd: &Path,
    loader_cmd: &[String],
    images: &[CrashImage],
    timeout_secs: f64,
) -> Vec<String> {
    let mut findings = Vec::new();
    for image in images {
        let target_str = image.path.to_string_lossy().into_owned();
        let argv: Vec<String> = loader_cmd
            .iter()
            .map(|arg| arg.replace("{file}", &target_str))
            .collect();
        let Ok(out) = proc::run(&argv, cwd, None, &[], timeout_secs) else {
            continue;
        };
        if out.code != 0 {
            let err = String::from_utf8_lossy(&out.stderr);
            let tail = err.lines().last().unwrap_or("non-zero exit").trim();
            findings.push(format!(
                "{}:1: loki/crash-prefix: loader crashed on {} (exit {}: {})",
                image.path.display(),
                image.kind.label(),
                out.code,
                tail,
            ));
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn silhouette_prunes_atomic() {
        let unsafe_saver = concat!(
            "def save_state(path, data):\n",
            "    with open(path, 'w', encoding='utf-8') as fh:\n",
            "        json.dump(data, fh)\n",
        );
        let hits = check_unprotected_persistence("store.py", unsafe_saver);
        assert_eq!(hits.len(), 1, "expected non-atomic-write hit: {hits:?}");

        let safe_saver = concat!(
            "def save_state(path, data):\n",
            "    tmp = path + '.tmp'\n",
            "    with open(tmp, 'w', encoding='utf-8') as fh:\n",
            "        json.dump(data, fh)\n",
            "        fh.flush()\n",
            "        os.fsync(fh.fileno())\n",
            "    os.replace(tmp, path)\n",
        );
        let clean = check_unprotected_persistence("store.py", safe_saver);
        assert!(
            clean.is_empty(),
            "Silhouette must prune atomic writer: {clean:?}"
        );
    }

    #[test]
    fn pathfinder_fragile_loader() {
        let dir = tempfile::tempdir().expect("tempdir");
        let images = materialize_crash_prefixes(
            dir.path(),
            "state.json",
            b"{\"version\":1}",
            b"{\"version\":2,\"items\":[1,2,3]}",
        )
        .expect("materialize prefixes");

        let fragile_cmd = vec![
            "python3".to_string(),
            "-c".to_string(),
            "import json, sys; json.load(open(sys.argv[1]))".to_string(),
            "{file}".to_string(),
        ];
        let hits = probe_loader_crash_prefixes(dir.path(), &fragile_cmd, &images, 2.0);
        assert_eq!(hits.len(), 2, "expected 0-byte and torn crashes: {hits:?}");
    }
}
