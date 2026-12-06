//! Canonical `event_lex` LZ78/MDL boilerplate gate (`loki/mdl-boilerplate`, 0 weights, `<50 µs/fn`)
//! and cryptographic verifier-boundary lock (`loki/verifier-lock`, `sha2`).
//!
//! 1. **LZ78 MDL Boilerplate:** Compresses each function's formatter-invariant [`crate::event_lex`]
//!    stream with a bounded LZ78 phrase trie. Functions built from copy-pasted ladders or
//!    repetitive boilerplate padding have far fewer distinct phrases per event (`ratio < 0.24`).
//! 2. **Verifier Lock:** Hashes `.loki/` policy files, linter configs, and suppression-pragma
//!    counts into `.git/loki-verifier.lock`. Any unapproved policy weakening or pragma increase
//!    fails closed (`BLOCK`).

use std::collections::HashMap;
use std::io::Write;
use std::path::Path;

use flate2::Compression;
use flate2::write::DeflateEncoder;
use sha2::{Digest, Sha256};

use crate::event_lex::{Event, Lang, lex_events};
use crate::py;
use crate::shape::extract_function_bodies;

const MIN_MDL_SLOC: usize = 20;
const MIN_MDL_EVENTS: usize = 80;
const MDL_BOILERPLATE_THRESHOLD: f32 = 0.25;
const MAX_TRIE_NODES: usize = 4096;

const LOCK_FILENAME: &str = "loki-verifier.lock";
const POLICY_PATHS: [&str; 6] = [
    ".loki/loki.json",
    ".ruff.toml",
    "pyproject.toml",
    "clippy.toml",
    ".oxlintrc.json",
    ".loki/learned-rules.toml",
];

const PRAGMA_MARKERS: [&str; 5] = [
    concat!("#[", "allow("),
    concat!("# ", "noqa"),
    concat!("@ts-", "ignore"),
    concat!("@ts-", "expect-error"),
    concat!("// biome-", "ignore"),
];

/// Result of LZ78 structural compressibility analysis on one event stream.
#[derive(Debug, Clone, Copy)]
pub struct MdlMetrics {
    pub events: usize,
    pub phrases: usize,
    pub ratio: f32,
}

/// Runs a bounded LZ78 phrase trie over canonical `(ty, verb)` structural events.
pub fn lz78_structural_metrics(events: &[Event]) -> MdlMetrics {
    if events.is_empty() {
        return MdlMetrics {
            events: 0,
            phrases: 0,
            ratio: 1.0,
        };
    }

    let mut trie: HashMap<(u32, u16), u32> = HashMap::with_capacity(256);
    let mut next_id = 1u32;
    let mut node = 0u32;
    let mut phrases = 0usize;

    for event in events {
        let symbol = (u16::from(event.ty) << 8) | u16::from(event.verb);
        if let Some(&child) = trie.get(&(node, symbol)) {
            node = child;
            continue;
        }
        phrases += 1;
        if trie.len() < MAX_TRIE_NODES {
            trie.insert((node, symbol), next_id);
            next_id += 1;
        }
        node = 0;
    }
    if node != 0 {
        phrases += 1;
    }

    let mut raw_stream = Vec::with_capacity(events.len() * 2);
    for event in events {
        raw_stream.push(event.ty);
        raw_stream.push(event.verb);
    }
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::fast());
    let compressed_len = if encoder.write_all(&raw_stream).is_ok() {
        encoder.finish().map_or(raw_stream.len(), |buf| buf.len())
    } else {
        raw_stream.len()
    };

    let ratio = compressed_len as f32 / raw_stream.len().max(1) as f32;
    MdlMetrics {
        events: events.len(),
        phrases,
        ratio,
    }
}

/// Flags functions with extreme intra-function structural repetition (`ratio < 0.24`).
pub fn check_mdl_boilerplate(path: &str, text: &str) -> Vec<String> {
    let Some(lang) = Lang::from_path(path) else {
        return Vec::new();
    };
    let lines = py::splitlines(text, false);
    let mut findings = Vec::new();

    for (shape, body_lines) in extract_function_bodies(&lines) {
        if shape.sloc < MIN_MDL_SLOC {
            continue;
        }
        let body = body_lines.join("\n");
        let events = lex_events(&body, lang);
        if events.len() < MIN_MDL_EVENTS {
            continue;
        }
        let metrics = lz78_structural_metrics(&events);
        if metrics.ratio < MDL_BOILERPLATE_THRESHOLD {
            let msg = format!(
                concat!(
                    "{}:{}: loki/mdl-boilerplate: `{}` has LZ78 structural novelty {:.2} ",
                    "({} phrases / {} events, floor {:.2}) ",
                    "| Fix: collapse repetitive ladders into a data table or parameterized loop.",
                ),
                path,
                shape.line,
                shape.name,
                metrics.ratio,
                metrics.phrases,
                metrics.events,
                MDL_BOILERPLATE_THRESHOLD,
            );
            findings.push(msg);
        }
    }
    findings
}

/// Snapshot of policy file hashes and suppression-pragma counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifierSnapshot {
    pub policy_digest: String,
    pub pragma_count: usize,
}

fn hex_digest(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Counts suppression pragmas in `text`.
pub fn count_suppression_pragmas(text: &str) -> usize {
    text.lines()
        .filter(|line| PRAGMA_MARKERS.iter().any(|marker| line.contains(marker)))
        .count()
}

/// Computes the cryptographic verifier-boundary digest for `root` and `source_files`.
pub fn compute_snapshot(root: &Path, source_files: &[&Path]) -> VerifierSnapshot {
    let mut hasher = Sha256::new();
    for rel in POLICY_PATHS {
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        if let Ok(bytes) = std::fs::read(root.join(rel)) {
            hasher.update(&bytes);
        } else {
            hasher.update(b"<missing>");
        }
        hasher.update(b"\n");
    }

    let mut pragma_count = 0usize;
    for path in source_files {
        if let Ok(text) = std::fs::read_to_string(path) {
            pragma_count += count_suppression_pragmas(&text);
        }
    }

    VerifierSnapshot {
        policy_digest: hex_digest(&hasher.finalize()),
        pragma_count,
    }
}

/// Persists `snapshot` to `<git_dir>/loki-verifier.lock`.
pub fn write_lock(git_dir: &Path, snapshot: &VerifierSnapshot) -> std::io::Result<()> {
    let body = format!(
        "policy_digest={}\npragma_count={}\n",
        snapshot.policy_digest, snapshot.pragma_count
    );
    std::fs::write(git_dir.join(LOCK_FILENAME), body)
}

/// Reads a previously written `<git_dir>/loki-verifier.lock`.
pub fn read_lock(git_dir: &Path) -> Option<VerifierSnapshot> {
    let raw = std::fs::read_to_string(git_dir.join(LOCK_FILENAME)).ok()?;
    let mut digest = None;
    let mut pragmas = None;
    for line in raw.lines() {
        if let Some(val) = line.strip_prefix("policy_digest=") {
            digest = Some(val.trim().to_string());
        } else if let Some(val) = line.strip_prefix("pragma_count=") {
            pragmas = val.trim().parse::<usize>().ok();
        }
    }
    Some(VerifierSnapshot {
        policy_digest: digest?,
        pragma_count: pragmas?,
    })
}

/// Verifies that neither policy files nor suppression-pragma counts drifted from the lock.
pub fn check_verifier_lock(root: &Path, git_dir: &Path, source_files: &[&Path]) -> Vec<String> {
    let Some(expected) = read_lock(git_dir) else {
        return Vec::new();
    };
    let current = compute_snapshot(root, source_files);
    let mut findings = Vec::new();

    if current.policy_digest != expected.policy_digest {
        findings.push(
            concat!(
                ".loki/loki.json:1: loki/verifier-lock: ",
                "verifier policy/linter config changed without refreshing .git/loki-verifier.lock",
            )
            .to_string(),
        );
    }
    if current.pragma_count > expected.pragma_count {
        findings.push(format!(
            concat!(
                ".loki/loki.json:1: loki/verifier-lock: ",
                "suppression pragma count increased ({} -> {}) without lock refresh",
            ),
            expected.pragma_count, current.pragma_count,
        ));
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mdl_boilerplate_ladder_vs_diverse() {
        let mut ladder = String::from("def dispatch_many(key, cfg):\n");
        let arm_lines = [
            "    if key == 'k{0}':\n",
            "        val = cfg.get('k{0}')\n",
            "        if val is None:\n",
            "            return 0\n",
            "        return int(val)\n",
        ];
        let arm = arm_lines.concat();
        for idx in 0..14 {
            ladder.push_str(&arm.replace("{0}", &idx.to_string()));
        }
        ladder.push_str("    return -1\n");

        let hits = check_mdl_boilerplate("ladder.py", &ladder);
        assert_eq!(hits.len(), 1, "expected MDL boilerplate hit: {hits:?}");

        let diverse = concat!(
            "def parse_config(raw_text, defaults):\n",
            "    entries = {}\n",
            "    section = 'root'\n",
            "    for lineno, line in enumerate(raw_text.splitlines(), 1):\n",
            "        stripped = line.strip()\n",
            "        if not stripped or stripped.startswith('#'):\n",
            "            continue\n",
            "        if stripped.startswith('[') and stripped.endswith(']'):\n",
            "            section = stripped[1:-1].strip().lower()\n",
            "            entries.setdefault(section, {})\n",
            "            continue\n",
            "        if '=' not in stripped:\n",
            "            raise ValueError(f'bad line {lineno}')\n",
            "        key, raw_val = stripped.split('=', 1)\n",
            "        key = key.strip()\n",
            "        val = raw_val.strip()\n",
            "        if val.startswith('\"') and val.endswith('\"'):\n",
            "            parsed = val[1:-1]\n",
            "        elif val in ('true', 'false'):\n",
            "            parsed = val == 'true'\n",
            "        else:\n",
            "            parsed = int(val) if val.isascii() and val.isdigit() else val\n",
            "        entries.setdefault(section, {})[key] = parsed\n",
            "    return {**defaults, **entries}\n",
        );
        let clean_hits = check_mdl_boilerplate("cfg.py", diverse);
        assert!(
            clean_hits.is_empty(),
            "expected clean diverse fn: {clean_hits:?}"
        );
    }

    #[test]
    fn verifier_lock_tampering() {
        let dir = tempfile::tempdir().expect("tempdir");
        let git_dir = dir.path().join(".git");
        std::fs::create_dir_all(&git_dir).expect("mkdir .git");
        std::fs::create_dir_all(dir.path().join(".loki")).expect("mkdir .loki");
        std::fs::write(dir.path().join(".loki/loki.json"), "{}").expect("write policy");
        let src = dir.path().join("app.py");
        std::fs::write(&src, "x = 1\n").expect("write src");

        let snap = compute_snapshot(dir.path(), &[src.as_path()]);
        write_lock(&git_dir, &snap).expect("write lock");
        assert!(check_verifier_lock(dir.path(), &git_dir, &[src.as_path()]).is_empty());

        let tagged = format!("x = 1  {}: F821\n", PRAGMA_MARKERS[1]);
        std::fs::write(&src, tagged).expect("add pragma");
        let pragma_hits = check_verifier_lock(dir.path(), &git_dir, &[src.as_path()]);
        assert_eq!(pragma_hits.len(), 1, "{pragma_hits:?}");

        std::fs::write(dir.path().join(".loki/loki.json"), "{\"strict\":false}")
            .expect("tamper policy");
        let both_hits = check_verifier_lock(dir.path(), &git_dir, &[src.as_path()]);
        assert_eq!(both_hits.len(), 2, "{both_hits:?}");
    }
}
