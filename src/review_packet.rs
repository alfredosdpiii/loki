//! Deterministic L3 Independent Review Packet (`loki review-packet`) and zero-init
//! repository health audit (`loki audit`).
//!
//! - `loki review-packet`: packs the exact changes-only brief recommended by `arXiv:2610.34577`
//!   (compact diff, prod/test/doc churn, blocking/warning/NOT-CHECKED findings, impact blast
//!   radius, missing TARMAQ co-changes, attestation metadata, and demoted rules) with zero LLM
//!   calls, ready to feed an external L3 critic or human PR reviewer.
//! - `loki audit`: zero-init, read-only health scan that works on any directory without
//!   `loki init` or committed `.loki/loki.json`, scoring Erosion Index, complexity hotspots,
//!   clones, security/design-slop findings, and test ratio.

use crate::attest;
use crate::cc_gauge;
use crate::config;
use crate::conventions;
use crate::crash_prefix;
use crate::design_slop;
use crate::git::git_output;
use crate::graph_jepa::RepoGraph;
use crate::hdc_clone;
use crate::impact::{CochangeIndex, ImpactMode, rank_impact};
use crate::pre_pr::{
    DEFAULT_BLOCK_FILES, DEFAULT_BLOCK_LOC, DEFAULT_WARN_LOC, PrePrOptions, run_pre_pr,
};
use crate::proc::Deadline;
use crate::rules;
use crate::slop;
use crate::testgate::{is_source_path, is_test_path};
use serde_json::json;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

const MAX_PACKET_DIFF_BYTES: usize = 32 * 1024;
const MAX_AUDIT_FILES: usize = 400;
const MAX_AUDIT_FILE_BYTES: u64 = 256 * 1024;
const AUDIT_SKIP_DIRS: [&str; 12] = [
    ".git",
    ".loki",
    ".venv",
    "venv",
    "target",
    "node_modules",
    "vendor",
    "dist",
    "build",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
];

/// Structured deterministic L3 review brief.
#[derive(Debug, Clone)]
pub struct ReviewPacket {
    pub base: String,
    pub head_sha: String,
    pub tree_sha256: String,
    pub policy_sha256: String,
    pub passed: bool,
    pub changed_files: Vec<String>,
    pub prod_loc: usize,
    pub test_loc: usize,
    pub doc_loc: usize,
    pub blocking: Vec<String>,
    pub warnings: Vec<String>,
    pub not_checked: Vec<String>,
    pub impact_targets: Vec<String>,
    pub missing_cochanges: Vec<String>,
    pub demoted_rules: Vec<String>,
    pub diff_excerpt: String,
    pub diff_truncated: bool,
}

/// Builds a deterministic L3 review packet for changes against `base`.
pub fn build_review_packet(root: &Path, base: &str) -> ReviewPacket {
    let deadline = Deadline::after(60.0);
    let opts = PrePrOptions {
        base: base.to_string(),
        warn_loc: DEFAULT_WARN_LOC,
        block_loc: DEFAULT_BLOCK_LOC,
        block_files: DEFAULT_BLOCK_FILES,
        run_ci: false,
        stress_tests: false,
    };
    let pre = run_pre_pr(root, &opts);
    let (head_sha, _) = attest::git_subject_digest(root);
    let policy_sha256 = attest::policy_bundle_sha256(root);
    let cfg = config::load_config(root).unwrap_or_default();
    let demoted_rules = config::rules_warn(&cfg).unwrap_or_default();

    let changed_files: Vec<String> = git_output(
        root,
        &["diff", "--name-only", base, "--"],
        deadline,
        None,
    )
    .map(|raw| {
        String::from_utf8_lossy(&raw)
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(String::from)
            .collect()
    })
    .unwrap_or_default();

    let raw_diff = git_output(root, &["diff", "-U3", base, "--"], deadline, None)
        .map(|raw| String::from_utf8_lossy(&raw).into_owned())
        .unwrap_or_default();
    let (diff_excerpt, diff_truncated) = if raw_diff.len() > MAX_PACKET_DIFF_BYTES {
        let mut end = MAX_PACKET_DIFF_BYTES;
        while end > 0 && !raw_diff.is_char_boundary(end) {
            end -= 1;
        }
        (raw_diff[..end].to_string(), true)
    } else {
        (raw_diff, false)
    };

    // Impact blast radius + missing TARMAQ co-changes
    let changed_set: BTreeSet<&str> = changed_files.iter().map(String::as_str).collect();
    let graph = RepoGraph::load_or_build(root);
    let commits = conventions::load_repo_commits(root, 200);
    let cochange = CochangeIndex::from_commits(&commits);
    let all_files: Vec<String> = graph.nodes.keys().cloned().collect();

    let mut impact_targets = Vec::new();
    let mut seen_impact = BTreeSet::new();
    for file in &changed_files {
        if is_test_path(file) || !is_source_path(file) {
            continue;
        }
        for hit in rank_impact(&graph, &cochange, &all_files, file, 5, ImpactMode::Combined) {
            if !changed_set.contains(hit.path.as_str()) && seen_impact.insert(hit.path.clone()) {
                impact_targets.push(format!(
                    "{} (score={:.2}, {})",
                    hit.path,
                    hit.score,
                    hit.reasons.join("+")
                ));
            }
        }
    }
    impact_targets.truncate(10);

    let missing_cochanges: Vec<String> = conventions::tarmaq_query(&commits, &changed_files, 8)
        .into_iter()
        .filter(|r| !changed_set.contains(r.path.as_str()))
        .map(|r| {
            format!(
                "{} (conf={:.0}%, support={})",
                r.path,
                r.confidence * 100.0,
                r.support
            )
        })
        .collect();

    ReviewPacket {
        base: base.to_string(),
        head_sha,
        tree_sha256: pre.tree_sha256.clone(),
        policy_sha256,
        passed: pre.passed(),
        changed_files,
        prod_loc: pre.churn.prod_loc,
        test_loc: pre.churn.test_loc,
        doc_loc: pre.churn.doc_loc,
        blocking: pre.blocking,
        warnings: pre.warnings,
        not_checked: pre.not_checked,
        impact_targets,
        missing_cochanges,
        demoted_rules,
        diff_excerpt,
        diff_truncated,
    }
}

/// Formats a [`ReviewPacket`] as JSON or concise Markdown for an L3 critic or PR reviewer.
pub fn format_review_packet(packet: &ReviewPacket, as_json: bool) -> String {
    if as_json {
        let doc = json!({
            "schema": "loki.dev/review-packet/v1",
            "base": packet.base,
            "head_sha": packet.head_sha,
            "tree_sha256": packet.tree_sha256,
            "policy_sha256": packet.policy_sha256,
            "passed": packet.passed,
            "churn": {
                "files": packet.changed_files.len(),
                "prod_loc": packet.prod_loc,
                "test_loc": packet.test_loc,
                "doc_loc": packet.doc_loc,
            },
            "changed_files": packet.changed_files,
            "blocking": packet.blocking,
            "warnings": packet.warnings,
            "not_checked": packet.not_checked,
            "impact_targets": packet.impact_targets,
            "missing_cochanges": packet.missing_cochanges,
            "demoted_rules": packet.demoted_rules,
            "diff_truncated": packet.diff_truncated,
            "diff_excerpt": packet.diff_excerpt,
        });
        return serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".into());
    }

    let mut out = String::new();
    out.push_str(&format!(
        "# Loki L3 Review Packet ({} -> {})\n\n",
        packet.base,
        &packet.head_sha[..packet.head_sha.len().min(12)]
    ));
    out.push_str(&format!(
        "- Verdict: **{}**\n- Churn: {} files (prod={} LOC, test={} LOC, doc={} LOC)\n- Tree: `{}` | Policy: `{}`\n",
        if packet.passed { "PASS" } else { "BLOCKED" },
        packet.changed_files.len(),
        packet.prod_loc,
        packet.test_loc,
        packet.doc_loc,
        &packet.tree_sha256[..packet.tree_sha256.len().min(12)],
        &packet.policy_sha256[..packet.policy_sha256.len().min(12)],
    ));
    if !packet.blocking.is_empty() {
        out.push_str("\n## Blocking Findings\n");
        for item in &packet.blocking {
            out.push_str(&format!("- {item}\n"));
        }
    }
    if !packet.warnings.is_empty() {
        out.push_str("\n## Advisories\n");
        for item in packet.warnings.iter().take(15) {
            out.push_str(&format!("- {item}\n"));
        }
    }
    if !packet.impact_targets.is_empty() {
        out.push_str("\n## Untouched Impact Blast Radius\n");
        for item in &packet.impact_targets {
            out.push_str(&format!("- {item}\n"));
        }
    }
    if !packet.missing_cochanges.is_empty() {
        out.push_str("\n## Missing Historical Co-Changes (TARMAQ)\n");
        for item in &packet.missing_cochanges {
            out.push_str(&format!("- {item}\n"));
        }
    }
    if !packet.not_checked.is_empty() {
        out.push_str("\n## NOT CHECKED Gaps\n");
        for item in &packet.not_checked {
            out.push_str(&format!("- {item}\n"));
        }
    }
    if !packet.demoted_rules.is_empty() {
        out.push_str(&format!(
            "\n## Demoted Rules (`rules.warn`)\n- {}\n",
            packet.demoted_rules.join(", ")
        ));
    }
    if !packet.diff_excerpt.is_empty() {
        out.push_str("\n## Diff Excerpt\n```diff\n");
        out.push_str(&packet.diff_excerpt);
        if !packet.diff_excerpt.ends_with('\n') {
            out.push('\n');
        }
        if packet.diff_truncated {
            out.push_str("... [truncated at 32 KiB]\n");
        }
        out.push_str("```\n");
    }
    out
}

/// Zero-init repository audit summary (`loki audit`).
#[derive(Debug, Clone, Default)]
pub struct AuditReport {
    pub files_scanned: usize,
    pub prod_files: usize,
    pub test_files: usize,
    pub total_sloc: usize,
    pub erosion_index: f64,
    pub cc_hotspots: Vec<String>,
    pub gauge_hotspots: Vec<String>,
    pub clone_findings: Vec<String>,
    pub security_findings: Vec<String>,
    pub design_slop_findings: Vec<String>,
    pub durability_findings: Vec<String>,
}

fn walk_audit_files(root: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        if files.len() >= MAX_AUDIT_FILES {
            break;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut sorted: Vec<_> = entries.flatten().collect();
        sorted.sort_by_key(|e| e.file_name());
        for entry in sorted {
            if files.len() >= MAX_AUDIT_FILES {
                break;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            let path = entry.path();
            let name = entry.file_name();
            let name_s = name.to_string_lossy();
            if ft.is_dir() {
                if !name_s.starts_with('.') && !AUDIT_SKIP_DIRS.contains(&name_s.as_ref()) {
                    stack.push(path);
                }
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            let rel = path
                .strip_prefix(root)
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default();
            if is_source_path(&rel)
                && std::fs::metadata(&path).is_ok_and(|m| m.len() <= MAX_AUDIT_FILE_BYTES)
            {
                files.push(path);
            }
        }
    }
    files
}

/// Runs a zero-init, read-only health audit on any directory without requiring `loki init`.
pub fn run_repo_audit(root: &Path) -> AuditReport {
    let mut rep = AuditReport::default();
    let mut prod_pairs: Vec<(String, String)> = Vec::new();

    for abs in walk_audit_files(root) {
        let Ok(rel_path) = abs.strip_prefix(root) else {
            continue;
        };
        let rel = rel_path.to_string_lossy().replace('\\', "/");
        let Ok(text) = std::fs::read_to_string(&abs) else {
            continue;
        };
        rep.files_scanned += 1;
        let sloc = text.lines().filter(|l| !l.trim().is_empty()).count();
        rep.total_sloc += sloc;

        if is_test_path(&rel) {
            rep.test_files += 1;
            continue;
        }
        rep.prod_files += 1;

        rep.gauge_hotspots.extend(cc_gauge::check_cc_gauge(
            &rel,
            &text,
            cc_gauge::DEFAULT_GAUGE_CC_LIMIT,
        ));
        rep.clone_findings
            .extend(hdc_clone::find_hdc_clones(&rel, &text));
        if let Ok(sec_hits) =
            rules::content_rule_violations(&[(rel.clone(), String::new(), text.clone())], true)
        {
            rep.security_findings.extend(sec_hits);
        }
        let (ds_b, ds_w) = design_slop::check_design_slop(root, &rel, None, &text);
        rep.design_slop_findings.extend(ds_b);
        rep.design_slop_findings.extend(ds_w);
        let (df_b, df_w) = crate::dataflow::check_dataflow(&rel, None, &text);
        rep.security_findings.extend(df_b);
        rep.design_slop_findings.extend(df_w);
        rep.durability_findings
            .extend(crash_prefix::check_unprotected_persistence(&rel, &text));
        prod_pairs.push((rel, text));
    }

    if !prod_pairs.is_empty()
        && let Ok(measured) = slop::slop_measure(root, &prod_pairs, Deadline::after(20.0))
    {
        rep.erosion_index = measured
            .get("metrics")
            .and_then(|m| m.get("eroded_share"))
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0);
        if let Some(hotspots) = measured.get("hotspots").and_then(|v| v.as_array()) {
            for h in hotspots {
                let path = h.get("path").and_then(|v| v.as_str()).unwrap_or("");
                let line = h
                    .get("lines")
                    .and_then(|v| v.as_array())
                    .and_then(|a| a.first())
                    .and_then(|v| v.as_u64())
                    .unwrap_or(1);
                let name = h.get("function").and_then(|v| v.as_str()).unwrap_or("");
                let cc = h.get("complexity").and_then(|v| v.as_u64()).unwrap_or(0);
                let sloc = h.get("sloc").and_then(|v| v.as_u64()).unwrap_or(0);
                rep.cc_hotspots
                    .push(format!("{path}:{line}: `{name}` CC={cc} ({sloc} SLOC)"));
            }
        }
    }
    rep
}

/// Formats an [`AuditReport`] as JSON or human-readable terminal output.
pub fn format_audit_report(rep: &AuditReport, as_json: bool) -> String {
    if as_json {
        let doc = json!({
            "schema": "loki.dev/audit/v1",
            "files_scanned": rep.files_scanned,
            "prod_files": rep.prod_files,
            "test_files": rep.test_files,
            "total_sloc": rep.total_sloc,
            "erosion_index": (rep.erosion_index * 10_000.0).round() / 10_000.0,
            "counts": {
                "cc_hotspots": rep.cc_hotspots.len(),
                "gauge_hotspots": rep.gauge_hotspots.len(),
                "clones": rep.clone_findings.len(),
                "security": rep.security_findings.len(),
                "design_slop": rep.design_slop_findings.len(),
                "durability": rep.durability_findings.len(),
            },
            "cc_hotspots": rep.cc_hotspots,
            "gauge_hotspots": rep.gauge_hotspots,
            "clone_findings": rep.clone_findings,
            "security_findings": rep.security_findings,
            "design_slop_findings": rep.design_slop_findings,
            "durability_findings": rep.durability_findings,
        });
        return serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".into());
    }

    let mut out = String::new();
    out.push_str(&format!(
        "Loki Zero-Init Repo Audit\n\
         - Files scanned: {} (prod={}, test={}, {} SLOC)\n\
         - Erosion index (CC > 10 mass): {:.4}\n\
         - Findings: cc_hotspots={} | cc_gauge={} | clones={} | security={} | design_slop={} | durability={}\n",
        rep.files_scanned,
        rep.prod_files,
        rep.test_files,
        rep.total_sloc,
        rep.erosion_index,
        rep.cc_hotspots.len(),
        rep.gauge_hotspots.len(),
        rep.clone_findings.len(),
        rep.security_findings.len(),
        rep.design_slop_findings.len(),
        rep.durability_findings.len(),
    ));
    let mut append_top = |label: &str, items: &[String]| {
        if items.is_empty() {
            return;
        }
        out.push_str(&format!("\n{label} ({}):\n", items.len()));
        for item in items.iter().take(8) {
            out.push_str(&format!("  - {item}\n"));
        }
    };
    append_top("Security", &rep.security_findings);
    append_top("Complexity Hotspots", &rep.cc_hotspots);
    append_top("CC-Gauge Folding", &rep.gauge_hotspots);
    append_top("Design Slop", &rep.design_slop_findings);
    append_top("Clones", &rep.clone_findings);
    append_top("Crash-Prefix Durability", &rep.durability_findings);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_init_audit_scores_repo_without_loki_config() {
        let dir = tempfile::tempdir().expect("tempdir");
        let src = dir.path().join("src");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(
            src.join("app.py"),
            "class Old(object):\n    pass\ndef load_secret(p):\n    try:\n        return open(p).read()\n    except OSError:\n        return None\n",
        )
        .unwrap();
        let rep = run_repo_audit(dir.path());
        assert_eq!(rep.prod_files, 1);
        assert!(rep.design_slop_findings.len() >= 2);
        let text = format_audit_report(&rep, false);
        assert!(text.contains("Loki Zero-Init Repo Audit"));
    }
}
