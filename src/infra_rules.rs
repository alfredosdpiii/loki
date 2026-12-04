//! Deterministic CI, Dockerfile, and security-hygiene rules distilled from 398 `~/attic` PRs:
//! - `loki/gha-persist-credentials`: `actions/checkout` without `persist-credentials: false`.
//! - `loki/trivyignore-no-expiry`: `.trivyignore*` CVE entry without an `exp:YYYY-MM-DD` date.
//! - `loki/branch-name`: validates current branch against repo branch-name workflow conventions.
//! - `loki/dockerfile-missing-copy`: local sibling package imported by a Python service but omitted
//!   from its `Dockerfile` `COPY` instructions.

use crate::py;
use regex::Regex;
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::LazyLock;

const DEFAULT_BRANCH_PREFIXES: [&str; 12] = [
    "feat/",
    "fix/",
    "chore/",
    "hotfix/",
    "refactor/",
    "docs/",
    "test/",
    "ci/",
    "build/",
    "perf/",
    "release/",
    "wt/",
];

const EXEMPT_BRANCHES: [&str; 5] = ["main", "master", "dev", "develop", "HEAD"];

static TRIVY_CVE_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^\s*(?:CVE-\d{4}-\d+|GHSA-[A-Za-z0-9-]+)").ok());
static TRIVY_EXP_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\bexp:\d{4}-\d{2}-\d{2}\b").ok());
static PY_IMPORT_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^\s*(?:from|import)\s+([A-Za-z_][A-Za-z0-9_]*)\b").ok());

fn added_lines<'a>(before: Option<&'a str>, after: &'a str) -> Vec<(usize, &'a str)> {
    let after_lines: Vec<&str> = after.lines().collect();
    let Some(old) = before else {
        return after_lines
            .into_iter()
            .enumerate()
            .map(|(i, l)| (i + 1, l))
            .collect();
    };
    let before_lines: Vec<&str> = old.lines().collect();
    let mut added = Vec::new();
    for (tag, _, _, j1, j2) in py::opcodes(&before_lines, &after_lines) {
        if tag == "equal" {
            continue;
        }
        for (offset, line) in after_lines[j1..j2].iter().enumerate() {
            added.push((j1 + offset + 1, *line));
        }
    }
    added
}

fn check_gha_checkout_credentials(path: &str, before: Option<&str>, after: &str) -> Vec<String> {
    let is_workflow =
        path.contains(".github/workflows/") && (path.ends_with(".yml") || path.ends_with(".yaml"));
    if !is_workflow {
        return Vec::new();
    }
    let all_lines: Vec<&str> = after.lines().collect();
    let mut findings = Vec::new();

    for (line_no, line) in added_lines(before, after) {
        if !line.contains("uses:") || !line.contains("actions/checkout") {
            continue;
        }
        let end = (line_no + 8).min(all_lines.len());
        let mut has_persist_false = false;
        for next in &all_lines[line_no..end] {
            let trimmed = next.trim();
            if trimmed.starts_with("- ") {
                break;
            }
            if trimmed.starts_with("persist-credentials:") && trimmed.contains("false") {
                has_persist_false = true;
                break;
            }
        }
        if !has_persist_false {
            findings.push(format!(
                "{path}:{line_no}: loki/gha-persist-credentials: `actions/checkout` defaults to `persist-credentials: true` \
                 (leaks job token into `.git/config`) | Fix: add `with: {{ persist-credentials: false }}`."
            ));
        }
    }
    findings
}

fn check_trivyignore_expiry(path: &str, before: Option<&str>, after: &str) -> Vec<String> {
    let file_name = Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    if !file_name.starts_with(".trivyignore") {
        return Vec::new();
    }
    let mut findings = Vec::new();
    for (line_no, line) in added_lines(before, after) {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let is_cve = TRIVY_CVE_RE.as_ref().is_some_and(|re| re.is_match(trimmed));
        let has_exp = TRIVY_EXP_RE.as_ref().is_some_and(|re| re.is_match(trimmed));
        if is_cve && !has_exp {
            findings.push(format!(
                "{path}:{line_no}: loki/trivyignore-no-expiry: CVE exception `{trimmed}` has no `exp:YYYY-MM-DD` expiry \
                 | Fix: append `exp:YYYY-MM-DD` (<=90 days) so exceptions cannot linger forever."
            ));
        }
    }
    findings
}

/// Write-time GitHub Actions & `.trivyignore` security rules (`<2 ms`).
pub fn check_infra_write_rules(path: &str, before: Option<&str>, after: &str) -> Vec<String> {
    let mut out = check_gha_checkout_credentials(path, before, after);
    out.extend(check_trivyignore_expiry(path, before, after));
    out
}

fn repo_has_branch_name_workflow(root: &Path) -> bool {
    let wf_dir = root.join(".github/workflows");
    let Ok(entries) = std::fs::read_dir(&wf_dir) else {
        return false;
    };
    for entry in entries.flatten() {
        if let Ok(raw) = std::fs::read_to_string(entry.path())
            && raw.to_ascii_lowercase().contains("branch name check")
        {
            return true;
        }
    }
    false
}

/// Validates `branch` when the repository enforces a `Branch Name Check` workflow.
pub fn check_branch_name(root: &Path, branch: &str) -> Vec<String> {
    let trimmed = branch.trim();
    if trimmed.is_empty()
        || EXEMPT_BRANCHES.contains(&trimmed)
        || !repo_has_branch_name_workflow(root)
    {
        return Vec::new();
    }
    let ok = DEFAULT_BRANCH_PREFIXES
        .iter()
        .any(|prefix| trimmed.starts_with(prefix))
        || trimmed.contains("CU-");
    if ok {
        return Vec::new();
    }
    vec![format!(
        "loki/branch-name: branch `{trimmed}` does not match repo `Branch Name Check` convention \
         | Fix: rename branch with a standard prefix (e.g. `feat/...`, `fix/...`, `chore/...`, or `CU-...`)."
    )]
}

fn dockerfile_copies_package(dockerfile: &str, pkg: &str) -> bool {
    for line in dockerfile.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("COPY ") && !trimmed.starts_with("ADD ") {
            continue;
        }
        if trimmed.contains(&format!("{pkg}/"))
            || trimmed.contains(&format!(" {pkg} "))
            || trimmed.starts_with("COPY . ")
            || trimmed.starts_with("COPY ./ ")
        {
            return true;
        }
    }
    false
}

fn imported_local_packages(parent_dir: &Path, source: &str) -> BTreeSet<String> {
    let mut pkgs = BTreeSet::new();
    let Some(re) = PY_IMPORT_RE.as_ref() else {
        return pkgs;
    };
    for line in source.lines() {
        if let Some(cap) = re.captures(line)
            && let Some(m) = cap.get(1)
        {
            let pkg = m.as_str();
            if parent_dir.join(pkg).is_dir() {
                pkgs.insert(pkg.to_string());
            }
        }
    }
    pkgs
}

/// Checks changed Python service files for local sibling imports missing from `Dockerfile` `COPY`.
pub fn check_dockerfile_missing_copy(root: &Path, changed_files: &[String]) -> Vec<String> {
    let mut findings = Vec::new();
    for rel in changed_files {
        if !rel.ends_with(".py") {
            continue;
        }
        let abs = root.join(rel);
        let Some(service_dir) = abs.parent() else {
            continue;
        };
        let Some(parent_dir) = service_dir.parent() else {
            continue;
        };
        let dockerfile_path = parent_dir.join("Dockerfile");
        let Ok(dockerfile) = std::fs::read_to_string(&dockerfile_path) else {
            continue;
        };
        let Ok(source) = std::fs::read_to_string(&abs) else {
            continue;
        };
        let own_pkg = service_dir
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("");
        for pkg in imported_local_packages(parent_dir, &source) {
            if pkg != own_pkg && !dockerfile_copies_package(&dockerfile, &pkg) {
                findings.push(format!(
                    "{rel}:1: loki/dockerfile-missing-copy: imports local package `{pkg}` which is not copied \
                     by `{}` | Fix: add `COPY {pkg}/ ./{pkg}/` to the service Dockerfile stage.",
                    dockerfile_path
                        .strip_prefix(root)
                        .unwrap_or(&dockerfile_path)
                        .display()
                ));
            }
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_gha_checkout_and_trivyignore_without_expiry() {
        let gha = "steps:\n  - uses: actions/checkout@v4\n  - run: docker build .\n";
        let gha_hits = check_infra_write_rules(".github/workflows/build.yml", Some(""), gha);
        assert_eq!(gha_hits.len(), 1);
        assert!(gha_hits[0].contains("loki/gha-persist-credentials"));

        let gha_ok =
            "steps:\n  - uses: actions/checkout@v4\n    with:\n      persist-credentials: false\n";
        assert!(
            check_infra_write_rules(".github/workflows/build.yml", Some(""), gha_ok).is_empty()
        );

        let trivy = "CVE-2026-78661\nCVE-2026-11111 exp:2026-06-01\n";
        let trivy_hits = check_infra_write_rules(".trivyignore-milvus", Some(""), trivy);
        assert_eq!(trivy_hits.len(), 1);
        assert!(trivy_hits[0].contains("loki/trivyignore-no-expiry"));
    }

    #[test]
    fn flags_dockerfile_missing_copy_and_bad_branch_name() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("backend/auth_service")).expect("mkdir");
        std::fs::create_dir_all(dir.path().join("backend/adapters")).expect("mkdir");
        std::fs::create_dir_all(dir.path().join(".github/workflows")).expect("mkdir");
        std::fs::write(
            dir.path().join("backend/Dockerfile"),
            "FROM python:3.12\nCOPY auth_service/ ./auth_service/\n",
        )
        .expect("write dockerfile");
        std::fs::write(
            dir.path().join("backend/auth_service/main.py"),
            "from adapters.okta import client\n",
        )
        .expect("write main.py");
        std::fs::write(
            dir.path().join(".github/workflows/check.yml"),
            "name: Branch Name Check\n",
        )
        .expect("write wf");

        let copy_hits =
            check_dockerfile_missing_copy(dir.path(), &["backend/auth_service/main.py".into()]);
        assert_eq!(copy_hits.len(), 1);
        assert!(copy_hits[0].contains("loki/dockerfile-missing-copy"));
        assert!(copy_hits[0].contains("adapters"));

        let branch_hits = check_branch_name(dir.path(), "my-random-branch");
        assert_eq!(branch_hits.len(), 1);
        assert!(branch_hits[0].contains("loki/branch-name"));
        assert!(check_branch_name(dir.path(), "feat/add-broker").is_empty());
    }
}
