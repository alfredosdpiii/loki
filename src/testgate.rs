//! Deterministic stop-gate verification: runs project tests and enforces a coverage floor on
//! newly added modules before an agent can finish a turn (`loki verify`).

use crate::CheckError;
use crate::config::Config;
use crate::git::git_output;
use crate::proc::{self, Deadline};
use crate::run::Report;
use serde_json::Value;
use std::collections::BTreeSet;
use std::io::BufRead;
use std::path::{Path, PathBuf};

const MIN_COVERAGE_PCT: usize = 75;
const MAX_STOP_RETRIES: usize = 2;
const FAILURE_TAIL_LINES: usize = 20;
const MAX_STOP_STRUCTURAL_FINDINGS: usize = 3;

pub(crate) fn is_test_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.contains("/test/")
        || lower.contains("/tests/")
        || lower.contains("/__tests__/")
        || lower.contains("/test_")
        || lower.starts_with("test/")
        || lower.starts_with("tests/")
        || lower.starts_with("test_")
        || lower.contains("_test.")
        || lower.contains(".test.")
        || lower.contains(".spec.")
}

pub(crate) fn is_source_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    [
        ".py", ".rs", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".go", ".ex", ".exs",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext))
}

fn changed_files(root: &Path, deadline: Deadline) -> Vec<String> {
    let Ok(raw) = git_output(root, &["status", "--porcelain", "-uall"], deadline, None) else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&raw);
    let mut files = Vec::new();
    for line in text.lines() {
        if line.len() < 4 {
            continue;
        }
        let status = &line[..2];
        if status.contains('D') {
            continue;
        }
        let path = line[3..].trim().trim_matches('"');
        if !path.is_empty() && !path.starts_with(".loki/") {
            files.push(path.to_string());
        }
    }
    files
}

fn repo_has_tests(root: &Path, changed: &[String], deadline: Deadline) -> bool {
    if changed.iter().any(|p| is_test_path(p)) {
        return true;
    }
    let Ok(raw) = git_output(root, &["ls-files"], deadline, None) else {
        return false;
    };
    String::from_utf8_lossy(&raw).lines().any(is_test_path)
}

fn parse_command_entry(value: &Value) -> Option<Vec<String>> {
    let parts: Vec<String> = value
        .as_array()?
        .iter()
        .filter_map(Value::as_str)
        .map(String::from)
        .collect();
    (!parts.is_empty()).then_some(parts)
}

fn configured_contract_commands(config: &Config) -> Vec<Vec<String>> {
    let Some(cmds) = config
        .get("commands")
        .and_then(|c| c.get("contract"))
        .and_then(Value::as_array)
    else {
        return Vec::new();
    };
    cmds.iter().filter_map(parse_command_entry).collect()
}

fn abs_path_str(path: &Path) -> String {
    std::path::absolute(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .to_string_lossy()
        .into_owned()
}

fn has_broken_shebang(script: &Path) -> bool {
    let Ok(file) = std::fs::File::open(script) else {
        return false;
    };
    let mut first_line = Vec::new();
    if std::io::BufReader::new(file)
        .read_until(b'\n', &mut first_line)
        .is_err()
    {
        return false;
    }
    let line = String::from_utf8_lossy(&first_line);
    let Some(rest) = line.strip_prefix("#!") else {
        return false;
    };
    let Some(interp) = rest.split_whitespace().next() else {
        return false;
    };
    if interp == "/usr/bin/env" {
        return false;
    }
    let interp_path = Path::new(interp);
    interp_path.is_absolute() && !interp_path.exists()
}

pub(crate) fn venv_pytest_cmd(venv_dir: &Path) -> Option<Vec<String>> {
    let exe = venv_dir.join("bin/pytest");
    if !exe.is_file() {
        return None;
    }
    if has_broken_shebang(&exe) {
        for py in ["bin/python", "bin/python3"] {
            let candidate = venv_dir.join(py);
            if candidate.is_file() {
                return Some(vec![abs_path_str(&candidate), "-m".into(), "pytest".into()]);
            }
        }
    }
    Some(vec![abs_path_str(&exe)])
}

pub(crate) fn python_pytest_cmd(root: &Path) -> Option<Vec<String>> {
    for prefix in [".venv", "venv"] {
        if let Some(cmd) = venv_pytest_cmd(&root.join(prefix)) {
            return Some(cmd);
        }
    }
    if let Some(venv) = std::env::var_os("VIRTUAL_ENV")
        && let Some(cmd) = venv_pytest_cmd(Path::new(&venv))
    {
        return Some(cmd);
    }
    if proc::which("uv").is_some()
        && (root.join("uv.lock").is_file() || root.join("pyproject.toml").is_file())
    {
        return Some(vec!["uv".into(), "run".into(), "pytest".into()]);
    }
    if proc::which("pytest").is_some() {
        return Some(vec!["pytest".into()]);
    }
    None
}

fn pytest_supports_cov(root: &Path, cmd: &[String], deadline: Deadline) -> bool {
    let mut probe = cmd.to_vec();
    probe.push("--help".into());
    let Ok(timeout) = deadline.capped(4.0).timeout() else {
        return false;
    };
    proc::run(&probe, root, None, &[], timeout)
        .is_ok_and(|out| proc::text(&out.stdout).contains("--cov-branch"))
}

pub(crate) fn has_real_npm_script(root: &Path, script: &str) -> bool {
    let Ok(raw) = std::fs::read_to_string(root.join("package.json")) else {
        return false;
    };
    let Ok(pkg) = serde_json::from_str::<Value>(&raw) else {
        return false;
    };
    let Some(cmd) = pkg
        .get("scripts")
        .and_then(|s| s.get(script))
        .and_then(Value::as_str)
    else {
        return false;
    };
    !cmd.trim().is_empty() && (script != "test" || !cmd.contains("no test specified"))
}

fn has_real_npm_test_script(root: &Path) -> bool {
    has_real_npm_script(root, "test")
}

pub(crate) fn js_test_cmd(root: &Path) -> Option<Vec<String>> {
    let vitest = root.join("node_modules/.bin/vitest");
    if vitest.is_file() {
        return Some(vec![vitest.to_string_lossy().into_owned(), "run".into()]);
    }
    let jest = root.join("node_modules/.bin/jest");
    if jest.is_file() {
        return Some(vec![jest.to_string_lossy().into_owned()]);
    }
    if !has_real_npm_test_script(root) {
        return None;
    }
    if (root.join("bun.lockb").is_file() || root.join("bun.lock").is_file())
        && proc::which("bun").is_some()
    {
        return Some(vec!["bun".into(), "test".into()]);
    }
    if root.join("pnpm-lock.yaml").is_file() && proc::which("pnpm").is_some() {
        return Some(vec!["pnpm".into(), "test".into()]);
    }
    if proc::which("npm").is_some() {
        return Some(vec!["npm".into(), "test".into()]);
    }
    None
}

fn is_js_or_ts_path(path: &str) -> bool {
    [".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"]
        .iter()
        .any(|ext| path.ends_with(ext))
}

fn elixir_has_ready_dialyzer_plt(root: &Path) -> bool {
    if !root.join("_build/dev/lib/dialyxir/ebin").is_dir() {
        return false;
    }
    let Ok(entries) = std::fs::read_dir(root.join("_build/dev")) else {
        return false;
    };
    entries
        .flatten()
        .any(|entry| entry.path().extension().and_then(|e| e.to_str()) == Some("plt"))
}

fn run_optional_elixir_dialyzer(
    root: &Path,
    changed: &[String],
    deadline: Deadline,
    blocking: &mut Vec<String>,
) {
    let has_elixir = changed
        .iter()
        .any(|p| p.ends_with(".ex") || p.ends_with(".exs"));
    if !has_elixir || !root.join("mix.exs").is_file() || !elixir_has_ready_dialyzer_plt(root) {
        return;
    }
    let Ok(timeout) = deadline.timeout() else {
        return;
    };
    let cmd = vec![
        "mix".to_string(),
        "dialyzer".into(),
        "--format".into(),
        "short".into(),
    ];
    if let Ok(out) = proc::run(&cmd, root, None, &[], timeout)
        && out.code != 0
    {
        let tail = failure_tail(&proc::text(&out.stdout), &proc::text(&out.stderr));
        blocking.push(format!(
            "loki/dialyzer-error: `mix dialyzer` exited {}\n{tail}",
            out.code
        ));
    }
}

fn detect_test_command(
    root: &Path,
    changed: &[String],
    deadline: Deadline,
) -> Option<(Vec<String>, bool)> {
    let has_py = changed.iter().any(|p| p.ends_with(".py"));
    if has_py && let Some(mut cmd) = python_pytest_cmd(root) {
        let cov = pytest_supports_cov(root, &cmd, deadline);
        cmd.push("-q".into());
        if cov {
            cmd.extend([
                "--cov=.".into(),
                "--cov-branch".into(),
                "--cov-report=term-missing".into(),
            ]);
        }
        return Some((cmd, cov));
    }
    if changed.iter().any(|p| p.ends_with(".rs")) && root.join("Cargo.toml").is_file() {
        return Some((vec!["cargo".into(), "test".into(), "--lib".into()], false));
    }
    if changed.iter().any(|p| p.ends_with(".go")) && root.join("go.mod").is_file() {
        return Some((vec!["go".into(), "test".into(), "./...".into()], false));
    }
    if changed
        .iter()
        .any(|p| p.ends_with(".ex") || p.ends_with(".exs"))
        && root.join("mix.exs").is_file()
        && proc::which("mix").is_some()
    {
        return Some((vec!["mix".into(), "test".into()], false));
    }
    if changed.iter().any(|p| is_js_or_ts_path(p)) && root.join("package.json").is_file() {
        return js_test_cmd(root).map(|cmd| (cmd, false));
    }
    None
}

fn failure_tail(stdout: &str, stderr: &str) -> String {
    let combined: Vec<&str> = stdout
        .lines()
        .chain(stderr.lines())
        .filter(|l| !l.trim().is_empty())
        .collect();
    let start = combined.len().saturating_sub(FAILURE_TAIL_LINES);
    combined[start..].join("\n")
}

/// Parses `pytest --cov --cov-report=term-missing` rows for files in `targets` below `MIN_COVERAGE_PCT`.
pub fn parse_low_coverage(stdout: &str, targets: &BTreeSet<String>) -> Vec<String> {
    let mut findings = Vec::new();
    for raw in stdout.lines() {
        let cols: Vec<&str> = raw.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let file = cols[0].trim_start_matches("./");
        if !targets.contains(file) {
            continue;
        }
        let Some((pct_idx, pct)) = cols.iter().enumerate().find_map(|(i, c)| {
            c.strip_suffix('%')
                .and_then(|n| n.parse::<usize>().ok())
                .map(|v| (i, v))
        }) else {
            continue;
        };
        if pct < MIN_COVERAGE_PCT {
            let missing = cols.get(pct_idx + 1..).unwrap_or(&[]).join(" ");
            let detail = if missing.is_empty() {
                String::new()
            } else {
                format!("; uncovered lines: {missing}")
            };
            findings.push(format!(
                "{file}:1: loki/low-test-coverage: {pct}% coverage (minimum {MIN_COVERAGE_PCT}%){detail}"
            ));
        }
    }
    findings
}

fn stop_retry_path(root: &Path, deadline: Deadline) -> Option<PathBuf> {
    let raw = git_output(root, &["rev-parse", "--absolute-git-dir"], deadline, None).ok()?;
    let dir = PathBuf::from(String::from_utf8_lossy(&raw).trim());
    Some(dir.join("loki-stop-attempts"))
}

fn read_stop_retries(path: &Path) -> usize {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .unwrap_or(0)
}

fn write_stop_retries(path: &Path, count: usize) {
    let _ = std::fs::write(path, format!("{count}\n"));
}

fn run_configured_contracts(root: &Path, cmds: &[Vec<String>], deadline: Deadline) -> Vec<String> {
    let mut blocking = Vec::new();
    for cmd in cmds {
        let Ok(timeout) = deadline.timeout() else {
            break;
        };
        match proc::run(cmd, root, None, &[], timeout) {
            Ok(out) if out.code == 0 => {}
            Ok(out) => {
                let tail = failure_tail(&proc::text(&out.stdout), &proc::text(&out.stderr));
                blocking.push(format!(
                    "loki/test-failure: `{}` exited {}\n{tail}",
                    cmd.join(" "),
                    out.code
                ));
                break;
            }
            Err(err) => {
                blocking.push(format!("loki/test-failure: `{}`: {err}", cmd.join(" ")));
                break;
            }
        }
    }
    blocking
}

fn run_detected_tests(
    root: &Path,
    cmd: &[String],
    has_cov: bool,
    prod_changed: &BTreeSet<String>,
    deadline: Deadline,
    blocking: &mut Vec<String>,
    warnings: &mut Vec<String>,
) -> Result<(), CheckError> {
    let timeout = deadline.timeout()?;
    match proc::run(cmd, root, None, &[], timeout) {
        Ok(out) if out.code == 0 => {
            if has_cov {
                let stdout = proc::text(&out.stdout);
                blocking.extend(parse_low_coverage(&stdout, prod_changed));
            }
        }
        Ok(out) => {
            let tail = failure_tail(&proc::text(&out.stdout), &proc::text(&out.stderr));
            blocking.push(format!(
                "loki/test-failure: `{}` exited {}\n{tail}",
                cmd.join(" "),
                out.code
            ));
        }
        Err(err) => warnings.push(format!("NOT CHECKED tests: {err}")),
    }
    Ok(())
}

const WAVE3_RANK_TABLE: &[(&str, u8)] = &[
    (": loki/lossy-error-swallow:", 0),
    (": loki/sibling-deviation:", 1),
    (": loki/temporal-state:", 1),
    (": loki/dict-control-flow:", 1),
    (": loki/bumpy-road:", 2),
    (": loki/data-clump:", 3),
    (": loki/monolith-cohesion:", 4),
];

fn wave3_finding_rank(note: &str) -> u8 {
    WAVE3_RANK_TABLE
        .iter()
        .find_map(|(rule, rank)| note.contains(rule).then_some(*rank))
        .unwrap_or(5)
}

// Runs on its own git deadline: the test run may already have spent the caller's, and a
// failed HEAD read would make every legacy finding look net-new.
fn load_prod_diff_pairs(
    root: &Path,
    prod_changed: &BTreeSet<String>,
) -> Vec<(String, Option<String>, String)> {
    let git_deadline = Deadline::hook();
    let rel_refs: Vec<&str> = prod_changed.iter().map(String::as_str).collect();
    let Ok(base_texts) = crate::git::texts_at(root, "HEAD", &rel_refs, git_deadline) else {
        return Vec::new();
    };
    let mut pairs = Vec::new();
    for rel in prod_changed {
        let Ok(after) = std::fs::read_to_string(root.join(rel)) else {
            continue;
        };
        let before = base_texts.get(rel).filter(|s| !s.is_empty()).cloned();
        pairs.push((rel.clone(), before, after));
    }
    pairs
}

fn check_wave3_structural(root: &Path, prod_changed: &BTreeSet<String>) -> Vec<String> {
    let pairs = load_prod_diff_pairs(root, prod_changed);
    if pairs.is_empty() {
        return Vec::new();
    }
    let loc_map = git_output(root, &["diff", "--numstat", "HEAD"], Deadline::hook(), None)
        .map(|raw| crate::pre_pr::changed_loc_by_file(&String::from_utf8_lossy(&raw)))
        .unwrap_or_default();
    let test_refs = crate::pre_pr::collect_test_refs(root);

    let mut findings = Vec::new();
    for (rel, before, after) in &pairs {
        let file_changed_loc = loc_map
            .get(rel)
            .copied()
            .unwrap_or_else(|| after.lines().filter(|line| !line.trim().is_empty()).count());
        crate::pre_pr::check_wave3_file_levers(
            rel,
            before.as_deref(),
            after,
            file_changed_loc,
            &test_refs,
            &mut findings,
        );
    }
    findings.sort_by(|a, b| {
        wave3_finding_rank(a)
            .cmp(&wave3_finding_rank(b))
            .then_with(|| a.cmp(b))
    });
    findings.truncate(MAX_STOP_STRUCTURAL_FINDINGS);
    findings
}

fn check_unexercised_surface_stop(root: &Path, prod_changed: &BTreeSet<String>) -> Vec<String> {
    let mut findings = Vec::new();
    for (rel, before, after) in load_prod_diff_pairs(root, prod_changed) {
        findings.extend(crate::pre_pr::net_new_structural(
            before.as_deref(),
            crate::cc_gauge::check_unexercised_surface_in_package(root, &rel, &after),
            |prev| crate::cc_gauge::check_unexercised_surface_in_package(root, &rel, prev),
        ));
    }
    findings
}

fn route_stop_findings(
    findings: Vec<String>,
    demoted: bool,
    blocking: &mut Vec<String>,
    warnings: &mut Vec<String>,
) {
    for finding in findings {
        if demoted {
            warnings.push(finding);
        } else if !blocking.iter().any(|b| b.starts_with(&finding)) {
            blocking.push(finding);
        }
    }
}

fn append_stop_churn_warnings(
    root: &Path,
    changed: &[String],
    include_breakdown: bool,
    warnings: &mut Vec<String>,
) {
    let numstat = git_output(root, &["diff", "--numstat", "HEAD"], Deadline::hook(), None)
        .map(|raw| String::from_utf8_lossy(&raw).into_owned())
        .unwrap_or_default();
    let changed_set: BTreeSet<String> = changed.iter().cloned().collect();
    let churn = crate::pre_pr::compute_churn_breakdown_with_untracked(root, &numstat, &changed_set);
    if include_breakdown && churn.total_loc() > 0 {
        warnings.push(format!("loki/churn-breakdown: {}", churn.format_summary()));
    }
    if churn.prod_loc > crate::pre_pr::DEFAULT_WARN_LOC {
        let (_, size_warnings) = crate::pre_pr::evaluate_pr_size_budget(
            &churn,
            crate::pre_pr::DEFAULT_WARN_LOC,
            usize::MAX,
            usize::MAX,
        );
        warnings.extend(size_warnings);
    }
}

/// TDAD-style graph-impact + TARMAQ test selector: maps changed production modules to the
/// existing test files most likely to catch regressions without paying full-suite wall time.
pub fn select_affected_tests(
    root: &Path,
    prod_changed: &BTreeSet<String>,
    changed: &[String],
) -> Vec<String> {
    let mut selected: BTreeSet<String> = changed
        .iter()
        .filter(|p| is_test_path(p) && root.join(p).is_file())
        .cloned()
        .collect();
    if prod_changed.is_empty() {
        return selected.into_iter().collect();
    }
    let graph = crate::graph_jepa::RepoGraph::load_or_build(root);
    let commits = crate::conventions::load_repo_commits(root, 200);
    // Single-commit (bootstrap) repos co-change every file with every other file; skip co-change until >=2 commits exist.
    let has_multi_commit_history = commits.len() >= 2;
    let cochange = if has_multi_commit_history {
        crate::impact::CochangeIndex::from_commits(&commits)
    } else {
        crate::impact::CochangeIndex::default()
    };
    let mut all_files: Vec<String> = graph.nodes.keys().cloned().collect();
    for c in &commits {
        for p in c {
            if !all_files.contains(p) {
                all_files.push(p.clone());
            }
        }
    }
    // Also discover candidate test files in standard test directories so fresh repos without git history match by stem.
    for dir_name in ["tests", "test", "__tests__"] {
        let dir = root.join(dir_name);
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                if entry.path().is_file() {
                    let rel = format!("{dir_name}/{}", entry.file_name().to_string_lossy());
                    if is_test_path(&rel) && !all_files.contains(&rel) {
                        all_files.push(rel);
                    }
                }
            }
        }
    }
    for prod in prod_changed {
        for hit in crate::impact::rank_impact(
            &graph,
            &cochange,
            &all_files,
            prod,
            8,
            crate::impact::ImpactMode::Combined,
        ) {
            if !hit.is_test || !root.join(&hit.path).is_file() {
                continue;
            }
            let cochange_only = hit.reasons.iter().all(|r| *r == "co-change");
            if cochange_only && (!has_multi_commit_history || hit.score < 0.25) {
                continue;
            }
            selected.insert(hit.path);
        }
    }
    if has_multi_commit_history {
        let prod_vec: Vec<String> = prod_changed.iter().cloned().collect();
        for rule in crate::conventions::tarmaq_query(&commits, &prod_vec, 8) {
            if rule.support >= 2 && is_test_path(&rule.path) && root.join(&rule.path).is_file() {
                selected.insert(rule.path);
            }
        }
    }
    selected.into_iter().collect()
}

fn build_affected_test_command(root: &Path, tests: &[String]) -> Option<Vec<String>> {
    if tests.is_empty() {
        return None;
    }
    let py_tests: Vec<&String> = tests.iter().filter(|t| t.ends_with(".py")).collect();
    if !py_tests.is_empty()
        && let Some(mut cmd) = python_pytest_cmd(root)
    {
        cmd.push("-q".into());
        cmd.extend(py_tests.into_iter().cloned());
        return Some(cmd);
    }
    let rs_tests: Vec<String> = tests
        .iter()
        .filter(|t| t.starts_with("tests/") && t.ends_with(".rs"))
        .filter_map(|t| {
            Path::new(t)
                .file_stem()
                .and_then(|s| s.to_str())
                .map(String::from)
        })
        .collect();
    if !rs_tests.is_empty() && root.join("Cargo.toml").is_file() {
        let mut cmd = vec!["cargo".into(), "test".into(), "--locked".into()];
        for stem in rs_tests {
            cmd.push("--test".into());
            cmd.push(stem);
        }
        return Some(cmd);
    }
    let js_tests: Vec<&String> = tests.iter().filter(|t| is_js_or_ts_path(t)).collect();
    if !js_tests.is_empty() && root.join("package.json").is_file() {
        let vitest = root.join("node_modules/.bin/vitest");
        if vitest.is_file() {
            let mut cmd = vec![abs_path_str(&vitest), "run".into()];
            cmd.extend(js_tests.into_iter().cloned());
            return Some(cmd);
        }
    }
    let go_dirs: BTreeSet<String> = tests
        .iter()
        .filter(|t| t.ends_with("_test.go"))
        .map(|t| {
            t.rsplit_once('/')
                .map_or_else(|| ".".into(), |(d, _)| format!("./{d}"))
        })
        .collect();
    if !go_dirs.is_empty() && root.join("go.mod").is_file() {
        let mut cmd = vec!["go".into(), "test".into()];
        cmd.extend(go_dirs);
        return Some(cmd);
    }
    None
}

/// Fast impact-scoped stop-gate (`loki verify --affected`): runs only tests impacted by
/// changed production files (reverse imports + TARMAQ co-change + stem match), falling back
/// to full `verify` when no affected test subset maps.
pub fn verify_affected(
    root: &Path,
    config: &Config,
    deadline: Deadline,
) -> Result<Report, CheckError> {
    let changed = changed_files(root, deadline);
    let prod_changed: BTreeSet<String> = changed
        .iter()
        .filter(|p| is_source_path(p) && !is_test_path(p) && root.join(p).is_file())
        .cloned()
        .collect();
    if prod_changed.is_empty() {
        return Ok(Report::new(Vec::new(), Vec::new()));
    }
    let affected = select_affected_tests(root, &prod_changed, &changed);
    let Some(cmd) = build_affected_test_command(root, &affected) else {
        return verify(root, config, deadline);
    };
    let mut blocking = Vec::new();
    let mut warnings = vec![format!(
        "loki[verify --affected]: running {} impacted test(s): {}",
        affected.len(),
        affected.join(", ")
    )];
    let timeout = deadline.timeout().unwrap_or(20.0);
    match proc::run(&cmd, root, None, &[], timeout) {
        Ok(out) if out.code == 0 => {}
        Ok(out) => {
            let tail = failure_tail(&proc::text(&out.stdout), &proc::text(&out.stderr));
            blocking.push(format!(
                "loki/affected-tests-failed: `{}` exited with {}:\n{tail}",
                cmd.join(" "),
                out.code
            ));
        }
        Err(err) => {
            warnings.push(format!(
                "NOT CHECKED affected-tests: `{}` could not run: {err}",
                cmd.join(" ")
            ));
        }
    }
    if let Some(gd) = crate::run::git_dir_for(root) {
        let mut ledger = crate::obligations::ObligationLedger::load(&gd);
        if ledger.retain_files(&changed) | ledger.prune_resolved_duplicate_symbols(root) {
            let _ = ledger.save(&gd);
        }
        blocking.extend(ledger.commit_blockers());
    }
    Ok(Report::new(blocking, warnings))
}

/// Runs the deterministic test & coverage stop-gate for `root`.
pub fn verify(root: &Path, config: &Config, deadline: Deadline) -> Result<Report, CheckError> {
    let changed = changed_files(root, deadline);
    let prod_changed: BTreeSet<String> = changed
        .iter()
        .filter(|p| is_source_path(p) && !is_test_path(p))
        .cloned()
        .collect();
    if prod_changed.is_empty() {
        return Ok(Report::default());
    }

    let retry_file = stop_retry_path(root, deadline);
    let retries = retry_file.as_deref().map_or(0, read_stop_retries);
    let mut blocking = Vec::new();
    let mut warnings = Vec::new();

    if crate::config::pre_write_security_only(config) {
        let files: Vec<String> = prod_changed
            .iter()
            .filter(|rel| root.join(rel).is_file())
            .cloned()
            .collect();
        if !files.is_empty()
            && let Ok(report) = crate::run::hook(root, &files, None)
        {
            blocking.extend(report.blocking);
        }
    }

    if let Some(gd) = crate::run::git_dir_for(root) {
        let mut ledger = crate::obligations::ObligationLedger::load(&gd);
        if ledger.retain_files(&changed) | ledger.prune_resolved_duplicate_symbols(root) {
            let _ = ledger.save(&gd);
        }
        blocking.extend(ledger.commit_blockers());
    }

    for rel in &prod_changed {
        let abs = root.join(rel);
        if !abs.is_file() {
            continue;
        }
        if rel.ends_with(".py") {
            blocking.extend(crate::witness_probe::run_witness_probes(
                root, "python3", &abs, rel, deadline,
            ));
        } else if rel.ends_with(".mjs") || rel.ends_with(".js") {
            blocking.extend(crate::witness_probe::run_js_witness_probes(
                root, "node", &abs, rel, deadline,
            ));
        }
    }

    let contracts = configured_contract_commands(config);
    if !contracts.is_empty() {
        blocking.extend(run_configured_contracts(root, &contracts, deadline));
    } else if !repo_has_tests(root, &changed, deadline) {
        blocking.push("loki/missing-tests: production modules changed without tests".into());
    } else if let Some((cmd, has_cov)) = detect_test_command(root, &changed, deadline) {
        run_detected_tests(
            root,
            &cmd,
            has_cov,
            &prod_changed,
            deadline,
            &mut blocking,
            &mut warnings,
        )?;
        if blocking.is_empty()
            && let Ok(raw_diff) = git_output(root, &["diff", "-U0", "HEAD"], deadline, None)
        {
            let added = crate::diffcov::parse_diff_added_lines(&String::from_utf8_lossy(&raw_diff));
            let cov_opt = std::fs::read_to_string(root.join("coverage.xml"))
                .ok()
                .map(|raw| crate::diffcov::parse_cobertura_xml(&raw))
                .or_else(|| {
                    std::fs::read_to_string(root.join("lcov.info"))
                        .ok()
                        .map(|raw| crate::diffcov::parse_lcov(&raw))
                });
            if let Some(cov) = cov_opt {
                let rep = crate::diffcov::evaluate_diff_coverage(&added, &cov);
                blocking.extend(crate::diffcov::diff_coverage_violations(
                    &rep,
                    crate::diffcov::DEFAULT_MIN_DIFF_LINE_PCT,
                    crate::diffcov::DEFAULT_MIN_DIFF_BRANCH_PCT,
                ));
            }
        }
        if blocking.is_empty() {
            run_optional_elixir_dialyzer(root, &changed, deadline, &mut blocking);
        }
        if blocking.is_empty() {
            let mut_report = crate::mutate::verify_diff_mutations(
                root,
                config,
                &changed,
                &prod_changed,
                deadline,
            );
            blocking.extend(mut_report.blocking);
            warnings.extend(mut_report.warnings);
        }
    }

    for finding in check_wave3_structural(root, &prod_changed) {
        if !blocking.iter().any(|b| b.starts_with(&finding)) {
            blocking.push(finding);
        }
    }

    route_stop_findings(
        crate::pre_pr::collect_sibling_deviations(root, "HEAD", config, &changed),
        crate::pre_pr::sibling_deviation_demoted(config),
        &mut blocking,
        &mut warnings,
    );
    route_stop_findings(
        check_unexercised_surface_stop(root, &prod_changed),
        crate::pre_pr::unexercised_surface_demoted(config),
        &mut blocking,
        &mut warnings,
    );

    let include_breakdown = blocking.is_empty() || retries < MAX_STOP_RETRIES;
    append_stop_churn_warnings(root, &changed, include_breakdown, &mut warnings);

    if blocking.is_empty() {
        if let Some(ref path) = retry_file {
            write_stop_retries(path, 0);
        }
        return Ok(Report::new(blocking, warnings));
    }
    if retries >= MAX_STOP_RETRIES {
        if let Some(ref path) = retry_file {
            write_stop_retries(path, 0);
        }
        warnings.extend(blocking);
        return Ok(Report::new(Vec::new(), warnings));
    }
    if let Some(ref path) = retry_file {
        write_stop_retries(path, retries + 1);
    }
    Ok(Report::new(blocking, warnings))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pytest_cov_below_floor() {
        let rows = [
            "Name Stmts Miss Branch BrPart Cover Missing",
            "evaluator.py 100 35 40 10 62% 12-18, 44",
            "syntax.py 80 5 20 2 91% 33",
        ]
        .join("\n");
        let targets = BTreeSet::from(["evaluator.py".to_string(), "syntax.py".to_string()]);
        let hits = parse_low_coverage(&rows, &targets);
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert!(hits[0].contains("evaluator.py:1: loki/low-test-coverage: 62%"));
        assert!(hits[0].contains("12-18, 44"));
    }

    #[test]
    fn detects_js_and_elixir_tests() {
        assert!(is_test_path("test/orders_test.exs"));
        assert!(is_test_path("test/support/factory.ex"));
        assert!(is_source_path("lib/orders.ex"));
        assert!(is_source_path("src/app.tsx"));

        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"scripts":{"test":"echo \"Error: no test specified\" && exit 1"}}"#,
        )
        .unwrap();
        assert!(!has_real_npm_test_script(dir.path()));

        std::fs::write(
            dir.path().join("package.json"),
            r#"{"scripts":{"test":"vitest run"}}"#,
        )
        .unwrap();
        assert!(has_real_npm_test_script(dir.path()));
    }
}
