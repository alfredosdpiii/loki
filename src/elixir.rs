//! Elixir analysis (loki.py `elixir_analysis`, `credo_new_violations`, `sobelow_new_violations`,
//! `sobelow_findings`): the `elixir` command's tiers of Mix checks (format, Credo, compile, Sobelow, Dialyzer), and
//! the post-write check of a changed Elixir file: `mix format` on it, plus the Credo issues (and with the `phoenix`
//! rule pack the Sobelow findings) the work tree adds over its committed base. Credo and Sobelow run from the
//! project's compiled dev build on two isolated copies (the base, and the base with the changes), so candidate Mix
//! aliases and configuration never execute.

use crate::config::{self, Config};
use crate::git::{self, FileChange, git_output};
use crate::proc::{self, Deadline};
use crate::py::{self, Counter};
use crate::{CheckError, evidence, resolve};
use serde_json::{Map, Value, json};
use std::path::{Path, PathBuf};
use std::time::Instant;

const SECURITY_LEVELS: [&str; 4] = ["none", "low", "medium", "high"];

use crate::invalid;

fn os(error: &std::io::Error) -> CheckError {
    CheckError::os(error, None)
}

/// `mix_project`: the nearest directory with a `mix.exs` from `path` up to the repository root.
pub fn mix_project(path: &Path, root: &Path) -> Result<Option<PathBuf>, CheckError> {
    let root = resolve(root);
    let mut project = resolve(path.parent().unwrap_or(&root));
    if !project.starts_with(&root) {
        return Err(invalid("Mix project target outside repository"));
    }
    loop {
        if project.join("mix.exs").is_file() {
            return Ok(Some(project));
        }
        if project == root {
            return Ok(None);
        }
        project = match project.parent() {
            Some(parent) => parent.to_path_buf(),
            None => return Ok(None),
        };
    }
}

/// One analyzer's line of an `elixir` report.
#[derive(Debug, Clone, PartialEq)]
pub struct Check {
    pub tool: String,
    pub status: String,
    pub output: String,
    pub duration_ms: f64,
}

impl Check {
    pub fn to_json(&self) -> Value {
        json!({ "tool": self.tool, "status": self.status, "output": self.output, "duration_ms": self.duration_ms })
    }
}

fn resolve_elixir_files(project: &Path, files: &[String]) -> Result<Vec<String>, CheckError> {
    let mut selected = Vec::new();
    for path in files {
        let candidate = resolve(&project.join(path));
        if !candidate.is_file() {
            return Err(invalid(format!("Elixir target is not a file: {path}")));
        }
        match candidate.strip_prefix(project) {
            Ok(relative) => selected.push(relative.to_string_lossy().into_owned()),
            Err(_) => return Err(invalid("Elixir target outside Mix project")),
        }
    }
    Ok(selected)
}

fn tier_checks(
    tier: &str,
    selected: &[String],
) -> Vec<(&'static str, Vec<String>, Option<&'static str>)> {
    let with = |base: &[&str]| -> Vec<String> {
        base.iter()
            .map(|s| s.to_string())
            .chain(selected.iter().cloned())
            .collect()
    };
    let words = |base: &[&str]| -> Vec<String> { base.iter().map(|s| s.to_string()).collect() };
    let mut checks: Vec<(&str, Vec<String>, Option<&str>)> = vec![
        (
            "format",
            with(&["mix", "format", "--check-formatted"]),
            None,
        ),
        (
            "credo",
            with(&["mix", "credo", "--strict", "--format", "json"]),
            Some("credo"),
        ),
    ];
    if tier != "fast" {
        checks.push((
            "compile",
            words(&["mix", "compile", "--warnings-as-errors"]),
            None,
        ));
        checks.push((
            "sobelow",
            words(&[
                "mix",
                "sobelow",
                "--private",
                "--format",
                "json",
                "--exit",
                "high",
            ]),
            Some("sobelow"),
        ));
    }
    if tier == "deep" {
        checks.push((
            "dialyzer",
            words(&["mix", "dialyzer", "--format", "short"]),
            Some("dialyxir"),
        ));
    }
    checks
}

fn execute_elixir_check(
    project: &Path,
    tool: &str,
    command: &[String],
    dependency: Option<&str>,
) -> Check {
    let start = Instant::now();
    let (status, output) = if proc::which("mix").is_none() {
        ("NOT CHECKED".to_string(), "mix is missing".to_string())
    } else if let Some(dependency) =
        dependency.filter(|d| !project.join("deps").join(d).join("mix.exs").is_file())
    {
        (
            "NOT CHECKED".to_string(),
            format!("required analyzer dependency missing: {dependency}"),
        )
    } else {
        run_check(tool, command, project)
    };
    let duration_ms = (start.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
    if status != "PASS" {
        evidence::finding(
            &format!("elixir:{tool}:{}", status.to_lowercase().replace(' ', "-")),
            None,
        );
    }
    Check {
        tool: tool.to_string(),
        status,
        output,
        duration_ms,
    }
}

/// `elixir_analysis`: the checks of `tier` (`fast`: format and Credo; `project`: also compile and Sobelow;
/// `deep`: also Dialyzer) on the Mix project, limited to `files` where a check takes files.
pub fn elixir_analysis(
    project: &Path,
    tier: &str,
    files: &[String],
) -> Result<Vec<Check>, CheckError> {
    let project = resolve(project);
    if !["fast", "project", "deep"].contains(&tier) {
        return Err(invalid("unknown Elixir analysis tier"));
    }
    if !project.join("mix.exs").is_file() {
        return Err(invalid(
            "Mix project required; use --project api for nested projects",
        ));
    }
    let selected = resolve_elixir_files(&project, files)?;
    let checks = tier_checks(tier, &selected);
    let report = checks
        .into_iter()
        .map(|(tool, command, dependency)| {
            execute_elixir_check(&project, tool, &command, dependency)
        })
        .collect();
    Ok(report)
}

/// One Mix check: PASS or FAIL by its exit status; Credo and Sobelow must answer with a JSON object.
fn run_check(tool: &str, command: &[String], project: &Path) -> (String, String) {
    let result = Deadline::none().timeout().and_then(|t| {
        proc::run(command, project, None, &[("MIX_ENV", "dev")], t).map_err(CheckError::from)
    });
    let result = match result {
        Ok(result) => result,
        Err(error) => return ("NOT CHECKED".into(), error.message().to_string()),
    };
    let stdout = proc::text(&result.stdout);
    let stderr = proc::text(&result.stderr);
    let output: String = [&stdout, &stderr]
        .iter()
        .map(|part| py::strip(part))
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("\n");
    let status = if result.code == 0 { "PASS" } else { "FAIL" };
    if !["credo", "sobelow"].contains(&tool) {
        return (status.into(), output);
    }
    let Ok(payload) = serde_json::from_str::<Value>(&stdout) else {
        return (
            "NOT CHECKED".into(),
            format!("analyzer did not return valid JSON: {output}"),
        );
    };
    let Some(payload) = payload.as_object() else {
        return (
            "NOT CHECKED".into(),
            "analyzer JSON must be an object".into(),
        );
    };
    // The issues' rules and files are evidence (`--record`).
    let missing = |key: &str| ("NOT CHECKED".to_string(), format!("'{key}'"));
    if tool == "credo" {
        for issue in payload
            .get("issues")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(check) = issue.get("check") else {
                return missing("check");
            };
            evidence::finding(
                &py_str(check),
                issue.get("filename").and_then(Value::as_str),
            );
        }
    } else {
        for (confidence, issues) in payload
            .get("findings")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
        {
            for issue in issues.as_array().into_iter().flatten() {
                let Some(kind) = issue.get("type") else {
                    return missing("type");
                };
                evidence::finding(
                    &format!("sobelow:{confidence}:{}", py_str(kind)),
                    issue.get("file").and_then(Value::as_str),
                );
            }
        }
    }
    (status.into(), output)
}

/// `str()` of a JSON value as an f-string prints it.
fn py_str(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Null => "None".into(),
        Value::Bool(b) => if *b { "True" } else { "False" }.into(),
        other => py::dumps(other),
    }
}

/// The repository root of a Mix project (`git rev-parse --show-toplevel` there).
fn repository_root(project: &Path, deadline: Deadline) -> Result<PathBuf, CheckError> {
    let top = git_output(project, &["rev-parse", "--show-toplevel"], deadline, None)?;
    Ok(resolve(Path::new(String::from_utf8_lossy(&top).trim())))
}

/// `(relative / name).as_posix()`.
fn join_posix(relative: &Path, name: &str) -> String {
    let relative = relative.to_string_lossy();
    if relative.is_empty() || relative == "." {
        name.to_string()
    } else {
        format!("{relative}/{name}")
    }
}

/// The base and the base with the work tree's changes, as two private trees.
fn isolated(
    root: &Path,
    base: &str,
    changes: &[FileChange],
    directory: &Path,
    deadline: Deadline,
) -> Result<(PathBuf, PathBuf), CheckError> {
    let before = directory.join("before");
    git::materialize_base(root, base, &before, deadline)?;
    let after = directory.join("after");
    copy_tree(&before, &after)?;
    for change in changes {
        crate::apply::apply_snapshot_change(&after, change)?;
    }
    Ok((before, after))
}

fn copy_tree(from: &Path, to: &Path) -> Result<(), CheckError> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(to).map_err(|e| os(&e))?;
    for entry in std::fs::read_dir(from).map_err(|e| os(&e))?.flatten() {
        let (source, target) = (entry.path(), to.join(entry.file_name()));
        if entry.file_type().map_err(|e| os(&e))?.is_dir() {
            copy_tree(&source, &target)?;
        } else {
            std::fs::copy(&source, &target).map_err(|e| os(&e))?;
            let mode = std::fs::metadata(&source)
                .map_err(|e| os(&e))?
                .permissions()
                .mode();
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(mode))
                .map_err(|e| os(&e))?;
        }
    }
    Ok(())
}

/// The trimmed line `number` (1-based) of a file in a workspace, and the file's workspace-relative name.
fn source_line(
    workspace: &Path,
    filename: &str,
    number: i64,
) -> Result<(String, String, usize), CheckError> {
    let path = resolve(&workspace.join(filename));
    let name = path
        .strip_prefix(resolve(workspace))
        .map_err(|_| {
            invalid(format!(
                "{} is not in the subpath of {}",
                py::repr_str(&path.to_string_lossy()),
                py::repr_str(&workspace.to_string_lossy())
            ))
        })?
        .to_string_lossy()
        .into_owned();
    let text = proc::read_text(&path).map_err(invalid)?;
    let lines = py::splitlines(&text, false);
    let line = if number > 0 && number as usize <= lines.len() {
        py::strip(lines[number as usize - 1]).to_string()
    } else {
        String::new()
    };
    Ok((name, line, lines.len()))
}

fn reject_credo_config_changes(changes: &[FileChange]) -> Result<(), CheckError> {
    for change in changes {
        let name = change.path.rsplit('/').next().unwrap_or(&change.path);
        if [".credo.exs", "mix.exs", "mix.lock"].contains(&name) {
            return Err(invalid(format!(
                "{}: analyzer configuration change requires review",
                change.path
            )));
        }
    }
    Ok(())
}

fn credo_ebin_paths(project: &Path) -> Result<Vec<PathBuf>, CheckError> {
    let mut ebin: Vec<PathBuf> = std::fs::read_dir(project.join("_build/dev/lib"))
        .map(|entries| {
            entries
                .flatten()
                .map(|entry| entry.path().join("ebin"))
                .filter(|path| std::fs::symlink_metadata(path).is_ok())
                .collect()
        })
        .unwrap_or_default();
    ebin.sort();
    if !ebin.iter().any(|path| {
        path.parent()
            .and_then(Path::file_name)
            .is_some_and(|n| n == "credo")
    }) {
        return Err(invalid(
            "compiled dev Credo required; prepare dependencies first",
        ));
    }
    Ok(ebin)
}

type CredoKey = (String, String, String, String);

fn credo_issue_key(workspace: &Path, issue: &Value) -> Result<CredoKey, CheckError> {
    let filename = issue
        .get("filename")
        .and_then(Value::as_str)
        .ok_or_else(|| CheckError::Guard("KeyError".into(), "'filename'".into()))?;
    let line = issue.get("line_no").and_then(Value::as_i64).unwrap_or(0);
    let (name, text, _) = source_line(workspace, filename, line)?;
    let check = issue.get("check").map(py_str).unwrap_or_default();
    let message = issue.get("message").map(py_str).unwrap_or_default();
    Ok((name, check, message, text))
}

fn run_credo_workspace(
    workspace: &Path,
    ebin: &[PathBuf],
    config_file: &Path,
    deadline: Deadline,
) -> Result<Counter<CredoKey>, CheckError> {
    let runner = "Application.ensure_all_started(:credo); Credo.CLI.main(System.argv())";
    let mut command = vec!["elixir".to_string()];
    for path in ebin {
        command.extend(["-pa".to_string(), path.to_string_lossy().into_owned()]);
    }
    command.extend(
        [
            "-e",
            runner,
            "--",
            "--strict",
            "--format",
            "json",
            "--config-file",
        ]
        .map(String::from),
    );
    command.push(config_file.to_string_lossy().into_owned());
    let result =
        proc::run(&command, workspace, None, &[], deadline.timeout()?).map_err(CheckError::from)?;
    let (stdout, stderr) = (proc::text(&result.stdout), proc::text(&result.stderr));
    let issues = serde_json::from_str::<Value>(&stdout)
        .ok()
        .and_then(|payload| payload.get("issues").cloned())
        .and_then(|issues| issues.as_array().cloned())
        .ok_or_else(|| invalid(format!("Credo unavailable: {stderr}{stdout}")))?;
    if result.code != 0 && issues.is_empty() {
        return Err(invalid("Credo failed without diagnostics"));
    }
    let mut counter = Counter::new();
    for issue in &issues {
        counter.add(credo_issue_key(workspace, issue)?);
    }
    Ok(counter)
}

fn format_credo_findings(
    after_counts: &Counter<CredoKey>,
    before_counts: &Counter<CredoKey>,
) -> Vec<String> {
    let mut findings = Vec::new();
    for ((path, check, message, _), count) in after_counts.minus(before_counts) {
        evidence::finding(&check, Some(&path));
        for _ in 0..count {
            findings.push(format!("{path}: {check}: {message}"));
        }
    }
    findings
}

fn credo_diff_workspaces(
    project: &Path,
    root: &Path,
    base: &str,
    changes: &[FileChange],
    relative: &Path,
    deadline: Deadline,
) -> Result<Vec<String>, CheckError> {
    let config_path = join_posix(relative, ".credo.exs");
    let raw = git_output(
        root,
        &["show", &format!("{base}:{config_path}")],
        deadline,
        None,
    )?;
    evidence::policy("base", &config_path, Some(&raw), Some(base));
    let directory = tempfile::Builder::new()
        .prefix("loki-credo-")
        .tempdir()
        .map_err(|e| os(&e))?;
    let (before, after) = isolated(root, base, changes, directory.path(), deadline)?;
    // Run the same trusted compiled analyzer without evaluating candidate mix.exs.
    let ebin = credo_ebin_paths(project)?;
    let config_file = before.join(relative).join(".credo.exs");
    let before_counts = run_credo_workspace(&before.join(relative), &ebin, &config_file, deadline)?;
    let after_counts = run_credo_workspace(&after.join(relative), &ebin, &config_file, deadline)?;
    Ok(format_credo_findings(&after_counts, &before_counts))
}

fn committed_elixir_changes(
    project: &Path,
    tool: &str,
    deadline: Deadline,
) -> Result<(PathBuf, PathBuf, String, Vec<FileChange>, PathBuf), CheckError> {
    let project = resolve(project);
    let root = repository_root(&project, deadline)?;
    let (base, changes) = git::git_changes(&root, None, deadline)?;
    let Some(base) = base else {
        return Err(invalid(format!(
            "{tool} comparison requires committed base"
        )));
    };
    let relative = project
        .strip_prefix(&root)
        .unwrap_or(Path::new(""))
        .to_path_buf();
    Ok((project, root, base, changes, relative))
}

fn protected_elixir_violations(
    root: &Path,
    base: &str,
    changes: &[FileChange],
    deadline: Deadline,
) -> Result<Vec<String>, CheckError> {
    let policy = git::base_policy(root, Some(base), deadline)?.unwrap_or_default();
    git::protected_change_violations(changes, &policy)
}

/// `credo_new_violations`: the Credo issues the work tree's changes add, from the compiled dev Credo with the
/// committed `.credo.exs`.
pub fn credo_new_violations(project: &Path, deadline: Deadline) -> Result<Vec<String>, CheckError> {
    let (project, root, base, changes, relative) =
        committed_elixir_changes(project, "Credo", deadline)?;
    reject_credo_config_changes(&changes)?;
    let protected = protected_elixir_violations(&root, &base, &changes, deadline)?;
    if !protected.is_empty() {
        return Ok(protected);
    }
    credo_diff_workspaces(&project, &root, &base, &changes, &relative, deadline)
}

/// `severity_matches`: `confidence` at or above `threshold` (never for `none`).
pub fn severity_matches(confidence: &str, threshold: &str) -> bool {
    let index = |level: &str| {
        SECURITY_LEVELS
            .iter()
            .position(|l| *l == level)
            .unwrap_or(0)
    };
    threshold != "none" && index(confidence) >= index(threshold)
}

type SobelowKey = (String, String, String, String, String);

fn sobelow_unavailable(error: impl std::fmt::Display) -> CheckError {
    invalid(format!("Sobelow unavailable: invalid report ({error})"))
}

fn validate_sobelow_fields(item: &Map<String, Value>) -> Result<(&str, &str, i64), CheckError> {
    for key in ["file", "type", "line"] {
        if !item.contains_key(key) {
            return Err(sobelow_unavailable(format!("'{key}'")));
        }
    }
    let filename = item["file"].as_str().filter(|f| !f.is_empty());
    let rule = item["type"].as_str().filter(|r| !r.is_empty());
    let (Some(filename), Some(rule)) = (filename, rule) else {
        return Err(sobelow_unavailable("invalid finding path or rule"));
    };
    let line = item["line"]
        .as_i64()
        .filter(|l| *l >= 0 && item["line"].is_i64())
        .ok_or_else(|| sobelow_unavailable("invalid finding line"))?;
    Ok((filename, rule, line))
}

fn parse_sobelow_item(
    item: &Value,
    confidence: &str,
    workspace: &Path,
) -> Result<(SobelowKey, i64), CheckError> {
    let item = item
        .as_object()
        .ok_or_else(|| sobelow_unavailable("finding must be an object"))?;
    let (filename, rule, line) = validate_sobelow_fields(item)?;
    let (name, text, count) =
        source_line(workspace, filename, line).map_err(|e| sobelow_unavailable(e.message()))?;
    if line as usize > count {
        return Err(sobelow_unavailable("finding line outside source"));
    }
    let details: Map<String, Value> = item
        .iter()
        .filter(|(k, _)| !["file", "line", "column", "type", "fingerprint"].contains(&k.as_str()))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let details = py::dumps_sorted(&Value::Object(details));
    let text = if line == 0 { String::new() } else { text };
    Ok((
        (
            confidence.to_string(),
            name,
            rule.to_string(),
            text,
            details,
        ),
        line,
    ))
}

fn sobelow_confidence_groups(output: &str) -> Result<Map<String, Value>, CheckError> {
    let payload: Value = serde_json::from_str(output)
        .map_err(|e| sobelow_unavailable(crate::pyjson::error_text(output, &e)))?;
    let groups = payload
        .get("findings")
        .ok_or_else(|| sobelow_unavailable("'findings'"))?;
    let expected = ["low_confidence", "medium_confidence", "high_confidence"];
    groups
        .as_object()
        .filter(|g| g.len() == 3 && expected.iter().all(|k| g.contains_key(*k)))
        .cloned()
        .ok_or_else(|| sobelow_unavailable("invalid confidence groups"))
}

/// `sobelow_findings`: a Sobelow JSON report's findings, each keyed by its confidence, file, rule, line text and
/// other details (never the line number, which moves as the file is edited).
pub fn sobelow_findings(
    output: &str,
    workspace: &Path,
) -> Result<Vec<(SobelowKey, i64)>, CheckError> {
    let groups = sobelow_confidence_groups(output)?;
    let mut findings = Vec::new();
    for confidence in ["high", "medium", "low"] {
        let items = groups[&format!("{confidence}_confidence")]
            .as_array()
            .ok_or_else(|| sobelow_unavailable("findings must be arrays"))?;
        for item in items {
            findings.push(parse_sobelow_item(item, confidence, workspace)?);
        }
    }
    Ok(findings)
}

fn reject_sobelow_config_changes(
    changes: &[FileChange],
    relative: &Path,
) -> Result<(), CheckError> {
    let config_dir = relative.join("config");
    for change in changes {
        let path = Path::new(&change.path);
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if ["mix.exs", "mix.lock", ".sobelow-conf", ".sobelow-skips"].contains(&name.as_str())
            || path.starts_with(&config_dir)
        {
            return Err(invalid(format!(
                "{}: analyzer configuration change requires review",
                change.path
            )));
        }
    }
    Ok(())
}

fn sobelow_command(project: &Path) -> Result<Vec<String>, CheckError> {
    let ebin = project.join("_build/dev/lib/sobelow/ebin");
    if !ebin.is_dir() {
        return Err(invalid(
            "compiled dev Sobelow required; prepare dependencies first",
        ));
    }
    // Execute only the prepared analyzer, never candidate Mix aliases or configs.
    Ok([
        "elixir".to_string(),
        "-pa".into(),
        ebin.to_string_lossy().into_owned(),
        "-pa".into(),
        project
            .join("_build/dev/lib/jason/ebin")
            .to_string_lossy()
            .into_owned(),
        "-e".into(),
        "Mix.start(); Mix.Tasks.Sobelow.run(System.argv())".into(),
        "--".into(),
    ]
    .into_iter()
    .chain(
        [
            "--private",
            "--strict",
            "--no-config",
            "--ignore",
            "Vuln",
            "--format",
            "json",
            "--threshold",
            "low",
        ]
        .map(String::from),
    )
    .collect())
}

fn run_sobelow_workspace(
    command: &[String],
    workspace: &Path,
    deadline: Deadline,
    notices: &mut Vec<String>,
) -> Result<Vec<(SobelowKey, i64)>, CheckError> {
    let result =
        proc::run(command, workspace, None, &[], deadline.timeout()?).map_err(CheckError::from)?;
    if result.code != 0 {
        return Err(invalid(format!("Sobelow failed (exit {})", result.code)));
    }
    let stderr = proc::text(&result.stderr);
    if !py::strip(&stderr).is_empty() {
        let notice = format!("NOT CHECKED Sobelow coverage: {}", py::strip(&stderr));
        if !notices.contains(&notice) {
            notices.push(notice);
        }
    }
    sobelow_findings(&proc::text(&result.stdout), workspace)
}

fn collect_new_sobelow_findings(
    before: &[(SobelowKey, i64)],
    after: &[(SobelowKey, i64)],
    relative: &Path,
    block: &str,
    warn: &str,
    warnings: &mut Vec<String>,
) -> Vec<String> {
    let mut old: Counter<SobelowKey> = Counter::new();
    for (key, _) in before {
        old.add(key.clone());
    }
    let mut findings = Vec::new();
    for (key, location) in after {
        if old.get(key) > 0 {
            old.decrement(key);
            continue;
        }
        let (confidence, path, rule, _, _) = key;
        let shown = join_posix(relative, path);
        let family = rule.split_once(':').map_or(rule.as_str(), |(head, _)| head);
        evidence::finding(&format!("sobelow:{confidence}:{family}"), Some(&shown));
        let message = format!("{shown}:{location}: Sobelow {confidence}: {rule}");
        if severity_matches(confidence, block) {
            findings.push(message);
        } else {
            let label = if severity_matches(confidence, warn) {
                "WARN"
            } else {
                "INFO"
            };
            warnings.push(format!("NOT BLOCKED {label} {message}"));
        }
    }
    findings
}

#[allow(clippy::too_many_arguments)]
fn sobelow_diff_workspaces(
    project: &Path,
    root: &Path,
    base: &str,
    changes: &[FileChange],
    relative: &Path,
    block: &str,
    warn: &str,
    deadline: Deadline,
    warnings: &mut Vec<String>,
) -> Result<Vec<String>, CheckError> {
    reject_sobelow_config_changes(changes, relative)?;
    let command = sobelow_command(project)?;
    let directory = tempfile::Builder::new()
        .prefix("loki-sobelow-")
        .tempdir()
        .map_err(|e| os(&e))?;
    let (before, after) = isolated(root, base, changes, directory.path(), deadline)?;
    let mut notices: Vec<String> = Vec::new();
    let before_report =
        run_sobelow_workspace(&command, &before.join(relative), deadline, &mut notices)?;
    let after_report =
        run_sobelow_workspace(&command, &after.join(relative), deadline, &mut notices)?;
    notices.sort();
    warnings.extend(notices);
    Ok(collect_new_sobelow_findings(
        &before_report,
        &after_report,
        relative,
        block,
        warn,
        warnings,
    ))
}

/// `sobelow_new_violations`: the Sobelow findings the work tree's changes add; at the policy's block level they
/// block, below it they are notes (`NOT BLOCKED WARN|INFO ...`) in `warnings`.
pub fn sobelow_new_violations(
    project: &Path,
    config: &Config,
    deadline: Deadline,
    warnings: &mut Vec<String>,
) -> Result<Vec<String>, CheckError> {
    let (block, warn) = config::security_policy(config).map_err(invalid)?;
    let (project, root, base, changes, relative) =
        committed_elixir_changes(project, "Sobelow", deadline)?;
    let protected = protected_elixir_violations(&root, &base, &changes, deadline)?;
    if !protected.is_empty() {
        return Ok(protected);
    }
    sobelow_diff_workspaces(
        &project, &root, &base, &changes, &relative, &block, &warn, deadline, warnings,
    )
}

fn reject_compile_config_changes(
    changes: &[FileChange],
    relative: &Path,
) -> Result<(), CheckError> {
    let config_dir = relative.join("config");
    for change in changes {
        let path = Path::new(&change.path);
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if ["mix.exs", "mix.lock"].contains(&name.as_str()) || path.starts_with(&config_dir) {
            return Err(invalid(format!(
                "{}: analyzer configuration change requires review",
                change.path
            )));
        }
    }
    Ok(())
}

fn parse_elixir_location(line: &str) -> Option<&str> {
    let trimmed = line.trim();
    let rest = trimmed
        .strip_prefix("└─ ")
        .or_else(|| trimmed.strip_prefix("│ "))
        .unwrap_or(trimmed);
    let candidate = rest.split_whitespace().next()?;
    let (file, tail) = candidate.split_once(':')?;
    let line_num = tail.split(':').next()?;
    if (file.ends_with(".ex") || file.ends_with(".exs"))
        && !line_num.is_empty()
        && line_num.bytes().all(|b| b.is_ascii_digit())
    {
        Some(candidate.trim_end_matches(':'))
    } else {
        None
    }
}

fn find_diagnostic_location<'a>(lines: &[&'a str], start: usize) -> Option<(usize, &'a str)> {
    let limit = lines.len().min(start + 7);
    for (idx, line) in lines.iter().enumerate().take(limit).skip(start + 1) {
        let next = line.trim();
        if next.starts_with("warning: ") || next.starts_with("error: ") {
            return None;
        }
        if let Some(loc) = parse_elixir_location(next) {
            return Some((idx, loc));
        }
    }
    None
}

fn fallback_compile_lines(lines: &[&str]) -> Vec<String> {
    lines
        .iter()
        .map(|line| line.trim())
        .filter(|trimmed| !trimmed.is_empty() && !trimmed.starts_with("Compiling "))
        .take(5)
        .map(|trimmed| format!("elixir-compile: {trimmed}"))
        .collect()
}

/// Parses `mix compile --warnings-as-errors` output (including Elixir 1.17+ type warnings) into
/// concise `path:line: elixir-compile: <message>` diagnostics.
pub fn parse_elixir_compile_diagnostics(output: &str) -> Vec<String> {
    let lines: Vec<&str> = output.lines().collect();
    let mut findings = Vec::new();
    let mut idx = 0;

    while idx < lines.len() && findings.len() < crate::MAX_VIOLATIONS {
        let trimmed = lines[idx].trim();
        if let Some(msg) = trimmed
            .strip_prefix("warning: ")
            .or_else(|| trimmed.strip_prefix("error: "))
        {
            let formatted = match find_diagnostic_location(&lines, idx) {
                Some((loc_idx, loc)) => {
                    idx = loc_idx;
                    format!("{loc}: elixir-compile: {msg}")
                }
                None => format!("elixir-compile: {msg}"),
            };
            findings.push(formatted);
        } else if let Some(rest) = trimmed.strip_prefix("** (CompileError) ") {
            findings.push(format!("elixir-compile: {rest}"));
        }
        idx += 1;
    }

    if findings.is_empty() {
        return fallback_compile_lines(&lines);
    }
    findings
}

/// `compile_new_violations`: incremental `mix compile --warnings-as-errors --no-deps-check` in
/// `project`, catching compile errors and Elixir's built-in gradual typechecker warnings.
pub fn compile_new_violations(
    project: &Path,
    deadline: Deadline,
) -> Result<Vec<String>, CheckError> {
    let (project, root, base, changes, relative) =
        committed_elixir_changes(project, "Elixir compile", deadline)?;
    reject_compile_config_changes(&changes, &relative)?;
    let protected = protected_elixir_violations(&root, &base, &changes, deadline)?;
    if !protected.is_empty() {
        return Ok(protected);
    }
    if !project.join("_build/dev").is_dir() {
        return Err(invalid(
            "compiled dev build required; run `mix deps.compile` first",
        ));
    }
    let command = vec![
        "mix".to_string(),
        "compile".into(),
        "--warnings-as-errors".into(),
        "--no-deps-check".into(),
    ];
    let env = [("MIX_ENV", "dev")];
    let out = proc::run(&command, &project, None, &env, deadline.timeout()?)?;
    if out.code == 0 {
        return Ok(Vec::new());
    }
    let combined = format!("{}\n{}", proc::text(&out.stderr), proc::text(&out.stdout));
    Ok(parse_elixir_compile_diagnostics(&combined))
}

fn elixir_analyzers(config: &Config, reused: bool) -> Result<Vec<&'static str>, CheckError> {
    if reused {
        return Ok(Vec::new());
    }
    let mut analyzers = vec!["Elixir compile", "Credo"];
    if config::rule_packs(config)
        .map_err(invalid)?
        .iter()
        .any(|p| p == "phoenix")
    {
        analyzers.push("Sobelow");
    }
    Ok(analyzers)
}

fn record_elixir_job(
    analyzer: &str,
    result: Result<Vec<String>, CheckError>,
    notes: Vec<String>,
    strict: bool,
    violations: &mut Vec<String>,
    warnings: &mut Vec<String>,
) -> Result<(), CheckError> {
    match result {
        Ok(found) => {
            violations.extend(found);
            for note in notes {
                if strict && note.starts_with("NOT CHECKED") {
                    violations.push(note);
                } else {
                    warnings.push(note);
                }
            }
        }
        Err(error)
            if matches!(error, CheckError::Value(_)) || error.is_os() || error.is_timeout() =>
        {
            let message = format!("NOT CHECKED {analyzer}: {}", error.message());
            if strict {
                violations.push(message);
            } else {
                warnings.push(message);
            }
        }
        Err(other) => return Err(other),
    }
    Ok(())
}

fn run_elixir_analyzer(
    name: &'static str,
    project: &Path,
    config: &Config,
    deadline: Deadline,
) -> (&'static str, Result<Vec<String>, CheckError>, Vec<String>) {
    let mut notes = Vec::new();
    let result = match name {
        "Elixir compile" => compile_new_violations(project, deadline),
        "Credo" => credo_new_violations(project, deadline),
        _ => sobelow_new_violations(project, config, deadline, &mut notes),
    };
    (name, result, notes)
}

/// The post-write check of a changed Elixir file in `project` (`check_file`'s Elixir branch): `mix format` on it,
/// then (once per project) `mix compile`, Credo and, with the `phoenix` rule pack, Sobelow, all side by side; an
/// analyzer that cannot run is a `NOT CHECKED` note (a violation with `strict`).
pub fn check_elixir_file(
    path: &Path,
    project: &Path,
    config: &Config,
    strict: bool,
    deadline: Deadline,
    warnings: &mut Vec<String>,
    reused: bool,
) -> Result<Vec<String>, CheckError> {
    let analyzers = elixir_analyzers(config, reused)?;
    // Format, compile, Credo and Sobelow each start a BEAM; run them side by side (on threads of their own, so what
    // they find is not recorded as evidence, as in loki.py's thread pool).
    let format_command = vec![
        "mix".to_string(),
        "format".into(),
        "--check-formatted".into(),
        path.to_string_lossy().into_owned(),
    ];

    let (formatting, jobs) = std::thread::scope(|scope| {
        let formatting = scope
            .spawn(|| crate::hook::run_command(&format_command, project, "mix format", deadline));

        let handles: Vec<_> = analyzers
            .iter()
            .map(|&name| scope.spawn(move || run_elixir_analyzer(name, project, config, deadline)))
            .collect();

        let finished = handles
            .into_iter()
            .filter_map(|job| job.join().ok())
            .collect::<Vec<_>>();
        (formatting.join().unwrap_or_default(), finished)
    });
    let mut violations = formatting;
    if reused {
        violations.truncate(crate::MAX_VIOLATIONS);
        return Ok(violations);
    }
    for (analyzer, result, notes) in jobs {
        record_elixir_job(analyzer, result, notes, strict, &mut violations, warnings)?;
    }
    Ok(violations)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_elixir_compile_warnings() {
        let output = [
            "Compiling 1 file (.ex)",
            "    warning: incompatible types given to Orders.total/1:",
            "        expected integer() but got binary()",
            "    │",
            " 14 │   Orders.total(\"bad\")",
            "    │   ~",
            "    │",
            "    └─ lib/orders.ex:14:5: Orders.run/0",
            "",
            "** (CompileError) lib/orders.ex:22: undefined function missing/1",
        ]
        .join("\n");
        let hits = parse_elixir_compile_diagnostics(&output);
        assert_eq!(hits.len(), 2, "{hits:?}");
        assert!(hits[0].contains("lib/orders.ex:14:5: elixir-compile: incompatible types"));
        assert!(hits[1].contains("elixir-compile: lib/orders.ex:22: undefined function missing/1"));
    }
}
