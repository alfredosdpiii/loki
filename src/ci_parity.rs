//! Local CI-parity workflow parser, runner, and 3x shuffled new-test stress helper.

use crate::proc::{self, Deadline};
use crate::testgate;
use std::path::Path;

const LOCAL_SAFE_CI_PREFIXES: [&str; 12] = [
    "pytest",
    "ruff",
    "mypy",
    "oxlint",
    "npm test",
    "npm run lint",
    "npm run typecheck",
    "npx vitest",
    "cargo test",
    "cargo clippy",
    "go test",
    "pip-audit",
];

const REMOTE_ONLY_CI_MARKERS: [&str; 8] = [
    "gcloud ",
    "docker ",
    "terraform ",
    "secrets.",
    "aws ",
    "kubectl ",
    "gh ",
    "actions/",
];

/// One extracted CI `run:` step from `.github/workflows/*.yml`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkflowStep {
    pub workflow: String,
    pub command: String,
    pub local_safe: bool,
}

const SHELL_META_TOKENS: [&str; 9] = [";", "&&", "||", "|", "$(", "`", ">", "<", "&"];

fn classify_workflow_cmd(workflow_name: &str, cmd: &str, has_services: bool) -> WorkflowStep {
    let has_shell_meta = SHELL_META_TOKENS.iter().any(|m| cmd.contains(m));
    let is_remote =
        has_services || has_shell_meta || REMOTE_ONLY_CI_MARKERS.iter().any(|m| cmd.contains(m));
    let is_safe = !is_remote
        && LOCAL_SAFE_CI_PREFIXES
            .iter()
            .any(|prefix| cmd.starts_with(prefix));
    WorkflowStep {
        workflow: workflow_name.to_string(),
        command: cmd.to_string(),
        local_safe: is_safe,
    }
}

/// Parses `.github/workflows/*.yml` (both single-line `run:` and multiline `run: |` blocks)
/// into local-safe vs. remote-only CI steps.
pub fn parse_workflow_yaml(workflow_name: &str, yaml: &str) -> Vec<WorkflowStep> {
    let has_services = yaml.contains("\n    services:") || yaml.contains("\n  services:");
    let lines: Vec<&str> = yaml.lines().collect();
    let mut steps = Vec::new();
    let mut idx = 0usize;

    while idx < lines.len() {
        let raw = lines[idx];
        let trimmed = raw.trim();
        let after_dash = trimmed.strip_prefix("- ").unwrap_or(trimmed);
        let Some(rest) = after_dash.strip_prefix("run:") else {
            idx += 1;
            continue;
        };
        let cmd = rest.trim().trim_matches('"').trim_matches('\'');
        if matches!(cmd, "|" | ">" | "|-" | ">-") {
            let run_indent = raw.len() - raw.trim_start().len();
            idx += 1;
            while idx < lines.len() {
                let sub = lines[idx];
                let sub_trim = sub.trim();
                let sub_indent = sub.len() - sub.trim_start().len();
                if !sub_trim.is_empty() && sub_indent <= run_indent {
                    break;
                }
                if !sub_trim.is_empty() && !sub_trim.starts_with('#') {
                    steps.push(classify_workflow_cmd(workflow_name, sub_trim, has_services));
                }
                idx += 1;
            }
            continue;
        }
        if !cmd.is_empty() {
            steps.push(classify_workflow_cmd(workflow_name, cmd, has_services));
        }
        idx += 1;
    }
    steps
}

/// Discovers CI steps across `.github/workflows/*.yml` / `*.yaml`.
pub fn discover_workflow_steps(root: &Path) -> Vec<WorkflowStep> {
    let wf_dir = root.join(".github/workflows");
    let Ok(entries) = std::fs::read_dir(&wf_dir) else {
        return Vec::new();
    };
    let mut steps = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if !(name.ends_with(".yml") || name.ends_with(".yaml")) {
            continue;
        }
        if let Ok(raw) = std::fs::read_to_string(&path) {
            steps.extend(parse_workflow_yaml(&name, &raw));
        }
    }
    steps
}

/// Executes local-safe CI workflow steps and marks remote-only steps `NOT CHECKED`.
pub fn run_ci_parity_steps(
    root: &Path,
    deadline: Deadline,
    blocking: &mut Vec<String>,
    not_checked: &mut Vec<String>,
) {
    for step in discover_workflow_steps(root) {
        if !step.local_safe {
            not_checked.push(format!(
                "NOT CHECKED remote CI step ({}): {}",
                step.workflow, step.command
            ));
            continue;
        }
        let argv: Vec<String> = step.command.split_whitespace().map(String::from).collect();
        if argv.is_empty() {
            continue;
        }
        let Ok(timeout) = deadline.capped(45.0).timeout() else {
            not_checked.push(format!("NOT CHECKED CI step `{}`: deadline", step.command));
            continue;
        };
        match proc::run(&argv, root, None, &[], timeout) {
            Ok(out) if out.code != 0 => {
                let snippet = crate::diag::compress_test_output(
                    &format!("{}\n{}", proc::text(&out.stdout), proc::text(&out.stderr)),
                    12,
                );
                blocking.push(format!(
                    "loki/ci-parity-failed ({}): `{}` exited {}\n{snippet}",
                    step.workflow, step.command, out.code
                ));
            }
            Err(err) => {
                not_checked.push(format!("NOT CHECKED CI step `{}`: {err:?}", step.command));
            }
            Ok(_) => {}
        }
    }
}

/// Builds a 3x randomized flake-stress command scoped strictly to changed test files.
pub fn changed_test_stress_cmd(changed_files: &[String]) -> Option<Vec<String>> {
    let py_tests: Vec<String> = changed_files
        .iter()
        .filter(|p| testgate::is_test_path(p) && p.ends_with(".py"))
        .cloned()
        .collect();
    if !py_tests.is_empty() {
        let mut cmd = vec![
            "pytest".to_string(),
            "-q".to_string(),
            "--count=3".to_string(),
        ];
        cmd.extend(py_tests);
        return Some(cmd);
    }
    let ts_tests: Vec<String> = changed_files
        .iter()
        .filter(|p| {
            testgate::is_test_path(p)
                && (p.ends_with(".ts") || p.ends_with(".tsx") || p.ends_with(".js"))
        })
        .cloned()
        .collect();
    if !ts_tests.is_empty() {
        let mut cmd = vec![
            "npx".to_string(),
            "vitest".to_string(),
            "run".to_string(),
            "--sequence.shuffle".to_string(),
        ];
        cmd.extend(ts_tests);
        return Some(cmd);
    }
    None
}
