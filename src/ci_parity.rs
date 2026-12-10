//! Local CI-parity workflow parser, runner, and 3x shuffled new-test stress helper.

use crate::proc::{self, Deadline};
use crate::testgate;
use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use yaml_rust2::{Yaml, YamlLoader};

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
    /// Effective `working-directory`: the step's own, else the job's `defaults.run`, else the
    /// workflow's `defaults.run`. `None` runs at the repository root.
    pub working_directory: Option<String>,
}

const SHELL_META_TOKENS: [&str; 9] = [";", "&&", "||", "|", "$(", "`", ">", "<", "&"];

fn classify_workflow_cmd(
    workflow_name: &str,
    cmd: &str,
    has_services: bool,
    working_directory: Option<String>,
) -> WorkflowStep {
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
        working_directory,
    }
}

fn run_default_dir(node: &Yaml) -> Option<String> {
    node["defaults"]["run"]["working-directory"]
        .as_str()
        .map(String::from)
}

fn job_steps(
    workflow_name: &str,
    job: &Yaml,
    workflow_dir: Option<&String>,
    out: &mut Vec<WorkflowStep>,
) {
    let job_dir = run_default_dir(job).or_else(|| workflow_dir.cloned());
    let has_services = !job["services"].is_badvalue() && !job["services"].is_null();
    for step in job["steps"].as_vec().into_iter().flatten() {
        let Some(run) = step["run"].as_str() else {
            continue;
        };
        let dir = step["working-directory"]
            .as_str()
            .map(String::from)
            .or_else(|| job_dir.clone());
        for line in run
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
        {
            out.push(classify_workflow_cmd(
                workflow_name,
                line,
                has_services,
                dir.clone(),
            ));
        }
    }
}

/// Parses `.github/workflows/*.yml` into local-safe vs. remote-only CI steps, one per command
/// line of each `run:`, each carrying its effective working directory.
pub fn parse_workflow_yaml(workflow_name: &str, yaml: &str) -> Vec<WorkflowStep> {
    let docs = YamlLoader::load_from_str(yaml).unwrap_or_default();
    let mut steps = Vec::new();
    for doc in &docs {
        let workflow_dir = run_default_dir(doc);
        for job in doc["jobs"]
            .as_hash()
            .into_iter()
            .flat_map(|jobs| jobs.values())
        {
            job_steps(workflow_name, job, workflow_dir.as_ref(), &mut steps);
        }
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

/// Resolves a workflow `working-directory` to an existing directory inside `root`.
fn step_dir(root: &Path, working_directory: Option<&str>) -> Result<PathBuf, String> {
    let Some(wd) = working_directory else {
        return Ok(root.to_path_buf());
    };
    if wd.contains("${{") {
        return Err(format!("working-directory `{wd}` is an Actions expression"));
    }
    let outside = || format!("working-directory `{wd}` is outside the repository");
    let lexically_inside = Path::new(wd)
        .components()
        .all(|c| matches!(c, Component::Normal(_) | Component::CurDir));
    if !lexically_inside {
        return Err(outside());
    }
    let Ok(dir) = root.join(wd).canonicalize() else {
        return Err(format!("working-directory `{wd}` does not exist"));
    };
    match root.canonicalize() {
        Ok(real_root) if dir.starts_with(&real_root) => Ok(dir),
        _ => Err(outside()),
    }
}

fn display_dir(working_directory: Option<&str>) -> &str {
    working_directory.unwrap_or(".")
}

/// Executes local-safe CI workflow steps in their working directories and marks remote-only,
/// unresolvable or not-installed steps `NOT CHECKED`.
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
        let wd = step.working_directory.as_deref();
        let cwd = match step_dir(root, wd) {
            Ok(cwd) => cwd,
            Err(why) => {
                not_checked.push(format!(
                    "NOT CHECKED CI step ({}) `{}`: {why}",
                    step.workflow, step.command
                ));
                continue;
            }
        };
        if matches!(argv[0].as_str(), "npm" | "npx") && !cwd.join(NPM_INSTALL_DIR).is_dir() {
            not_checked.push(format!(
                "NOT CHECKED CI step ({}) `{}`: {}/node_modules is absent; CI installs \
                 dependencies first, run `npm ci` there to check this step",
                step.workflow,
                step.command,
                display_dir(wd)
            ));
            continue;
        }
        let Ok(timeout) = deadline.capped(45.0).timeout() else {
            not_checked.push(format!("NOT CHECKED CI step `{}`: deadline", step.command));
            continue;
        };
        match proc::run(&argv, &cwd, None, &[], timeout) {
            Ok(out) if out.code != 0 => {
                let snippet = crate::diag::compress_test_output(
                    &format!("{}\n{}", proc::text(&out.stdout), proc::text(&out.stderr)),
                    12,
                );
                blocking.push(format!(
                    "loki/ci-parity-failed ({}): `{}` in {} exited {}\n{snippet}",
                    step.workflow,
                    step.command,
                    display_dir(wd),
                    out.code
                ));
            }
            Err(err) => {
                not_checked.push(format!("NOT CHECKED CI step `{}`: {err:?}", step.command));
            }
            Ok(_) => {}
        }
    }
}

/// Where `npm ci` installs a package's dependencies; CI runs it before any `npm`/`npx` step.
const NPM_INSTALL_DIR: &str = "node_modules";

const PYTEST_CONFIGS: [&str; 4] = ["pytest.ini", "pyproject.toml", "tox.ini", "setup.cfg"];

/// Groups changed test files by the nearest ancestor directory holding one of `markers`
/// (the repository root when none does), with each path made relative to that directory.
fn group_by_owner(
    root: &Path,
    files: &[&String],
    markers: &[&str],
) -> BTreeMap<PathBuf, Vec<String>> {
    let mut groups: BTreeMap<PathBuf, Vec<String>> = BTreeMap::new();
    for file in files {
        let path = Path::new(file.as_str());
        let owner = path
            .ancestors()
            .skip(1)
            .take_while(|d| !d.as_os_str().is_empty())
            .find(|d| markers.iter().any(|m| root.join(d).join(m).is_file()))
            .unwrap_or(Path::new(""));
        let rel = path.strip_prefix(owner).unwrap_or(path);
        groups
            .entry(owner.to_path_buf())
            .or_default()
            .push(rel.to_string_lossy().into_owned());
    }
    groups
}

fn owner_label(owner: &Path) -> String {
    if owner.as_os_str().is_empty() {
        ".".into()
    } else {
        owner.to_string_lossy().into_owned()
    }
}

fn pytest_for(root: &Path, dir: &Path) -> Option<Vec<String>> {
    for base in [dir, root] {
        for venv in [".venv", "venv"] {
            let exe = base.join(venv).join("bin/pytest");
            if exe.is_file() {
                let exe = std::path::absolute(&exe).unwrap_or(exe);
                return Some(vec![exe.to_string_lossy().into_owned()]);
            }
        }
    }
    testgate::python_pytest_cmd(dir)
}

/// pytest-repeat and pytest-randomly plugins `pytest --help` does not advertise.
fn missing_pytest_plugins(
    pytest: &[String],
    cwd: &Path,
    deadline: Deadline,
) -> Result<Vec<&'static str>, String> {
    let mut probe = pytest.to_vec();
    probe.push("--help".into());
    let timeout = deadline
        .capped(10.0)
        .timeout()
        .map_err(|_| "deadline".to_string())?;
    let out = proc::run(&probe, cwd, None, &[], timeout).map_err(|e| e.to_string())?;
    if out.code != 0 {
        return Err(format!("`pytest --help` exited {}", out.code));
    }
    let help = proc::text(&out.stdout);
    Ok([
        ("--count", "pytest-repeat"),
        ("--randomly-seed", "pytest-randomly"),
    ]
    .into_iter()
    .filter(|(flag, _)| !help.contains(flag))
    .map(|(_, plugin)| plugin)
    .collect())
}

fn output_snippet(out: &proc::Output) -> String {
    crate::diag::compress_test_output(
        &format!("{}\n{}", proc::text(&out.stdout), proc::text(&out.stderr)),
        12,
    )
}

fn stress_pytest(
    root: &Path,
    owner: &Path,
    files: Vec<String>,
    deadline: Deadline,
    blocking: &mut Vec<String>,
    not_checked: &mut Vec<String>,
) {
    let label = owner_label(owner);
    let cwd = root.join(owner);
    let Some(pytest) = pytest_for(root, &cwd) else {
        not_checked.push(format!(
            "NOT CHECKED flaky-stress ({label}): no pytest found"
        ));
        return;
    };
    match missing_pytest_plugins(&pytest, &cwd, deadline) {
        Ok(missing) if missing.is_empty() => {}
        Ok(missing) => {
            not_checked.push(format!(
                "NOT CHECKED flaky-stress ({label}): pytest lacks {}; install the plugins to \
                 stress changed tests 3x in random order",
                missing.join(" and ")
            ));
            return;
        }
        Err(why) => {
            not_checked.push(format!("NOT CHECKED flaky-stress ({label}): {why}"));
            return;
        }
    }
    let mut argv = pytest;
    argv.extend(["-q".to_string(), "--count=3".to_string()]);
    argv.extend(files);
    let Ok(timeout) = deadline.capped(30.0).timeout() else {
        not_checked.push(format!("NOT CHECKED flaky-stress ({label}): deadline"));
        return;
    };
    let shown = argv.join(" ");
    match proc::run(&argv, &cwd, None, &[], timeout) {
        Ok(out) if out.code == 0 => {}
        // pytest exit 1 means tests ran and failed; 2-5 are interruptions, usage or
        // collection errors and empty selections, which say nothing about flakiness.
        Ok(out) if out.code == 1 => blocking.push(format!(
            "loki/flaky-stress-failed: `{shown}` in {label} failed under 3x randomized run\n{}",
            output_snippet(&out)
        )),
        Ok(out) => not_checked.push(format!(
            "NOT CHECKED flaky-stress ({label}): `{shown}` exited {} without running the \
             tests to a verdict\n{}",
            out.code,
            output_snippet(&out)
        )),
        Err(err) => not_checked.push(format!("NOT CHECKED flaky-stress ({label}): {err}")),
    }
}

fn stress_vitest(
    root: &Path,
    owner: &Path,
    files: Vec<String>,
    deadline: Deadline,
    blocking: &mut Vec<String>,
    not_checked: &mut Vec<String>,
) {
    let label = owner_label(owner);
    let cwd = root.join(owner);
    let vitest = cwd.join(NPM_INSTALL_DIR).join(".bin/vitest");
    if !vitest.is_file() {
        not_checked.push(format!(
            "NOT CHECKED flaky-stress ({label}): node_modules/.bin/vitest is absent"
        ));
        return;
    }
    let vitest = std::path::absolute(&vitest).unwrap_or(vitest);
    let mut argv = vec![
        vitest.to_string_lossy().into_owned(),
        "run".into(),
        "--sequence.shuffle".into(),
    ];
    argv.extend(files);
    let Ok(timeout) = deadline.capped(30.0).timeout() else {
        not_checked.push(format!("NOT CHECKED flaky-stress ({label}): deadline"));
        return;
    };
    let shown = argv.join(" ");
    match proc::run(&argv, &cwd, None, &[], timeout) {
        Ok(out) if out.code == 0 => {}
        Ok(out) => blocking.push(format!(
            "loki/flaky-stress-failed: `{shown}` in {label} failed under a shuffled run\n{}",
            output_snippet(&out)
        )),
        Err(err) => not_checked.push(format!("NOT CHECKED flaky-stress ({label}): {err}")),
    }
}

/// Stresses changed test files: pytest 3x in random order, vitest shuffled. Each runs from
/// the directory owning the files' config, with paths relative to it. Only a test run that
/// fails blocks; a missing runner or plugin, or a run that never reached a verdict, is
/// `NOT CHECKED`.
pub fn run_stress_tests(
    root: &Path,
    changed_files: &[String],
    deadline: Deadline,
    blocking: &mut Vec<String>,
    not_checked: &mut Vec<String>,
) {
    let (py, ts): (Vec<&String>, Vec<&String>) = changed_files
        .iter()
        .filter(|p| testgate::is_test_path(p) && root.join(p.as_str()).is_file())
        .filter(|p| {
            [".py", ".ts", ".tsx", ".js"]
                .iter()
                .any(|ext| p.ends_with(ext))
        })
        .partition(|p| p.ends_with(".py"));
    for (owner, files) in group_by_owner(root, &py, &PYTEST_CONFIGS) {
        stress_pytest(root, &owner, files, deadline, blocking, not_checked);
    }
    for (owner, files) in group_by_owner(root, &ts, &["package.json"]) {
        stress_vitest(root, &owner, files, deadline, blocking, not_checked);
    }
}
