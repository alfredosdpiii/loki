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

const PYTHON_VENV_TOOLS: [&str; 4] = ["pytest", "ruff", "mypy", "pip-audit"];

const PYTHON_DEP_MANIFESTS: [&str; 7] = [
    "pyproject.toml",
    "requirements.txt",
    "requirements-dev.txt",
    "setup.py",
    "Pipfile",
    "uv.lock",
    "poetry.lock",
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
    /// Exact version pinned by an earlier `pip install <tool>==<ver>` in the same job.
    pub pinned_version: Option<String>,
}

const SHELL_META_TOKENS: [&str; 9] = [";", "&&", "||", "|", "$(", "`", ">", "<", "&"];

fn classify_workflow_cmd(
    workflow_name: &str,
    cmd: &str,
    has_services: bool,
    working_directory: Option<String>,
    pinned_version: Option<String>,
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
        pinned_version,
    }
}

fn record_pip_pins(line: &str, pins: &mut BTreeMap<String, String>) {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    let is_pip_install = tokens
        .windows(2)
        .any(|pair| matches!(pair[0], "pip" | "pip3") && pair[1] == "install");
    if !is_pip_install {
        return;
    }
    for token in tokens {
        let cleaned = token.trim_matches(|c| c == '\'' || c == '"');
        let Some((pkg, ver)) = cleaned.split_once("==") else {
            continue;
        };
        if PYTHON_VENV_TOOLS.contains(&pkg) && !ver.is_empty() {
            pins.insert(pkg.to_string(), ver.to_string());
        }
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
    let mut pins: BTreeMap<String, String> = BTreeMap::new();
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
            record_pip_pins(line, &mut pins);
            let pin = line
                .split_whitespace()
                .next()
                .and_then(|tool| pins.get(tool))
                .cloned();
            out.push(classify_workflow_cmd(
                workflow_name,
                line,
                has_services,
                dir.clone(),
                pin,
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

fn push_unique_dir(dirs: &mut Vec<PathBuf>, dir: PathBuf) {
    if !dirs.contains(&dir) {
        dirs.push(dir);
    }
}

/// Candidate project directories for resolving a local tool binary: ancestors of existing
/// path arguments inside `root` (most specific first), then `cwd`, then `root`.
fn tool_search_dirs(root: &Path, cwd: &Path, args: &[String]) -> Vec<PathBuf> {
    let real_root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    let real_cwd = cwd.canonicalize().unwrap_or_else(|_| cwd.to_path_buf());
    let mut dirs = Vec::new();
    for arg in args.iter().filter(|a| !a.is_empty() && !a.starts_with('-')) {
        let Ok(real) = cwd.join(arg).canonicalize() else {
            continue;
        };
        if !real.starts_with(&real_root) {
            continue;
        }
        let start = if real.is_dir() {
            real.as_path()
        } else {
            real.parent().unwrap_or(real.as_path())
        };
        for ancestor in start.ancestors() {
            if !ancestor.starts_with(&real_root) || ancestor == real_cwd {
                break;
            }
            push_unique_dir(&mut dirs, ancestor.to_path_buf());
        }
    }
    push_unique_dir(&mut dirs, real_cwd);
    push_unique_dir(&mut dirs, real_root);
    dirs
}

fn abs_exe(exe: PathBuf) -> String {
    let abs = std::path::absolute(&exe).unwrap_or(exe);
    abs.to_string_lossy().into_owned()
}

fn find_venv_tool(dir: &Path, tool: &str) -> Option<String> {
    [".venv", "venv"]
        .into_iter()
        .map(|venv| dir.join(venv).join("bin").join(tool))
        .find(|exe| exe.is_file())
        .map(abs_exe)
}

/// Resolves a CI step's executable to a project-local venv or `node_modules/.bin` binary
/// when available, so monorepo subdirectories use their pinned toolchain instead of PATH.
fn main_worktree_root(root: &Path) -> Option<PathBuf> {
    let dot_git = root.join(".git");
    if !dot_git.is_file() {
        return None;
    }
    let text = std::fs::read_to_string(&dot_git).ok()?;
    let gitdir_raw = text.lines().next()?.trim().strip_prefix("gitdir:")?.trim();
    if gitdir_raw.is_empty() {
        return None;
    }
    let gitdir_path = Path::new(gitdir_raw);
    let gitdir = if gitdir_path.is_absolute() {
        gitdir_path.to_path_buf()
    } else {
        root.join(gitdir_path)
    };
    let common_raw = std::fs::read_to_string(gitdir.join("commondir")).ok()?;
    let common_raw = common_raw.trim();
    if common_raw.is_empty() {
        return None;
    }
    let common_path = Path::new(common_raw);
    let common_dir = if common_path.is_absolute() {
        common_path.to_path_buf()
    } else {
        gitdir.join(common_path)
    };
    let main_root = common_dir.canonicalize().ok()?.parent()?.to_path_buf();
    let real_root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    (main_root != real_root).then_some(main_root)
}

fn npm_script_name(argv: &[String]) -> Option<&str> {
    if argv.first().map(String::as_str) != Some("npm") {
        return None;
    }
    match argv.get(1).map(String::as_str) {
        Some("test" | "t") => Some("test"),
        Some("run") => argv
            .get(2)
            .map(String::as_str)
            .filter(|s| !s.is_empty() && !s.starts_with('-')),
        _ => None,
    }
}

fn resolve_ci_tool(root: &Path, cwd: &Path, argv: &[String]) -> Option<String> {
    let tool = argv.first()?.as_str();
    let mut dirs = tool_search_dirs(root, cwd, &argv[1..]);
    if PYTHON_VENV_TOOLS.contains(&tool) {
        if let Some(main_root) = main_worktree_root(root) {
            let real_root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
            let mirrored: Vec<PathBuf> = dirs
                .iter()
                .filter_map(|d| d.strip_prefix(&real_root).ok())
                .map(|rel| main_root.join(rel))
                .collect();
            for d in mirrored {
                push_unique_dir(&mut dirs, d);
            }
            push_unique_dir(&mut dirs, main_root);
        }
        return dirs.iter().find_map(|dir| find_venv_tool(dir, tool));
    }
    if tool == "oxlint" {
        return dirs
            .iter()
            .map(|dir| dir.join(NPM_INSTALL_DIR).join(".bin").join(tool))
            .find(|exe| exe.is_file())
            .map(abs_exe);
    }
    None
}

fn version_matches(output: &str, expected: &str) -> bool {
    output.split_whitespace().any(|tok| {
        let trimmed = tok.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '.');
        trimmed == expected || trimmed.strip_prefix('v') == Some(expected)
    })
}

/// Returns `Some(reason)` when a job pinned `<tool>==<ver>` and the resolved executable
/// reports a different version.
fn check_pinned_version(
    tool_name: &str,
    exe: &str,
    expected: &str,
    cwd: &Path,
    deadline: Deadline,
) -> Option<String> {
    let timeout = deadline.capped(5.0).timeout().ok()?;
    let probe = vec![exe.to_string(), "--version".to_string()];
    let out = proc::run(&probe, cwd, None, &[], timeout).ok()?;
    if out.code != 0 {
        return None;
    }
    let combined = format!("{}\n{}", proc::text(&out.stdout), proc::text(&out.stderr));
    if version_matches(&combined, expected) {
        return None;
    }
    let actual = combined
        .lines()
        .find(|l| !l.trim().is_empty())
        .unwrap_or("unknown")
        .trim();
    Some(format!(
        "CI pins {tool_name}=={expected}, local tool reports `{actual}`"
    ))
}

fn run_single_ci_step(
    root: &Path,
    step: &WorkflowStep,
    deadline: Deadline,
    blocking: &mut Vec<String>,
    not_checked: &mut Vec<String>,
) {
    if !step.local_safe {
        not_checked.push(format!(
            "NOT CHECKED remote CI step ({}): {}",
            step.workflow, step.command
        ));
        return;
    }

    let mut argv: Vec<String> = step.command.split_whitespace().map(String::from).collect();
    if argv.is_empty() {
        return;
    }

    let wd = step.working_directory.as_deref();
    let cwd = match step_dir(root, wd) {
        Ok(cwd) => cwd,
        Err(why) => {
            not_checked.push(format!(
                "NOT CHECKED CI step ({}) `{}`: {why}",
                step.workflow, step.command
            ));
            return;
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
        return;
    }
    if let Some(script) = npm_script_name(&argv)
        && !testgate::has_real_npm_script(&cwd, script)
    {
        not_checked.push(format!(
            "NOT CHECKED CI step ({}) `{}`: {}/package.json has no `{script}` script",
            step.workflow,
            step.command,
            display_dir(wd)
        ));
        return;
    }

    let tool_name = argv[0].clone();
    if let Some(local_exe) = resolve_ci_tool(root, &cwd, &argv) {
        argv[0] = local_exe;
    }
    if let Some(expected) = step.pinned_version.as_deref()
        && let Some(why) = check_pinned_version(&tool_name, &argv[0], expected, &cwd, deadline)
    {
        not_checked.push(format!(
            "NOT CHECKED CI step ({}) `{}`: {why}",
            step.workflow, step.command
        ));
        return;
    }

    let Ok(timeout) = deadline.capped(45.0).timeout() else {
        not_checked.push(format!("NOT CHECKED CI step `{}`: deadline", step.command));
        return;
    };

    match proc::run(&argv, &cwd, None, &[], timeout) {
        Ok(out) if out.code != 0 => {
            let snippet = output_snippet(&out);
            let dir_label = display_dir(wd);
            let msg = format!(
                "loki/ci-parity-failed ({}): `{}` in {dir_label} exited {}\n{snippet}",
                step.workflow, step.command, out.code
            );
            blocking.push(msg);
        }
        Err(err) => {
            not_checked.push(format!("NOT CHECKED CI step `{}`: {err:?}", step.command));
        }
        Ok(_) => {}
    }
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
        run_single_ci_step(root, &step, deadline, blocking, not_checked);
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

enum PytestCmd {
    Project(Vec<String>),
    System(Vec<String>),
}

fn has_python_dep_manifest(dir: &Path) -> bool {
    PYTHON_DEP_MANIFESTS.iter().any(|f| dir.join(f).is_file())
}

fn pytest_for(root: &Path, dir: &Path) -> Option<PytestCmd> {
    let mut bases = Vec::new();
    push_unique_dir(&mut bases, dir.to_path_buf());
    push_unique_dir(&mut bases, root.to_path_buf());
    if let Some(main_root) = main_worktree_root(root) {
        let real_root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
        let real_dir = dir.canonicalize().unwrap_or_else(|_| dir.to_path_buf());
        if let Ok(rel) = real_dir.strip_prefix(&real_root) {
            push_unique_dir(&mut bases, main_root.join(rel));
        }
        push_unique_dir(&mut bases, main_root);
    }
    for base in &bases {
        for venv in [".venv", "venv"] {
            if let Some(cmd) = testgate::venv_pytest_cmd(&base.join(venv)) {
                return Some(PytestCmd::Project(cmd));
            }
        }
    }
    if let Some(venv) = std::env::var_os("VIRTUAL_ENV")
        && let Some(cmd) = testgate::venv_pytest_cmd(Path::new(&venv))
    {
        return Some(PytestCmd::Project(cmd));
    }
    proc::which("pytest").map(|_| PytestCmd::System(vec!["pytest".into()]))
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
    let pytest = match pytest_for(root, &cwd) {
        Some(PytestCmd::Project(cmd)) => cmd,
        Some(PytestCmd::System(_)) | None
            if has_python_dep_manifest(&cwd) || has_python_dep_manifest(root) =>
        {
            not_checked.push(format!(
                "NOT CHECKED flaky-stress ({label}): no project virtualenv found \
                 (skipping system pytest without project dependencies)"
            ));
            return;
        }
        Some(PytestCmd::System(cmd)) => cmd,
        None => {
            not_checked.push(format!(
                "NOT CHECKED flaky-stress ({label}): no pytest found"
            ));
            return;
        }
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
