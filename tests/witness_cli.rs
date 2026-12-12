use serde_json::{Value, json};
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
#[cfg(target_os = "linux")]
use tempfile::TempDir;

type TestResult = Result<(), Box<dyn Error>>;

fn loki_bin() -> &'static str {
    env!("CARGO_BIN_EXE_loki")
}

fn run_witness_in(
    cwd: Option<&Path>,
    root: &Path,
    args: &[&str],
) -> Result<Output, Box<dyn Error>> {
    let mut cmd = Command::new(loki_bin());
    cmd.env("LOKI_DAEMON", "0")
        .arg("--root")
        .arg(root)
        .arg("witness")
        .args(args);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    Ok(cmd.output()?)
}

fn run_witness(root: &Path, args: &[&str]) -> Result<Output, Box<dyn Error>> {
    run_witness_in(None, root, args)
}

fn write_file(path: &Path, content: &str) -> TestResult {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, content)?;
    Ok(())
}

fn write_contract(root: &Path, name: &str, doc: &Value) -> Result<PathBuf, Box<dyn Error>> {
    let path = root.join(name);
    write_file(&path, &serde_json::to_string_pretty(doc)?)?;
    Ok(path)
}

fn base_contract(program: &str, compounds: &[&str]) -> Value {
    let mut doc = json!({
        "program": program,
        "input": {"jobs": [{"id": "j1", "limit": 2}]},
        "pointer": "/jobs/0/limit",
        "minimum": 0,
        "maximum": 10
    });
    if !compounds.is_empty() {
        doc["compounds"] = json!(compounds);
    }
    doc
}

#[cfg(target_os = "linux")]
fn setup_workspace(
    program_name: &str,
    program_src: &str,
    compounds: &[&str],
) -> Result<(TempDir, PathBuf), Box<dyn Error>> {
    let dir = tempfile::tempdir()?;
    write_file(&dir.path().join(program_name), program_src)?;
    let contract = write_contract(
        dir.path(),
        "contract.json",
        &base_contract(program_name, compounds),
    )?;
    Ok((dir, contract))
}

fn run_json_in(
    cwd: Option<&Path>,
    root: &Path,
    contract_arg: &str,
) -> Result<(Option<i32>, String, Value), Box<dyn Error>> {
    let out = run_witness_in(cwd, root, &[contract_arg, "--json"])?;
    let raw = String::from_utf8(out.stdout)?;
    let parsed: Value = serde_json::from_str(&raw)?;
    Ok((out.status.code(), raw, parsed))
}

#[cfg(target_os = "linux")]
fn run_json(root: &Path, contract: &Path) -> Result<(Option<i32>, String, Value), Box<dyn Error>> {
    let contract_str = contract.to_str().ok_or("non-utf8 contract path")?;
    run_json_in(None, root, contract_str)
}

fn strict_validator_py() -> &'static str {
    r#"import json, sys

data = json.load(sys.stdin)
jobs = data.get("jobs")
if not isinstance(jobs, list) or not jobs or not isinstance(jobs[0], dict):
    getattr(sys, "exit")(2)
limit = jobs[0].get("limit")
if type(limit) is not int or limit < 0 or limit > 10:
    getattr(sys, "exit")(2)
print(json.dumps({"ok": True, "limit": limit}))
"#
}

#[test]
fn witness_help_describes_cli_and_pointer_rules() -> TestResult {
    let out = Command::new(loki_bin())
        .env("LOKI_DAEMON", "0")
        .args(["witness", "--help"])
        .output()?;
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout)?;
    assert!(stdout.contains("witness"), "missing command name: {stdout}");
    assert!(
        stdout.contains("CONTRACT.json"),
        "missing CONTRACT.json: {stdout}"
    );
    assert!(stdout.contains("--json"), "missing --json: {stdout}");
    assert!(
        stdout.contains("unescaped"),
        "help should document simple unescaped pointer restriction: {stdout}"
    );
    Ok(())
}

fn invalid_schema_cases() -> Vec<(&'static str, Value)> {
    let mut unknown = base_contract("check.py", &[]);
    unknown["extra_unexpected"] = json!(true);

    let mut missing_max = base_contract("check.py", &[]);
    if let Some(obj) = missing_max.as_object_mut() {
        obj.remove("maximum");
    }

    let mut inverted = base_contract("check.py", &[]);
    inverted["minimum"] = json!(10);
    inverted["maximum"] = json!(0);

    let mut float_bound = base_contract("check.py", &[]);
    float_bound["minimum"] = json!(0.0);

    let mut huge_bound = base_contract("check.py", &[]);
    huge_bound["maximum"] = json!(3_000_000_000_i64);

    let mut oob_pristine = base_contract("check.py", &[]);
    oob_pristine["input"] = json!({"jobs": [{"id": "j1", "limit": 99}]});

    let mut escaped_ptr = base_contract("check.py", &[]);
    escaped_ptr["pointer"] = json!("/jobs/0/lim~1it");

    let mut non_int_ptr = base_contract("check.py", &[]);
    non_int_ptr["input"] = json!({"jobs": [{"id": "j1", "limit": "2"}]});

    let mut array_compound = base_contract("check.py", &["/jobs/1"]);
    array_compound["input"] = json!({"jobs": [{"id": "a", "limit": 2}, {"id": "b", "limit": 3}]});

    let mut non_sibling_compound = base_contract("check.py", &["/meta/env"]);
    non_sibling_compound["input"] = json!({
        "jobs": [{"id": "j1", "limit": 2}],
        "meta": {"env": "prod"}
    });

    let mut cousin_compound = base_contract("check.py", &["/jobs/1/id"]);
    cousin_compound["input"] = json!({"jobs": [{"id": "a", "limit": 2}, {"id": "b", "limit": 3}]});

    let oversize_compounds = json!({
        "program": "check.py",
        "input": {
            "limit": 2,
            "k0": 0, "k1": 1, "k2": 2, "k3": 3, "k4": 4, "k5": 5, "k6": 6
        },
        "pointer": "/limit",
        "minimum": 0,
        "maximum": 10,
        "compounds": ["/k0", "/k1", "/k2", "/k3", "/k4", "/k5", "/k6"]
    });

    vec![
        ("unknown_key", unknown),
        ("missing_maximum", missing_max),
        ("inverted_bounds", inverted),
        ("float_bound", float_bound),
        ("out_of_i32_bound", huge_bound),
        ("pristine_out_of_bounds", oob_pristine),
        ("escaped_pointer", escaped_ptr),
        ("pointer_non_int", non_int_ptr),
        (
            "compound_alias",
            base_contract("check.py", &["/jobs/0/limit"]),
        ),
        ("compound_ancestor", base_contract("check.py", &["/jobs/0"])),
        (
            "compound_duplicate",
            base_contract("check.py", &["/jobs/0/id", "/jobs/0/id"]),
        ),
        ("compound_array_element", array_compound),
        ("compound_non_sibling", non_sibling_compound),
        ("compound_cousin_object_key", cousin_compound),
        ("oversize_compounds_gt_6", oversize_compounds),
        ("program_traversal", base_contract("../check.py", &[])),
        ("program_not_py", base_contract("check.sh", &[])),
        ("program_symlink", base_contract("link.py", &[])),
    ]
}

#[test]
fn witness_rejects_usage_and_strict_schema_errors_with_exit_2() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    write_file(&root.join("check.py"), strict_validator_py())?;
    write_file(&root.join("check.sh"), "#!/bin/sh\nexit 0\n")?;
    #[cfg(unix)]
    std::os::unix::fs::symlink(root.join("check.py"), root.join("link.py"))?;

    assert_eq!(run_witness(root, &[])?.status.code(), Some(2));
    assert_eq!(
        run_witness(root, &["--unknown", "contract.json"])?
            .status
            .code(),
        Some(2)
    );

    for (name, doc) in invalid_schema_cases() {
        let path = write_contract(root, &format!("{name}.json"), &doc)?;
        let path_str = path.to_str().ok_or("non-utf8 path")?;
        let out = run_witness(root, &[path_str])?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "case `{name}` must exit 2; stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(())
}

#[test]
fn witness_resolves_relative_contracts_solely_under_root() -> TestResult {
    let cwd_dir = tempfile::tempdir()?;
    let root_dir = tempfile::tempdir()?;

    write_file(
        &cwd_dir.path().join("contract.json"),
        r#"{"program":"decoy.py","unknown_cwd_only_key":true}"#,
    )?;
    write_file(
        &cwd_dir.path().join("only_in_cwd.json"),
        &serde_json::to_string(&base_contract("check.py", &[]))?,
    )?;
    write_file(&root_dir.path().join("check.py"), strict_validator_py())?;
    write_contract(
        root_dir.path(),
        "contract.json",
        &base_contract("check.py", &[]),
    )?;

    let (code, _, body) = run_json_in(Some(cwd_dir.path()), root_dir.path(), "contract.json")?;
    assert_eq!(
        body["program"], "check.py",
        "must load contract from --root"
    );
    #[cfg(target_os = "linux")]
    {
        assert_eq!(code, Some(0));
        assert_eq!(body["status"], "pass");
    }
    #[cfg(not(target_os = "linux"))]
    {
        assert_eq!(code, Some(2));
        assert_eq!(body["status"], "not_checked");
    }

    let missing = run_witness_in(Some(cwd_dir.path()), root_dir.path(), &["only_in_cwd.json"])?;
    assert_eq!(
        missing.status.code(),
        Some(2),
        "must not fall back to CWD contract when absent under --root"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn witness_rejects_fifo_contract_without_blocking_or_echoing_input() -> TestResult {
    use loki::child::{Bound, End, Stop, run};
    use std::time::Duration;

    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let fifo = root.join("fifo_contract.json");
    let status = Command::new("mkfifo").arg(&fifo).status()?;
    assert!(status.success(), "mkfifo failed");

    let mut cmd = Command::new(loki_bin());
    cmd.env("LOKI_DAEMON", "0")
        .arg("--root")
        .arg(root)
        .args(["witness", "fifo_contract.json"]);
    let out = run(
        &mut cmd,
        Some(b"HOST_STDIN_SECRET_NEVER_ECHO"),
        Bound {
            timeout: Some(Duration::from_secs(3)),
            stop: Stop {
                group: true,
                term_grace: Some(Duration::from_millis(200)),
            },
            keep: Some(16 * 1024),
        },
    )?;

    match out.end {
        End::Exited(Some(status)) => {
            assert_eq!(status.code(), Some(2), "FIFO contract must exit 2");
        }
        other => {
            return Err(format!("FIFO contract blocked or failed unexpectedly: {other:?}").into());
        }
    }
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !combined.contains("HOST_STDIN_SECRET_NEVER_ECHO"),
        "must never echo host stdin: {combined}"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn witness_valid_program_passes_in_json_and_human_modes() -> TestResult {
    let (dir, contract) = setup_workspace("check.py", strict_validator_py(), &["/jobs/0/id"])?;
    let root = dir.path();

    let (code, _, body) = run_json(root, &contract)?;
    assert_eq!(code, Some(0));
    assert_eq!(body["status"], "pass");
    assert_eq!(body["advisory"], true);
    assert_eq!(body["mismatches"], json!([]));
    assert!(body["cases_run"].as_u64().unwrap_or(0) >= 10);
    assert!(
        body.get("cases_skipped_cap").is_none(),
        "obsolete truncation counter must not appear: {body}"
    );

    let contract_str = contract.to_str().ok_or("non-utf8 path")?;
    let human = run_witness(root, &[contract_str])?;
    assert_eq!(human.status.code(), Some(0));
    let text = String::from_utf8(human.stdout)?;
    assert!(text.contains("PASS"), "human output: {text}");
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn witness_distinguishes_exit_1_exception_and_nonzero_stdout_from_rejection() -> TestResult {
    let buggy = r#"import json, sys
data = json.load(sys.stdin)
limit = data["jobs"][0]["limit"]
if limit < 0 or limit > 10:
    print("SHOULD_NOT_APPEAR_IN_WITNESS_OUTPUT")
    getattr(sys, "exit")(2)
"#;
    let (dir, contract) = setup_workspace("buggy.py", buggy, &[])?;

    let (code, raw, body) = run_json(dir.path(), &contract)?;
    assert_eq!(code, Some(0), "advisory mismatch must exit 0");
    assert!(
        !raw.contains("SHOULD_NOT_APPEAR_IN_WITNESS_OUTPUT"),
        "target stdout must never leak: {raw}"
    );
    assert_eq!(body["status"], "mismatch");
    let mismatches = body["mismatches"].as_array().ok_or("mismatches array")?;
    assert!(
        mismatches.iter().any(|m| m["observed"]["exit_code"] == 1),
        "must catch exit 1 uncaught exception as mismatch: {mismatches:?}"
    );
    assert!(
        mismatches.iter().any(|m| {
            m["observed"]["exit_code"] == 2 && m["observed"]["stdout_non_empty"] == true
        }),
        "must catch exit 2 with non-empty stdout as mismatch: {mismatches:?}"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn witness_seed_inspired_missing_id_compound_and_corrected_validator() -> TestResult {
    let buggy = r#"import json, sys
data = json.load(sys.stdin)
job = data["jobs"][0]
_job_id = job["id"]
limit = job.get("limit")
if type(limit) is not int or limit < 0 or limit > 10:
    getattr(sys, "exit")(2)
"#;
    let (dir, contract) = setup_workspace("check.py", buggy, &["/jobs/0/id"])?;
    let root = dir.path();

    let (code, raw, body) = run_json(root, &contract)?;
    assert_eq!(code, Some(0));
    assert!(
        !raw.contains("\"j1\""),
        "must return patch ops, not full base input: {raw}"
    );
    assert_eq!(body["status"], "mismatch");
    let mismatches = body["mismatches"].as_array().ok_or("mismatches array")?;
    let first = mismatches.first().ok_or("expected compound mismatch")?;
    let patch = first["patch"].as_array().ok_or("patch array")?;
    assert_eq!(
        patch.len(),
        2,
        "expected minimal 2-op compound patch: {patch:?}"
    );
    assert_eq!(patch[0]["op"], "replace");
    assert_eq!(patch[0]["path"], "/jobs/0/limit");
    assert_eq!(patch[1], json!({"op": "remove", "path": "/jobs/0/id"}));
    assert_eq!(first["observed"]["exit_code"], 1);

    let fixed = r#"import json, sys
data = json.load(sys.stdin)
job = data["jobs"][0]
if not isinstance(job.get("id"), str) or not job["id"]:
    getattr(sys, "exit")(2)
limit = job.get("limit")
if type(limit) is not int or limit < 0 or limit > 10:
    getattr(sys, "exit")(2)
"#;
    write_file(&root.join("check.py"), fixed)?;
    let (fixed_code, _, fixed_body) = run_json(root, &contract)?;
    assert_eq!(fixed_code, Some(0));
    assert_eq!(
        fixed_body["status"], "pass",
        "corrected validator must have no FP: {fixed_body}"
    );
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn witness_skips_redundant_compound_when_simple_case_already_fails() -> TestResult {
    let missing_lower_check = r#"import json, sys
data = json.load(sys.stdin)
limit = data["jobs"][0].get("limit")
if type(limit) is not int or limit > 10:
    getattr(sys, "exit")(2)
"#;
    let (dir, contract) = setup_workspace("check.py", missing_lower_check, &["/jobs/0/id"])?;

    let (code, _, body) = run_json(dir.path(), &contract)?;
    assert_eq!(code, Some(0));
    assert_eq!(body["status"], "mismatch");
    assert!(body["cases_skipped_redundant"].as_u64().unwrap_or(0) >= 1);
    let mismatches = body["mismatches"].as_array().ok_or("mismatches array")?;
    assert_eq!(
        mismatches.len(),
        1,
        "should report only minimal simple failure: {mismatches:?}"
    );
    assert_eq!(mismatches[0]["patch"].as_array().map(Vec::len), Some(1));
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn witness_pristine_fail_timeout_and_signal_return_not_checked_exit_2() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let cases = [
        (
            "pristine_rejects.py",
            "import sys\ngetattr(sys, 'exit')(2)\n",
        ),
        (
            "times_out.py",
            "import json, select, sys\nd = json.load(sys.stdin)\nif d['jobs'][0]['limit'] == -1:\n    select.select([], [], [], 5)\n",
        ),
        (
            "signaled.py",
            "import json, os, signal, sys\nd = json.load(sys.stdin)\nif d['jobs'][0]['limit'] == -1:\n    os.kill(os.getpid(), signal.SIGKILL)\n",
        ),
    ];

    for (prog, code) in cases {
        write_file(&root.join(prog), code)?;
        let contract = write_contract(root, &format!("{prog}.json"), &base_contract(prog, &[]))?;
        let (exit_code, _, body) = run_json(root, &contract)?;
        assert_eq!(exit_code, Some(2), "`{prog}` must exit 2: {body}");
        assert_eq!(
            body["status"], "not_checked",
            "`{prog}` must be not_checked"
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn witness_sandbox_isolates_host_root_home_and_project_files() -> TestResult {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    write_file(&root.join("sibling_secret.txt"), "top-secret")?;
    let sibling_abs = root.join("sibling_secret.txt");
    let check_py = format!(
        r##"import json, os, sys
assert not os.path.exists("/home"), "/home must not exist"
assert not os.path.exists("/etc/passwd"), "/etc/passwd must not exist"
assert not os.path.exists({sibling:?}), "sibling project file must not exist"
assert not os.path.exists("/work/sibling_secret.txt"), "sibling must not be in /work"
readonly_blocked = False
try:
    with open("/work/program.py", "a") as f:
        f.write("mutate")
except OSError as exc:
    readonly_blocked = exc.errno is not None
assert readonly_blocked, "program.py must be read-only"
data = json.load(sys.stdin)
limit = data["jobs"][0]["limit"]
if type(limit) is not int or limit < 0 or limit > 10:
    getattr(sys, "exit")(2)
"##,
        sibling = sibling_abs.to_string_lossy()
    );
    write_file(&root.join("isolated.py"), &check_py)?;
    let contract = write_contract(root, "contract.json", &base_contract("isolated.py", &[]))?;

    let (code, _, body) = run_json(root, &contract)?;
    assert_eq!(code, Some(0));
    assert_eq!(
        body["status"], "pass",
        "isolation assertions failed: {body}"
    );
    Ok(())
}
