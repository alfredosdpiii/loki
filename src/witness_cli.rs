//! Opt-in advisory contract witness CLI (`loki [--root DIR] witness CONTRACT.json [--json]`).
//!
//! Pipeline: `Contract -> Case -> Observation -> Verdict`.
//! Runs trusted standalone Linux Python 3 JSON-stdin validators inside a strict read-only `bwrap`
//! namespace with private `/tmp`, read-only `/usr` runtime, and no host root, `/home`, or
//! project mounts. Never falls back unsandboxed and stores no state.

use serde_json::{Map, Value, json};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

const MAX_CONTRACT_BYTES: u64 = 256 * 1024;
const MAX_PROGRAM_BYTES: u64 = 256 * 1024;
const MAX_COMPOUNDS: usize = 6;
const MAX_GENERATED_CASES: usize = 4 + 8 + MAX_COMPOUNDS * 8;

const ALLOWED_CONTRACT_KEYS: &[&str] = &[
    "program",
    "input",
    "pointer",
    "minimum",
    "maximum",
    "compounds",
];

const USAGE: &str = concat!(
    "usage: loki [--root DIR] witness CONTRACT.json [--json]\n\n",
    "Run an advisory bounded-integer contract check against a trusted standalone Python 3\n",
    "JSON-stdin program in an isolated Linux bubblewrap sandbox (no fallback, no stored state).\n\n",
    "Contract JSON (strict schema, unknown keys rejected; relative paths resolve under --root):\n",
    "  program    relative non-symlink .py file under --root (<= 256 KiB)\n",
    "  input      pristine JSON input document (must accept with exit 0)\n",
    "  pointer    simple unescaped JSON pointer (no '~') to an existing integer field\n",
    "  minimum    inclusive i32 lower bound\n",
    "  maximum    inclusive i32 upper bound\n",
    "  compounds  optional <= 6 existing sibling object-key pointers removed one at a time\n",
    "             on invalid cases only (<= 60 generated cases; oversize contracts rejected)\n\n",
    "Assumptions: valid/in-range inputs exit 0; invalid inputs exit 2 with empty stdout.\n",
    "Exit codes:\n",
    "  0  checked cleanly (PASS or advisory MISMATCH)\n",
    "  2  usage/schema/IO error or inconclusive NOT CHECKED (sandbox/flaky/timeout/signal/baseline)",
);

fn validate_pointer(raw: &str) -> Result<(), String> {
    if !raw.starts_with('/') || raw.len() < 2 {
        return Err(format!(
            "invalid pointer `{raw}`: must start with `/` and name at least one segment"
        ));
    }
    for seg in raw[1..].split('/') {
        if seg.is_empty() {
            return Err(format!(
                "invalid pointer `{raw}`: empty path segments are not supported"
            ));
        }
        if seg.contains('~') {
            return Err(format!(
                "invalid pointer `{raw}`: only simple unescaped segments (no `~`) are supported"
            ));
        }
    }
    Ok(())
}

fn split_parent(validated: &str) -> Result<(&str, &str), String> {
    validated
        .rsplit_once('/')
        .ok_or_else(|| format!("invalid pointer `{validated}`"))
}

fn parse_i32_field(map: &Map<String, Value>, key: &str) -> Result<i32, String> {
    let val = map
        .get(key)
        .ok_or_else(|| format!("missing required field `{key}`"))?;
    let n = val
        .as_i64()
        .ok_or_else(|| format!("field `{key}` must be an integer"))?;
    i32::try_from(n).map_err(|_| format!("field `{key}` ({n}) is outside i32 bounds"))
}

#[derive(Debug, Clone)]
struct TargetBounds {
    pointer: String,
    base_value: i32,
    minimum: i32,
    maximum: i32,
}

impl TargetBounds {
    fn parse(map: &Map<String, Value>, input: &Value) -> Result<Self, String> {
        let raw_pointer = map
            .get("pointer")
            .and_then(Value::as_str)
            .ok_or_else(|| "missing or non-string required field `pointer`".to_string())?;
        validate_pointer(raw_pointer)?;
        let minimum = parse_i32_field(map, "minimum")?;
        let maximum = parse_i32_field(map, "maximum")?;
        if minimum > maximum {
            return Err(format!(
                "contract `minimum` ({minimum}) must be <= `maximum` ({maximum})"
            ));
        }
        let target = input
            .pointer(raw_pointer)
            .ok_or_else(|| format!("pointer `{raw_pointer}` does not exist in `input`"))?;
        let base_i64 = target.as_i64().ok_or_else(|| {
            format!("pointer `{raw_pointer}` in `input` must resolve to an integer")
        })?;
        let base_value = i32::try_from(base_i64)
            .map_err(|_| format!("pristine integer at `{raw_pointer}` is outside i32 bounds"))?;
        if base_value < minimum || base_value > maximum {
            return Err(format!(
                "pristine value at `{raw_pointer}` lies outside [{minimum}, {maximum}]"
            ));
        }
        Ok(Self {
            pointer: raw_pointer.to_string(),
            base_value,
            minimum,
            maximum,
        })
    }

    fn invalid_values(&self) -> Vec<(&'static str, Value)> {
        let min = i64::from(self.minimum);
        let max = i64::from(self.maximum);
        vec![
            ("below_minimum", Value::from(min - 1)),
            ("above_maximum", Value::from(max + 1)),
            ("boolean_true", Value::Bool(true)),
            ("boolean_false", Value::Bool(false)),
            ("null", Value::Null),
            ("string_numeric", Value::String(self.minimum.to_string())),
            ("string_text", Value::String("invalid".to_string())),
            ("fractional", Value::from(f64::from(self.minimum) + 0.5)),
        ]
    }
}

#[derive(Debug, Clone)]
struct Contract {
    program_display: String,
    program_bytes: Vec<u8>,
    input: Value,
    target: TargetBounds,
    compounds: Vec<String>,
}

impl Contract {
    fn parse(doc: &Value, root: &Path) -> Result<Self, String> {
        let map = doc
            .as_object()
            .ok_or_else(|| "contract must be a JSON object".to_string())?;
        for key in map.keys() {
            if !ALLOWED_CONTRACT_KEYS.contains(&key.as_str()) {
                return Err(format!("unknown contract field `{key}`"));
            }
        }
        let raw_program = map
            .get("program")
            .and_then(Value::as_str)
            .ok_or_else(|| "missing or non-string required field `program`".to_string())?;
        let input = map
            .get("input")
            .ok_or_else(|| "missing required field `input`".to_string())?
            .clone();
        let target = TargetBounds::parse(map, &input)?;
        let compounds = parse_compounds(map, &input, &target.pointer)?;
        let (program_display, program_bytes) = load_scoped_program(root, raw_program)?;
        Ok(Self {
            program_display,
            program_bytes,
            input,
            target,
            compounds,
        })
    }
}

fn parse_compounds(
    map: &Map<String, Value>,
    input: &Value,
    target_pointer: &str,
) -> Result<Vec<String>, String> {
    let Some(raw_val) = map.get("compounds") else {
        return Ok(Vec::new());
    };
    let arr = raw_val
        .as_array()
        .ok_or_else(|| "field `compounds` must be an array of pointer strings".to_string())?;
    if arr.len() > MAX_COMPOUNDS {
        return Err(format!(
            "field `compounds` has {} entries (max {MAX_COMPOUNDS}, guarantees <= {MAX_GENERATED_CASES} generated cases)",
            arr.len()
        ));
    }
    let (target_parent, _) = split_parent(target_pointer)?;
    let mut seen: Vec<String> = Vec::with_capacity(arr.len());
    for entry in arr {
        let cp = entry
            .as_str()
            .ok_or_else(|| "each entry in `compounds` must be a string".to_string())?;
        validate_pointer(cp)?;
        if cp == target_pointer {
            return Err(format!(
                "compound pointer `{cp}` aliases target pointer `{target_pointer}`"
            ));
        }
        let (cp_parent, cp_key) = split_parent(cp)?;
        if cp_parent != target_parent {
            return Err(format!(
                "compound pointer `{cp}` must be a sibling object key of `{target_pointer}`"
            ));
        }
        if seen.iter().any(|prev| prev == cp) {
            return Err(format!(
                "compound pointer `{cp}` duplicates an earlier entry"
            ));
        }
        let has_sibling = input
            .pointer(cp_parent)
            .and_then(Value::as_object)
            .is_some_and(|obj| obj.contains_key(cp_key));
        if !has_sibling {
            return Err(format!(
                "compound pointer `{cp}` must resolve to an existing sibling object key in `input`"
            ));
        }
        seen.push(cp.to_string());
    }
    Ok(seen)
}

#[cfg(unix)]
fn open_read_nonblock(path: &Path, nofollow: bool) -> std::io::Result<File> {
    use rustix::fs::{Mode, OFlags, open};
    let mut flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC;
    if nofollow {
        flags |= OFlags::NOFOLLOW;
    }
    open(path, flags, Mode::empty())
        .map(File::from)
        .map_err(std::io::Error::from)
}

#[cfg(not(unix))]
fn open_read_nonblock(path: &Path, _nofollow: bool) -> std::io::Result<File> {
    File::open(path)
}

fn read_regular_file(
    path: &Path,
    label: &str,
    max_bytes: u64,
    nofollow: bool,
) -> Result<Vec<u8>, String> {
    let file =
        open_read_nonblock(path, nofollow).map_err(|e| format!("cannot open {label}: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot stat {label}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{label} must be a regular file"));
    }
    if meta.len() > max_bytes {
        return Err(format!("{label} exceeds {max_bytes} byte limit"));
    }
    let mut bytes = Vec::new();
    file.take(max_bytes + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read {label}: {e}"))?;
    if bytes.len() as u64 > max_bytes {
        return Err(format!("{label} exceeds {max_bytes} byte limit"));
    }
    Ok(bytes)
}

fn parse_relative_py_parts(raw_program: &str) -> Result<Vec<std::ffi::OsString>, String> {
    if raw_program.is_empty() || raw_program.contains('\0') {
        return Err("field `program` must be a non-empty relative .py path".into());
    }
    let rel = Path::new(raw_program);
    if rel.extension().and_then(|e| e.to_str()) != Some("py") {
        return Err(format!("program `{raw_program}` must end with `.py`"));
    }
    let mut parts = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(p) => parts.push(p.to_os_string()),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "program `{raw_program}` must be a relative path inside --root"
                ));
            }
        }
    }
    if parts.is_empty() {
        return Err("field `program` must name a .py file".into());
    }
    Ok(parts)
}

fn load_scoped_program(root: &Path, raw_program: &str) -> Result<(String, Vec<u8>), String> {
    let parts = parse_relative_py_parts(raw_program)?;
    let canon_root = fs::canonicalize(root)
        .map_err(|e| format!("cannot resolve --root `{}`: {e}", root.display()))?;
    let mut cur = canon_root.clone();
    for (idx, part) in parts.iter().enumerate() {
        cur.push(part);
        let meta = fs::symlink_metadata(&cur)
            .map_err(|e| format!("cannot stat program `{raw_program}`: {e}"))?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            return Err(format!(
                "program `{raw_program}` cannot traverse or point to a symlink"
            ));
        }
        let is_last = idx + 1 == parts.len();
        if is_last && !ft.is_file() {
            return Err(format!("program `{raw_program}` must be a regular file"));
        }
        if !is_last && !ft.is_dir() {
            return Err(format!(
                "program `{raw_program}` has a non-directory path component"
            ));
        }
    }
    let canon_target = fs::canonicalize(&cur)
        .map_err(|e| format!("cannot resolve program `{raw_program}`: {e}"))?;
    if !canon_target.starts_with(&canon_root) {
        return Err(format!("program `{raw_program}` escapes --root"));
    }
    let label = format!("program `{raw_program}`");
    let bytes = read_regular_file(&cur, &label, MAX_PROGRAM_BYTES, true)?;
    let display = PathBuf::from_iter(&parts).to_string_lossy().into_owned();
    Ok((display, bytes))
}

fn load_contract_file(root: &Path, arg: &str) -> Result<Value, String> {
    let raw_path = Path::new(arg);
    let path = if raw_path.is_absolute() {
        raw_path.to_path_buf()
    } else {
        root.join(raw_path)
    };
    let label = format!("contract `{}`", path.display());
    let raw = read_regular_file(&path, &label, MAX_CONTRACT_BYTES, false)?;
    let text = String::from_utf8(raw).map_err(|e| format!("{label} is not valid UTF-8: {e}"))?;
    serde_json::from_str(&text).map_err(|e| format!("{label} is not valid JSON: {e}"))
}

#[derive(Debug, Clone, PartialEq)]
enum PatchOp {
    Replace { path: String, value: Value },
    Remove { path: String },
}

impl PatchOp {
    fn to_json(&self) -> Value {
        match self {
            PatchOp::Replace { path, value } => {
                json!({"op": "replace", "path": path, "value": value})
            }
            PatchOp::Remove { path } => json!({"op": "remove", "path": path}),
        }
    }
}

fn apply_patch(base: &Value, ops: &[PatchOp]) -> Result<Value, String> {
    let mut doc = base.clone();
    for op in ops {
        match op {
            PatchOp::Replace { path, value } => {
                let slot = doc
                    .pointer_mut(path)
                    .ok_or_else(|| format!("patch replace path `{path}` not found"))?;
                *slot = value.clone();
            }
            PatchOp::Remove { path } => {
                let (parent, key) = split_parent(path)?;
                let obj = doc
                    .pointer_mut(parent)
                    .and_then(Value::as_object_mut)
                    .ok_or_else(|| {
                        format!("patch remove target `{path}` parent is not an object")
                    })?;
                obj.remove(key)
                    .ok_or_else(|| format!("patch remove key `{path}` not found"))?;
            }
        }
    }
    Ok(doc)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expectation {
    Accept,
    Reject,
}

impl Expectation {
    fn satisfied_by(self, exit_code: i32, stdout_non_empty: bool) -> bool {
        match self {
            Expectation::Accept => exit_code == 0,
            Expectation::Reject => exit_code == 2 && !stdout_non_empty,
        }
    }

    fn to_json(self) -> Value {
        match self {
            Expectation::Accept => json!({"exit_code": 0}),
            Expectation::Reject => json!({"exit_code": 2, "stdout_non_empty": false}),
        }
    }

    fn describe(self) -> &'static str {
        match self {
            Expectation::Accept => "exit 0",
            Expectation::Reject => "exit 2 with empty stdout",
        }
    }
}

#[derive(Debug, Clone)]
struct Case {
    id: String,
    simple_parent: Option<String>,
    patch: Vec<PatchOp>,
    expect: Expectation,
}

impl Case {
    fn is_simple_invalid(&self) -> bool {
        self.expect == Expectation::Reject && self.simple_parent.is_none()
    }

    fn is_redundant(&self, failed_simple: &HashSet<String>) -> bool {
        self.simple_parent
            .as_deref()
            .is_some_and(|parent| failed_simple.contains(parent))
    }

    fn execute(
        &self,
        base_input: &Value,
        runner: &impl CaseRunner,
    ) -> Result<Option<Mismatch>, String> {
        let mutated = apply_patch(base_input, &self.patch)?;
        let bytes = serde_json::to_vec(&mutated)
            .map_err(|e| format!("failed to serialize case `{}`: {e}", self.id))?;
        match run_twice(runner, &bytes) {
            Observation::Stable {
                exit_code,
                stdout_non_empty,
            } => {
                if self.expect.satisfied_by(exit_code, stdout_non_empty) {
                    Ok(None)
                } else {
                    Ok(Some(Mismatch {
                        case_id: self.id.clone(),
                        patch: self.patch.clone(),
                        expected: self.expect,
                        observed_exit: exit_code,
                        observed_stdout_non_empty: stdout_non_empty,
                    }))
                }
            }
            Observation::Flaky { first, second } => Err(format!(
                "case `{}` was flaky across two fresh runs ({first} vs {second})",
                self.id
            )),
            Observation::Inconclusive(reason) => {
                Err(format!("case `{}` could not be checked: {reason}", self.id))
            }
        }
    }
}

fn push_unique_case(cases: &mut Vec<Case>, seen: &mut HashSet<String>, case: Case) {
    let patch_json: Vec<Value> = case.patch.iter().map(PatchOp::to_json).collect();
    let key = serde_json::to_string(&patch_json).unwrap_or_default();
    if seen.insert(key) {
        cases.push(case);
    }
}

fn build_invalid_case(pointer: &str, id: &str, value: &Value, compound: Option<&str>) -> Case {
    let mut patch = vec![PatchOp::Replace {
        path: pointer.to_string(),
        value: value.clone(),
    }];
    let Some(cp) = compound else {
        return Case {
            id: id.to_string(),
            simple_parent: None,
            patch,
            expect: Expectation::Reject,
        };
    };
    patch.push(PatchOp::Remove {
        path: cp.to_string(),
    });
    Case {
        id: format!("{id}+remove:{cp}"),
        simple_parent: Some(id.to_string()),
        patch,
        expect: Expectation::Reject,
    }
}

fn generate_cases(contract: &Contract) -> Vec<Case> {
    let mut cases = Vec::new();
    let mut seen = HashSet::new();
    let min = i64::from(contract.target.minimum);
    let max = i64::from(contract.target.maximum);
    let base = i64::from(contract.target.base_value);
    for (id, value) in [
        ("lower_bound", min),
        ("lower_adjacent", min + 1),
        ("upper_adjacent", max - 1),
        ("upper_bound", max),
    ] {
        if value < min || value > max || value == base {
            continue;
        }
        push_unique_case(
            &mut cases,
            &mut seen,
            Case {
                id: id.to_string(),
                simple_parent: None,
                patch: vec![PatchOp::Replace {
                    path: contract.target.pointer.clone(),
                    value: Value::from(value),
                }],
                expect: Expectation::Accept,
            },
        );
    }
    let specs = contract.target.invalid_values();
    let compounds =
        std::iter::once(None).chain(contract.compounds.iter().map(|c| Some(c.as_str())));
    for compound in compounds {
        for (id, value) in &specs {
            let case = build_invalid_case(&contract.target.pointer, id, value, compound);
            push_unique_case(&mut cases, &mut seen, case);
        }
    }
    debug_assert!(cases.len() <= MAX_GENERATED_CASES);
    cases
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SingleRun {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Exited {
        exit_code: i32,
        stdout_non_empty: bool,
    },
    Inconclusive(String),
}

fn format_exit(exit_code: i32, stdout_non_empty: bool) -> String {
    let stdout_state = if stdout_non_empty {
        "non-empty"
    } else {
        "empty"
    };
    format!("exit {exit_code} ({stdout_state} stdout)")
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Observation {
    Stable {
        exit_code: i32,
        stdout_non_empty: bool,
    },
    Flaky {
        first: String,
        second: String,
    },
    Inconclusive(String),
}

#[derive(Debug, Clone, PartialEq)]
struct Mismatch {
    case_id: String,
    patch: Vec<PatchOp>,
    expected: Expectation,
    observed_exit: i32,
    observed_stdout_non_empty: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    Pass,
    Mismatch,
    NotChecked,
}

impl Status {
    fn as_str(self) -> &'static str {
        match self {
            Status::Pass => "pass",
            Status::Mismatch => "mismatch",
            Status::NotChecked => "not_checked",
        }
    }
}

#[derive(Debug, Clone)]
struct Verdict {
    status: Status,
    program: String,
    pointer: String,
    minimum: i32,
    maximum: i32,
    cases_run: usize,
    cases_skipped_redundant: usize,
    reason: Option<String>,
    mismatches: Vec<Mismatch>,
}

trait CaseRunner {
    fn run_once(&self, input_json: &[u8]) -> SingleRun;
}

fn run_twice(runner: &impl CaseRunner, input_json: &[u8]) -> Observation {
    let first = match runner.run_once(input_json) {
        SingleRun::Exited {
            exit_code,
            stdout_non_empty,
        } => (exit_code, stdout_non_empty),
        SingleRun::Inconclusive(msg) => return Observation::Inconclusive(msg),
    };
    let second = match runner.run_once(input_json) {
        SingleRun::Exited {
            exit_code,
            stdout_non_empty,
        } => (exit_code, stdout_non_empty),
        SingleRun::Inconclusive(msg) => return Observation::Inconclusive(msg),
    };
    if first == second {
        Observation::Stable {
            exit_code: first.0,
            stdout_non_empty: first.1,
        }
    } else {
        Observation::Flaky {
            first: format_exit(first.0, first.1),
            second: format_exit(second.0, second.1),
        }
    }
}

fn check_pristine(input: &Value, runner: &impl CaseRunner) -> Result<(), String> {
    let bytes = serde_json::to_vec(input)
        .map_err(|e| format!("failed to serialize pristine input: {e}"))?;
    match run_twice(runner, &bytes) {
        Observation::Stable { exit_code: 0, .. } => Ok(()),
        Observation::Stable {
            exit_code,
            stdout_non_empty,
        } => Err(format!(
            "pristine input did not accept: observed {}",
            format_exit(exit_code, stdout_non_empty)
        )),
        Observation::Flaky { first, second } => Err(format!(
            "pristine input was flaky across two fresh runs ({first} vs {second})"
        )),
        Observation::Inconclusive(reason) => {
            Err(format!("pristine input could not be checked: {reason}"))
        }
    }
}

fn evaluate_contract(contract: &Contract, runner: &impl CaseRunner) -> Verdict {
    let cases = generate_cases(contract);
    let mut verdict = Verdict {
        status: Status::Pass,
        program: contract.program_display.clone(),
        pointer: contract.target.pointer.clone(),
        minimum: contract.target.minimum,
        maximum: contract.target.maximum,
        cases_run: 1,
        cases_skipped_redundant: 0,
        reason: None,
        mismatches: Vec::new(),
    };
    if let Err(reason) = check_pristine(&contract.input, runner) {
        verdict.status = Status::NotChecked;
        verdict.reason = Some(reason);
        return verdict;
    }

    let mut failed_simple = HashSet::new();
    for case in &cases {
        if case.is_redundant(&failed_simple) {
            verdict.cases_skipped_redundant += 1;
            continue;
        }
        verdict.cases_run += 1;
        match case.execute(&contract.input, runner) {
            Ok(Some(mismatch)) => {
                if case.is_simple_invalid() {
                    failed_simple.insert(case.id.clone());
                }
                verdict.mismatches.push(mismatch);
            }
            Ok(None) => {}
            Err(reason) => {
                verdict.status = Status::NotChecked;
                verdict.reason = Some(reason);
                return verdict;
            }
        }
    }
    verdict.status = if verdict.mismatches.is_empty() {
        Status::Pass
    } else {
        Status::Mismatch
    };
    verdict
}

#[cfg(target_os = "linux")]
mod sandbox {
    use super::{CaseRunner, SingleRun};
    use loki::child::{self, Bound, End, Stop};
    use serde_json::Value;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::time::Duration;

    const BWRAP_PATH: &str = "/usr/bin/bwrap";
    const PYTHON_PATH: &str = "/usr/bin/python3";
    const MAX_WRAPPER_STDOUT: usize = 4096;
    const HOST_TIMEOUT_SECS: u64 = 5;

    const BWRAP_ENV: &[(&str, &str)] = &[
        ("PATH", "/usr/bin:/bin"),
        ("LANG", "C.UTF-8"),
        ("LC_ALL", "C.UTF-8"),
        ("TMPDIR", "/tmp"),
        ("PYTHONDONTWRITEBYTECODE", "1"),
    ];

    const RUNTIME_MOUNTS: &[(&str, &str)] = &[
        ("/bin", "usr/bin"),
        ("/lib", "usr/lib"),
        ("/lib64", "usr/lib64"),
    ];

    const WRAPPER_PY: &str = r#"import json, os, resource, subprocess, sys, tempfile

prog, inp = sys.argv[1], sys.argv[2]

def cap_limit(res, cap):
    soft, hard = resource.getrlimit(res)
    if hard != resource.RLIM_INFINITY:
        cap = min(cap, hard)
    soft_cap = min(cap, soft) if soft != resource.RLIM_INFINITY else cap
    resource.setrlimit(res, (soft_cap, cap))

def set_limits():
    cap_limit(resource.RLIMIT_CPU, 2)
    cap_limit(resource.RLIMIT_FSIZE, 1048576)
    cap_limit(resource.RLIMIT_NOFILE, 64)
    cap_limit(resource.RLIMIT_AS, 512 * 1024 * 1024)

with open(inp, "rb") as fin, tempfile.TemporaryFile(dir="/tmp") as fout:
    try:
        proc = subprocess.run(
            ["/usr/bin/python3", "-I", "-B", prog],
            stdin=fin,
            stdout=fout,
            stderr=subprocess.DEVNULL,
            timeout=2.0,
            preexec_fn=set_limits,
            close_fds=True,
        )
    except subprocess.TimeoutExpired:
        print(json.dumps({"witness_wrapper": 1, "kind": "timeout"}))
        sys.exit(0)
    fout.seek(0, os.SEEK_END)
    stdout_non_empty = fout.tell() > 0
    rc = proc.returncode
    if rc < 0:
        print(json.dumps({
            "witness_wrapper": 1,
            "kind": "signaled",
            "signal": -rc,
            "stdout_non_empty": stdout_non_empty,
        }))
    else:
        print(json.dumps({
            "witness_wrapper": 1,
            "kind": "exited",
            "exit_code": rc,
            "stdout_non_empty": stdout_non_empty,
        }))
"#;

    fn is_executable_file(path: &str) -> bool {
        fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    }

    fn resolve_usr_symlink(path: &Path, default_symlink: &str) -> String {
        fs::read_link(path)
            .ok()
            .map(|t| t.to_string_lossy().into_owned())
            .filter(|t| t.starts_with("usr/") || t.starts_with("/usr/"))
            .unwrap_or_else(|| default_symlink.to_string())
    }

    fn push_runtime_mount(args: &mut Vec<String>, mount: &str, default_symlink: &str) {
        let Ok(ft) = fs::symlink_metadata(mount).map(|m| m.file_type()) else {
            return;
        };
        if ft.is_symlink() {
            args.push("--symlink".into());
            args.push(resolve_usr_symlink(Path::new(mount), default_symlink));
            args.push(mount.into());
        } else if ft.is_dir() {
            args.push("--ro-bind".into());
            args.push(mount.into());
            args.push(mount.into());
        }
    }

    pub(super) fn build_bwrap_args(
        program_path: &Path,
        wrapper_path: &Path,
        input_path: &Path,
    ) -> Vec<String> {
        let mut args: Vec<String> = [
            "--unshare-all",
            "--die-with-parent",
            "--new-session",
            "--clearenv",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        for &(k, v) in BWRAP_ENV {
            args.extend(["--setenv".into(), k.into(), v.into()]);
        }
        args.extend(["--ro-bind".into(), "/usr".into(), "/usr".into()]);
        for &(mount, fallback) in RUNTIME_MOUNTS {
            push_runtime_mount(&mut args, mount, fallback);
        }
        if Path::new("/etc/ld.so.cache").is_file() {
            args.extend([
                "--ro-bind".into(),
                "/etc/ld.so.cache".into(),
                "/etc/ld.so.cache".into(),
            ]);
        }
        for &(flag, target) in &[
            ("--proc", "/proc"),
            ("--dev", "/dev"),
            ("--tmpfs", "/tmp"),
            ("--dir", "/work"),
        ] {
            args.extend([flag.into(), target.into()]);
        }
        for (src, dst) in [
            (program_path, "/work/program.py"),
            (wrapper_path, "/work/wrapper.py"),
            (input_path, "/work/input.json"),
        ] {
            args.extend([
                "--ro-bind".into(),
                src.to_string_lossy().into_owned(),
                dst.into(),
            ]);
        }
        args.extend(
            [
                "--chdir",
                "/tmp",
                "--",
                PYTHON_PATH,
                "-I",
                "-B",
                "/work/wrapper.py",
                "/work/program.py",
                "/work/input.json",
            ]
            .into_iter()
            .map(String::from),
        );
        args
    }

    fn reply_i32(val: &Value, key: &str) -> Result<i32, String> {
        val.get(key)
            .and_then(Value::as_i64)
            .and_then(|v| i32::try_from(v).ok())
            .ok_or_else(|| format!("missing `{key}` in wrapper reply"))
    }

    fn parse_wrapper_reply(val: &Value) -> Result<SingleRun, String> {
        match val.get("kind").and_then(Value::as_str) {
            Some("timeout") => Ok(SingleRun::Inconclusive("timed out".into())),
            Some("signaled") => Ok(SingleRun::Inconclusive(format!(
                "killed by signal {}",
                reply_i32(val, "signal")?
            ))),
            Some("exited") => {
                let exit_code = reply_i32(val, "exit_code")?;
                let stdout_non_empty = val
                    .get("stdout_non_empty")
                    .and_then(Value::as_bool)
                    .ok_or_else(|| "missing `stdout_non_empty` in wrapper reply".to_string())?;
                Ok(SingleRun::Exited {
                    exit_code,
                    stdout_non_empty,
                })
            }
            other => Err(format!("unknown wrapper reply kind `{other:?}`")),
        }
    }

    fn parse_wrapper_stdout(stdout: &[u8]) -> Result<SingleRun, String> {
        let text = std::str::from_utf8(stdout)
            .map_err(|e| format!("wrapper emitted non-UTF-8 output: {e}"))?;
        let val: Value = serde_json::from_str(text.trim())
            .map_err(|e| format!("wrapper output was not valid JSON: {e}"))?;
        if val.get("witness_wrapper").and_then(Value::as_i64) != Some(1) {
            return Err("missing witness_wrapper protocol marker".into());
        }
        parse_wrapper_reply(&val)
    }

    pub(super) struct Runner {
        _stage_dir: tempfile::TempDir,
        program_path: PathBuf,
        wrapper_path: PathBuf,
        unavailable: Option<String>,
    }

    pub(super) fn new_runner(program_bytes: &[u8]) -> Result<Runner, String> {
        let stage_dir = tempfile::Builder::new()
            .prefix("loki-witness-")
            .tempdir()
            .map_err(|e| format!("cannot create staging tempdir: {e}"))?;
        let program_path = stage_dir.path().join("program.py");
        let wrapper_path = stage_dir.path().join("wrapper.py");
        fs::write(&program_path, program_bytes)
            .map_err(|e| format!("cannot write staged program: {e}"))?;
        fs::write(&wrapper_path, WRAPPER_PY)
            .map_err(|e| format!("cannot write staged wrapper: {e}"))?;
        fs::set_permissions(&program_path, fs::Permissions::from_mode(0o444))
            .map_err(|e| format!("cannot chmod staged program: {e}"))?;
        fs::set_permissions(&wrapper_path, fs::Permissions::from_mode(0o444))
            .map_err(|e| format!("cannot chmod staged wrapper: {e}"))?;
        let unavailable = if !is_executable_file(BWRAP_PATH) {
            Some(format!("required sandbox binary `{BWRAP_PATH}` not found"))
        } else if !is_executable_file(PYTHON_PATH) {
            Some(format!("required runtime `{PYTHON_PATH}` not found"))
        } else {
            None
        };
        Ok(Runner {
            _stage_dir: stage_dir,
            program_path,
            wrapper_path,
            unavailable,
        })
    }

    impl CaseRunner for Runner {
        fn run_once(&self, input_json: &[u8]) -> SingleRun {
            if let Some(msg) = &self.unavailable {
                return SingleRun::Inconclusive(format!("sandbox unavailable: {msg}"));
            }
            let Ok(run_dir) = tempfile::Builder::new()
                .prefix("loki-witness-in-")
                .tempdir()
            else {
                return SingleRun::Inconclusive(
                    "sandbox launch failed: cannot create input tempdir".into(),
                );
            };
            let input_path = run_dir.path().join("input.json");
            if let Err(e) = fs::write(&input_path, input_json) {
                return SingleRun::Inconclusive(format!(
                    "sandbox launch failed: cannot write case input: {e}"
                ));
            }
            if let Err(e) = fs::set_permissions(&input_path, fs::Permissions::from_mode(0o444)) {
                return SingleRun::Inconclusive(format!(
                    "sandbox launch failed: cannot chmod case input: {e}"
                ));
            }

            let bwrap_args = build_bwrap_args(&self.program_path, &self.wrapper_path, &input_path);
            let mut cmd = Command::new(BWRAP_PATH);
            cmd.args(&bwrap_args)
                .env_clear()
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null());

            let bound = Bound {
                timeout: Some(Duration::from_secs(HOST_TIMEOUT_SECS)),
                stop: Stop {
                    group: true,
                    term_grace: Some(Duration::from_millis(200)),
                },
                keep: Some(MAX_WRAPPER_STDOUT),
            };
            let out = match child::run(&mut cmd, None, bound) {
                Ok(out) => out,
                Err(e) => {
                    return SingleRun::Inconclusive(format!(
                        "sandbox launch failed: failed to spawn bwrap: {e}"
                    ));
                }
            };
            match out.end {
                End::TimedOut | End::Cancelled => SingleRun::Inconclusive("timed out".into()),
                End::Exited(Some(status)) if status.success() => parse_wrapper_stdout(&out.stdout)
                    .unwrap_or_else(|err| {
                        SingleRun::Inconclusive(format!("sandbox launch failed: {err}"))
                    }),
                End::Exited(Some(status)) => SingleRun::Inconclusive(format!(
                    "sandbox launch failed: bwrap exited with status {}",
                    status
                        .code()
                        .map_or_else(|| "signal".into(), |c| c.to_string())
                )),
                End::Exited(None) => SingleRun::Inconclusive(
                    "sandbox launch failed: bwrap exit status unavailable".into(),
                ),
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod sandbox {
    use super::{CaseRunner, SingleRun};

    pub(super) struct Runner;

    pub(super) fn new_runner(_program_bytes: &[u8]) -> Result<Runner, String> {
        Ok(Runner)
    }

    impl CaseRunner for Runner {
        fn run_once(&self, _input_json: &[u8]) -> SingleRun {
            SingleRun::Inconclusive(
                "sandbox unavailable: Linux bubblewrap (/usr/bin/bwrap) is required".into(),
            )
        }
    }
}

fn verdict_to_json(verdict: &Verdict) -> Value {
    let mismatches: Vec<Value> = verdict
        .mismatches
        .iter()
        .map(|m| {
            json!({
                "case": m.case_id,
                "patch": m.patch.iter().map(PatchOp::to_json).collect::<Vec<Value>>(),
                "expected": m.expected.to_json(),
                "observed": {
                    "exit_code": m.observed_exit,
                    "stdout_non_empty": m.observed_stdout_non_empty,
                }
            })
        })
        .collect();
    json!({
        "status": verdict.status.as_str(),
        "advisory": true,
        "program": verdict.program,
        "pointer": verdict.pointer,
        "bounds": {
            "minimum": verdict.minimum,
            "maximum": verdict.maximum,
        },
        "cases_run": verdict.cases_run,
        "cases_skipped_redundant": verdict.cases_skipped_redundant,
        "reason": verdict.reason,
        "mismatches": mismatches,
    })
}

fn format_human(verdict: &Verdict) -> String {
    let mut lines = Vec::new();
    let header = match verdict.status {
        Status::Pass => "loki witness: PASS (advisory)".to_string(),
        Status::Mismatch => format!(
            "loki witness: MISMATCH (advisory, count={})",
            verdict.mismatches.len()
        ),
        Status::NotChecked => "loki witness: NOT CHECKED (inconclusive)".to_string(),
    };
    lines.push(header);
    lines.push(format!(
        "program: {} | pointer: {} in [{}, {}] | cases run: {} (skipped redundant: {})",
        verdict.program,
        verdict.pointer,
        verdict.minimum,
        verdict.maximum,
        verdict.cases_run,
        verdict.cases_skipped_redundant
    ));
    if let Some(reason) = &verdict.reason {
        lines.push(format!("reason: {reason}"));
    }
    for m in &verdict.mismatches {
        let patch_json =
            serde_json::to_string(&m.patch.iter().map(PatchOp::to_json).collect::<Vec<Value>>())
                .unwrap_or_else(|_| "[]".into());
        lines.push(format!("  - {}", m.case_id));
        lines.push(format!("    patch: {patch_json}"));
        lines.push(format!(
            "    expected: {} | observed: {}",
            m.expected.describe(),
            format_exit(m.observed_exit, m.observed_stdout_non_empty)
        ));
    }
    lines.join("\n")
}

struct CliArgs {
    contract_path: String,
    as_json: bool,
    help: bool,
}

fn parse_cli_args(args: &[String]) -> Result<CliArgs, String> {
    let mut contract_path: Option<String> = None;
    let mut as_json = false;
    for arg in args {
        match arg.as_str() {
            "-h" | "--help" => {
                return Ok(CliArgs {
                    contract_path: String::new(),
                    as_json: false,
                    help: true,
                });
            }
            "--json" => as_json = true,
            other if other.starts_with('-') => {
                return Err(format!("unknown option `{other}`"));
            }
            other => {
                if contract_path.is_some() {
                    return Err(format!("unexpected extra argument `{other}`"));
                }
                contract_path = Some(other.to_string());
            }
        }
    }
    let Some(contract_path) = contract_path else {
        return Err("missing CONTRACT.json argument".into());
    };
    Ok(CliArgs {
        contract_path,
        as_json,
        help: false,
    })
}

pub fn cmd_witness(root: &Path, args: &[String]) -> ExitCode {
    let parsed = match parse_cli_args(args) {
        Ok(parsed) => parsed,
        Err(err) => {
            eprintln!("loki witness: {err}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    if parsed.help {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let doc = match load_contract_file(root, &parsed.contract_path) {
        Ok(doc) => doc,
        Err(err) => {
            eprintln!("loki witness: {err}");
            return ExitCode::from(2);
        }
    };
    let contract = match Contract::parse(&doc, root) {
        Ok(contract) => contract,
        Err(err) => {
            eprintln!("loki witness: invalid contract: {err}");
            return ExitCode::from(2);
        }
    };

    let verdict = match sandbox::new_runner(&contract.program_bytes) {
        Ok(runner) => evaluate_contract(&contract, &runner),
        Err(err) => Verdict {
            status: Status::NotChecked,
            program: contract.program_display.clone(),
            pointer: contract.target.pointer.clone(),
            minimum: contract.target.minimum,
            maximum: contract.target.maximum,
            cases_run: 0,
            cases_skipped_redundant: 0,
            reason: Some(err),
            mismatches: Vec::new(),
        },
    };

    if parsed.as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&verdict_to_json(&verdict))
                .unwrap_or_else(|_| "{}".into())
        );
    } else {
        println!("{}", format_human(&verdict));
    }
    match verdict.status {
        Status::Pass | Status::Mismatch => ExitCode::SUCCESS,
        Status::NotChecked => ExitCode::from(2),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn sample_contract(min: i32, max: i32, base: i32, compounds: &[&str]) -> Contract {
        Contract {
            program_display: "check.py".into(),
            program_bytes: Vec::new(),
            input: json!({"jobs": [{"id": "a", "limit": base}]}),
            target: TargetBounds {
                pointer: "/jobs/0/limit".into(),
                base_value: base,
                minimum: min,
                maximum: max,
            },
            compounds: compounds.iter().map(|c| (*c).to_string()).collect(),
        }
    }

    struct ScriptedRunner<F: Fn(usize, &Value) -> SingleRun> {
        calls: RefCell<usize>,
        handler: F,
    }

    impl<F: Fn(usize, &Value) -> SingleRun> ScriptedRunner<F> {
        fn new(handler: F) -> Self {
            Self {
                calls: RefCell::new(0),
                handler,
            }
        }
    }

    impl<F: Fn(usize, &Value) -> SingleRun> CaseRunner for ScriptedRunner<F> {
        fn run_once(&self, input_json: &[u8]) -> SingleRun {
            let mut n = self.calls.borrow_mut();
            let idx = *n;
            *n += 1;
            let val: Value = serde_json::from_slice(input_json).unwrap_or(Value::Null);
            (self.handler)(idx, &val)
        }
    }

    #[test]
    fn witness_pointer_rejects_escapes_and_empty_segments() {
        assert!(validate_pointer("/jobs/0/limit").is_ok());
        assert!(validate_pointer("/limit").is_ok());
        assert!(validate_pointer("").is_err());
        assert!(validate_pointer("jobs/0").is_err());
        assert!(validate_pointer("/").is_err());
        assert!(validate_pointer("/jobs//limit").is_err());
        assert!(validate_pointer("/jobs/0/a~1b").is_err());
        assert!(validate_pointer("/jobs/0/a~0b").is_err());
    }

    #[test]
    fn witness_generation_deduplicates_narrow_bounds() {
        let contract = sample_contract(0, 0, 0, &[]);
        let cases = generate_cases(&contract);
        assert_eq!(
            cases
                .iter()
                .filter(|c| c.expect == Expectation::Accept)
                .count(),
            0
        );
        assert_eq!(cases.len(), 8);
    }

    #[test]
    fn witness_rejects_oversize_compounds_and_guarantees_max_60_cases() {
        let dir = tempfile::tempdir().ok().unwrap_or_else(|| unreachable!());
        let prog_path = dir.path().join("check.py");
        assert!(fs::write(&prog_path, "pass\n").is_ok());

        let mut obj = Map::new();
        obj.insert("limit".into(), Value::from(2));
        let mut compounds = Vec::new();
        for i in 0..=MAX_COMPOUNDS {
            let key = format!("k{i}");
            obj.insert(key.clone(), Value::from(i));
            compounds.push(format!("/{key}"));
        }

        let oversize_doc = json!({
            "program": "check.py",
            "input": Value::Object(obj.clone()),
            "pointer": "/limit",
            "minimum": 0,
            "maximum": 10,
            "compounds": compounds,
        });
        let err = Contract::parse(&oversize_doc, dir.path()).err();
        assert!(
            err.as_deref().is_some_and(|e| e.contains("max 6")),
            "expected oversize rejection: {err:?}"
        );

        let max_doc = json!({
            "program": "check.py",
            "input": Value::Object(obj),
            "pointer": "/limit",
            "minimum": 0,
            "maximum": 10,
            "compounds": &compounds[..MAX_COMPOUNDS],
        });
        let contract = Contract::parse(&max_doc, dir.path())
            .ok()
            .unwrap_or_else(|| unreachable!());
        let cases = generate_cases(&contract);
        assert!(cases.len() <= MAX_GENERATED_CASES);
        assert_eq!(cases.len(), 4 + 8 + MAX_COMPOUNDS * 8);
    }

    #[test]
    fn witness_compounds_accept_only_existing_sibling_object_keys() {
        let dir = tempfile::tempdir().ok().unwrap_or_else(|| unreachable!());
        assert!(fs::write(dir.path().join("check.py"), "pass\n").is_ok());

        let base = json!({
            "jobs": [{"id": "a", "limit": 2}, {"id": "b", "limit": 3}],
            "meta": {"env": "prod"}
        });
        for bad in [
            "/jobs/0/limit",
            "/jobs/0",
            "/jobs/1/id",
            "/meta/env",
            "/jobs/0/missing",
        ] {
            let doc = json!({
                "program": "check.py",
                "input": base,
                "pointer": "/jobs/0/limit",
                "minimum": 0,
                "maximum": 10,
                "compounds": [bad],
            });
            assert!(
                Contract::parse(&doc, dir.path()).is_err(),
                "compound `{bad}` must be rejected"
            );
        }

        let array_target_doc = json!({
            "program": "check.py",
            "input": {"nums": [2, 3]},
            "pointer": "/nums/0",
            "minimum": 0,
            "maximum": 10,
            "compounds": ["/nums/1"],
        });
        assert!(Contract::parse(&array_target_doc, dir.path()).is_err());

        let root_sibling_doc = json!({
            "program": "check.py",
            "input": {"id": "root", "limit": 2},
            "pointer": "/limit",
            "minimum": 0,
            "maximum": 10,
            "compounds": ["/id"],
        });
        assert!(Contract::parse(&root_sibling_doc, dir.path()).is_ok());
    }

    #[test]
    fn witness_flaky_run_is_not_checked_never_pass() {
        let contract = sample_contract(0, 10, 2, &[]);
        let runner = ScriptedRunner::new(|call_idx, val| {
            let limit = &val["jobs"][0]["limit"];
            if limit == &json!(-1) {
                SingleRun::Exited {
                    exit_code: if call_idx % 2 == 0 { 2 } else { 0 },
                    stdout_non_empty: false,
                }
            } else if limit.as_i64().is_some_and(|v| (0..=10).contains(&v)) {
                SingleRun::Exited {
                    exit_code: 0,
                    stdout_non_empty: true,
                }
            } else {
                SingleRun::Exited {
                    exit_code: 2,
                    stdout_non_empty: false,
                }
            }
        });
        let verdict = evaluate_contract(&contract, &runner);
        assert_eq!(verdict.status, Status::NotChecked);
        assert!(
            verdict.reason.as_deref().unwrap_or("").contains("flaky"),
            "expected flaky reason: {:?}",
            verdict.reason
        );
    }

    #[test]
    fn witness_exit_1_is_mismatch_not_expected_rejection() {
        let contract = sample_contract(0, 10, 2, &[]);
        let runner = ScriptedRunner::new(|_, val| {
            let limit = &val["jobs"][0]["limit"];
            let exit_code = if limit.as_i64().is_some_and(|v| (0..=10).contains(&v)) {
                0
            } else if limit.is_string() {
                1
            } else {
                2
            };
            SingleRun::Exited {
                exit_code,
                stdout_non_empty: false,
            }
        });
        let verdict = evaluate_contract(&contract, &runner);
        assert_eq!(verdict.status, Status::Mismatch);
        assert!(!verdict.mismatches.is_empty());
        assert!(
            verdict
                .mismatches
                .iter()
                .all(|m| m.observed_exit == 1 && m.expected == Expectation::Reject)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn witness_bwrap_args_never_mount_host_root_or_home() {
        let args = sandbox::build_bwrap_args(
            Path::new("/tmp/stage/program.py"),
            Path::new("/tmp/stage/wrapper.py"),
            Path::new("/tmp/stage/input.json"),
        );
        for pair in args.windows(3) {
            if pair[0] == "--ro-bind" || pair[0] == "--bind" {
                assert_ne!(pair[1], "/", "must never bind host root");
                assert!(!pair[1].starts_with("/home"), "must never bind /home");
            }
        }
        for flag in [
            "--unshare-all",
            "--clearenv",
            "--die-with-parent",
            "--new-session",
        ] {
            assert!(args.iter().any(|a| a == flag), "missing {flag}");
        }
    }
}
