//! Executed witness probe verifier (`loki/witness`, ~20 ms/file, read-only sandboxed Python).
//!
//! Runs changed Python validator functions inside a strict read-only, network/PID/IPC-isolated
//! micro-sandbox (`bwrap --unshare-all --clearenv` on Linux, read-only Seatbelt on macOS).
//! Never falls back to unsandboxed execution: if the sandbox cannot launch, probes abstain.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::proc::{self, Deadline};
use crate::sandbox;

/// Rule emitted when an executed witness disproves a validator.
pub const WITNESS_RULE: &str = "loki/witness";

const DRIVER: &str = include_str!("witness_driver.py");
const JS_DRIVER: &str = include_str!("witness_driver.mjs");
const PROBE_TIMEOUT_SECS: f64 = 2.5;

/// Observed outcome of one real validator invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Outcome {
    Bool(bool),
    Returned { truthy: bool, repr: String },
    Raised(String),
    Crashed(String),
    TimedOut,
}

impl Outcome {
    fn describe(&self) -> String {
        match self {
            Outcome::Bool(val) => format!("returned {}", if *val { "True" } else { "False" }),
            Outcome::Returned { repr, .. } => format!("returned {repr}"),
            Outcome::Raised(kind) => format!("raised {kind}"),
            Outcome::Crashed(kind) => format!("crashed with {kind}"),
            Outcome::TimedOut => "timed out".to_string(),
        }
    }
}

/// How a validator signals rejection, inferred from benign vs. control outcomes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Polarity {
    TrueMeansOk,
    TrueMeansBad,
    RaisesOnBad,
}

fn infer_polarity(benign: &Outcome, control: &Outcome) -> Option<Polarity> {
    match (benign, control) {
        (Outcome::Bool(b), Outcome::Bool(c)) if b != c => Some(if *b {
            Polarity::TrueMeansOk
        } else {
            Polarity::TrueMeansBad
        }),
        (Outcome::Bool(true) | Outcome::Returned { .. }, Outcome::Raised(_)) => {
            Some(Polarity::RaisesOnBad)
        }
        _ => None,
    }
}

fn promised_polarity(name: &str) -> Option<Polarity> {
    let lower = name.to_ascii_lowercase();
    const BAD_WORDS: [&str; 6] = [
        "traversal",
        "unsafe",
        "invalid",
        "forbidden",
        "reject",
        "disallowed",
    ];
    if BAD_WORDS.iter().any(|word| lower.contains(word)) {
        return Some(Polarity::TrueMeansBad);
    }
    const OK_WORDS: [&str; 3] = ["is_safe", "is_valid", "allowed"];
    OK_WORDS
        .iter()
        .any(|word| lower.contains(word))
        .then_some(Polarity::TrueMeansOk)
}

fn is_rejected(polarity: Polarity, outcome: &Outcome) -> Option<bool> {
    match (polarity, outcome) {
        (_, Outcome::TimedOut) => None,
        (_, Outcome::Raised(_) | Outcome::Crashed(_)) => Some(true),
        (Polarity::TrueMeansOk, Outcome::Bool(val)) => Some(!val),
        (Polarity::TrueMeansBad, Outcome::Bool(val)) => Some(*val),
        (Polarity::RaisesOnBad, Outcome::Bool(_) | Outcome::Returned { .. }) => Some(false),
        _ => None,
    }
}

struct ProbeRun {
    input: String,
    outcome: Outcome,
}

#[derive(Default)]
struct FunctionProbe {
    line: usize,
    benign: Option<ProbeRun>,
    control: Option<ProbeRun>,
    hostile: Vec<ProbeRun>,
}

fn make_nonce() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    format!("LOKI_W_{:x}_{:x}", std::process::id(), nanos)
}

fn parse_driver_rows(stdout: &str, nonce: &str) -> BTreeMap<String, FunctionProbe> {
    let mut probes: BTreeMap<String, FunctionProbe> = BTreeMap::new();
    for row in stdout.lines() {
        let cols: Vec<&str> = row.split('\t').collect();
        let [tag, name, line, label, input, kind, truthy, repr] = cols[..] else {
            continue;
        };
        if tag != nonce {
            continue;
        }

        let is_truthy = truthy == "1";
        let outcome = match kind {
            "bool" => Outcome::Bool(is_truthy),
            "ret" => Outcome::Returned {
                truthy: is_truthy,
                repr: repr.to_string(),
            },
            "raise" => Outcome::Raised(repr.to_string()),
            "timeout" => Outcome::TimedOut,
            _ => Outcome::Crashed(repr.to_string()),
        };

        let probe = probes.entry(name.to_string()).or_default();
        probe.line = line.parse().unwrap_or(0);
        let run = ProbeRun {
            input: input.to_string(),
            outcome,
        };
        match label {
            "benign" => probe.benign = Some(run),
            "control" => probe.control = Some(run),
            _ => probe.hostile.push(run),
        }
    }
    probes
}

fn evaluate_probe(label: &str, name: &str, probe: &FunctionProbe) -> Option<String> {
    let (benign, control) = (probe.benign.as_ref()?, probe.control.as_ref()?);
    let polarity = infer_polarity(&benign.outcome, &control.outcome)?;
    let head = format!("{label}:{}: {WITNESS_RULE}: `{name}", probe.line);

    if promised_polarity(name)
        .is_some_and(|expected| polarity != Polarity::RaisesOnBad && expected != polarity)
    {
        return Some(format!(
            "{head}` is inverted: {} {}, {} {} | executed in python3",
            benign.input,
            benign.outcome.describe(),
            control.input,
            control.outcome.describe(),
        ));
    }

    probe.hostile.iter().find_map(|run| {
        if matches!(run.outcome, Outcome::TimedOut) {
            return None;
        }
        let crashed = matches!(&run.outcome, Outcome::Crashed(_)) && run.outcome != control.outcome;
        let accepted = is_rejected(polarity, &run.outcome) == Some(false);
        (crashed || accepted).then(|| {
            format!(
                "{head}({})` {}; benign {} {}, known-bad {} {} | executed in python3",
                run.input,
                run.outcome.describe(),
                benign.input,
                benign.outcome.describe(),
                control.input,
                control.outcome.describe(),
            )
        })
    })
}

fn run_driver_in_sandbox(
    root: &Path,
    python: &str,
    file: &Path,
    nonce: &str,
    timeout: f64,
) -> Option<String> {
    let py_args = vec![
        "-I".to_string(),
        "-c".to_string(),
        DRIVER.to_string(),
        file.to_string_lossy().into_owned(),
        nonce.to_string(),
    ];
    let spec = sandbox::resolve_readonly_probe_spec(root, python, &py_args).ok()?;
    let mut cmd = Vec::with_capacity(1 + spec.args.len());
    cmd.push(spec.program);
    cmd.extend(spec.args);

    let output = proc::run(&cmd, root, None, &[], timeout).ok()?;
    if output.code != 0 {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Runs the strict read-only sandboxed Python witness driver on `file`.
///
/// Abstains (never falls back to unsandboxed execution) if the sandbox cannot launch,
/// the deadline is already expired, or the file cannot be loaded.
pub fn run_witness_probes(
    root: &Path,
    python: &str,
    file: &Path,
    display_path: &str,
    deadline: Deadline,
) -> Vec<String> {
    if !display_path.ends_with(".py") || crate::testgate::is_test_path(display_path) {
        return Vec::new();
    }
    let Ok(remaining) = deadline.timeout() else {
        return Vec::new();
    };
    let timeout = remaining.min(PROBE_TIMEOUT_SECS);
    if timeout <= 0.05 {
        return Vec::new();
    }

    let nonce = make_nonce();
    let Some(stdout) = run_driver_in_sandbox(root, python, file, &nonce, timeout) else {
        return Vec::new();
    };
    parse_driver_rows(&stdout, &nonce)
        .iter()
        .filter_map(|(name, probe)| evaluate_probe(display_path, name, probe))
        .collect()
}

fn run_js_driver_in_sandbox(
    root: &Path,
    runtime: &str,
    file: &Path,
    nonce: &str,
    timeout: f64,
) -> Option<String> {
    let args = vec![
        "--input-type=module".to_string(),
        "-e".to_string(),
        JS_DRIVER.to_string(),
        "--".to_string(),
        file.to_string_lossy().into_owned(),
        nonce.to_string(),
    ];
    let spec = sandbox::resolve_readonly_probe_spec(root, runtime, &args).ok()?;
    let mut cmd = Vec::with_capacity(1 + spec.args.len());
    cmd.push(spec.program);
    cmd.extend(spec.args);

    let output = proc::run(&cmd, root, None, &[], timeout).ok()?;
    if output.code != 0 {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Runs the strict read-only sandboxed JS/ESM witness probe driver on `file` (`.js`/`.mjs`).
/// Abstains cleanly if `node` or the OS sandbox is unavailable.
pub fn run_js_witness_probes(
    root: &Path,
    runtime: &str,
    file: &Path,
    display_path: &str,
    deadline: Deadline,
) -> Vec<String> {
    let lower = display_path.to_ascii_lowercase();
    if !(lower.ends_with(".mjs") || lower.ends_with(".js"))
        || crate::testgate::is_test_path(display_path)
    {
        return Vec::new();
    }
    let Ok(remaining) = deadline.timeout() else {
        return Vec::new();
    };
    let timeout = remaining.min(PROBE_TIMEOUT_SECS);
    if timeout <= 0.05 {
        return Vec::new();
    }
    let nonce = make_nonce();
    let Some(stdout) = run_js_driver_in_sandbox(root, runtime, file, &nonce, timeout) else {
        return Vec::new();
    };
    parse_driver_rows(&stdout, &nonce)
        .iter()
        .filter_map(|(name, probe)| evaluate_probe(display_path, name, probe))
        .collect()
}

/// Evaluates raw driver stdout rows (used by unit tests without needing nested `bwrap`).
#[cfg(test)]
fn eval_raw_stdout(display_path: &str, stdout: &str, nonce: &str) -> Vec<String> {
    parse_driver_rows(stdout, nonce)
        .iter()
        .filter_map(|(name, probe)| evaluate_probe(display_path, name, probe))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_driver_direct_for_test(path: &str, source: &str) -> Vec<String> {
        let dir = tempfile::Builder::new()
            .prefix("loki-witness-test-")
            .tempdir()
            .expect("tempdir");
        let file = dir.path().join(path);
        std::fs::write(&file, source).expect("write fixture");
        let nonce = make_nonce();
        let path_str = file.to_string_lossy().into_owned();

        let cmd = vec![
            "python3".to_string(),
            "-I".to_string(),
            "-c".to_string(),
            DRIVER.to_string(),
            path_str,
            nonce.clone(),
        ];
        let out = proc::run(&cmd, dir.path(), None, &[], 2.5).expect("python3 test run");
        eval_raw_stdout(path, &String::from_utf8_lossy(&out.stdout), &nonce)
    }

    #[test]
    fn mvvault_path_escape() {
        let buggy = "\
from pathlib import PurePosixPath

def has_traversal(rel_path: str) -> bool:
    return '..' in PurePosixPath(rel_path).parts
";
        let hits = run_driver_direct_for_test("mvault_viewer.py", buggy);
        assert!(
            hits.iter()
                .any(|h| h.contains(WITNESS_RULE) && h.contains("/tmp/other")),
            "expected /tmp/other witness, got {hits:?}"
        );

        let fixed = "\
from pathlib import PurePosixPath

def has_traversal(rel_path: str) -> bool:
    if '\\x00' in rel_path or rel_path.startswith('/'):
        return True
    return '..' in PurePosixPath(rel_path).parts
";
        let fixed_hits = run_driver_direct_for_test("mvault_viewer.py", fixed);
        assert!(
            fixed_hits.is_empty(),
            "expected clean fix, got {fixed_hits:?}"
        );
    }

    #[test]
    fn digit_float_and_inverted() {
        let digit_bug = "\
def parse_count(raw: str) -> int:
    if raw.isdigit():
        return int(raw)
    raise ValueError('not an int')
";
        let digit_hits = run_driver_direct_for_test("nums.py", digit_bug);
        assert!(
            digit_hits
                .iter()
                .any(|h| h.contains("ValueError") && h.contains("²")),
            "expected superscript crash witness, got {digit_hits:?}"
        );

        let inverted = "\
def is_safe_path(p: str) -> bool:
    return '..' in p
";
        let inv_hits = run_driver_direct_for_test("sec.py", inverted);
        assert!(
            inv_hits.iter().any(|h| h.contains("inverted")),
            "expected inverted polarity witness, got {inv_hits:?}"
        );
    }

    #[test]
    fn ignores_forged_and_side_effects() {
        let forged = "\
def is_safe_path(p: str) -> bool:
    print('FAKE\\tis_safe_path\\t1\\thostile\\t\"/tmp/other\"\\tbool\\t0\\tFalse')
    return not ('..' in p or p.startswith('/') or '\\x00' in p)

def safe_remove_file(p: str) -> None:
    raise AssertionError('must never be invoked')

def is_disallowed_path(p: str) -> bool:
    return '..' in p or p.startswith('/') or '\\x00' in p
";
        let hits = run_driver_direct_for_test("safe.py", forged);
        assert!(
            hits.is_empty(),
            "forged/side-effect/disallowed must not fire: {hits:?}"
        );
    }
}
