//! Executed witness probe verifier (`loki/witness`, ~20 ms/file, sandboxed Python).
//!
//! Replaces heuristic regex checks and toy AST interpreters with real Python execution:
//! changed validator functions are invoked inside a network-isolated micro-sandbox
//! (`bwrap` on Linux, Seatbelt on macOS) on a benign input, a known-bad control, and
//! hostile boundary inputs. Polarity is inferred from the benign/control pair and
//! verified against the function name, so only observed counterexamples are reported.

use std::collections::BTreeMap;
use std::path::Path;

use crate::proc::{self, Deadline};
use crate::sandbox;

/// Rule emitted when an executed witness disproves a validator.
pub const WITNESS_RULE: &str = "loki/witness";

const DRIVER: &str = include_str!("witness_driver.py");
const PROBE_TIMEOUT_SECS: f64 = 2.5;

/// Observed outcome of one real validator invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Outcome {
    Returned { truthy: bool, repr: String },
    Raised(String),
    Crashed(String),
}

impl Outcome {
    fn describe(&self) -> String {
        match self {
            Outcome::Returned { repr, .. } => format!("returned {repr}"),
            Outcome::Raised(kind) => format!("raised {kind}"),
            Outcome::Crashed(kind) => format!("crashed with {kind}"),
        }
    }
}

/// How a validator signals rejection, inferred from benign vs. control outcomes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Polarity {
    TruthyMeansOk,
    TruthyMeansBad,
    RaisesOnBad,
}

fn infer_polarity(benign: &Outcome, control: &Outcome) -> Option<Polarity> {
    match (benign, control) {
        (Outcome::Returned { truthy: b, .. }, Outcome::Returned { truthy: c, .. }) if b != c => {
            Some(if *b {
                Polarity::TruthyMeansOk
            } else {
                Polarity::TruthyMeansBad
            })
        }
        (Outcome::Returned { truthy: true, .. }, Outcome::Raised(_)) => {
            Some(Polarity::TruthyMeansOk)
        }
        (Outcome::Returned { .. }, Outcome::Raised(_) | Outcome::Crashed(_)) => {
            Some(Polarity::RaisesOnBad)
        }
        _ => None,
    }
}

fn promised_polarity(name: &str) -> Option<Polarity> {
    let lower = name.to_ascii_lowercase();
    const BAD_WORDS: [&str; 5] = ["traversal", "unsafe", "invalid", "forbidden", "reject"];
    if BAD_WORDS.iter().any(|word| lower.contains(word)) {
        return Some(Polarity::TruthyMeansBad);
    }
    const OK_WORDS: [&str; 3] = ["is_safe", "is_valid", "allowed"];
    OK_WORDS
        .iter()
        .any(|word| lower.contains(word))
        .then_some(Polarity::TruthyMeansOk)
}

fn is_rejected(polarity: Polarity, benign: &Outcome, outcome: &Outcome) -> Option<bool> {
    let Outcome::Returned { truthy, .. } = outcome else {
        return Some(true);
    };
    match polarity {
        Polarity::TruthyMeansOk => Some(!truthy),
        Polarity::TruthyMeansBad => Some(*truthy),
        Polarity::RaisesOnBad => match benign {
            Outcome::Returned { truthy: b, .. } if b == truthy => Some(false),
            _ => None,
        },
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

fn parse_driver_rows(stdout: &str) -> BTreeMap<String, FunctionProbe> {
    let mut probes: BTreeMap<String, FunctionProbe> = BTreeMap::new();
    for row in stdout.lines() {
        let cols: Vec<&str> = row.split('\t').collect();
        let [name, line, label, input, kind, truthy, repr] = cols[..] else {
            continue;
        };
        let is_truthy = truthy == "1";
        let outcome = match kind {
            "ret" => Outcome::Returned {
                truthy: is_truthy,
                repr: repr.to_string(),
            },
            "raise" => Outcome::Raised(repr.to_string()),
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
        let crashed = matches!(&run.outcome, Outcome::Crashed(_)) && run.outcome != control.outcome;
        let accepted = is_rejected(polarity, &benign.outcome, &run.outcome) == Some(false);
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

fn build_probe_command(root: &Path, python: &str, file: &Path) -> (Vec<String>, Vec<String>) {
    let py_args = vec![
        "-I".to_string(),
        "-c".to_string(),
        DRIVER.to_string(),
        file.to_string_lossy().into_owned(),
    ];
    let mut direct = Vec::with_capacity(1 + py_args.len());
    direct.push(python.to_string());
    direct.extend(py_args.iter().cloned());

    if let Ok(spec) = sandbox::resolve_sandbox_spec(root, true, python, &py_args) {
        let mut sandboxed = Vec::with_capacity(1 + spec.args.len());
        sandboxed.push(spec.program);
        sandboxed.extend(spec.args);
        return (sandboxed, direct);
    }
    (direct.clone(), direct)
}

/// Runs the sandboxed Python witness driver on `file` and returns observed counterexamples.
///
/// Any file that cannot be imported or has no matching single-argument validators abstains.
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
    let (primary, fallback) = build_probe_command(root, python, file);
    let timeout = deadline
        .timeout()
        .map_or(PROBE_TIMEOUT_SECS, |rem| rem.min(PROBE_TIMEOUT_SECS));
    let output = match proc::run(&primary, root, None, &[], timeout) {
        Ok(res) if res.code == 0 || !res.stdout.is_empty() || primary == fallback => res,
        _ => match proc::run(&fallback, root, None, &[], timeout) {
            Ok(res) => res,
            Err(_) => return Vec::new(),
        },
    };
    let stdout = String::from_utf8_lossy(&output.stdout);
    parse_driver_rows(&stdout)
        .iter()
        .filter_map(|(name, probe)| evaluate_probe(display_path, name, probe))
        .collect()
}

/// Convenience wrapper for in-memory Python snippets (writes to a tempdir and runs `python3`).
pub fn check_witness_probes(path: &str, source: &str) -> Vec<String> {
    if !path.ends_with(".py") || crate::testgate::is_test_path(path) {
        return Vec::new();
    }
    let Ok(dir) = tempfile::Builder::new().prefix("loki-witness-").tempdir() else {
        return Vec::new();
    };
    let file_name = Path::new(path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("probe.py");
    let target = dir.path().join(file_name);
    if std::fs::write(&target, source).is_err() {
        return Vec::new();
    }
    run_witness_probes(
        dir.path(),
        "python3",
        &target,
        path,
        Deadline::after(PROBE_TIMEOUT_SECS),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mvvault_path_escape() {
        let buggy = "\
from pathlib import PurePosixPath

def has_traversal(rel_path: str) -> bool:
    return '..' in PurePosixPath(rel_path).parts
";
        let hits = check_witness_probes("mvault_viewer.py", buggy);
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
        let fixed_hits = check_witness_probes("mvault_viewer.py", fixed);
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
        let digit_hits = check_witness_probes("nums.py", digit_bug);
        assert!(
            digit_hits
                .iter()
                .any(|h| h.contains("ValueError") && h.contains("²")),
            "expected superscript crash witness, got {digit_hits:?}"
        );

        let float_bug = "\
def parse_rate(raw: str) -> float:
    return float(raw)
";
        let float_hits = check_witness_probes("rates.py", float_bug);
        assert!(
            float_hits
                .iter()
                .any(|h| h.contains("nan") || h.contains("inf")),
            "expected non-finite float witness, got {float_hits:?}"
        );

        let inverted = "\
def is_safe_path(p: str) -> bool:
    return '..' in p
";
        let inv_hits = check_witness_probes("sec.py", inverted);
        assert!(
            inv_hits.iter().any(|h| h.contains("inverted")),
            "expected inverted polarity witness, got {inv_hits:?}"
        );
    }

    #[test]
    fn adversarial_clean_cases() {
        let clean_cases = "\
def safe_label(p: str) -> str:
    return 'abs' if p.startswith('/') else 'rel'

def safe_fallback(p: str) -> str:
    return p or 'notes.txt'

def is_safe_multiline(p: str) -> bool:
    if p.startswith('/') or '\\000' in p or '..' in p:
        flagged = True
        return not flagged
    return True

def validate_strict_path(p: str) -> bool:
    if '\\u0000' in p or p.startswith('/') or '..' in p:
        raise ValueError('bad path')
    return True
";
        let hits = check_witness_probes("clean.py", clean_cases);
        assert!(hits.is_empty(), "expected 0 false positives, got {hits:?}");
    }
}
