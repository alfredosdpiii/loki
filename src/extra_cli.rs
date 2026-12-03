//! CLI for `stats` and `fix` subcommands, dispatched before the core parser.

use loki::proc::Deadline;
use loki::resolve;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn parse_root_and_rest(argv: &[String]) -> (PathBuf, usize) {
    let mut root = PathBuf::from(".");
    let mut i = 0usize;
    while i < argv.len() {
        if argv[i] == "--root" && i + 1 < argv.len() {
            root = PathBuf::from(&argv[i + 1]);
            i += 2;
        } else if let Some(v) = argv[i].strip_prefix("--root=") {
            root = PathBuf::from(v);
            i += 1;
        } else {
            break;
        }
    }
    (root, i)
}

fn git_dir_of(root: &Path) -> Option<PathBuf> {
    let deadline = Deadline::after(5.0);
    let raw =
        loki::git::git_output(root, &["rev-parse", "--absolute-git-dir"], deadline, None).ok()?;
    Some(PathBuf::from(String::from_utf8_lossy(&raw).trim()))
}

fn run_stats(root: &Path, args: &[String]) -> ExitCode {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!(
            "usage: loki stats [-h] [--json]\n\nShow per-rule trigger counts and estimated precision from Loki telemetry."
        );
        return ExitCode::SUCCESS;
    }
    let as_json = args.iter().any(|a| a == "--json");
    let config = loki::config::load_config(root).unwrap_or_default();
    let budget_ms = loki::config::latency_budget_ms(&config);
    let git_dir = git_dir_of(root);
    let stats = git_dir
        .as_deref()
        .map(loki::telemetry::load_stats)
        .unwrap_or_default();
    let latency = git_dir
        .as_deref()
        .map(loki::telemetry::load_latency)
        .unwrap_or_default();
    println!(
        "{}",
        loki::telemetry::format_stats_with_latency(&stats, &latency, budget_ms, as_json)
    );
    ExitCode::SUCCESS
}

fn run_fix(root: &Path, args: &[String]) -> ExitCode {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!(
            "usage: loki fix [-h] [--apply] [--json] [FILE ...]\n\nPreview or apply deterministic Loki auto-fixes."
        );
        return ExitCode::SUCCESS;
    }
    let apply = args.iter().any(|a| a == "--apply");
    let as_json = args.iter().any(|a| a == "--json");
    let mut files: Vec<String> = args
        .iter()
        .filter(|a| !a.starts_with('-'))
        .cloned()
        .collect();
    if files.is_empty() {
        let deadline = Deadline::after(5.0);
        if let Ok(raw) =
            loki::git::git_output(root, &["diff", "--name-only", "HEAD", "--"], deadline, None)
        {
            files = String::from_utf8_lossy(&raw)
                .lines()
                .filter(|l| !l.is_empty())
                .map(String::from)
                .collect();
        }
    }
    let patches = loki::autofix::run_fix(root, &files, apply);
    print!(
        "{}",
        loki::autofix::format_patches(&patches, apply, as_json)
    );
    ExitCode::SUCCESS
}

fn run_upgrade(root: &Path, args: &[String]) -> ExitCode {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!(
            "usage: loki upgrade [-h] [--force]\n\nRefresh vendored Oxlint/hygiene assets in .loki/ and merge new rules into .oxlintrc.json without touching .loki/loki.json."
        );
        return ExitCode::SUCCESS;
    }
    let force = args.iter().any(|a| a == "--force");
    match loki::init::upgrade_assets(root, force) {
        Ok(true) => {
            println!("Upgraded .loki/ vendored assets to v{}.", loki::VERSION);
            ExitCode::SUCCESS
        }
        Ok(false) => {
            if root.join(".loki").is_dir() {
                println!(
                    ".loki/ is already at v{} (pass --force to refresh).",
                    loki::VERSION
                );
            } else {
                println!(
                    "No .loki/ directory found in {}; run `loki init` first.",
                    root.display()
                );
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("loki upgrade: {err}");
            ExitCode::from(2)
        }
    }
}

fn run_shape(root: &Path, args: &[String]) -> ExitCode {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!(
            "usage: loki shape [-h] [--json] [FILE ...]\n\nRun Loki's System-1 code-shape energy judge on files (defaults to git-modified files)."
        );
        return ExitCode::SUCCESS;
    }
    let as_json = args.iter().any(|a| a == "--json");
    let mut files: Vec<String> = args
        .iter()
        .filter(|a| !a.starts_with('-'))
        .cloned()
        .collect();
    if files.is_empty() {
        let deadline = Deadline::after(5.0);
        if let Ok(raw) =
            loki::git::git_output(root, &["diff", "--name-only", "HEAD", "--"], deadline, None)
        {
            files = String::from_utf8_lossy(&raw)
                .lines()
                .filter(|l| !l.is_empty())
                .map(String::from)
                .collect();
        }
    }
    let items: Vec<(String, Vec<loki::shape::ShapeJudgment>)> = files
        .into_iter()
        .filter_map(|rel| {
            let text = std::fs::read_to_string(root.join(&rel)).ok()?;
            Some((rel.clone(), loki::shape::judge_file_for_path(&rel, &text)))
        })
        .collect();
    print!("{}", loki::shape::format_judgments(&items, as_json));
    ExitCode::SUCCESS
}

fn run_verify(root: &Path, args: &[String]) -> ExitCode {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!(
            "usage: loki verify [-h]\n\nRun project tests and enforce a 75% coverage floor on changed modules."
        );
        return ExitCode::SUCCESS;
    }
    let config = match loki::run::load(root) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("loki: {}", err.message());
            return ExitCode::from(2);
        }
    };
    let report = match loki::testgate::verify(root, &config, Deadline::after(55.0)) {
        Ok(rep) => rep,
        Err(err) => {
            eprintln!("loki: {}", err.message());
            return ExitCode::from(2);
        }
    };
    if report.blocked() {
        eprintln!("{}", report.refusal_lines().join("\n"));
        return ExitCode::from(2);
    }
    if !report.warnings.is_empty() {
        eprintln!("{}", report.warnings.join("\n"));
    }
    ExitCode::SUCCESS
}

/// Runs `loki audit-rules [-h] [--json] [--apply]`.
pub fn cmd_audit_rules(root: &Path, args: &[String]) -> ExitCode {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!(
            "usage: loki audit-rules [-h] [--json] [--apply]\n\nAudit per-rule conversion, retry, thrash, and bypass rates and optionally demote noisy non-immutable rules to rules.warn."
        );
        return ExitCode::SUCCESS;
    }
    let as_json = args.iter().any(|a| a == "--json");
    let apply = args.iter().any(|a| a == "--apply");
    let rows = git_dir_of(root)
        .as_deref()
        .map(|gd| loki::telemetry::audit_rules(root, gd))
        .unwrap_or_default();
    if apply {
        match loki::telemetry::apply_audit_recommendations(root, &rows) {
            Ok(added) if !as_json && !added.is_empty() => {
                println!(
                    "Demoted {} rule(s) to rules.warn in .loki/loki.json: {}",
                    added.len(),
                    added.join(", ")
                );
            }
            Ok(_) => {}
            Err(err) => {
                eprintln!("loki audit-rules: {err}");
                return ExitCode::from(2);
            }
        }
    }
    print!("{}", loki::telemetry::format_audit_report(&rows, as_json));
    ExitCode::SUCCESS
}

/// Runs `loki read-context [--harness H]` on stdin hook JSON.
pub fn cmd_read_context(root: &Path, args: &[String]) -> ExitCode {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!(
            "usage: loki read-context [-h] [--harness claude|codex|agy]

Emit a <=2-line structural context brief for a file just read."
        );
        return ExitCode::SUCCESS;
    }
    let harness = args
        .windows(2)
        .find_map(|w| (w[0] == "--harness").then(|| w[1].as_str()))
        .unwrap_or("claude");
    let mut stdin_json = String::new();
    let _ = std::io::Read::read_to_string(&mut std::io::stdin(), &mut stdin_json);
    println!(
        "{}",
        loki::preread::run_read_context(root, harness, &stdin_json)
    );
    ExitCode::SUCCESS
}

/// Dispatches `loki stats`, `loki fix`, `loki upgrade`, `loki shape`, `loki verify`, `loki audit-rules`, and `loki read-context`.
pub fn dispatch(argv: &[String]) -> Option<ExitCode> {
    let (raw_root, idx) = parse_root_and_rest(argv);
    let cmd = argv.get(idx)?.as_str();
    let root = resolve(&raw_root);
    let rest = &argv[idx + 1..];
    match cmd {
        "stats" => Some(run_stats(&root, rest)),
        "fix" => Some(run_fix(&root, rest)),
        "upgrade" => Some(run_upgrade(&root, rest)),
        "shape" => Some(run_shape(&root, rest)),
        "verify" => Some(run_verify(&root, rest)),
        "audit-rules" => Some(cmd_audit_rules(&root, rest)),
        "read-context" => Some(cmd_read_context(&root, rest)),
        _ => None,
    }
}
