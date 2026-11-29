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
    let raw = loki::git::git_output(root, &["rev-parse", "--absolute-git-dir"], deadline, None).ok()?;
    Some(PathBuf::from(String::from_utf8_lossy(&raw).trim()))
}

fn run_stats(root: &Path, args: &[String]) -> ExitCode {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("usage: loki stats [-h] [--json]\n\nShow per-rule trigger counts and estimated precision from Loki telemetry.");
        return ExitCode::SUCCESS;
    }
    let as_json = args.iter().any(|a| a == "--json");
    let stats = git_dir_of(root)
        .map(|gd| loki::telemetry::load_stats(&gd))
        .unwrap_or_default();
    println!("{}", loki::telemetry::format_stats(&stats, as_json));
    ExitCode::SUCCESS
}

fn run_fix(root: &Path, args: &[String]) -> ExitCode {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("usage: loki fix [-h] [--apply] [--json] [FILE ...]\n\nPreview or apply deterministic Loki auto-fixes.");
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
        if let Ok(raw) = loki::git::git_output(root, &["diff", "--name-only", "HEAD", "--"], deadline, None) {
            files = String::from_utf8_lossy(&raw)
                .lines()
                .filter(|l| !l.is_empty())
                .map(String::from)
                .collect();
        }
    }
    let patches = loki::autofix::run_fix(root, &files, apply);
    print!("{}", loki::autofix::format_patches(&patches, apply, as_json));
    ExitCode::SUCCESS
}

/// Dispatches `loki stats` and `loki fix`; returns `None` for all other subcommands.
pub fn dispatch(argv: &[String]) -> Option<ExitCode> {
    let (raw_root, idx) = parse_root_and_rest(argv);
    let cmd = argv.get(idx)?.as_str();
    let root = resolve(&raw_root);
    let rest = &argv[idx + 1..];
    match cmd {
        "stats" => Some(run_stats(&root, rest)),
        "fix" => Some(run_fix(&root, rest)),
        _ => None,
    }
}
