//! CLI for `stats` and `fix` subcommands, dispatched before the core parser.

use loki::proc::Deadline;
use loki::resolve;
use std::io::{IsTerminal, Read};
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

fn stop_hook_active_on_stdin() -> bool {
    if std::io::stdin().is_terminal() {
        return false;
    }
    let mut raw = Vec::new();
    if std::io::stdin()
        .take(1024 * 1024)
        .read_to_end(&mut raw)
        .is_err()
    {
        return false;
    }
    let Ok(val) = serde_json::from_slice::<serde_json::Value>(&raw) else {
        return false;
    };
    val.get("stop_hook_active").and_then(|v| v.as_bool()) == Some(true)
        || val.get("stopHookActive").and_then(|v| v.as_bool()) == Some(true)
}

fn run_verify(root: &Path, args: &[String]) -> ExitCode {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!(
            "usage: loki verify [-h] [--affected] [--harness HARNESS]\n\nRun project tests and enforce a 75% coverage floor on changed modules.\n  --affected  Run only tests mapped via reverse imports, TARMAQ co-change, and stem proximity."
        );
        return ExitCode::SUCCESS;
    }
    if args
        .iter()
        .any(|a| a == "--harness" || a.starts_with("--harness="))
        && stop_hook_active_on_stdin()
    {
        return ExitCode::SUCCESS;
    }
    let affected = args.iter().any(|a| a == "--affected");
    let config = match loki::run::load(root) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("loki: {}", err.message());
            return ExitCode::from(2);
        }
    };
    let result = if affected {
        loki::testgate::verify_affected(root, &config, Deadline::after(55.0))
    } else {
        loki::testgate::verify(root, &config, Deadline::after(55.0))
    };
    let report = match result {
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

fn flag_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find_map(|pair| (pair[0] == flag).then(|| pair[1].as_str()))
}

fn cmd_mcp_proxy(root: &Path, args: &[String]) -> ExitCode {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!(
            "usage: loki mcp-proxy --name SERVER [--approve] [--read-only] [--untrusted] [--session ID] -- CMD [ARGS...]\n\n\
             Wrap a stdio MCP server with SHA-256 tools/list manifest pinning, tool-poisoning scans, and session taint enforcement."
        );
        return ExitCode::SUCCESS;
    }
    let Some(sep) = args.iter().position(|a| a == "--") else {
        eprintln!("loki mcp-proxy: missing `-- CMD [ARGS...]` separator");
        return ExitCode::from(2);
    };
    let (opts, cmd_slice) = (&args[..sep], &args[sep + 1..]);
    let Some((cmd, cmd_args)) = cmd_slice.split_first() else {
        eprintln!("loki mcp-proxy: missing MCP server command after `--`");
        return ExitCode::from(2);
    };
    let server_name = flag_value(opts, "--name")
        .unwrap_or(cmd.as_str())
        .to_string();
    let session_id = flag_value(opts, "--session")
        .unwrap_or("default")
        .to_string();
    let policy = loki::mcp_proxy::ProxyPolicy {
        server_name,
        session_id,
        allow_pin: opts.iter().any(|a| a == "--approve"),
        read_only: opts.iter().any(|a| a == "--read-only"),
        untrusted_server: opts.iter().any(|a| a == "--untrusted"),
    };
    let state_dir = git_dir_of(root).unwrap_or_else(|| root.join(".loki"));
    match loki::mcp_proxy::run_stdio_proxy(root, &state_dir, policy, cmd, cmd_args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("loki mcp-proxy: {err}");
            ExitCode::from(2)
        }
    }
}

fn cmd_attest(root: &Path, args: &[String]) -> ExitCode {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!(
            "usage: loki attest [-h] [--output PATH] [--verify PATH] [--key SECRET]\n\n\
             Emit or verify a DSSE-wrapped in-toto Proof-of-Guardrail attestation."
        );
        return ExitCode::SUCCESS;
    }
    let key_owned = flag_value(args, "--key")
        .map(String::from)
        .or_else(|| std::env::var("LOKI_ATTEST_KEY").ok());
    let key_bytes = key_owned.as_deref().map(str::as_bytes);

    if let Some(verify_path) = flag_value(args, "--verify") {
        let Ok(raw) = std::fs::read_to_string(verify_path) else {
            eprintln!("loki attest: could not read `{verify_path}`");
            return ExitCode::from(2);
        };
        let Ok(env) = serde_json::from_str::<serde_json::Value>(&raw) else {
            eprintln!("loki attest: invalid JSON in `{verify_path}`");
            return ExitCode::from(2);
        };
        let allow_unsigned = args.iter().any(|a| a == "--allow-unsigned");
        if key_bytes.is_none() && !allow_unsigned {
            eprintln!(
                "loki attest: FAILED: missing signing key (`--key` or `LOKI_ATTEST_KEY`); pass `--allow-unsigned` to explicitly allow unsigned envelopes"
            );
            return ExitCode::from(2);
        }
        let expected_policy = loki::attest::policy_bundle_sha256(root);
        let (_, expected_subject) = loki::attest::git_subject_digest(root);
        let check_subject = !args.iter().any(|a| a == "--ignore-subject");
        match loki::attest::verify_envelope(&env, key_bytes, Some(&expected_policy)) {
            Ok(verified) => {
                if check_subject && verified.subject_sha256 != expected_subject {
                    eprintln!(
                        "loki attest: FAILED: subject digest mismatch (replayed attestation: attested `{}` != current `{expected_subject}`)",
                        verified.subject_sha256
                    );
                    return ExitCode::from(2);
                }
                println!(
                    "VERIFIED Proof-of-Guardrail: subject={} policy={} warnings={}",
                    verified.subject_sha256, verified.policy_bundle_sha256, verified.warning_count
                );
                return ExitCode::SUCCESS;
            }
            Err(err) => {
                eprintln!("loki attest: FAILED: {err}");
                return ExitCode::from(2);
            }
        }
    }

    let pre_pr_report = loki::pre_pr::run_pre_pr(
        root,
        &loki::pre_pr::PrePrOptions {
            base: flag_value(args, "--base").unwrap_or("HEAD").to_string(),
            warn_loc: loki::pre_pr::DEFAULT_WARN_LOC,
            block_loc: loki::pre_pr::DEFAULT_BLOCK_LOC,
            block_files: loki::pre_pr::DEFAULT_BLOCK_FILES,
            run_ci: args.iter().any(|a| a == "--run-ci"),
            stress_tests: false,
        },
    );
    let (git_head, subject_sha256) = loki::attest::git_subject_digest(root);
    let policy_sha = loki::attest::policy_bundle_sha256(root);
    let input = loki::attest::AttestInput {
        subject_name: "git-diff".to_string(),
        subject_sha256,
        git_head,
        policy_bundle_sha256: policy_sha,
        blocking_count: pre_pr_report.blocking.len(),
        warning_count: pre_pr_report.warnings.len(),
        targets: Vec::new(),
        passed: pre_pr_report.passed(),
    };
    let env = loki::attest::build_envelope(&input, key_bytes);
    let rendered = serde_json::to_string_pretty(&env).unwrap_or_else(|_| "{}".to_string());
    if let Some(out_path) = flag_value(args, "--output") {
        if let Err(err) = std::fs::write(out_path, rendered.as_bytes()) {
            eprintln!("loki attest: failed to write `{out_path}`: {err}");
            return ExitCode::from(2);
        }
    } else {
        println!("{rendered}");
    }
    if pre_pr_report.passed() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    }
}

fn cmd_conventions(root: &Path, args: &[String]) -> ExitCode {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!(
            "usage: loki conventions [-h] [--json] [FILE ...]\n\n\
             Run TARMAQ on-demand co-change mining and zero-label repo convention mining."
        );
        return ExitCode::SUCCESS;
    }
    let as_json = args.iter().any(|a| a == "--json");
    let query_files: Vec<String> = args
        .iter()
        .filter(|a| !a.starts_with('-'))
        .cloned()
        .collect();
    let commits = loki::conventions::load_repo_commits(root, 400);
    let rules = loki::conventions::tarmaq_query(&commits, &query_files, 8);
    let sources = loki::conventions::load_tracked_sources(root);
    let conventions = loki::conventions::mine_error_conventions(&sources);
    let cfg = loki::config::load_config(root).unwrap_or_default();
    let allowlist = loki::config::sibling_allowlist(&cfg)
        .unwrap_or_else(|_| loki::conventions::SiblingAllowlist::with_defaults());
    let head_sources = loki::conventions::load_head_sources_reusing_working(root, &sources);
    let siblings =
        loki::conventions::mine_sibling_invariants_with_allowlist(&head_sources, &allowlist);
    println!(
        "{}",
        loki::conventions::format_report_with_siblings(&rules, &conventions, &siblings, as_json)
    );
    ExitCode::SUCCESS
}

fn cmd_pre_pr(root: &Path, args: &[String]) -> ExitCode {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!(
            "usage: loki pre-pr [-h] [--base BASE] [--max-loc N] [--run-ci] [--stress-tests] [--env-twin CMD] [--attest PATH] [--json]\n\n\
             Run deterministic pre-PR gates: size budget, diff-to-test pairing, diff-line/branch coverage, \
             env/route/manifest wiring, local CI parity, 3x shuffled new-test stress, optional env-twin check, and DSSE attestation."
        );
        return ExitCode::SUCCESS;
    }
    let as_json = args.iter().any(|a| a == "--json");
    let opts = loki::pre_pr::PrePrOptions {
        base: flag_value(args, "--base").unwrap_or("HEAD").to_string(),
        warn_loc: loki::pre_pr::DEFAULT_WARN_LOC,
        block_loc: flag_value(args, "--max-loc")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(loki::pre_pr::DEFAULT_BLOCK_LOC),
        block_files: loki::pre_pr::DEFAULT_BLOCK_FILES,
        run_ci: args.iter().any(|a| a == "--run-ci"),
        stress_tests: args.iter().any(|a| a == "--stress-tests"),
    };
    let mut report = loki::pre_pr::run_pre_pr(root, &opts);
    if let Some(twin_cmd_raw) = flag_value(args, "--env-twin") {
        let twin_cmd: Vec<String> = twin_cmd_raw
            .split_whitespace()
            .map(String::from)
            .collect();
        if !twin_cmd.is_empty() {
            report.blocking.extend(loki::env_twin::check_env_twins(
                root,
                &twin_cmd,
                &loki::env_twin::DEFAULT_TWINS,
                15.0,
            ));
        }
    }
    if report.passed()
        && let Some(attest_path) = flag_value(args, "--attest")
    {
        let (git_head, subject_sha256) = loki::attest::git_subject_digest(root);
        let policy_sha = loki::attest::policy_bundle_sha256(root);
        let input = loki::attest::AttestInput {
            subject_name: root
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "repo".into()),
            git_head,
            subject_sha256,
            policy_bundle_sha256: policy_sha,
            passed: true,
            blocking_count: 0,
            warning_count: report.warnings.len(),
            targets: vec!["loki/pre-pr".into()],
        };
        let key_env = std::env::var("LOKI_ATTEST_KEY").ok();
        let key_bytes = key_env.as_deref().filter(|k| !k.is_empty()).map(str::as_bytes);
        let env = loki::attest::build_envelope(&input, key_bytes);
        let encoded = serde_json::to_string_pretty(&env).unwrap_or_else(|_| "{}".into());
        if let Err(err) = std::fs::write(root.join(attest_path), format!("{encoded}\n")) {
            report
                .warnings
                .push(format!("loki pre-pr: failed to write attestation `{attest_path}`: {err}"));
        }
    }
    if as_json {
        let doc = serde_json::json!({
            "passed": report.passed(),
            "changed_files": report.changed_files,
            "total_loc": report.total_loc,
            "prod_loc": report.churn.prod_loc,
            "test_loc": report.churn.test_loc,
            "doc_loc": report.churn.doc_loc,
            "churn": {
                "prod_files": report.churn.prod_files,
                "prod_loc": report.churn.prod_loc,
                "test_files": report.churn.test_files,
                "test_loc": report.churn.test_loc,
                "doc_files": report.churn.doc_files,
                "doc_loc": report.churn.doc_loc,
                "other_files": report.churn.other_files,
                "other_loc": report.churn.other_loc,
            },
            "tree_sha256": report.tree_sha256,
            "blocking": report.blocking,
            "warnings": report.warnings,
            "not_checked": report.not_checked,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".to_string())
        );
    } else {
        for item in &report.blocking {
            eprintln!("BLOCK: {item}");
        }
        for item in &report.warnings {
            eprintln!("WARN: {item}");
        }
        for item in &report.not_checked {
            eprintln!("{item}");
        }
        if report.churn.total_loc() > 0 {
            eprintln!("CHURN: {}", report.churn.format_summary());
        }
        if report.passed() {
            println!(
                "loki pre-pr PASSED ({} files, {} LOC | {}, tree={})",
                report.changed_files,
                report.total_loc,
                report.churn.format_summary(),
                &report.tree_sha256[..report.tree_sha256.len().min(12)]
            );
        }
    }
    if report.passed() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    }
}

fn cmd_mcp_serve(root: &Path, args: &[String]) -> ExitCode {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!(
            "usage: loki mcp-serve [-h]\n\n\
             Run Loki's proactive pre-edit MCP server over stdio (`get_file_constraints`, `validate_patch_dry_run`, `check_invariants`)."
        );
        return ExitCode::SUCCESS;
    }
    let state_dir = git_dir_of(root).unwrap_or_else(|| root.join(".loki"));
    match loki::mcp_serve::run_stdio_server(root, &state_dir) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("loki mcp-serve: {err}");
            ExitCode::from(2)
        }
    }
}

fn cmd_sandbox(root: &Path, args: &[String]) -> ExitCode {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!(
            "usage: loki sandbox [--no-net] [--session ID] -- CMD [ARGS...]\n\n\
             Run a command inside a kernel micro-sandbox (Linux bwrap / macOS Seatbelt) protecting .loki and .git/hooks."
        );
        return ExitCode::SUCCESS;
    }
    let Some(sep) = args.iter().position(|a| a == "--") else {
        eprintln!("loki sandbox: missing `-- CMD [ARGS...]` separator");
        return ExitCode::from(2);
    };
    let (opts, cmd_slice) = (&args[..sep], &args[sep + 1..]);
    let Some((cmd, cmd_args)) = cmd_slice.split_first() else {
        eprintln!("loki sandbox: missing command after `--`");
        return ExitCode::from(2);
    };
    let force_no_net = opts.iter().any(|a| a == "--no-net");
    let session_id = flag_value(opts, "--session").unwrap_or("default");
    let state_dir = git_dir_of(root).unwrap_or_else(|| root.join(".loki"));
    match loki::sandbox::run_sandboxed(root, &state_dir, session_id, force_no_net, cmd, cmd_args) {
        Ok(code) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
        Err(err) => {
            eprintln!("{err}");
            ExitCode::from(2)
        }
    }
}

fn cmd_claim(root: &Path, args: &[String]) -> ExitCode {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!(
            "usage: loki claim [--session ID] [--ttl SECS] PATH...\n\n\
             Claim advisory multi-agent TTL file leases in .loki/leases.json."
        );
        return ExitCode::SUCCESS;
    }
    let session_id = flag_value(args, "--session").unwrap_or("default");
    let ttl = flag_value(args, "--ttl")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(loki::leases::DEFAULT_LEASE_TTL_SECS);
    let paths: Vec<String> = args
        .iter()
        .enumerate()
        .filter(|&(i, a)| {
            !a.starts_with('-')
                && (i == 0 || !matches!(args[i - 1].as_str(), "--session" | "--ttl"))
        })
        .map(|(_, a)| a.clone())
        .collect();
    if paths.is_empty() {
        for lease in loki::leases::list_active_leases(root) {
            println!(
                "{} (session={}, expires={})",
                lease.path, lease.session_id, lease.expires_at
            );
        }
        return ExitCode::SUCCESS;
    }
    match loki::leases::claim_paths(root, session_id, &paths, ttl) {
        Ok(claimed) => {
            println!(
                "Claimed {} lease(s) for session `{session_id}`.",
                claimed.len()
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("{err}");
            ExitCode::from(2)
        }
    }
}

fn cmd_release(root: &Path, args: &[String]) -> ExitCode {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!(
            "usage: loki release [--session ID] [PATH...]\n\n\
             Release advisory multi-agent file leases held by a session."
        );
        return ExitCode::SUCCESS;
    }
    let session_id = flag_value(args, "--session").unwrap_or("default");
    let paths: Vec<String> = args
        .iter()
        .enumerate()
        .filter(|&(i, a)| !a.starts_with('-') && (i == 0 || args[i - 1] != "--session"))
        .map(|(_, a)| a.clone())
        .collect();
    match loki::leases::release_paths(root, session_id, &paths) {
        Ok(n) => {
            println!("Released {n} lease(s) for session `{session_id}`.");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("loki release: {err}");
            ExitCode::from(2)
        }
    }
}

fn cmd_mine_candidates(root: &Path, args: &[String]) -> ExitCode {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!(
            "usage: loki mine-candidates [--limit N] [--json]\n\n\
             Mine recent `Revert` and `fix:` commits for offline deterministic rule synthesis."
        );
        return ExitCode::SUCCESS;
    }
    let limit = flag_value(args, "--limit")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(50);
    let as_json = args.iter().any(|a| a == "--json");
    let candidates = loki::rule_lifecycle::mine_revert_and_fix_candidates(root, limit);
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&loki::rule_lifecycle::candidates_to_json(&candidates))
                .unwrap_or_else(|_| "{}".to_string())
        );
    } else {
        for c in &candidates {
            println!("{} {} [{}]", c.commit, c.subject, c.files.join(", "));
        }
    }
    ExitCode::SUCCESS
}

fn cmd_rule_backtest(root: &Path, args: &[String]) -> ExitCode {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!(
            "usage: loki rule-backtest --pattern REGEX [--json]\n\n\
             Backtest a candidate regex rule against tracked HEAD files to verify ~0% FPR."
        );
        return ExitCode::SUCCESS;
    }
    let Some(pattern) = flag_value(args, "--pattern") else {
        eprintln!("loki rule-backtest: missing `--pattern REGEX`");
        return ExitCode::from(2);
    };
    let as_json = args.iter().any(|a| a == "--json");
    match loki::rule_lifecycle::backtest_regex_rule(root, pattern, &[]) {
        Ok(rep) => {
            if as_json {
                let doc = serde_json::json!({
                    "pattern": rep.pattern,
                    "verdict": rep.verdict,
                    "head_files_scanned": rep.head_files_scanned,
                    "head_hits": rep.head_hits,
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".to_string())
                );
            } else {
                println!(
                    "verdict={} scanned={} head_hits={}",
                    rep.verdict,
                    rep.head_files_scanned,
                    rep.head_hits.len()
                );
            }
            if rep.verdict == "PASS_ZERO_FPR" {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            }
        }
        Err(err) => {
            eprintln!("loki rule-backtest: {err}");
            ExitCode::from(2)
        }
    }
}

fn cmd_scope(root: &Path, args: &[String]) -> ExitCode {
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        println!(
            "usage: loki scope {{set [--strict] GLOB... | show | clear}}\n\n\
             Pin, inspect, or clear the active task file-scope budget in .git/loki-scope.json."
        );
        return ExitCode::SUCCESS;
    }
    let state_dir = git_dir_of(root).unwrap_or_else(|| root.join(".loki"));
    match args[0].as_str() {
        "set" => {
            let strict = args[1..].iter().any(|a| a == "--strict");
            let globs: Vec<String> = args[1..]
                .iter()
                .filter(|a| !a.starts_with('-'))
                .cloned()
                .collect();
            if globs.is_empty() {
                eprintln!("loki scope set: supply at least one file glob");
                return ExitCode::from(2);
            }
            match loki::scope_guard::save_scope(&state_dir, &globs, strict) {
                Ok(scope) => {
                    println!(
                        "Active scope set (strict={}): {}",
                        scope.strict,
                        scope.globs.join(", ")
                    );
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("loki scope set: {err}");
                    ExitCode::from(2)
                }
            }
        }
        "show" => match loki::scope_guard::load_scope(&state_dir) {
            Some(scope) => {
                println!(
                    "strict={}\nglobs={}",
                    scope.strict,
                    scope.globs.join(", ")
                );
                ExitCode::SUCCESS
            }
            None => {
                println!("No explicit task scope set (implicit directory scope-creep active).");
                ExitCode::SUCCESS
            }
        },
        "clear" => {
            let removed = loki::scope_guard::clear_scope(&state_dir);
            println!(
                "{}",
                if removed {
                    "Cleared active task scope."
                } else {
                    "No active task scope to clear."
                }
            );
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("loki scope: unknown subcommand `{other}` (expected set, show, or clear)");
            ExitCode::from(2)
        }
    }
}

fn cmd_review_packet(root: &Path, args: &[String]) -> ExitCode {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!(
            "usage: loki review-packet [-h] [--base REF] [--json]\n\n\
             Export a deterministic changes-only L3 review brief for an independent critic or human reviewer."
        );
        return ExitCode::SUCCESS;
    }
    let base = flag_value(args, "--base").unwrap_or("HEAD");
    let as_json = args.iter().any(|a| a == "--json");
    let packet = loki::review_packet::build_review_packet(root, base);
    println!(
        "{}",
        loki::review_packet::format_review_packet(&packet, as_json)
    );
    ExitCode::SUCCESS
}

fn cmd_compile_rules(root: &Path, args: &[String]) -> ExitCode {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!(
            "usage: loki compile-rules [-h] [--file PATH] [--apply] [--force] [--json]\n\n\
             Compile deterministic Loki contracts from AGENTS.md/CLAUDE.md/CONTRIBUTING.md, \
             backtest regex rules against HEAD, and flag policy contradictions."
        );
        return ExitCode::SUCCESS;
    }
    let as_json = args.iter().any(|a| a == "--json");
    let apply = args.iter().any(|a| a == "--apply");
    let force = args.iter().any(|a| a == "--force");
    let explicit: Vec<PathBuf> = flag_value(args, "--file")
        .map(|p| vec![root.join(p)])
        .unwrap_or_default();
    let report = loki::compile_rules::compile_from_files(root, &explicit);
    if apply {
        match loki::compile_rules::apply_compiled_rules(root, &report, force) {
            Ok((cfg_n, rx_n)) if !as_json => {
                println!("Applied {cfg_n} config contract(s) and {rx_n} regex rule(s) to .loki/.");
            }
            Ok(_) => {}
            Err(err) => {
                eprintln!("loki compile-rules: {err}");
                return ExitCode::from(2);
            }
        }
    }
    print!(
        "{}",
        loki::compile_rules::format_compile_report(&report, as_json)
    );
    if report.contradictions.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(2)
    }
}

fn cmd_audit(root: &Path, args: &[String]) -> ExitCode {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!(
            "usage: loki audit [-h] [PATH] [--json]\n\n\
             Zero-init read-only repository health audit (erosion index, CC hotspots, clones, security, design slop)."
        );
        return ExitCode::SUCCESS;
    }
    let as_json = args.iter().any(|a| a == "--json");
    let target = args
        .iter()
        .find(|a| !a.starts_with('-'))
        .map(|p| resolve(Path::new(p)))
        .unwrap_or_else(|| root.to_path_buf());
    let rep = loki::review_packet::run_repo_audit(&target);
    print!("{}", loki::review_packet::format_audit_report(&rep, as_json));
    ExitCode::SUCCESS
}

/// Dispatches `loki` extended subcommands.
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
        "mcp-proxy" => Some(cmd_mcp_proxy(&root, rest)),
        "mcp-serve" => Some(cmd_mcp_serve(&root, rest)),
        "attest" => Some(cmd_attest(&root, rest)),
        "conventions" => Some(cmd_conventions(&root, rest)),
        "pre-pr" => Some(cmd_pre_pr(&root, rest)),
        "sandbox" => Some(cmd_sandbox(&root, rest)),
        "claim" => Some(cmd_claim(&root, rest)),
        "release" => Some(cmd_release(&root, rest)),
        "mine-candidates" => Some(cmd_mine_candidates(&root, rest)),
        "rule-backtest" => Some(cmd_rule_backtest(&root, rest)),
        "witness" => Some(crate::witness_cli::cmd_witness(&root, rest)),
        "scope" => Some(cmd_scope(&root, rest)),
        "review-packet" => Some(cmd_review_packet(&root, rest)),
        "audit" => Some(cmd_audit(&root, rest)),
        "compile-rules" => Some(cmd_compile_rules(&root, rest)),
        _ => None,
    }
}
