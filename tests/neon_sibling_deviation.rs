use loki::config::{load_config, sibling_allowlist, validate_config};
use loki::conventions::{
    SiblingAllowlist, SiblingFamilyKind, check_sibling_deviations, format_report_with_siblings,
    load_head_tracked_sources, mine_sibling_invariants,
};
use loki::obligations::DEFERRED_STRUCTURAL_RULES;
use loki::pre_pr::{
    DEFAULT_BLOCK_FILES, DEFAULT_BLOCK_LOC, DEFAULT_WARN_LOC, PrePrOptions,
    check_wiring_and_manifests, run_pre_pr,
};
use loki::proc::Deadline;
use loki::testgate;
use serde_json::json;
use std::path::Path;
use std::process::Command;

fn git(dir: &Path, args: &[&str]) {
    let status = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "test")
        .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
        .env("GIT_COMMITTER_NAME", "test")
        .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
        .status()
        .expect("git runs");
    assert!(status.success(), "git {args:?} failed");
}

fn default_pre_pr_opts() -> PrePrOptions {
    PrePrOptions {
        base: "HEAD".to_string(),
        warn_loc: DEFAULT_WARN_LOC,
        block_loc: DEFAULT_BLOCK_LOC,
        block_files: DEFAULT_BLOCK_FILES,
        run_ci: false,
        stress_tests: false,
    }
}

fn init_git_repo(dir: &Path) {
    git(dir, &["init", "-q"]);
    git(dir, &["config", "user.email", "test@example.invalid"]);
    git(dir, &["config", "user.name", "test"]);
}

fn make_py_route(name: &str, path: &str, decorator: Option<&str>) -> String {
    match decorator {
        Some(dec) => format!(
            "@router.get(\"{path}\")\n{dec}\ndef {name}(request):\n    return {{\"ok\": True}}\n"
        ),
        None => {
            format!("@router.get(\"{path}\")\ndef {name}(request):\n    return {{\"ok\": True}}\n")
        }
    }
}

fn seed_eight_guarded_routes(dir: &Path) {
    let admin = dir.join("src/api/admin");
    std::fs::create_dir_all(&admin).expect("mkdir admin");
    for i in 1..=8 {
        let body = make_py_route(
            &format!("get_item_{i}"),
            &format!("/admin/item_{i}"),
            Some("@require_auth"),
        );
        std::fs::write(admin.join(format!("item_{i}.py")), body).expect("write route");
    }
}

#[test]
fn true_positive_missing_auth_guard_on_new_route_in_pre_pr_and_stop() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    init_git_repo(root);
    seed_eight_guarded_routes(root);
    std::fs::create_dir_all(root.join("tests")).expect("mkdir tests");
    std::fs::write(
        root.join("tests/test_smoke.py"),
        "def test_ok():\n    assert len('ok') == 2\n",
    )
    .expect("write test");
    git(root, &["add", "."]);
    git(root, &["commit", "-qm", "seed 8 guarded admin routes"]);

    let head_sources = load_head_tracked_sources(root);
    let invariants = mine_sibling_invariants(&head_sources);
    assert!(
        invariants.iter().any(|inv| {
            inv.kind == "auth-guard"
                && inv.family.dir_prefix == "src/api/admin"
                && inv.family.family == SiblingFamilyKind::RouteHandler
                && inv.marker == "@require_auth"
                && inv.sample_count == 8
        }),
        "expected auth-guard invariant in src/api/admin, got {invariants:?}"
    );

    let unguarded = make_py_route("delete_all", "/admin/delete_all", None);
    std::fs::write(root.join("src/api/admin/delete_all.py"), &unguarded).expect("write bad route");
    std::fs::write(
        root.join("tests/test_smoke.py"),
        "def test_ok():\n    assert len('ok') == 2\n\ndef test_delete():\n    assert sum([1, 2]) == 3\n",
    )
    .expect("update test");

    let report = run_pre_pr(root, &default_pre_pr_opts());
    assert!(
        report.blocking.iter().any(|b| {
            b.contains("src/api/admin/delete_all.py:")
                && b.contains("loki/sibling-deviation")
                && b.contains("@require_auth")
        }),
        "expected blocking loki/sibling-deviation in pre_pr, got blocking={:?} warnings={:?}",
        report.blocking,
        report.warnings
    );

    let cfg = load_config(root).expect("load config");
    let stop_rep = testgate::verify(root, &cfg, Deadline::after(20.0)).expect("stop verify");
    assert!(
        stop_rep.blocking.iter().any(|b| {
            b.contains("src/api/admin/delete_all.py:")
                && b.contains("loki/sibling-deviation")
                && b.contains("@require_auth")
        }),
        "expected blocking loki/sibling-deviation at Stop, got {:?}",
        stop_rep.blocking
    );

    let fixed = make_py_route("delete_all", "/admin/delete_all", Some("@require_auth"));
    std::fs::write(root.join("src/api/admin/delete_all.py"), &fixed).expect("fix route");
    let clean_report = run_pre_pr(root, &default_pre_pr_opts());
    assert!(
        !clean_report
            .blocking
            .iter()
            .any(|b| b.contains("loki/sibling-deviation")),
        "fixed route must not trigger loki/sibling-deviation: {:?}",
        clean_report.blocking
    );
}

#[test]
fn true_positive_missing_registration_for_new_sibling_module_and_command() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    init_git_repo(root);

    let cmds = root.join("src/commands");
    std::fs::create_dir_all(&cmds).expect("mkdir commands");
    let mut mod_rs = String::new();
    for i in 1..=8 {
        std::fs::write(
            cmds.join(format!("cmd{i}.rs")),
            format!("pub fn cmd_action_{i}() -> i32 {{\n    {i}\n}}\n"),
        )
        .expect("write cmd");
        mod_rs.push_str(&format!("pub mod cmd{i};\n"));
    }
    mod_rs.push_str("pub fn dispatch(name: &str) -> i32 {\n    match name {\n");
    for i in 1..=8 {
        mod_rs.push_str(&format!("        \"a{i}\" => cmd{i}::cmd_action_{i}(),\n"));
    }
    mod_rs.push_str("        _ => 0,\n    }\n}\n");
    std::fs::write(cmds.join("mod.rs"), &mod_rs).expect("write mod.rs");
    std::fs::create_dir_all(root.join("tests")).expect("mkdir tests");
    std::fs::write(root.join("tests/smoke.rs"), "#[test]\nfn ok() {}\n").expect("write test");
    git(root, &["add", "."]);
    git(root, &["commit", "-qm", "seed 8 registered commands"]);

    let new_cmd = "pub fn cmd_action_9() -> i32 {\n    9\n}\n";
    std::fs::write(cmds.join("cmd9.rs"), new_cmd).expect("write cmd9");

    let head_sources = load_head_tracked_sources(root);
    let invariants = mine_sibling_invariants(&head_sources);
    assert!(
        invariants.iter().any(|inv| inv.kind == "registration"),
        "expected registration invariant, got {invariants:?}"
    );

    let report = run_pre_pr(root, &default_pre_pr_opts());
    assert!(
        report.blocking.iter().any(|b| {
            b.contains("src/commands/cmd9.rs:")
                && b.contains("loki/sibling-deviation")
                && b.contains("src/commands/mod.rs")
        }),
        "expected unregistered sibling module/command finding, got {:?}",
        report.blocking
    );

    let updated_mod = mod_rs.replace(
        "        _ => 0,",
        "        \"a9\" => cmd9::cmd_action_9(),\n        _ => 0,",
    );
    let updated_mod = format!("pub mod cmd9;\n{updated_mod}");
    std::fs::write(cmds.join("mod.rs"), updated_mod).expect("register cmd9");

    let resolved = run_pre_pr(root, &default_pre_pr_opts());
    assert!(
        !resolved
            .blocking
            .iter()
            .any(|b| b.contains("loki/sibling-deviation")),
        "registered module must clear loki/sibling-deviation: {:?}",
        resolved.blocking
    );
}

#[test]
fn true_positive_unwired_config_key_in_pre_pr_alongside_unwired_env() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    std::fs::write(
        root.join("config.example.toml"),
        "known_timeout = 30\nmax_connections = 10\n",
    )
    .expect("write config example");
    std::fs::write(root.join("README.md"), "# Service\nUses known_timeout.\n")
        .expect("write readme");

    let diff = "\
+++ b/src/worker/billing.py
+BUCKET = os.getenv(\"UNWIRED_BUCKET_NAME\")
+RETRY_LIMIT = config.get(\"secret_retry_limit\")
+TIMEOUT = config.get(\"known_timeout\")
+RATE = settings.get(\"unwired_rate_cap\")
";
    let changed = vec!["src/worker/billing.py".to_string()];
    let (_blocking, warnings) = check_wiring_and_manifests(root, &changed, diff);
    assert!(
        warnings
            .iter()
            .any(|w| w.contains("loki/unwired-env") && w.contains("UNWIRED_BUCKET_NAME")),
        "expected loki/unwired-env warning, got {warnings:?}"
    );
    assert!(
        warnings.iter().any(|w| {
            w.contains("loki/sibling-deviation")
                && w.contains("secret_retry_limit")
                && w.contains("unwired_rate_cap")
                && !w.contains("known_timeout")
        }),
        "expected loki/sibling-deviation for unwired config keys only, got {warnings:?}"
    );

    std::fs::create_dir_all(root.join(".loki")).expect("mkdir .loki");
    std::fs::write(
        root.join(".loki/loki.json"),
        json!({
            "conventions": {
                "sibling_allowlist": {
                    "symbols": ["secret_retry_limit", "unwired_rate_cap"]
                }
            }
        })
        .to_string(),
    )
    .expect("write loki.json");
    let (_blocking2, warnings2) = check_wiring_and_manifests(root, &changed, diff);
    assert!(
        !warnings2
            .iter()
            .any(|w| w.contains("loki/sibling-deviation")),
        "allowlisted config keys must not warn: {warnings2:?}"
    );
}

#[test]
fn abstains_below_min_samples_and_below_95_pct_support() {
    let seven: Vec<(String, String)> = (1..=7)
        .map(|i| {
            (
                format!("src/api/admin/r{i}.py"),
                make_py_route(
                    &format!("fn_{i}"),
                    &format!("/admin/r{i}"),
                    Some("@require_auth"),
                ),
            )
        })
        .collect();
    let inv7 = mine_sibling_invariants(&seven);
    assert!(
        inv7.is_empty(),
        "7/7 siblings must abstain (<8 samples), got {inv7:?}"
    );
    let hits7 = check_sibling_deviations(
        "src/api/admin/new.py",
        &make_py_route("new_fn", "/admin/new", None),
        &seven,
        &inv7,
        &SiblingAllowlist::with_defaults(),
    );
    assert!(hits7.is_empty(), "abstained invariants yield 0 findings");

    let mut ten: Vec<(String, String)> = (1..=8)
        .map(|i| {
            (
                format!("src/api/admin/r{i}.py"),
                make_py_route(
                    &format!("fn_{i}"),
                    &format!("/admin/r{i}"),
                    Some("@require_auth"),
                ),
            )
        })
        .collect();
    for i in 9..=10 {
        ten.push((
            format!("src/api/admin/r{i}.py"),
            make_py_route(&format!("fn_{i}"), &format!("/admin/r{i}"), None),
        ));
    }
    let inv10 = mine_sibling_invariants(&ten);
    assert!(
        !inv10.iter().any(|inv| inv.kind == "auth-guard"),
        "8/10 (80%) must abstain (<95% support), got {inv10:?}"
    );
}

#[test]
fn path_and_ast_family_isolation_prevents_cross_family_leakage() {
    let files: Vec<(String, String)> = (1..=8)
        .map(|i| {
            (
                format!("src/api/admin/r{i}.py"),
                make_py_route(
                    &format!("admin_{i}"),
                    &format!("/admin/r{i}"),
                    Some("@require_auth"),
                ),
            )
        })
        .collect();
    let invariants = mine_sibling_invariants(&files);
    assert!(
        invariants.iter().any(|inv| inv.kind == "auth-guard"),
        "expected admin auth-guard invariant"
    );

    let allow = SiblingAllowlist::with_defaults();

    let helper = "def format_currency(cents: int) -> str:\n    return f'${cents / 100:.2f}'\n";
    let helper_hits = check_sibling_deviations(
        "src/api/admin/helpers.py",
        helper,
        &files,
        &invariants,
        &allow,
    );
    assert!(
        helper_hits.is_empty(),
        "non-route helper in src/api/admin must not inherit RouteHandler guard: {helper_hits:?}"
    );

    let public_route = make_py_route("public_catalog", "/public/catalog", None);
    let public_hits = check_sibling_deviations(
        "src/api/public/catalog.py",
        &public_route,
        &files,
        &invariants,
        &allow,
    );
    assert!(
        public_hits.is_empty(),
        "separate src/api/public/ family must not inherit src/api/admin/ guard: {public_hits:?}"
    );
}

#[test]
fn default_allowlist_config_allowlist_and_semantic_opt_outs_suppress_findings() {
    let files: Vec<(String, String)> = (1..=8)
        .map(|i| {
            (
                format!("src/api/admin/r{i}.py"),
                make_py_route(
                    &format!("admin_{i}"),
                    &format!("/admin/r{i}"),
                    Some("@require_auth"),
                ),
            )
        })
        .collect();
    let invariants = mine_sibling_invariants(&files);
    let default_allow = SiblingAllowlist::with_defaults();

    for probe in [
        "/health", "/healthz", "/ready", "/readyz", "/live", "/livez", "/ping", "/metrics",
    ] {
        let src = make_py_route("probe_fn", probe, None);
        let hits = check_sibling_deviations(
            "src/api/admin/probes.py",
            &src,
            &files,
            &invariants,
            &default_allow,
        );
        assert!(
            hits.is_empty(),
            "default allowlisted route {probe} must not fire: {hits:?}"
        );
    }

    for opt_out in ["@public_route", "@allow_anonymous"] {
        let src = make_py_route("status_fn", "/admin/status", Some(opt_out));
        let hits = check_sibling_deviations(
            "src/api/admin/status.py",
            &src,
            &files,
            &invariants,
            &default_allow,
        );
        assert!(
            hits.is_empty(),
            "semantic opt-out {opt_out} must suppress finding: {hits:?}"
        );
    }

    let rs_files: Vec<(String, String)> = (1..=8)
        .map(|i| {
            (
                format!("src/api/r{i}.rs"),
                format!("#[get(\"/api/r{i}\")]\n#[require_auth]\npub async fn r{i}() {{}}\n"),
            )
        })
        .collect();
    let rs_inv = mine_sibling_invariants(&rs_files);
    let rs_opt_out =
        "#[get(\"/api/public_info\")]\n#[allow_anonymous]\npub async fn public_info() {}\n";
    let rs_hits = check_sibling_deviations(
        "src/api/public_info.rs",
        rs_opt_out,
        &rs_files,
        &rs_inv,
        &default_allow,
    );
    assert!(
        rs_hits.is_empty(),
        "#[allow_anonymous] must suppress Rust auth-guard finding: {rs_hits:?}"
    );

    let cfg_val = json!({
        "conventions": {
            "sibling_allowlist": {
                "routes": ["/admin/webhook", "/admin/open/**"],
                "paths": ["src/api/admin/legacy_*.py"],
                "symbols": ["legacy_callback"]
            }
        }
    });
    let cfg = validate_config(&cfg_val).expect("valid conventions config");
    let allow = sibling_allowlist(&cfg).expect("parse allowlist");

    let by_route = make_py_route("wh", "/admin/webhook", None);
    assert!(
        check_sibling_deviations(
            "src/api/admin/wh.py",
            &by_route,
            &files,
            &invariants,
            &allow
        )
        .is_empty()
    );
    let by_path = make_py_route("old", "/admin/old", None);
    assert!(
        check_sibling_deviations(
            "src/api/admin/legacy_old.py",
            &by_path,
            &files,
            &invariants,
            &allow
        )
        .is_empty()
    );
    let by_sym = make_py_route("legacy_callback", "/admin/cb", None);
    assert!(
        check_sibling_deviations("src/api/admin/cb.py", &by_sym, &files, &invariants, &allow)
            .is_empty()
    );
}

#[test]
fn config_validation_deferred_rule_and_conventions_report() {
    assert!(
        DEFERRED_STRUCTURAL_RULES.contains(&"loki/sibling-deviation"),
        "loki/sibling-deviation must be in DEFERRED_STRUCTURAL_RULES"
    );

    let bad_cfg = json!({ "conventions": "not-an-object" });
    assert!(validate_config(&bad_cfg).is_err());
    let bad_allow = json!({ "conventions": { "sibling_allowlist": { "routes": [123] } } });
    assert!(validate_config(&bad_allow).is_err());

    let files: Vec<(String, String)> = (1..=8)
        .map(|i| {
            (
                format!("src/api/admin/r{i}.py"),
                make_py_route(
                    &format!("admin_{i}"),
                    &format!("/admin/r{i}"),
                    Some("@require_auth"),
                ),
            )
        })
        .collect();
    let invariants = mine_sibling_invariants(&files);
    let text_out = format_report_with_siblings(&[], &[], &invariants, false);
    assert!(text_out.contains("Sibling invariants"));
    assert!(text_out.contains("@require_auth"));
    let json_out = format_report_with_siblings(&[], &[], &invariants, true);
    let parsed: serde_json::Value = serde_json::from_str(&json_out).expect("valid json");
    assert!(
        parsed["sibling_invariants"]
            .as_array()
            .is_some_and(|arr| !arr.is_empty())
    );
}

#[test]
fn rules_warn_demotes_sibling_deviation_in_pre_pr() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    init_git_repo(root);
    seed_eight_guarded_routes(root);
    std::fs::create_dir_all(root.join(".loki")).expect("mkdir .loki");
    std::fs::write(
        root.join(".loki/loki.json"),
        json!({ "rules": { "warn": ["loki/sibling-deviation"] } }).to_string(),
    )
    .expect("write config");
    std::fs::create_dir_all(root.join("tests")).expect("mkdir tests");
    std::fs::write(
        root.join("tests/test_ok.py"),
        "def test_ok():\n    assert len('ok') == 2\n",
    )
    .expect("write test");
    git(root, &["add", "."]);
    git(root, &["commit", "-qm", "seed with warn demotion"]);

    let unguarded = make_py_route("unauth", "/admin/unauth", None);
    std::fs::write(root.join("src/api/admin/unauth.py"), &unguarded).expect("write route");

    let report = run_pre_pr(root, &default_pre_pr_opts());
    assert!(
        !report
            .blocking
            .iter()
            .any(|b| b.contains("loki/sibling-deviation")),
        "demoted rule must not block: {:?}",
        report.blocking
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("loki/sibling-deviation")),
        "demoted rule must appear in warnings: {:?}",
        report.warnings
    );
}

#[test]
fn loki_conventions_cli_includes_mined_sibling_invariants() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    init_git_repo(root);
    seed_eight_guarded_routes(root);
    git(root, &["add", "."]);
    git(root, &["commit", "-qm", "seed routes for cli"]);

    let output = Command::new(env!("CARGO_BIN_EXE_loki"))
        .args(["conventions", "--json"])
        .current_dir(root)
        .output()
        .expect("run loki conventions");
    assert!(
        output.status.success(),
        "loki conventions failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).expect("valid json output");
    let invs = parsed["sibling_invariants"]
        .as_array()
        .expect("sibling_invariants array");
    assert!(
        invs.iter().any(|item| {
            item["kind"] == "auth-guard"
                && item["dir_prefix"] == "src/api/admin"
                && item["marker"] == "@require_auth"
        }),
        "expected auth-guard sibling invariant in CLI output, got {stdout}"
    );
}

#[test]
fn rust_bin_root_registration_allows_main_and_bin_and_still_blocks_orphan() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    init_git_repo(root);
    std::fs::create_dir_all(root.join("src/bin")).expect("mkdir src/bin");
    std::fs::create_dir_all(root.join("tests")).expect("mkdir tests");

    let mut lib_rs = String::new();
    for i in 0..9 {
        let name = format!("mod_{i}");
        std::fs::write(
            root.join(format!("src/{name}.rs")),
            format!("pub fn f_{i}() -> usize {{ {i} }}\n"),
        )
        .expect("write mod");
        lib_rs.push_str(&format!("pub mod {name};\n"));
    }
    std::fs::write(root.join("src/lib.rs"), &lib_rs).expect("write lib.rs");
    std::fs::write(root.join("src/main.rs"), "fn main() {}\n").expect("write main.rs");
    std::fs::write(root.join("src/bin/tool.rs"), "fn main() {}\n").expect("write bin/tool.rs");
    std::fs::write(root.join("tests/smoke.rs"), "#[test]\nfn ok() {}\n").expect("write test");
    git(root, &["add", "."]);
    git(
        root,
        &["commit", "-qm", "seed rust crate with 9 lib modules"],
    );

    std::fs::write(
        root.join("src/witness_cli.rs"),
        "pub fn run_witness() -> usize { 1 }\n",
    )
    .expect("write witness_cli.rs");
    std::fs::write(
        root.join("src/main.rs"),
        "mod witness_cli;\nfn main() { let _ = witness_cli::run_witness(); }\n",
    )
    .expect("update main.rs");
    std::fs::write(
        root.join("src/tool_helper.rs"),
        "pub fn help_tool() -> usize { 2 }\n",
    )
    .expect("write tool_helper.rs");
    std::fs::write(
        root.join("src/bin/tool.rs"),
        "mod tool_helper;\nfn main() { let _ = tool_helper::help_tool(); }\n",
    )
    .expect("update bin/tool.rs");

    let report_registered = run_pre_pr(root, &default_pre_pr_opts());
    assert!(
        !report_registered
            .blocking
            .iter()
            .any(|b| b.contains("loki/sibling-deviation")),
        "modules registered in src/main.rs or src/bin/tool.rs must not block: {:?}",
        report_registered.blocking
    );

    std::fs::write(
        root.join("src/orphan.rs"),
        "pub fn lonely() -> usize { 3 }\n",
    )
    .expect("write orphan.rs");
    let report_orphan = run_pre_pr(root, &default_pre_pr_opts());
    assert!(
        report_orphan
            .blocking
            .iter()
            .any(|b| b.contains("loki/sibling-deviation") && b.contains("orphan")),
        "unregistered orphan module must still block: {:?}",
        report_orphan.blocking
    );
}

#[test]
fn rst_docs_corpus_covers_documented_config_key_and_warns_undocumented() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    std::fs::create_dir_all(root.join("docs")).expect("mkdir docs");
    std::fs::write(
        root.join("docs/configuration.rst"),
        "Configuration\n=============\n\n.. setting:: cors\n\nEnables CORS headers.\n",
    )
    .expect("write configuration.rst");

    let diff_documented = r#"+++ b/datasette/app.py
+def configure(config):
+    return config.get("cors")
"#;
    let (_, warn_doc) =
        check_wiring_and_manifests(root, &["datasette/app.py".to_string()], diff_documented);
    assert!(
        !warn_doc
            .iter()
            .any(|w| w.contains("loki/sibling-deviation") && w.contains("cors")),
        "documented .rst config key must not warn: {warn_doc:?}"
    );

    let diff_undocumented = r#"+++ b/datasette/app.py
+def configure(config):
+    return config.get("undocumented_flag")
"#;
    let (_, warn_undoc) =
        check_wiring_and_manifests(root, &["datasette/app.py".to_string()], diff_undocumented);
    assert!(
        warn_undoc
            .iter()
            .any(|w| w.contains("loki/sibling-deviation") && w.contains("undocumented_flag")),
        "undocumented config key must still warn when docs/*.rst exists: {warn_undoc:?}"
    );
}

#[test]
fn scoped_rev_loader_and_head_reuse_skip_unrelated_dirs_and_respect_head() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let root = tmp.path();
    init_git_repo(root);
    std::fs::create_dir_all(root.join("src/touched")).expect("mkdir touched");
    std::fs::create_dir_all(root.join("src/unrelated")).expect("mkdir unrelated");
    std::fs::create_dir_all(root.join("src/bin")).expect("mkdir bin");

    std::fs::write(root.join("src/lib.rs"), "pub mod touched;\n").expect("write lib.rs");
    std::fs::write(root.join("src/main.rs"), "fn main() {}\n").expect("write main.rs");
    std::fs::write(root.join("src/bin/cli.rs"), "fn main() {}\n").expect("write bin/cli.rs");
    std::fs::write(
        root.join("src/touched/a.rs"),
        "pub fn committed_a() -> usize { 1 }\n",
    )
    .expect("write a.rs");
    std::fs::write(
        root.join("src/touched/b.rs"),
        "pub fn committed_b() -> usize { 2 }\n",
    )
    .expect("write b.rs");
    for i in 0..5 {
        std::fs::write(
            root.join(format!("src/unrelated/u{i}.rs")),
            format!("pub fn u_{i}() -> usize {{ {i} }}\n"),
        )
        .expect("write unrelated");
    }
    git(root, &["add", "."]);
    git(root, &["commit", "-qm", "seed scoped loader repo"]);

    let scoped = loki::conventions::load_sources_at_rev_for_touched(
        root,
        "HEAD",
        &["src/touched/a.rs".to_string()],
    );
    let scoped_paths: Vec<&str> = scoped.iter().map(|(p, _)| p.as_str()).collect();
    assert!(
        scoped_paths.contains(&"src/touched/a.rs")
            && scoped_paths.contains(&"src/touched/b.rs")
            && scoped_paths.contains(&"src/lib.rs")
            && scoped_paths.contains(&"src/main.rs")
            && scoped_paths.contains(&"src/bin/cli.rs"),
        "expected touched dir + registries/bin roots, got {scoped_paths:?}"
    );
    assert!(
        !scoped_paths.iter().any(|p| p.starts_with("src/unrelated/")),
        "unrelated directory must be excluded from scoped loader: {scoped_paths:?}"
    );
    assert!(
        loki::conventions::load_sources_at_rev_for_touched(
            root,
            "HEAD",
            &["tests/only_test.rs".to_string()],
        )
        .is_empty(),
        "test-only change should return empty without scanning repo"
    );

    let clean_working = loki::conventions::load_tracked_sources(root);
    let clean_reused = loki::conventions::load_head_sources_reusing_working(root, &clean_working);
    assert_eq!(clean_reused, clean_working);

    std::fs::write(
        root.join("src/touched/a.rs"),
        "pub fn dirty_working_a() -> usize { 99 }\n",
    )
    .expect("dirty a.rs");
    std::fs::write(
        root.join("src/touched/staged_new.rs"),
        "pub fn newly_staged() -> usize { 7 }\n",
    )
    .expect("staged_new.rs");
    git(root, &["add", "src/touched/staged_new.rs"]);

    let dirty_working = loki::conventions::load_tracked_sources(root);
    let head_reused = loki::conventions::load_head_sources_reusing_working(root, &dirty_working);
    let head_a = head_reused
        .iter()
        .find(|(p, _)| p == "src/touched/a.rs")
        .map(|(_, c)| c.as_str());
    assert!(
        head_a.is_some_and(|c| c.contains("committed_a") && !c.contains("dirty_working_a")),
        "load_head_sources_reusing_working must return HEAD content for dirty files: {head_a:?}"
    );
    assert!(
        !head_reused
            .iter()
            .any(|(p, _)| p == "src/touched/staged_new.rs"),
        "newly staged files absent at HEAD must be excluded"
    );
}
