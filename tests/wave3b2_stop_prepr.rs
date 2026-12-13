//! Integration tests for Wave 3 Levers 1–4 wired into `loki pre-pr` (`pre_pr::run_pre_pr`)
//! and the `Stop` checkpoint gate (`testgate::verify`).

use loki::config::Config;
use loki::pre_pr::{
    DEFAULT_BLOCK_FILES, DEFAULT_BLOCK_LOC, DEFAULT_WARN_LOC, PrePrOptions, run_pre_pr,
};
use loki::proc::Deadline;
use loki::testgate;
use serde_json::json;
use std::fs;
use std::path::Path;
use std::process::Command;

fn git(root: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(args)
        .current_dir(root)
        .output()
        .expect("git command");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn init_repo(root: &Path) {
    git(root, &["init", "-q", "-b", "main"]);
    git(root, &["config", "user.email", "test@example.com"]);
    git(root, &["config", "user.name", "Test"]);
    fs::create_dir_all(root.join("src")).expect("mkdir src");
    fs::create_dir_all(root.join("tests")).expect("mkdir tests");
    fs::write(
        root.join("src/base.py"),
        "def base_ok(x: int) -> int:\n    return x + 1\n",
    )
    .expect("write base");
    fs::write(
        root.join("tests/test_base.py"),
        "from src.base import base_ok\n\ndef test_base_ok():\n    assert base_ok(1) == 2\n",
    )
    .expect("write base test");
    git(root, &["add", "."]);
    git(root, &["commit", "-q", "-m", "init"]);
}

fn pre_pr_opts() -> PrePrOptions {
    PrePrOptions {
        base: "HEAD".to_string(),
        warn_loc: DEFAULT_WARN_LOC,
        block_loc: DEFAULT_BLOCK_LOC,
        block_files: DEFAULT_BLOCK_FILES,
        run_ci: false,
        stress_tests: false,
    }
}

fn pass_contract_config() -> Config {
    serde_json::from_value(json!({
        "commands": { "contract": [["true"]] }
    }))
    .expect("valid contract config")
}

fn bumpy_road_py() -> &'static str {
    r#"
def process_items(items):
    for item in items:
        if item.active:
            if item.ready:
                run(item)
        if item.retry:
            retry(item)
"#
}

fn micro_frag_py() -> String {
    [
        "def _trim(s: str) -> str:",
        "    return s.strip()",
        "def _lower(s: str) -> str:",
        "    return s.lower()",
        "def _split_words(s: str) -> list[str]:",
        "    return s.split()",
        "def _drop_empty(items: list[str]) -> list[str]:",
        "    return [x.strip() for x in items]",
        "def _join_dash(items: list[str]) -> str:",
        "    return \"-\".join(items)",
        "def normalize_slug(raw: str) -> str:",
        "    cleaned = _trim(raw)",
        "    low = _lower(cleaned)",
        "    words = _split_words(low)",
        "    kept = _drop_empty(words)",
        "    return _join_dash(kept)",
        "def public_a(x: int) -> int:",
        "    total = x + 1",
        "    total *= 2",
        "    total -= 3",
        "    total += 4",
        "    total *= 5",
        "    return total",
        "def public_b(x: int) -> int:",
        "    return public_a(x) + 10",
        "def public_c(x: int) -> int:",
        "    return public_b(x) + 20",
        "def public_d(x: int) -> int:",
        "    return public_c(x) + 30",
        "def public_e(x: int) -> int:",
        "    return public_d(x) + 40",
        "def public_f(x: int) -> int:",
        "    return public_e(x) + 50",
    ]
    .join("\n")
        + "\n"
}

fn pad_py_body(prefix: &str, lines: usize) -> String {
    (0..lines)
        .map(|i| format!("    {prefix}_v{i} = {i} + 1"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn build_py_subsystem(prefix: &str, extra_call: Option<&str>) -> String {
    let mut out = String::new();
    for i in 0..5 {
        let next = (i + 1) % 5;
        let prev = (i + 4) % 5;
        let cross = if i == 0 {
            extra_call.map(|c| format!("    {c}\n")).unwrap_or_default()
        } else {
            String::new()
        };
        out.push_str(&format!(
            "def {prefix}_op_{i}(x: int, ctx: AppContext) -> int:\n    _c = ctx.tenant_id\n{cross}{}\n    if x > 0:\n        return {prefix}_op_{next}(x, ctx) + {prefix}_op_{prev}(x, ctx)\n    return x\n\n",
            pad_py_body(prefix, 20),
        ));
    }
    out
}

fn monolith_cohesion_py() -> String {
    let mut src = String::from(
        "class AppContext:\n    tenant_id: str = ''\n    region: str = ''\n    trace_id: str = ''\n\n",
    );
    src.push_str(&build_py_subsystem("billing", None));
    src.push_str(&build_py_subsystem("inventory", None));
    src.push_str(&build_py_subsystem(
        "shipping",
        Some("inventory_op_0(x, ctx)"),
    ));
    src.push_str(
        "def run_pipeline(x: int, ctx: AppContext) -> int:\n\
         \x20\x20\x20\x20a = billing_op_0(x, ctx)\n\
         \x20\x20\x20\x20b = billing_op_1(a, ctx)\n\
         \x20\x20\x20\x20c = inventory_op_0(b, ctx)\n\
         \x20\x20\x20\x20d = inventory_op_1(c, ctx)\n\
         \x20\x20\x20\x20e = shipping_op_0(d, ctx)\n\
         \x20\x20\x20\x20return e\n",
    );
    src
}

fn integrity_violations_py() -> &'static str {
    r#"
def load_archive(path):
    try:
        return read_tar(path)
    except Exception:
        return []

class Runner:
    def __init__(self):
        self.items = []
        self.index = {}
        self.cursor = 0
        self.token = None
        self.label = ''
        self.active = False

    def begin(self, cfg):
        self.items = cfg.items
        self.token = cfg.token
        self.active = True

    def step(self, val):
        self.cursor += 1
        self.index[self.cursor] = val

    def finalize(self):
        self.label = 'done'
        self.active = False
"#
}

#[test]
fn pre_pr_blocks_net_new_wave3_levers_and_passes_clean_change() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    init_repo(root);

    fs::write(
        root.join("src/clean.py"),
        "def add_one(x: int) -> int:\n    return x + 1\n",
    )
    .expect("write clean");
    fs::write(
        root.join("tests/test_clean.py"),
        "from src.clean import add_one\n\ndef test_add_one():\n    assert add_one(2) == 3\n",
    )
    .expect("write clean test");
    let clean_report = run_pre_pr(root, &pre_pr_opts());
    assert!(
        clean_report.blocking.is_empty(),
        "expected clean change to pass pre_pr, got blocking={:?}",
        clean_report.blocking
    );

    fs::write(root.join("src/bumpy.py"), bumpy_road_py()).expect("write bumpy");
    fs::write(root.join("src/frag.py"), micro_frag_py()).expect("write frag");
    fs::write(root.join("src/monolith.py"), monolith_cohesion_py()).expect("write monolith");
    fs::write(root.join("src/integrity.py"), integrity_violations_py()).expect("write integrity");
    fs::write(
        root.join("tests/test_wave3.py"),
        "from src.base import base_ok\n\ndef test_smoke():\n    assert base_ok(2) == 3\n",
    )
    .expect("write test");

    let report = run_pre_pr(root, &pre_pr_opts());
    for rule in [
        "loki/bumpy-road",
        "loki/micro-fragmentation",
        "loki/monolith-cohesion",
        "loki/lossy-error-swallow",
        "loki/temporal-state",
    ] {
        assert!(
            report.blocking.iter().any(|b| b.contains(rule)),
            "expected {rule} in pre_pr blocking, got: {:?}",
            report.blocking
        );
    }
}

#[test]
fn pre_pr_exempts_small_patches_for_file_level_frag_and_cohesion_and_respects_test_refs() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    init_repo(root);

    let almost_frag = micro_frag_py().replace("def _join_dash", "def join_dash");
    let almost_monolith =
        monolith_cohesion_py().replace("def shipping_op_4", "def shipping_op_4_disabled_unused");
    fs::write(root.join("src/frag.py"), almost_frag).expect("write almost_frag");
    fs::write(root.join("src/monolith.py"), almost_monolith).expect("write almost_monolith");
    git(root, &["add", "."]);
    git(root, &["commit", "-q", "-m", "seed near-threshold files"]);

    fs::write(root.join("src/frag.py"), micro_frag_py()).expect("patch frag");
    fs::write(root.join("src/monolith.py"), monolith_cohesion_py()).expect("patch monolith");
    fs::write(
        root.join("tests/test_base.py"),
        "from src.base import base_ok\n\ndef test_base_ok():\n    assert base_ok(2) == 3\n",
    )
    .expect("touch test");

    let small_report = run_pre_pr(root, &pre_pr_opts());
    assert!(
        !small_report
            .blocking
            .iter()
            .any(|b| b.contains("loki/micro-fragmentation")),
        "small patch (<20 SLOC) must exempt micro-fragmentation: {:?}",
        small_report.blocking
    );
    assert!(
        !small_report
            .blocking
            .iter()
            .any(|b| b.contains("loki/monolith-cohesion")),
        "small patch (<20 SLOC) must exempt monolith-cohesion: {:?}",
        small_report.blocking
    );

    fs::write(root.join("src/tested_frag.py"), micro_frag_py()).expect("write tested_frag");
    fs::write(
        root.join("tests/test_tested_frag.py"),
        "from src.tested_frag import _trim, _lower, _split_words, _drop_empty, _join_dash\n\
         from src.tested_frag import public_b, public_c, public_d, public_e\n\
         def test_helpers():\n    assert _trim(' a ') == 'a'\n    assert _lower('A') == 'a'\n\
         \x20\x20\x20\x20assert _split_words('a b') == ['a', 'b']\n    assert _drop_empty(['a']) == ['a']\n\
         \x20\x20\x20\x20assert _join_dash(['a', 'b']) == 'a-b'\n",
    )
    .expect("write helper refs test");

    let ref_report = run_pre_pr(root, &pre_pr_opts());
    assert!(
        !ref_report
            .blocking
            .iter()
            .any(|b| b.contains("tested_frag.py") && b.contains("loki/micro-fragmentation")),
        "micro-helpers referenced by tests must be exempted: {:?}",
        ref_report.blocking
    );
}

#[test]
fn testgate_stop_blocks_net_new_ignores_head_caps_to_three_and_demotes_after_retries() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    init_repo(root);

    fs::write(root.join("src/legacy.py"), bumpy_road_py()).expect("write legacy");
    git(root, &["add", "."]);
    git(root, &["commit", "-q", "-m", "legacy bumpy"]);

    let shifted_legacy = format!(
        "# shifted header\n# line 2\n{}\n\ndef clean_helper(v: int) -> int:\n    return v * 2\n",
        bumpy_road_py()
    );
    fs::write(root.join("src/legacy.py"), shifted_legacy).expect("shift legacy");

    let cfg = pass_contract_config();
    let shifted_report = testgate::verify(root, &cfg, Deadline::after(30.0)).expect("verify");
    assert!(
        !shifted_report.blocked(),
        "pre-existing HEAD violation shifted in line numbers must not block Stop: {:?}",
        shifted_report
    );

    fs::write(root.join("src/new_bumpy.py"), bumpy_road_py()).expect("write new_bumpy");
    fs::write(root.join("src/new_frag.py"), micro_frag_py()).expect("write new_frag");
    fs::write(root.join("src/new_monolith.py"), monolith_cohesion_py())
        .expect("write new_monolith");
    fs::write(root.join("src/new_integrity.py"), integrity_violations_py())
        .expect("write new_integrity");

    let r1 = testgate::verify(root, &cfg, Deadline::after(30.0)).expect("verify 1");
    assert!(r1.blocked(), "first Stop attempt should block: {r1:?}");
    assert_eq!(
        r1.blocking.len(),
        3,
        "Stop gate must cap Wave 3 structural findings to top 3, got: {:?}",
        r1.blocking
    );
    assert!(
        !r1.blocking.iter().any(|b| b.contains("legacy.py")),
        "pre-existing legacy.py violation must remain ignored: {:?}",
        r1.blocking
    );
    assert!(
        r1.blocking
            .iter()
            .any(|b| b.contains("loki/lossy-error-swallow")),
        "top-ranked lossy-error-swallow should be kept in top 3: {:?}",
        r1.blocking
    );

    let r2 = testgate::verify(root, &cfg, Deadline::after(30.0)).expect("verify 2");
    assert!(r2.blocked(), "second Stop attempt should block: {r2:?}");
    assert_eq!(r2.blocking.len(), 3);

    let r3 = testgate::verify(root, &cfg, Deadline::after(30.0)).expect("verify 3");
    assert!(
        !r3.blocked(),
        "third Stop attempt after MAX_STOP_RETRIES=2 must demote to warnings: {r3:?}"
    );
    assert_eq!(
        r3.warnings.len(),
        3,
        "expected 3 demoted warnings after MAX_STOP_RETRIES=2, got: {:?}",
        r3.warnings
    );
}
