//! End-to-end integration tests for Feature 3:
//! - `preread::read_context` & `preread::run_read_context` real call-site hints
//! - Strictly advisory-only `loki/inline-reinvention` warnings in `run::hook` and `pre_pr::run_pre_pr`
//! - Non-blocking `run::protect_violations` (PreToolUse) and false-positive guardrails

use loki::config::Config;
use loki::hdc_clone::{
    MIN_DISTINCT_FEATURES, function_signature_with_support, index_helper_sketches,
};
use loki::pre_pr::{
    DEFAULT_BLOCK_FILES, DEFAULT_BLOCK_LOC, DEFAULT_WARN_LOC, PrePrOptions, run_pre_pr,
};
use loki::preread::{find_real_call_site, read_context, run_read_context};
use loki::proc::Deadline;
use loki::run;
use serde_json::{Value, json};
use std::fs;
use std::path::Path;
use std::process::Command;

const HELPER_PY: &str = "\
def summarize_valid_orders(records, limit):
    total = 0
    accepted = []
    rejected = 0
    for item in records:
        if item.amount <= 0:
            rejected += 1
            continue
        if item.amount > limit:
            rejected += 1
            continue
        if item.status == 'void':
            continue
        total += item.amount
        accepted.append(item.id)
    return total, accepted, rejected
";

const SERVICE_INITIAL_PY: &str = "\
def fetch_batch_id(batch):
    return batch.id
";

const SERVICE_WITH_REINVENTION_PY: &str = "\
def fetch_batch_id(batch):
    return batch.id


def handle_settlement_batch(batch, cfg, logger):
    logger.info('starting batch')
    batch_id = batch.id
    if not batch_id:
        raise ValueError('missing batch id')
    cap = cfg.max_amount
    currency = cfg.currency.upper()
    headers = {'batch': batch_id, 'currency': currency}
    running = 0
    kept = []
    skipped = 0
    for row in batch.entries:
        if row.amount <= 0:
            skipped += 1
            continue
        if row.amount > cap:
            skipped += 1
            continue
        if row.status == 'void':
            continue
        running += row.amount
        kept.append(row.id)
    report = {'headers': headers, 'sum': running, 'ids': kept, 'skipped': skipped}
    if running == 0:
        logger.warning('empty settlement')
        return report
    logger.info('finished batch')
    return report
";

const TEST_SERVICE_BASE_PY: &str = "\
from types import SimpleNamespace
from src.service import fetch_batch_id


def test_fetch_batch_id():
    assert fetch_batch_id(SimpleNamespace(id='b-1')) == 'b-1'
";

fn git(root: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(args)
        .current_dir(root)
        .env("GIT_AUTHOR_NAME", "Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .output()
        .expect("git command should run");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn init_git_repo(root: &Path) {
    git(root, &["init", "-q", "-b", "main"]);
    git(root, &["config", "user.email", "test@example.com"]);
    git(root, &["config", "user.name", "Test"]);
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

fn inline_reinvention_hits(items: &[String]) -> Vec<&String> {
    items
        .iter()
        .filter(|msg| msg.contains("loki/inline-reinvention"))
        .collect()
}

fn seed_preread_repo(root: &Path, include_call: bool) {
    init_git_repo(root);
    fs::create_dir_all(root.join("src/domain")).expect("mkdir src/domain");
    let py_comment = "# normalize_order_id('ignored')";
    fs::write(
        root.join("src/domain/helpers.py"),
        format!("def normalize_order_id(raw):\n    {py_comment}\n    return raw.strip().lower()\n"),
    )
    .expect("write helpers");
    let checkout_body = if include_call {
        format!(
            "from src.domain.helpers import normalize_order_id\n{py_comment}\n\ndef submit_checkout(order):\n    {py_comment}\n    order_id = normalize_order_id(order.raw_id)\n    return order_id\n"
        )
    } else {
        format!(
            "from src.domain.helpers import normalize_order_id\n{py_comment}\n\ndef submit_checkout(order):\n    return order.raw_id\n"
        )
    };
    fs::write(root.join("src/domain/checkout.py"), checkout_body).expect("write checkout");
    fs::write(
        root.join("src/domain/orders.py"),
        "def load_order(raw):\n    return raw\n",
    )
    .expect("write orders");
    git(root, &["add", "."]);
    git(root, &["commit", "-q", "-m", "init"]);
}

fn seed_reinvention_repo(root: &Path, initial_service: &str) {
    init_git_repo(root);
    fs::create_dir_all(root.join("src")).expect("mkdir src");
    fs::create_dir_all(root.join("tests")).expect("mkdir tests");
    fs::write(root.join("src/helpers.py"), HELPER_PY).expect("write helpers");
    fs::write(root.join("src/service.py"), initial_service).expect("write service");
    fs::write(root.join("tests/test_service.py"), TEST_SERVICE_BASE_PY)
        .expect("write test_service");
    git(root, &["add", "."]);
    git(root, &["commit", "-q", "-m", "init"]);
}

#[test]
fn preread_read_context_and_run_read_context_surface_single_real_call_site_hint() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    seed_preread_repo(root, true);

    let ctx = read_context(root, Path::new("src/domain/orders.py"), Some("sess-direct"))
        .expect("read_context should emit reuse summary with call-site hint");
    let lines: Vec<&str> = ctx.lines().collect();
    assert!(
        lines.len() <= 2,
        "read_context must stay within <= 2 lines, got: {ctx}"
    );
    assert!(
        ctx.contains("normalize_order_id (src/domain/helpers.py)"),
        "expected helper entry in read_context: {ctx}"
    );
    assert!(
        ctx.contains("ex: src/domain/checkout.py:6: order_id = normalize_order_id(order.raw_id)"),
        "expected real call-site hint at src/domain/checkout.py:6 (not def/import/comment): {ctx}"
    );
    assert_eq!(
        ctx.matches(" | ex: ").count(),
        1,
        "must surface at most one call-site hint: {ctx}"
    );

    let payload = json!({
        "session_id": "sess-hook",
        "tool_input": { "file_path": "src/domain/orders.py" }
    })
    .to_string();
    let stdout = run_read_context(root, "claude", &payload);
    let parsed: Value = serde_json::from_str(&stdout).expect("valid JSON from run_read_context");
    let additional = parsed["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .expect("additionalContext must be populated");
    assert!(
        additional.lines().count() <= 2,
        "run_read_context must stay within <= 2 lines, got: {additional}"
    );
    assert!(
        additional.contains("normalize_order_id (src/domain/helpers.py)"),
        "expected helper entry in run_read_context: {additional}"
    );
    assert!(
        additional
            .contains("ex: src/domain/checkout.py:6: order_id = normalize_order_id(order.raw_id)"),
        "expected call-site hint in run_read_context: {additional}"
    );
}

#[test]
fn preread_without_call_site_emits_clean_reuse_without_fabricating_example() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    seed_preread_repo(root, false);

    let ctx = read_context(
        root,
        Path::new("src/domain/orders.py"),
        Some("sess-no-call"),
    )
    .expect("read_context should still emit reuse line");
    assert!(
        ctx.lines().count() <= 2,
        "read_context must stay within <= 2 lines, got: {ctx}"
    );
    assert!(
        ctx.contains("loki[read] reuse:"),
        "expected loki[read] reuse prefix: {ctx}"
    );
    assert!(
        ctx.contains("normalize_order_id (src/domain/helpers.py)"),
        "expected helper entry: {ctx}"
    );
    assert!(
        !ctx.contains("ex:"),
        "must not fabricate a call site when only imports/comments exist: {ctx}"
    );
}

#[test]
fn hook_and_pre_pr_emit_inline_reinvention_strictly_as_advisory_warning() {
    let indexed = index_helper_sketches(&[("src/helpers.py".to_string(), HELPER_PY.to_string())]);
    assert_eq!(indexed.len(), 1, "fixture helper must index cleanly");
    assert!(
        indexed[0].distinct_features >= MIN_DISTINCT_FEATURES,
        "fixture helper must have >= {MIN_DISTINCT_FEATURES} distinct features"
    );

    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    seed_reinvention_repo(root, SERVICE_INITIAL_PY);

    fs::write(root.join("src/service.py"), SERVICE_WITH_REINVENTION_PY)
        .expect("write inlined reinvention");

    let hook_report =
        run::hook(root, &["src/service.py".to_string()], None).expect("run::hook should succeed");
    assert!(
        inline_reinvention_hits(&hook_report.blocking).is_empty(),
        "loki/inline-reinvention must NEVER block in PostToolUse hook: {:?}",
        hook_report.blocking
    );
    let hook_warns = inline_reinvention_hits(&hook_report.warnings);
    assert_eq!(
        hook_warns.len(),
        1,
        "expected 1 loki/inline-reinvention warning from run::hook, got warnings={:?}",
        hook_report.warnings
    );
    assert!(
        hook_warns[0].contains("handle_settlement_batch")
            && hook_warns[0].contains("summarize_valid_orders")
            && hook_warns[0].contains("src/helpers.py:1"),
        "unexpected advisory payload: {}",
        hook_warns[0]
    );

    let pre_pr_report = run_pre_pr(root, &pre_pr_opts());
    assert!(
        inline_reinvention_hits(&pre_pr_report.blocking).is_empty(),
        "loki/inline-reinvention must NEVER block in pre-pr: {:?}",
        pre_pr_report.blocking
    );
    let pre_pr_warns = inline_reinvention_hits(&pre_pr_report.warnings);
    assert_eq!(
        pre_pr_warns.len(),
        1,
        "expected 1 loki/inline-reinvention warning from pre-pr, got warnings={:?}",
        pre_pr_report.warnings
    );
    assert!(
        pre_pr_warns[0].contains("handle_settlement_batch")
            && pre_pr_warns[0].contains("summarize_valid_orders")
            && pre_pr_warns[0].contains("src/helpers.py:1"),
        "unexpected pre-pr advisory payload: {}",
        pre_pr_warns[0]
    );
}

#[test]
fn protect_violations_never_blocks_inline_reinvention() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    seed_reinvention_repo(root, SERVICE_INITIAL_PY);

    let cfg = Config::default();
    let payload = json!({
        "tool_name": "write",
        "tool_input": { "content": SERVICE_WITH_REINVENTION_PY }
    });
    let mut warnings = Vec::new();
    let blocking = run::protect_violations(
        root,
        &cfg,
        &["src/service.py".to_string()],
        Some(&payload),
        "ultron",
        Deadline::hook(),
        &mut warnings,
    )
    .expect("protect_violations should succeed");

    assert!(
        blocking.is_empty(),
        "PreToolUse protect_violations must return 0 blocking messages for inline reinvention: {blocking:?}"
    );
    assert!(
        inline_reinvention_hits(&warnings).is_empty(),
        "PreToolUse protect_violations must not run inline-reinvention: {warnings:?}"
    );
}

#[test]
fn guardrails_suppress_low_feature_boilerplate_existing_calls_head_baseline_and_tests() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    init_git_repo(root);
    fs::create_dir_all(root.join("src")).expect("mkdir src");
    fs::create_dir_all(root.join("tests")).expect("mkdir tests");

    let assignments: String = (1..=10)
        .map(|i| format!("    cfg.field_{i} = {i}\n"))
        .collect();
    let (_, distinct) = function_signature_with_support(&assignments, loki::event_lex::Lang::Py);
    assert!(
        distinct < MIN_DISTINCT_FEATURES,
        "boilerplate fixture must stay below {MIN_DISTINCT_FEATURES} distinct features, got {distinct}"
    );
    let boilerplate_helper = format!("def init_defaults(cfg):\n{assignments}");
    let extra: String = (1..=8)
        .map(|i| format!("    state.slot_{i} = {i}\n"))
        .collect();
    let boilerplate_target =
        format!("def setup_runner(cfg, state):\n{assignments}{extra}    return cfg\n");

    fs::write(root.join("src/helpers.py"), HELPER_PY).expect("write helpers");
    fs::write(root.join("src/boilerplate.py"), &boilerplate_helper).expect("write boilerplate");
    fs::write(
        root.join("src/runner.py"),
        "def placeholder():\n    return 0\n",
    )
    .expect("write runner");
    fs::write(root.join("src/caller.py"), SERVICE_INITIAL_PY).expect("write caller");
    fs::write(
        root.join("src/legacy_service.py"),
        SERVICE_WITH_REINVENTION_PY,
    )
    .expect("write legacy_service");
    fs::write(root.join("tests/test_service.py"), TEST_SERVICE_BASE_PY)
        .expect("write test_service");
    git(root, &["add", "."]);
    git(root, &["commit", "-q", "-m", "init"]);

    fs::write(root.join("src/runner.py"), &boilerplate_target).expect("update runner");
    let reusing_service = format!(
        "from src.helpers import summarize_valid_orders\n\n{}",
        SERVICE_WITH_REINVENTION_PY.replace(
            "logger.info('finished batch')",
            "extra = summarize_valid_orders(batch.entries, cap)\n    logger.info(extra)"
        )
    );
    fs::write(root.join("src/caller.py"), reusing_service).expect("update caller");
    let legacy_edited = format!(
        "\"\"\"Unrelated module header.\"\"\"\n\n{SERVICE_WITH_REINVENTION_PY}\ndef unrelated_ping():\n    return 1\n"
    );
    fs::write(root.join("src/legacy_service.py"), &legacy_edited).expect("update legacy_service");
    fs::write(
        root.join("tests/test_service.py"),
        format!("{SERVICE_WITH_REINVENTION_PY}\n{TEST_SERVICE_BASE_PY}"),
    )
    .expect("update test_service");

    for rel in [
        "src/runner.py",
        "src/caller.py",
        "src/legacy_service.py",
        "tests/test_service.py",
    ] {
        let report = run::hook(root, &[rel.to_string()], None).expect("hook runs");
        assert!(
            inline_reinvention_hits(&report.warnings).is_empty()
                && inline_reinvention_hits(&report.blocking).is_empty(),
            "guardrail failed in run::hook for {rel}: blocking={:?} warnings={:?}",
            report.blocking,
            report.warnings
        );
    }

    let pre_pr_report = run_pre_pr(root, &pre_pr_opts());
    assert!(
        inline_reinvention_hits(&pre_pr_report.warnings).is_empty()
            && inline_reinvention_hits(&pre_pr_report.blocking).is_empty(),
        "guardrails failed in run_pre_pr: blocking={:?} warnings={:?}",
        pre_pr_report.blocking,
        pre_pr_report.warnings
    );
}

#[test]
fn inline_reinvention_regressions_exclude_trait_impls_examples_methods_and_unrelated_domains() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    init_git_repo(root);
    fs::create_dir_all(root.join("src")).expect("mkdir src");
    fs::create_dir_all(root.join("examples")).expect("mkdir examples");
    fs::create_dir_all(root.join("datasette")).expect("mkdir datasette");

    let suggestion_rs = r#"
use std::fmt;

pub struct Suggestion {
    pub title: String,
    pub detail: String,
    pub score: usize,
}

impl fmt::Display for Suggestion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut emitted = 0usize;
        if self.title.is_empty() {
            return write!(f, "untitled");
        }
        if self.score == 0 {
            emitted += 1;
            return write!(f, "{}: {}", self.title, emitted);
        }
        if self.detail.is_empty() {
            return write!(f, "{} ({})", self.title, self.score);
        }
        write!(f, "{} - {} [{}]", self.title, self.detail, self.score)
    }
}
"#;
    let example_rs = r#"
fn main() {
    let mut total = 0usize;
    let mut kept = Vec::new();
    for amount in [1usize, 2, 3, 4] {
        if amount == 0 {
            continue;
        }
        if amount > 10 {
            continue;
        }
        total += amount;
        kept.push(amount);
    }
    println!("{total}:{}", kept.len());
}
"#;
    let tokens_py = "\
class TokenRestrictions:
    def abbreviated(self, datasette):
        offset = 0
        chunks = []
        errors = 0
        for part in datasette.segments:
            if part.length <= 0:
                errors += 1
                continue
            if part.length > 64:
                errors += 1
                continue
            if part.encoding == 'chunked':
                continue
            offset += part.length
            chunks.append(part.span)
        return offset, chunks, errors
";
    fs::write(root.join("src/helpers.py"), HELPER_PY).expect("write helpers.py");
    fs::write(root.join("src/suggestion.rs"), suggestion_rs).expect("write suggestion.rs");
    fs::write(root.join("examples/bench_impact_jepa.rs"), example_rs).expect("write example");
    fs::write(root.join("datasette/tokens.py"), tokens_py).expect("write tokens.py");
    fs::write(
        root.join("src/range.py"),
        "def placeholder():\n    return 0\n",
    )
    .expect("write range.py");
    fs::write(
        root.join("src/display_target.rs"),
        "pub fn ping() -> usize { 1 }\n",
    )
    .expect("write display_target.rs");
    git(root, &["add", "."]);
    git(root, &["commit", "-q", "-m", "init"]);

    let parse_byte_range_py = "\
def parse_byte_range(header, max_bytes):
    offset = 0
    chunks = []
    errors = 0
    for part in header.segments:
        if part.length <= 0:
            errors += 1
            continue
        if part.length > max_bytes:
            errors += 1
            continue
        if part.encoding == 'chunked':
            continue
        offset += part.length
        chunks.append(part.span)
    return offset, chunks, errors
";
    let display_target_rs = r#"
use std::fmt;

pub struct Notice {
    pub title: String,
    pub detail: String,
    pub score: usize,
}

impl fmt::Display for Notice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut emitted = 0usize;
        if self.title.is_empty() {
            return write!(f, "untitled");
        }
        if self.score == 0 {
            emitted += 1;
            return write!(f, "{}: {}", self.title, emitted);
        }
        if self.detail.is_empty() {
            return write!(f, "{} ({})", self.title, self.score);
        }
        write!(f, "{} - {} [{}]", self.title, self.detail, self.score)
    }
}

pub fn is_config_schema_path(values: &[usize]) -> usize {
    let mut total = 0usize;
    let mut kept = Vec::new();
    for &amount in values {
        if amount == 0 {
            continue;
        }
        if amount > 10 {
            continue;
        }
        total += amount;
        kept.push(amount);
    }
    total + kept.len()
}
"#;
    fs::write(root.join("src/range.py"), parse_byte_range_py).expect("update range.py");
    fs::write(root.join("src/display_target.rs"), display_target_rs)
        .expect("update display_target.rs");

    for rel in ["src/range.py", "src/display_target.rs"] {
        let report = run::hook(root, &[rel.to_string()], None).expect("hook runs");
        assert!(
            inline_reinvention_hits(&report.warnings).is_empty(),
            "unexpected false inline-reinvention warning for {rel}: {:?}",
            report.warnings
        );
    }

    let pre_pr_report = run_pre_pr(root, &pre_pr_opts());
    assert!(
        inline_reinvention_hits(&pre_pr_report.warnings).is_empty(),
        "unexpected false inline-reinvention warning in run_pre_pr: {:?}",
        pre_pr_report.warnings
    );
}

#[test]
fn preread_rejects_foreign_otel_context_and_prefers_genuine_imported_caller() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    init_git_repo(root);
    fs::create_dir_all(root.join("datasette/views")).expect("mkdir datasette/views");

    fs::write(
        root.join("datasette/views/__init__.py"),
        "class Context:\n    def __init__(self, label):\n        self.label = label\n",
    )
    .expect("write views/__init__.py");
    fs::write(
        root.join("datasette/views/database.py"),
        "def render_database():\n    return 'db'\n",
    )
    .expect("write database.py");
    fs::write(
        root.join("datasette/telemetry.py"),
        "from opentelemetry import context as otel_context_api\n\ndef trace_request():\n    return otel_context_api.Context()\n",
    )
    .expect("write telemetry.py");
    git(root, &["add", "."]);
    git(root, &["commit", "-q", "-m", "init"]);

    assert!(
        find_real_call_site(root, "Context", "datasette/views/__init__.py", "python").is_none(),
        "otel_context_api.Context() must never match datasette/views/__init__.py::Context"
    );
    let ctx_without_real = read_context(
        root,
        Path::new("datasette/views/database.py"),
        Some("sess-otel-only"),
    )
    .expect("read_context should emit reuse list");
    assert!(
        !ctx_without_real.contains("otel_context_api"),
        "read_context must not attribute otel_context_api.Context(): {ctx_without_real}"
    );
    assert!(
        !ctx_without_real.contains(" | ex: "),
        "read_context must not fabricate or misattribute an ex: call-site hint: {ctx_without_real}"
    );

    fs::write(
        root.join("datasette/views/table.py"),
        "from . import Context\n\ndef render_table():\n    return Context('table')\n",
    )
    .expect("write table.py");
    git(root, &["add", "."]);
    git(root, &["commit", "-q", "-m", "add real caller"]);

    let ctx_with_real = read_context(
        root,
        Path::new("datasette/views/database.py"),
        Some("sess-real-caller"),
    )
    .expect("read_context should emit reuse hint");
    assert!(
        ctx_with_real.contains("ex: datasette/views/table.py:4: return Context('table')"),
        "expected genuine imported caller hint, got: {ctx_with_real}"
    );
}
