use loki::cc_gauge::{DEFAULT_GAUGE_CC_LIMIT, analyze_python_gauge, check_cc_gauge};
use loki::proc::Deadline;
use loki::slop::written_slop_with;
use std::process::Command;

const PIPELINE: &str = "\
def _load(rows, limit, label, scale):
    total = 0
    for row in rows:
        if row > limit:
            total += row * scale
        else:
            total -= row
    if total > limit:
        total = limit
    if not label:
        label = \"none\"
    scaled = total * scale
    clipped = min(scaled, limit * scale)
    print(label, clipped)
    result = clipped + len(label)
    return result
def _clean(rows, limit, label, scale):
    total = 0
    for row in rows:
        if row > limit:
            total += row * scale
        else:
            total -= row
    if total > limit:
        total = limit
    if not label:
        label = \"none\"
    scaled = total * scale
    clipped = min(scaled, limit * scale)
    print(label, clipped)
    result = clipped + len(label)
    return result
def _score(rows, limit, label, scale):
    total = 0
    for row in rows:
        if row > limit:
            total += row * scale
        else:
            total -= row
    if total > limit:
        total = limit
    if not label:
        label = \"none\"
    scaled = total * scale
    clipped = min(scaled, limit * scale)
    print(label, clipped)
    result = clipped + len(label)
    return result
def _rank(rows, limit, label, scale):
    total = 0
    for row in rows:
        if row > limit:
            total += row * scale
        else:
            total -= row
    if total > limit:
        total = limit
    if not label:
        label = \"none\"
    scaled = total * scale
    clipped = min(scaled, limit * scale)
    print(label, clipped)
    result = clipped + len(label)
    return result
def _render(rows, limit, label, scale):
    total = 0
    for row in rows:
        if row > limit:
            total += row * scale
        else:
            total -= row
    if total > limit:
        total = limit
    if not label:
        label = \"none\"
    scaled = total * scale
    clipped = min(scaled, limit * scale)
    print(label, clipped)
    result = clipped + len(label)
    return result
def _save(rows, limit, label, scale):
    total = 0
    for row in rows:
        if row > limit:
            total += row * scale
        else:
            total -= row
    if total > limit:
        total = limit
    if not label:
        label = \"none\"
    scaled = total * scale
    clipped = min(scaled, limit * scale)
    print(label, clipped)
    result = clipped + len(label)
    return result
def _parse_now(text, fmt):
    if not text:
        return None
    return datetime.strptime(text, fmt)

def main(rows, limit, label, scale):
    now = _parse_now(label, \"%Y\")
    if now is None:
        return 0
    rows = [_load(rows, limit, label, scale)]
    rows = [_clean(rows, limit, label, scale)]
    rows = [_score(rows, limit, label, scale)]
    rows = [_rank(rows, limit, label, scale)]
    rows = [_render(rows, limit, label, scale)]
    rows = [_save(rows, limit, label, scale)]
    return rows[0]
";

#[test]
fn orchestrator_of_cohesive_pipeline_stages_and_pure_helper_is_not_billed() {
    let gauges = analyze_python_gauge(PIPELINE);
    let stage = gauges
        .iter()
        .find(|g| g.name == "_load")
        .expect("_load parsed");
    assert!(
        stage.sloc >= 12 && (4..=5).contains(&stage.cut),
        "fixture stage must be a wide-enough cohesive stage: sloc={} cut={}",
        stage.sloc,
        stage.cut
    );
    for g in gauges.iter().filter(|g| g.name.starts_with('_')) {
        assert!(!g.transparent, "`{}` must stay opaque: {g:?}", g.name);
    }
    let hits = check_cc_gauge("src/pipeline.py", PIPELINE, DEFAULT_GAUGE_CC_LIMIT);
    assert!(
        !hits.iter().any(|h| h.contains("loki/cc-gauge")),
        "cohesive stages and a pure 2-arg helper must not be folded into main: {hits:?}"
    );
}

const CHAIN: &str = "\
def a(x):
    return _b(x, 1, 2, 3, 4, 5)

def _b(x, p, q, r, s, t):
    if x > p:
        x += q
    if x > r:
        x += s
    if x > t:
        x += p
    return _c(x, p, q, r, s, t)

def _c(x, p, q, r, s, t):
    if x > p:
        x += q
    if x > r:
        x += s
    if x > t:
        x += p
    if x > q:
        x += r
    if x > s:
        x += t
    if x > p + q:
        x += r
    return x
";

#[test]
fn folding_stops_after_one_hop() {
    let gauges = analyze_python_gauge(CHAIN);
    let by_name = |n: &str| gauges.iter().find(|g| g.name == n).expect("parsed");
    let (a, b) = (by_name("a"), by_name("_b"));
    assert!(b.transparent && by_name("_c").transparent, "{gauges:?}");
    assert_eq!(
        a.folded_callees,
        vec!["_b".to_string()],
        "grandchild `_c` must not fold into `a`"
    );
    assert_eq!(
        a.effective_cc,
        a.dispatch_adjusted_cc + b.dispatch_adjusted_cc - 1
    );
}

const WIDE_SHAVE: &str = "\
def main(x, flag):
    if flag:
        x += 1
    if x > 3:
        x += 2
    if x > 9:
        x -= 1
    return _shave(x, 1, 2, 3, 4, flag)

def _shave(x, p, q, r, s, flag):
    if x > p:
        x += q
    if x > r:
        x += s
    if flag:
        x += p
    if x > q:
        x += r
    if x > s:
        x += 1
    if x > p + r:
        x += 2
    if x > q + s:
        x += 3
    if x > 99:
        x -= 4
    if x < 0:
        x = 0
    if x > 50:
        x -= 5
    if x > 70:
        x -= 6
    if x > 90:
        x -= 7
    return x
";

const CONTEXT_BAG: &str = "\
def main(ctx, flag):
    total = 0
    if flag:
        total += 1
    if ctx.retries > 3:
        total += 2
    if ctx.timeout > 9:
        total -= 1
    return _collect(ctx, total)

def _collect(ctx, total):
    if ctx.alpha > total:
        total += 1
    if ctx.beta > total:
        total += 2
    if ctx.gamma > total:
        total += 3
    if ctx.delta > total:
        total += 4
    if total > 10:
        total -= 1
    if total > 20:
        total -= 2
    if total > 30:
        total -= 3
    if total > 40:
        total -= 4
    if total < 0:
        total = 0
    if total > 50:
        total -= 5
    if total > 70:
        total -= 6
    if total > 90:
        total -= 7
    return total
";

#[test]
fn genuine_wide_cut_and_context_bag_helpers_still_trip_cc_gauge() {
    for (label, src) in [("cut=6", WIDE_SHAVE), ("context-bag", CONTEXT_BAG)] {
        let hits = check_cc_gauge("src/app.py", src, DEFAULT_GAUGE_CC_LIMIT);
        assert!(
            hits.iter()
                .any(|h| h.contains("loki/cc-gauge") && h.contains("`main`")),
            "{label} helper must still be folded into main: {hits:?} {:?}",
            analyze_python_gauge(src)
        );
    }
}

fn git(dir: &std::path::Path, args: &[&str]) {
    let ok = Command::new("git")
        .args(["-c", "user.name=t", "-c", "user.email=t@e.x"])
        .args(args)
        .current_dir(dir)
        .status()
        .expect("git")
        .success();
    assert!(ok, "git {args:?} failed");
}

fn branchy_fn(name: &str, branches: usize) -> String {
    let mut body = format!("def {name}(x):\n    total = 0\n");
    for k in 0..branches {
        body.push_str(&format!("    if x > {k}:\n        total += {k}\n"));
    }
    body.push_str("    return total\n");
    body
}

#[test]
fn written_slop_skips_test_files_and_gates_production_at_cc_15() {
    let repo = tempfile::tempdir().expect("tempdir");
    git(repo.path(), &["init", "-q"]);
    git(
        repo.path(),
        &["commit", "--allow-empty", "-q", "-m", "init"],
    );
    let files = [
        ("tests/test_foo.py", branchy_fn("test_everything", 25)),
        ("src/moderate.py", branchy_fn("moderate", 11)),
        ("src/heavy.py", branchy_fn("heavy", 16)),
    ];
    let mut targets = Vec::new();
    for (rel, text) in &files {
        let path = repo.path().join(rel);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        std::fs::write(&path, text).expect("write");
        targets.push(path);
    }
    let notes = written_slop_with(repo.path(), &targets, &[], Deadline::hook()).expect("slop");
    let complexity: Vec<&String> = notes
        .iter()
        .filter(|n| n.contains("loki/slop-complexity"))
        .collect();
    assert!(
        !complexity
            .iter()
            .any(|n| n.contains("test_foo") || n.contains("moderate")),
        "test files and CC=12 production code must pass: {complexity:?}"
    );
    assert!(
        complexity
            .iter()
            .any(|n| n.contains("src/heavy.py") && n.contains("CC=17") && n.contains("CC<=15")),
        "CC=17 production code must be flagged at the 15 gate: {complexity:?}"
    );
}
