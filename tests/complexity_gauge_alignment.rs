use loki::cc_gauge::{DEFAULT_GAUGE_CC_LIMIT, analyze_python_gauge, check_cc_gauge};
use loki::extract_hint::suggest_extract_method;
use loki::proc::Deadline;
use loki::pyast::python_functions;
use loki::slop::written_slop;
use std::path::PathBuf;
use std::process::Command;

fn init_temp_repo() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    let init = Command::new("git")
        .args(["init", "-q"])
        .current_dir(dir.path())
        .status()
        .expect("git init");
    assert!(init.success(), "git init failed");
    let commit = Command::new("git")
        .args([
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.com",
            "commit",
            "--allow-empty",
            "-m",
            "init",
            "-q",
        ])
        .current_dir(dir.path())
        .status()
        .expect("git commit");
    assert!(commit.success(), "git empty commit failed");
    dir
}

fn write_repo_file(dir: &tempfile::TempDir, rel: &str, content: &str) -> PathBuf {
    let path = dir.path().join(rel);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("mkdir");
    }
    std::fs::write(&path, content).expect("write file");
    path
}

#[test]
fn flat_rust_match_and_question_mark_chains_do_not_trip_slop_complexity() {
    let repo = init_temp_repo();
    let rust_src = r#"
enum Tag {
    A, B, C, D, E, F, G, H, I, J, K, L,
}

pub fn route_tag(tag: Tag) -> &'static str {
    match tag {
        Tag::A => "a",
        Tag::B => "b",
        Tag::C => "c",
        Tag::D => "d",
        Tag::E => "e",
        Tag::F => "f",
        Tag::G => "g",
        Tag::H => "h",
        Tag::I => "i",
        Tag::J => "j",
        Tag::K => "k",
        Tag::L => "l",
    }
}

pub fn linear_pipeline(raw: &str) -> Result<usize, &'static str> {
    let a = step(raw)?;
    let b = step(a)?;
    let c = step(b)?;
    let d = step(c)?;
    let e = step(d)?;
    let f = step(e)?;
    let g = step(f)?;
    let h = step(g)?;
    let i = step(h)?;
    let j = step(i)?;
    let k = step(j)?;
    let l = step(k)?;
    Ok(l.len())
}
"#;
    let file = write_repo_file(&repo, "src/router.rs", rust_src);
    let notes = written_slop(repo.path(), &[file], Deadline::hook()).expect("written_slop");
    assert!(
        !notes.iter().any(|n| n.contains("loki/slop-complexity")),
        "flat 12-arm Rust match and ? chains must not trip slop-complexity: {notes:?}"
    );
}

#[test]
fn deeply_nested_rust_match_still_trips_slop_complexity() {
    let repo = init_temp_repo();
    let nested_rust = r#"
pub fn nested_dispatch(active: bool, items: &[Tag]) -> usize {
    let mut total = 0;
    if active {
        for tag in items {
            total += match tag {
                Tag::A => 1,
                Tag::B => 2,
                Tag::C => 3,
                Tag::D => 4,
                Tag::E => 5,
                Tag::F => 6,
                Tag::G => 7,
                Tag::H => 8,
                Tag::I => 9,
                Tag::J => 10,
                Tag::K => 11,
                Tag::L => 12,
                Tag::M => 13,
                Tag::N => 14,
                Tag::O => 15,
                Tag::P => 16,
            };
        }
    }
    total
}
"#;
    let file = write_repo_file(&repo, "src/nested.rs", nested_rust);
    let notes = written_slop(repo.path(), &[file], Deadline::hook()).expect("written_slop");
    assert!(
        notes
            .iter()
            .any(|n| n.contains("loki/slop-complexity") && n.contains("nested_dispatch")),
        "12-arm match nested at depth >= 2 must still trip slop-complexity: {notes:?}"
    );
}

#[test]
fn flat_python_elif_and_match_do_not_trip_slop_complexity() {
    let repo = init_temp_repo();
    let py_src = "\
def route_elif(tag):
    if tag == 'a':
        return 1
    elif tag == 'b':
        return 2
    elif tag == 'c':
        return 3
    elif tag == 'd':
        return 4
    elif tag == 'e':
        return 5
    elif tag == 'f':
        return 6
    elif tag == 'g':
        return 7
    elif tag == 'h':
        return 8
    elif tag == 'i':
        return 9
    elif tag == 'j':
        return 10
    elif tag == 'k':
        return 11
    elif tag == 'l':
        return 12
    return 0

def route_match(tag):
    match tag:
        case 'a':
            return 1
        case 'b':
            return 2
        case 'c':
            return 3
        case 'd':
            return 4
        case 'e':
            return 5
        case 'f':
            return 6
        case 'g':
            return 7
        case 'h':
            return 8
        case 'i':
            return 9
        case 'j':
            return 10
        case 'k':
            return 11
        case 'l':
            return 12
        case _:
            return 0
";
    let metrics = python_functions("router.py", py_src).expect("python_functions");
    assert_eq!(metrics.len(), 2, "expected 2 functions: {metrics:?}");
    assert_eq!(
        metrics[0].complexity, 2,
        "12-arm flat elif must cost 1 decision (CC=2), got {:?}",
        metrics[0]
    );
    assert_eq!(
        metrics[1].complexity, 2,
        "12-arm flat match must cost 1 decision (CC=2), got {:?}",
        metrics[1]
    );

    let file = write_repo_file(&repo, "router.py", py_src);
    let notes = written_slop(repo.path(), &[file], Deadline::hook()).expect("written_slop");
    assert!(
        !notes.iter().any(|n| n.contains("loki/slop-complexity")),
        "flat 12-arm Python elif/match must not trip slop-complexity: {notes:?}"
    );
}

#[test]
fn deeply_nested_python_elif_still_trips_slop_complexity() {
    let nested_py = "\
def nested_route(active, items):
    total = 0
    if active:
        for tag in items:
            if tag == 'a':
                total += 1
            elif tag == 'b':
                total += 2
            elif tag == 'c':
                total += 3
            elif tag == 'd':
                total += 4
            elif tag == 'e':
                total += 5
            elif tag == 'f':
                total += 6
            elif tag == 'g':
                total += 7
            elif tag == 'h':
                total += 8
            elif tag == 'i':
                total += 9
            elif tag == 'j':
                total += 10
            elif tag == 'k':
                total += 11
            elif tag == 'l':
                total += 12
    return total
";
    let metrics = python_functions("nested.py", nested_py).expect("python_functions");
    assert!(
        metrics[0].complexity > 10,
        "depth-2 elif chain must not get flat discount, got {:?}",
        metrics[0]
    );
}

#[test]
fn typescript_optional_chaining_and_flat_switch_do_not_trip_slop_complexity() {
    let repo = init_temp_repo();
    let ts_src = r#"
export function readChain(root: any): string | undefined {
    const a = root?.a?.b?.c?.d?.e;
    const b = a?.f?.g?.h?.i?.j;
    const c = b?.k?.l?.m?.n?.o;
    return c;
}

export function routeCode(code: string): number {
    switch (code) {
        case "a": return 1;
        case "b": return 2;
        case "c": return 3;
        case "d": return 4;
        case "e": return 5;
        case "f": return 6;
        case "g": return 7;
        case "h": return 8;
        case "i": return 9;
        case "j": return 10;
        case "k": return 11;
        case "l": return 12;
        default: return 0;
    }
}
"#;
    let file = write_repo_file(&repo, "src/chain.ts", ts_src);
    let notes = written_slop(repo.path(), &[file], Deadline::hook()).expect("written_slop");
    assert!(
        !notes.iter().any(|n| n.contains("loki/slop-complexity")),
        "TS ?. chains and flat 12-case switch must not trip slop-complexity: {notes:?}"
    );
}

#[test]
fn extract_hint_enforces_gauge_safe_bounds_and_slop_emits_simplification_fallback() {
    let wide_cut_py = "\
def wide_mix(alpha, beta, gamma, delta, epsilon):
    result = 0
    if alpha > 0 and beta > 0:
        result += alpha + beta
    if gamma > 0 and delta > 0:
        result += gamma + delta
    if epsilon > 0 and alpha > 1:
        result += epsilon
    if beta > 2 or gamma > 2:
        result += delta
    if delta > 3 or epsilon > 3:
        result += alpha + beta + gamma + delta + epsilon
    return result
";
    if let Some(plan) = suggest_extract_method("python", wide_cut_py, 1, 13) {
        assert!(
            plan.params.len() <= 3,
            "extract_hint proposed >3 params: {plan:?}"
        );
        assert!(
            plan.returns.len() <= 1,
            "extract_hint proposed >1 returns: {plan:?}"
        );
        assert!(
            plan.end_line - plan.start_line + 1 >= 7,
            "extract_hint proposed <7 lines: {plan:?}"
        );
    }

    let strictly_wide = "\
def strictly_wide(alpha, beta, gamma, delta):
    total = 0
    if alpha and beta and gamma and delta:
        total += alpha + beta + gamma + delta
    if alpha or beta or gamma or delta:
        total += alpha + beta + gamma + delta
    if alpha > beta and gamma > delta:
        total += alpha + beta + gamma + delta
    if beta > gamma and delta > alpha:
        total += alpha + beta + gamma + delta
    if alpha < gamma or beta < delta:
        total += alpha + beta + gamma + delta
    if gamma < alpha and delta < beta:
        total += alpha + beta + gamma + delta
    return total
";
    assert!(
        suggest_extract_method("python", strictly_wide, 1, 11).is_none(),
        "every 7-line slice uses 4+ params and must be rejected"
    );

    let multi_return = "\
def multi_return(items):
    pos = 0
    neg = 0
    for item in items:
        if item > 0:
            pos += item
        elif item < 0:
            neg -= item
        else:
            pos += 1
    return pos + neg
";
    assert!(
        suggest_extract_method("python", multi_return, 1, 11).is_none(),
        "slice returning 2 locals (pos, neg) must be rejected"
    );

    let too_short = "\
def too_short(x, y):
    out = 0
    if x > 0 and y > 0:
        out = 1
    elif x < 0:
        out = 2
    return out
";
    assert!(
        suggest_extract_method("python", too_short, 1, 7).is_none(),
        "slices shorter than 7 lines must be rejected"
    );

    let repo = init_temp_repo();
    let file = write_repo_file(&repo, "wide.py", strictly_wide);
    let notes = written_slop(repo.path(), &[file], Deadline::hook()).expect("written_slop");
    assert!(
        notes.iter().any(|n| n.contains("loki/slop-complexity")
            && n.contains("do not extract a wide-cut single-caller helper")),
        "expected concrete non-shredding fallback hint in slop-complexity, got: {notes:?}"
    );
}

#[test]
fn cc_gauge_qualifies_class_methods_and_prevents_cross_class_collisions() {
    let py_src = "\
class ClassA:
    def run(self, a, b, c, d):
        if a:
            return self._part_one(a, b, c, d)
        if b:
            return self._part_two(a, b, c, d)
        return 0

    def _part_one(self, a, b, c, d):
        if a and b:
            return c
        if c or d:
            return a
        if a and d:
            return b
        if b and c:
            return d
        return 0

    def _part_two(self, a, b, c, d):
        if a or b:
            return d
        if c and d:
            return a
        if b and d:
            return c
        if a and c:
            return b
        return 0

class ClassB:
    def run(self, x):
        return self._part_one(x)

    def _part_one(self, x):
        total = x + 1
        total += 2
        total += 3
        total += 4
        total += 5
        total += 6
        return total
";
    let gauges = analyze_python_gauge(py_src);
    let names: Vec<&str> = gauges.iter().map(|g| g.name.as_str()).collect();
    assert!(
        names.contains(&"ClassA::run") && names.contains(&"ClassB::run"),
        "expected ClassA::run and ClassB::run in gauge results, got {names:?}"
    );
    let a_part = gauges
        .iter()
        .find(|g| g.name == "ClassA::_part_one")
        .expect("ClassA::_part_one");
    let b_part = gauges
        .iter()
        .find(|g| g.name == "ClassB::_part_one")
        .expect("ClassB::_part_one");
    assert_eq!(
        a_part.in_degree, 1,
        "ClassA::_part_one must not collide with ClassB::_part_one"
    );
    assert_eq!(
        b_part.in_degree, 1,
        "ClassB::_part_one must not collide with ClassA::_part_one"
    );

    let hits = check_cc_gauge("workers.py", py_src, DEFAULT_GAUGE_CC_LIMIT);
    assert!(
        hits.iter().any(|h| h.contains("ClassA::run")),
        "ClassA::run shaved complexity across wide helpers must be flagged: {hits:?}"
    );
    assert!(
        !hits.iter().any(|h| h.contains("ClassB::run")),
        "clean ClassB::run must not be flagged: {hits:?}"
    );
}

#[test]
fn cc_gauge_catches_context_bag_smuggling_for_attrs_and_subscripts() {
    let attr_bag = "\
def orchestrate(ctx):
    if ctx.a:
        x = _phase_one(ctx)
    if ctx.b:
        y = _phase_two(ctx)
    return x + y

def _phase_one(ctx):
    total = 0
    if ctx.a and ctx.b:
        total += ctx.c
    if ctx.d or ctx.e:
        total += ctx.a
    if ctx.c and ctx.e:
        total += ctx.b
    if ctx.a and ctx.d:
        total += ctx.e
    return total

def _phase_two(ctx):
    total = 0
    if ctx.a or ctx.b:
        total += ctx.d
    if ctx.c and ctx.d:
        total += ctx.e
    if ctx.b and ctx.e:
        total += ctx.a
    return total
";
    let attr_gauges = analyze_python_gauge(attr_bag);
    let p1 = attr_gauges
        .iter()
        .find(|g| g.name == "_phase_one")
        .expect("_phase_one");
    assert_eq!(
        p1.cut, 5,
        "1 param + (5 distinct attr reads - 1) must yield cut=5, got {}",
        p1.cut
    );
    assert!(p1.transparent, "_phase_one must be transparent");
    let attr_hits = check_cc_gauge("bag_attr.py", attr_bag, DEFAULT_GAUGE_CC_LIMIT);
    assert!(
        attr_hits
            .iter()
            .any(|h| h.contains("loki/cc-gauge") && h.contains("orchestrate")),
        "attribute context-bag smuggling must trigger cc-gauge: {attr_hits:?}"
    );

    let dict_bag = "\
def orchestrate(ctx):
    if ctx['a']:
        x = _phase_one(ctx)
    if ctx['b']:
        y = _phase_two(ctx)
    return x + y

def _phase_one(ctx):
    total = 0
    if ctx['a'] and ctx['b']:
        total += ctx['c']
    if ctx['d'] or ctx['e']:
        total += ctx['a']
    if ctx['c'] and ctx['e']:
        total += ctx['b']
    if ctx['a'] and ctx['d']:
        total += ctx['e']
    return total

def _phase_two(ctx):
    total = 0
    if ctx['a'] or ctx['b']:
        total += ctx['d']
    if ctx['c'] and ctx['d']:
        total += ctx['e']
    if ctx['b'] and ctx['e']:
        total += ctx['a']
    return total
";
    let dict_gauges = analyze_python_gauge(dict_bag);
    let dp1 = dict_gauges
        .iter()
        .find(|g| g.name == "_phase_one")
        .expect("_phase_one");
    assert_eq!(
        dp1.cut, 5,
        "1 param + (5 distinct subscript reads - 1) must yield cut=5, got {}",
        dp1.cut
    );
    let dict_hits = check_cc_gauge("bag_dict.py", dict_bag, DEFAULT_GAUGE_CC_LIMIT);
    assert!(
        dict_hits
            .iter()
            .any(|h| h.contains("loki/cc-gauge") && h.contains("orchestrate")),
        "dict subscript context-bag smuggling must trigger cc-gauge: {dict_hits:?}"
    );

    let clean_domain_obj = "\
def process(order):
    return _price_order(order)

def _price_order(order):
    subtotal = order.amount
    if subtotal > 100:
        subtotal -= 10
    if order.vip:
        subtotal -= 5
    if order.tax > 0:
        subtotal += order.tax
    return subtotal
";
    let clean_gauges = analyze_python_gauge(clean_domain_obj);
    let helper = clean_gauges
        .iter()
        .find(|g| g.name == "_price_order")
        .expect("_price_order");
    assert_eq!(
        helper.cut, 1,
        "3 distinct attr reads (<4) must not penalize cut, got {}",
        helper.cut
    );
    assert!(
        !helper.transparent,
        "narrow-cut >=7-sloc domain helper must not be marked transparent"
    );
}
