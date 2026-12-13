use std::collections::BTreeSet;

use loki::cognitive::{FileFragmentation, analyze_file_fragmentation, check_file_fragmentation};

#[test]
fn python_lasagna_micro_fragmentation_fires_and_names_helpers() {
    let lines = [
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
    ];
    let src = lines.join("\n");
    let empty = BTreeSet::new();
    let report: FileFragmentation = analyze_file_fragmentation("pkg/slug.py", &src, &empty);
    assert_eq!(report.callable_defs, 12);
    assert_eq!(
        report.single_use_micro,
        vec![
            "_trim",
            "_lower",
            "_split_words",
            "_drop_empty",
            "_join_dash",
            "public_b",
            "public_c",
            "public_d",
            "public_e"
        ]
    );
    assert!(report.micro_fraction >= 0.30);

    let hit = check_file_fragmentation("pkg/slug.py", &src, &empty)
        .expect("expected loki/micro-fragmentation finding");
    assert!(hit.contains("loki/micro-fragmentation:"), "{hit}");
    for helper in [
        "_trim",
        "_lower",
        "_split_words",
        "_drop_empty",
        "_join_dash",
    ] {
        assert!(hit.contains(helper), "missing {helper} in {hit}");
    }
}

#[test]
fn pass_through_wrapper_spam_fires_and_respects_exclusions() {
    let lines = [
        "def wrap_alpha(a, b, c):",
        "    return core_alpha(a, b, c)",
        "def wrap_beta(a, b, c, d, e):",
        "    return core_beta(a, b, c, d)",
        "def wrap_gamma(x, y):",
        "    return service.gamma(x, y)",
        "def wrap_delta():",
        "    return core_delta()",
        "def core_alpha(a, b, c):",
        "    return a + b + c",
        "def core_beta(a, b, c, d):",
        "    return a + b + c + d",
        "def core_delta():",
        "    return 42",
        "def with_resource(path):",
        "    with open(path) as fh:",
        "        return fh.read()",
        "def with_error_translation(x):",
        "    try:",
        "        return core_delta()",
        "    except ValueError:",
        "        raise RuntimeError(x)",
        "def with_type_conv(x):",
        "    return str(x)",
        "def non_wrapper_one(x):",
        "    return x + 1",
        "def non_wrapper_two(x):",
        "    return x * 2",
    ];
    let spam = lines.join("\n");
    let empty = BTreeSet::new();
    let report = analyze_file_fragmentation("pkg/wrappers.py", &spam, &empty);
    assert_eq!(report.callable_defs, 12);
    assert_eq!(
        report.pass_throughs,
        vec!["wrap_alpha", "wrap_beta", "wrap_gamma", "wrap_delta"]
    );
    assert!(!report.pass_throughs.iter().any(|s| s == "with_resource"));
    assert!(
        !report
            .pass_throughs
            .iter()
            .any(|s| s == "with_error_translation")
    );
    assert!(!report.pass_throughs.iter().any(|s| s == "with_type_conv"));

    let hit = check_file_fragmentation("pkg/wrappers.py", &spam, &empty)
        .expect("expected pass-through spam to fire");
    assert!(hit.contains("loki/micro-fragmentation:"), "{hit}");
    assert!(hit.contains("wrap_alpha"), "{hit}");
}

#[test]
fn reusable_helpers_test_refs_callbacks_recursion_and_small_files_do_not_fire() {
    let mut lines: Vec<String> = [
        "def _reused(x):",
        "    return x + 1",
        "def _tested(x):",
        "    return x + 2",
        "def _cb_key(x):",
        "    return x.score",
        "def _rec(n):",
        "    if n <= 0:",
        "        return 0",
        "    return _rec(n - 1)",
        "def run_all(items):",
        "    a = _reused(1)",
        "    b = _reused(2)",
        "    c = _tested(3)",
        "    d = _rec(4)",
        "    ordered = sorted(items, key=_cb_key)",
        "    return (a, b, c, d, ordered)",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    for i in 0..8 {
        lines.push(format!("def public_{i}(x):"));
        lines.push(format!("    y = x + {i}"));
        lines.push("    return y * 2".to_string());
    }
    let src = lines.join("\n");

    let mut test_refs = BTreeSet::new();
    test_refs.insert("_tested".to_string());

    let report = analyze_file_fragmentation("pkg/clean.py", &src, &test_refs);
    assert!(report.callable_defs >= 12);
    assert!(
        report.single_use_micro.is_empty(),
        "unexpected single_use_micro: {:?}",
        report.single_use_micro
    );
    assert!(check_file_fragmentation("pkg/clean.py", &src, &test_refs).is_none());

    let small = [
        "def _a(x): return x + 1",
        "def _b(x): return x + 2",
        "def _c(x): return x + 3",
        "def run(x): return _a(_b(_c(x)))",
    ]
    .join("\n");
    let small_report = analyze_file_fragmentation("pkg/small.py", &small, &BTreeSet::new());
    assert_eq!(small_report.callable_defs, 4);
    assert_eq!(small_report.single_use_micro.len(), 3);
    assert!(check_file_fragmentation("pkg/small.py", &small, &BTreeSet::new()).is_none());
}

#[test]
fn python_dunders_properties_and_static_table_refs() {
    let exempt_src = [
        "class Record:",
        "    def __init__(self, val):",
        "        self._val = val",
        "    def __repr__(self):",
        "        return f\"Record({self._val})\"",
        "    def __len__(self):",
        "        return 1",
        "    def __eq__(self, other):",
        "        return self._val == other._val",
        "    @property",
        "    def _internal_prop(self):",
        "        return self._val",
        "    @property",
        "    def _other_prop(self):",
        "        return self._val + 1",
        "    def use_props(self):",
        "        return self._internal_prop + self._other_prop",
        "def p1(x): return x + 1",
        "def p2(x): return x + 2",
        "def p3(x): return x + 3",
        "def p4(x): return x + 4",
        "def p5(x): return x + 5",
    ]
    .join("\n");
    let empty = BTreeSet::new();
    let report = analyze_file_fragmentation("pkg/record.py", &exempt_src, &empty);
    assert_eq!(report.callable_defs, 12);
    assert!(
        report.single_use_micro.is_empty(),
        "{:?}",
        report.single_use_micro
    );
    assert!(check_file_fragmentation("pkg/record.py", &exempt_src, &empty).is_none());

    let table_src = [
        "def _op_a(x): return x + 1",
        "def _op_b(x): return x + 2",
        "def _op_c(x): return x + 3",
        "def _op_d(x): return x + 4",
        "TABLE = {",
        "    \"a\": _op_a,",
        "    \"b\": _op_b,",
        "    \"c\": _op_c,",
        "    \"d\": _op_d,",
        "}",
        "def dispatch(k, x): return TABLE[k](x)",
        "def f1(x): return x + 1",
        "def f2(x): return x + 2",
        "def f3(x): return x + 3",
        "def f4(x): return x + 4",
        "def f5(x): return x + 5",
        "def f6(x): return x + 6",
        "def f7(x): return x + 7",
    ]
    .join("\n");
    let table_report = analyze_file_fragmentation("pkg/table.py", &table_src, &empty);
    assert_eq!(table_report.callable_defs, 12);
    assert_eq!(
        table_report.single_use_micro,
        vec!["_op_a", "_op_b", "_op_c", "_op_d"]
    );
    assert!(check_file_fragmentation("pkg/table.py", &table_src, &empty).is_some());
}

#[test]
fn rust_exemptions_and_micro_fragmentation() {
    let clean_rs = [
        "pub struct Item(i32);",
        "impl Item {",
        "    pub fn new(v: i32) -> Self { Self(v) }",
        "    fn from(v: i32) -> Self { Self::new(v) }",
        "    fn default() -> Self { Self::new(0) }",
        "}",
        "impl Default for Item {",
        "    fn default() -> Self { Self::new(0) }",
        "}",
        "impl From<i32> for Item {",
        "    fn from(v: i32) -> Self { Self::new(v) }",
        "}",
        "pub fn use_item() -> Item {",
        "    let _ = Item::from(1);",
        "    Item::default()",
        "}",
        "pub fn p1(x: i32) -> i32 { x + 1 }",
        "pub fn p2(x: i32) -> i32 { x + 2 }",
        "pub fn p3(x: i32) -> i32 { x + 3 }",
        "pub fn p4(x: i32) -> i32 { x + 4 }",
        "pub fn p5(x: i32) -> i32 { x + 5 }",
        "pub fn p6(x: i32) -> i32 { x + 6 }",
    ]
    .join("\n");
    let empty = BTreeSet::new();
    let clean = analyze_file_fragmentation("src/item.rs", &clean_rs, &empty);
    assert_eq!(clean.callable_defs, 12);
    assert!(
        clean.single_use_micro.is_empty(),
        "{:?}",
        clean.single_use_micro
    );
    assert!(check_file_fragmentation("src/item.rs", &clean_rs, &empty).is_none());

    let lasagna_rs = [
        "fn step_one(x: i32) -> i32 { x + 1 }",
        "fn step_two(x: i32) -> i32 { step_one(x) * 2 }",
        "fn step_three(x: i32) -> i32 { step_two(x) - 3 }",
        "fn step_four(x: i32) -> i32 { step_three(x) + 4 }",
        "fn step_five(x: i32) -> i32 { step_four(x) * 5 }",
        "pub fn pipeline(x: i32) -> i32 { step_five(x) }",
        "pub fn p1(x: i32) -> i32 { x + 1 }",
        "pub fn p2(x: i32) -> i32 { x + 2 }",
        "pub fn p3(x: i32) -> i32 { x + 3 }",
        "pub fn p4(x: i32) -> i32 { x + 4 }",
        "pub fn p5(x: i32) -> i32 { x + 5 }",
        "pub fn p6(x: i32) -> i32 { x + 6 }",
    ]
    .join("\n");
    let frag = analyze_file_fragmentation("src/pipe.rs", &lasagna_rs, &empty);
    assert_eq!(frag.callable_defs, 12);
    assert_eq!(
        frag.single_use_micro,
        vec![
            "step_one",
            "step_two",
            "step_three",
            "step_four",
            "step_five"
        ]
    );
    assert!(
        frag.call_depth_p95 >= 4,
        "depth was {}",
        frag.call_depth_p95
    );
    let hit = check_file_fragmentation("src/pipe.rs", &lasagna_rs, &empty)
        .expect("expected Rust lasagna to fire");
    assert!(hit.contains("loki/micro-fragmentation:"), "{hit}");
    assert!(hit.contains("step_one"), "{hit}");
}

#[test]
fn typescript_and_go_multi_language_coverage() {
    let ts_src = [
        "function parseOne(s: string): string { return s.trim(); }",
        "function parseTwo(s: string): string { return s.toLowerCase(); }",
        "const parseThree = (s: string) => s.replace(\" \", \"-\");",
        "function parseFour(s: string): string { return s.slice(0, 16); }",
        "export function normalize(s: string): string { return parseFour(parseThree(parseTwo(parseOne(s)))); }",
        "export function a1(x: number): number { return x + 1; }",
        "export function a2(x: number): number { return x + 2; }",
        "export function a3(x: number): number { return x + 3; }",
        "export function a4(x: number): number { return x + 4; }",
        "export function a5(x: number): number { return x + 5; }",
        "export function a6(x: number): number { return x + 6; }",
        "export function a7(x: number): number { return x + 7; }",
    ]
    .join("\n");
    let empty = BTreeSet::new();
    let ts_rep = analyze_file_fragmentation("src/norm.ts", &ts_src, &empty);
    assert_eq!(ts_rep.callable_defs, 12);
    assert_eq!(
        ts_rep.single_use_micro,
        vec!["parseOne", "parseTwo", "parseThree", "parseFour"]
    );
    let ts_hit = check_file_fragmentation("src/norm.ts", &ts_src, &empty)
        .expect("expected TS lasagna to fire");
    assert!(ts_hit.contains("loki/micro-fragmentation:"), "{ts_hit}");
    assert!(ts_hit.contains("parseOne"), "{ts_hit}");

    let go_src = [
        "package svc",
        "func trimVal(s string) string { return s }",
        "func padVal(s string) string { return s + \"_\" }",
        "func tagVal(s string) string { return \"v:\" + s }",
        "func capVal(s string) string { return s + \"!\" }",
        "func FormatAll(s string) string { return capVal(tagVal(padVal(trimVal(s)))) }",
        "func Pub1(x int) int { return x + 1 }",
        "func Pub2(x int) int { return x + 2 }",
        "func Pub3(x int) int { return x + 3 }",
        "func Pub4(x int) int { return x + 4 }",
        "func Pub5(x int) int { return x + 5 }",
        "func Pub6(x int) int { return x + 6 }",
        "func Pub7(x int) int { return x + 7 }",
    ]
    .join("\n");
    let go_rep = analyze_file_fragmentation("pkg/svc/format.go", &go_src, &empty);
    assert_eq!(go_rep.callable_defs, 12);
    assert_eq!(
        go_rep.single_use_micro,
        vec!["trimVal", "padVal", "tagVal", "capVal"]
    );
    let go_hit = check_file_fragmentation("pkg/svc/format.go", &go_src, &empty)
        .expect("expected Go lasagna to fire");
    assert!(go_hit.contains("loki/micro-fragmentation:"), "{go_hit}");
    assert!(go_hit.contains("trimVal"), "{go_hit}");
}

#[test]
fn deep_call_depth_trigger_fires_below_micro_fraction_threshold() {
    let mut lines: Vec<String> = [
        "def _h1(x): return x + 1",
        "def _h2(x): return _h1(x) + 1",
        "def _h3(x): return _h2(x) + 1",
        "def _h4(x): return _h3(x) + 1",
        "def _h5(x): return _h4(x) + 1",
        "def _h6(x): return _h5(x) + 1",
        "def entry(x): return _h6(x)",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    for i in 0..15 {
        lines.push(format!("def pub_{i}(x):"));
        lines.push(format!("    return x + {i}"));
    }
    let src = lines.join("\n");
    let empty = BTreeSet::new();
    let rep = analyze_file_fragmentation("pkg/deep.py", &src, &empty);
    assert_eq!(rep.callable_defs, 22);
    assert_eq!(rep.single_use_micro.len(), 6);
    assert!(rep.micro_fraction < 0.30);
    assert!(rep.call_depth_p95 >= 4, "depth={}", rep.call_depth_p95);
    let hit = check_file_fragmentation("pkg/deep.py", &src, &empty)
        .expect("expected deep call chain trigger");
    assert!(hit.contains("loki/micro-fragmentation:"), "{hit}");
}

#[test]
fn dense_clique_and_diamond_dag_complete_rapidly_with_bounded_depth() {
    use std::time::{Duration, Instant};

    let mut clique_lines = Vec::new();
    for i in 0..16 {
        clique_lines.push(format!("struct Widget{i};"));
        clique_lines.push(format!("impl Widget{i} {{"));
        clique_lines.push("    fn render(&self, inner: &Widget0) -> i32 {".to_string());
        clique_lines.push("        inner.render(inner)".to_string());
        clique_lines.push("    }".to_string());
        clique_lines.push("}".to_string());
    }
    let clique_src = clique_lines.join("\n");
    let empty = BTreeSet::new();

    let start = Instant::now();
    let clique_rep = analyze_file_fragmentation("src/widgets.rs", &clique_src, &empty);
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "K16 clique took {:?}",
        start.elapsed()
    );
    assert_eq!(clique_rep.callable_defs, 16);
    assert!(
        clique_rep.call_depth_p95 <= 32,
        "clique depth={}",
        clique_rep.call_depth_p95
    );

    let mut dag_lines = Vec::new();
    for layer in 0..30 {
        let next = layer + 1;
        dag_lines.push(format!(
            "def _l{layer}_a(x): return _l{next}_a(x) + _l{next}_b(x)"
        ));
        dag_lines.push(format!(
            "def _l{layer}_b(x): return _l{next}_a(x) + _l{next}_b(x)"
        ));
    }
    dag_lines.push("def _l30_a(x): return x + 1".to_string());
    dag_lines.push("def _l30_b(x): return x + 2".to_string());
    let dag_src = dag_lines.join("\n");

    let start = Instant::now();
    let dag_rep = analyze_file_fragmentation("pkg/diamond.py", &dag_src, &empty);
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "30-layer diamond DAG took {:?}",
        start.elapsed()
    );
    assert_eq!(dag_rep.callable_defs, 62);
    assert_eq!(dag_rep.call_depth_p95, 29);
}

#[test]
fn rust_array_params_utf8_and_python_dunder_all_comments_are_safe() {
    let empty = BTreeSet::new();

    let rs_src = [
        "// café — résumé 🚀",
        "fn helper(buf: [u8; 16]) -> u8 {",
        "    let naïve = buf[0];",
        "    naïve.wrapping_add(1)",
        "}",
        "fn helper_ret(buf: [u8; 16]) -> [u8; 16] {",
        "    let _ = helper(buf);",
        "    buf",
        "}",
        "pub fn entry(buf: [u8; 16]) -> [u8; 16] {",
        "    helper_ret(buf)",
        "}",
    ]
    .join("\n");
    let rs_rep = analyze_file_fragmentation("src/buf.rs", &rs_src, &empty);
    assert_eq!(rs_rep.callable_defs, 3);
    assert!(
        rs_rep.single_use_micro.iter().any(|name| name == "helper"),
        "expected helper to be parsed, got {:?}",
        rs_rep.single_use_micro
    );

    let py_comment_only = [
        r#""""Module docstring mentioning __all__ = ["fake"] and café.""""#,
        "# __all__ is intentionally not set here",
        r#"ITEMS = ["unrelated"]"#,
        "def run(x):",
        "    return x + 1",
        "def beta(x):",
        "    return run(x) + 1",
    ]
    .join("\n");
    let py_rep = analyze_file_fragmentation("pkg/no_all.py", &py_comment_only, &empty);
    assert_eq!(py_rep.callable_defs, 2);
    assert!(
        py_rep.single_use_micro.is_empty(),
        "comment # __all__ must not make entrypoint `run` private: {:?}",
        py_rep.single_use_micro
    );

    let py_real_all = [
        r#"# __all__ = ["wrong"]"#,
        r#""""Docs also mention __all__ = ["also_wrong"]""""#,
        "__all__ = [",
        r#"    "public_api",  # comment with ] inside"#,
        "]",
        "def hidden_helper(x):",
        "    return x + 1",
        "def public_api(x):",
        "    return hidden_helper(x)",
    ]
    .join("\n");
    let py_real_rep = analyze_file_fragmentation("pkg/real_all.py", &py_real_all, &empty);
    assert_eq!(py_real_rep.callable_defs, 2);
    assert_eq!(py_real_rep.single_use_micro, vec!["hidden_helper"]);
}
