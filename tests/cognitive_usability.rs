use std::collections::BTreeSet;

use loki::cognitive::{
    analyze_cognitive_load_for, check_cognitive_load, check_file_grab_bag, check_module_conductance,
};
use loki::event_lex::{Lang, ev, lex_events};

fn distinct_name_slots(src: &str, lang: Lang) -> usize {
    lex_events(src, lang)
        .into_iter()
        .filter(|e| e.ty == ev::NAME && e.slot != u16::MAX)
        .map(|e| e.slot)
        .collect::<BTreeSet<_>>()
        .len()
}

#[test]
fn annotations_kwargs_and_upper_snake_do_not_inflate_working_memory_py() {
    let untyped = concat!(
        "def process(items, cfg):\n",
        "    out = []\n",
        "    limit = cfg.limit\n",
        "    for item in items:\n",
        "        row = render(item, True, 80, 'na')\n",
        "        out.append(row)\n",
        "    return out[:limit]\n",
    );
    let annotated = concat!(
        "def process(\n",
        "    items: list[dict[str, Any]],\n",
        "    cfg: RunnerConfig,\n",
        ") -> list[str]:\n",
        "    out: list[str] = []\n",
        "    limit: int = cfg.limit or MAX_RETRIES\n",
        "    for item in items:\n",
        "        row: str = render(item, strict=True, max_width=DEFAULT_WIDTH, fallback=FALLBACK_TAG)\n",
        "        out.append(row)\n",
        "    return out[:limit]\n",
    );

    let m_untyped = analyze_cognitive_load_for(&lex_events(untyped, Lang::Py), Lang::Py);
    let m_annotated = analyze_cognitive_load_for(&lex_events(annotated, Lang::Py), Lang::Py);

    assert_eq!(
        m_annotated.peak_live_vars, m_untyped.peak_live_vars,
        "type annotations, kwargs, and UPPER_SNAKE constants must not inflate peak_live_vars: annotated={m_annotated:?}, untyped={m_untyped:?}"
    );
    assert_eq!(
        distinct_name_slots(annotated, Lang::Py),
        distinct_name_slots(untyped, Lang::Py),
        "annotated Python function must emit the exact same number of EV_NAME slots as untyped"
    );

    let call_comparisons =
        "def check(a, b, c, d):\n    return probe(a == b, c != d, a <= c, b >= d)\n";
    assert_eq!(
        distinct_name_slots(call_comparisons, Lang::Py),
        4,
        "comparison operators inside calls (==, !=, <=, >=) must still track operand variable slots"
    );
}

#[test]
fn annotations_generics_and_upper_snake_do_not_inflate_working_memory_rs_and_ts() {
    let rs_plain = concat!(
        "fn collect_tags(items, cap) {\n",
        "    let out = Vec::new();\n",
        "    for item in items {\n",
        "        let tag = extract(item);\n",
        "        out.push(tag);\n",
        "    }\n",
        "    out.truncate(cap);\n",
        "    out\n",
        "}\n",
    );
    let rs_typed = concat!(
        "fn collect_tags<'a, T: Clone + Send>(items: &'a [T], cap: usize) -> Result<Vec<String>, TagError> {\n",
        "    let out: Vec<String> = Vec::with_capacity(MAX_ITEMS);\n",
        "    for item in items {\n",
        "        let tag: String = extract::<TagRow>(item);\n",
        "        out.push(tag);\n",
        "    }\n",
        "    out.truncate(cap);\n",
        "    out\n",
        "}\n",
    );
    let m_rs_plain = analyze_cognitive_load_for(&lex_events(rs_plain, Lang::Rs), Lang::Rs);
    let m_rs_typed = analyze_cognitive_load_for(&lex_events(rs_typed, Lang::Rs), Lang::Rs);
    assert_eq!(
        m_rs_typed.peak_live_vars, m_rs_plain.peak_live_vars,
        "Rust generics, return types, param types, and UPPER_SNAKE must not inflate W: typed={m_rs_typed:?}, plain={m_rs_plain:?}"
    );

    let rs_cmp = "fn cmp(a: i32, b: i32, c: i32, d: i32) -> bool { if a < b && c > d { true } else { false } }\n";
    assert_eq!(
        distinct_name_slots(rs_cmp, Lang::Rs),
        4,
        "Rust `<` and `>` comparisons must not be misclassified as generics"
    );

    let ts_plain = concat!(
        "function loadRows(client, opts) {\n",
        "  const cache = new Map();\n",
        "  const label = opts.verbose ? client.tag : opts.fallback;\n",
        "  cache.set(label, opts.seed);\n",
        "  return cache;\n",
        "}\n",
    );
    let ts_typed = concat!(
        "function loadRows<T extends BaseRow>(\n",
        "  client: ApiClient,\n",
        "  opts: { verbose: boolean; fallback: string; seed: T },\n",
        "): Map<string, T> {\n",
        "  const cache: Map<string, T> = new Map<string, T>();\n",
        "  const label: string = opts.verbose ? client.tag : opts.fallback;\n",
        "  cache.set(label, opts.seed ?? DEFAULT_ROW);\n",
        "  return cache;\n",
        "}\n",
    );
    let m_ts_plain = analyze_cognitive_load_for(&lex_events(ts_plain, Lang::Ts), Lang::Ts);
    let m_ts_typed = analyze_cognitive_load_for(&lex_events(ts_typed, Lang::Ts), Lang::Ts);
    assert_eq!(
        m_ts_typed.peak_live_vars, m_ts_plain.peak_live_vars,
        "TS generics, object type literals, return types, and UPPER_SNAKE must not inflate W: typed={m_ts_typed:?}, plain={m_ts_plain:?}"
    );
}

#[test]
fn mutated_locals_weighted_2x_over_immutable_bindings() {
    let immutable = concat!(
        "def summarize_immutable(src: list[int]) -> int:\n",
        "    a: int = src[0]\n",
        "    b: int = src[1]\n",
        "    c: int = src[2]\n",
        "    d: int = src[3]\n",
        "    e: int = src[4]\n",
        "    total: int = a + b + c + d + e\n",
        "    scaled: int = total * 2\n",
        "    bounded: int = scaled + 1\n",
        "    return bounded\n",
    );
    let mutated = concat!(
        "def summarize_mutated(src: list[int]) -> int:\n",
        "    a: int = 0\n",
        "    b: int = 0\n",
        "    c: int = 0\n",
        "    d: int = 0\n",
        "    e: int = 0\n",
        "    for item in src:\n",
        "        a += item\n",
        "        b += item * 2\n",
        "        c += item * 3\n",
        "        d += item * 4\n",
        "        e += item * 5\n",
        "    return a + b + c + d + e\n",
    );

    let m_imm = analyze_cognitive_load_for(&lex_events(immutable, Lang::Py), Lang::Py);
    let m_mut = analyze_cognitive_load_for(&lex_events(mutated, Lang::Py), Lang::Py);

    assert_eq!(
        m_imm.mutated_vars, 0,
        "immutable bindings must report 0 mutated vars"
    );
    assert_eq!(
        m_mut.mutated_vars, 5,
        "five reassigned accumulators must report 5 mutated vars"
    );
    assert!(
        m_imm.peak_live_vars <= 9,
        "clean immutable typed bindings must stay under working-memory limit: {m_imm:?}"
    );
    assert!(
        m_mut.peak_live_vars >= 10,
        "five simultaneously live mutated accumulators (2x weight) must exceed limit: {m_mut:?}"
    );
    assert!(
        check_cognitive_load("clean.py", immutable).is_empty(),
        "immutable typed function must pass check_cognitive_load"
    );
    assert!(
        check_cognitive_load("dirty.py", mutated)
            .iter()
            .any(|h| h.contains("loki/cognitive-load:")),
        "heavily mutated accumulator function must be caught by check_cognitive_load"
    );

    let four_imm = concat!(
        "def f():\n",
        "    a = 1\n",
        "    b = 2\n",
        "    c = 3\n",
        "    d = 4\n",
        "    return a + b + c + d\n",
    );
    let four_mut = concat!(
        "def f():\n",
        "    a = 1\n",
        "    b = 2\n",
        "    c = 3\n",
        "    d = 4\n",
        "    a = 10\n",
        "    b = 20\n",
        "    c = 30\n",
        "    d = 40\n",
        "    return a + b + c + d\n",
    );
    let p_imm =
        analyze_cognitive_load_for(&lex_events(four_imm, Lang::Py), Lang::Py).peak_live_vars;
    let p_mut =
        analyze_cognitive_load_for(&lex_events(four_mut, Lang::Py), Lang::Py).peak_live_vars;
    assert_eq!(p_imm, 4, "4 immutable live locals must have pressure 4");
    assert_eq!(
        p_mut, 8,
        "4 mutated live locals must have exact 2x pressure (8)"
    );
}

#[test]
fn brace_else_if_chains_match_python_elif_without_nested_penalties() {
    let py_chain = concat!(
        "def classify(code):\n",
        "    if code == 1:\n",
        "        return 10\n",
        "    elif code == 2:\n",
        "        return 20\n",
        "    elif code == 3:\n",
        "        return 30\n",
        "    elif code == 4:\n",
        "        return 40\n",
        "    else:\n",
        "        return 50\n",
    );
    let rs_chain = concat!(
        "fn classify(code: i32) -> i32 {\n",
        "    if code == 1 {\n",
        "        10\n",
        "    } else if code == 2 {\n",
        "        20\n",
        "    } else if code == 3 {\n",
        "        30\n",
        "    } else if code == 4 {\n",
        "        40\n",
        "    } else {\n",
        "        50\n",
        "    }\n",
        "}\n",
    );
    let ts_chain = concat!(
        "function classify(code: number): number {\n",
        "  if (code === 1) {\n",
        "    return 10;\n",
        "  } else if (code === 2) {\n",
        "    return 20;\n",
        "  } else if (code === 3) {\n",
        "    return 30;\n",
        "  } else if (code === 4) {\n",
        "    return 40;\n",
        "  } else {\n",
        "    return 50;\n",
        "  }\n",
        "}\n",
    );

    let py_cc = analyze_cognitive_load_for(&lex_events(py_chain, Lang::Py), Lang::Py).control_flow;
    let rs_cc = analyze_cognitive_load_for(&lex_events(rs_chain, Lang::Rs), Lang::Rs).control_flow;
    let ts_cc = analyze_cognitive_load_for(&lex_events(ts_chain, Lang::Ts), Lang::Ts).control_flow;

    assert_eq!(py_cc, 5, "Python 5-branch if/elif/else must score 5");
    assert_eq!(
        rs_cc, py_cc,
        "Rust flat if/else if/else must match Python elif ({py_cc}), got {rs_cc}"
    );
    assert_eq!(
        ts_cc, py_cc,
        "TS flat if/else if/else must match Python elif ({py_cc}), got {ts_cc}"
    );

    let rs_nested_loop = concat!(
        "fn classify_all(items: &[i32]) -> i32 {\n",
        "    let mut total = 0;\n",
        "    for code in items {\n",
        "        if *code == 1 {\n",
        "            total += 1;\n",
        "        } else if *code == 2 {\n",
        "            total += 2;\n",
        "        } else {\n",
        "            total += 3;\n",
        "        }\n",
        "    }\n",
        "    total\n",
        "}\n",
    );
    let py_nested_loop = concat!(
        "def classify_all(items):\n",
        "    total = 0\n",
        "    for code in items:\n",
        "        if code == 1:\n",
        "            total += 1\n",
        "        elif code == 2:\n",
        "            total += 2\n",
        "        else:\n",
        "            total += 3\n",
        "    return total\n",
    );
    assert_eq!(
        analyze_cognitive_load_for(&lex_events(rs_nested_loop, Lang::Rs), Lang::Rs).control_flow,
        analyze_cognitive_load_for(&lex_events(py_nested_loop, Lang::Py), Lang::Py).control_flow,
        "loop-nested Rust else-if must match Python loop-nested elif"
    );

    let rs_explicit_nested_else = concat!(
        "fn nested(a: bool, b: bool) -> i32 {\n",
        "    if a {\n",
        "        1\n",
        "    } else {\n",
        "        if b { 2 } else { 3 }\n",
        "    }\n",
        "}\n",
    );
    let rs_flat_else_if = concat!(
        "fn flat(a: bool, b: bool) -> i32 {\n",
        "    if a {\n",
        "        1\n",
        "    } else if b {\n",
        "        2\n",
        "    } else {\n",
        "        3\n",
        "    }\n",
        "}\n",
    );
    assert!(
        analyze_cognitive_load_for(&lex_events(rs_explicit_nested_else, Lang::Rs), Lang::Rs)
            .control_flow
            > analyze_cognitive_load_for(&lex_events(rs_flat_else_if, Lang::Rs), Lang::Rs)
                .control_flow,
        "explicit `else {{ if ... }}` must score higher than collapsed `else if`"
    );
}

#[test]
fn conductance_exempts_leaf_and_deep_modules_and_requires_real_imports() {
    let dir = tempfile::tempdir().expect("tempdir");
    let pkg = dir.path().join("pkg");
    std::fs::create_dir_all(&pkg).expect("mkdir pkg");

    let types_src = concat!(
        "class OrderRecord:\n    pass\n",
        "class LineItem:\n    pass\n",
        "class PriceQuote:\n    pass\n",
    );
    let errors_src = concat!(
        "class OrderError(Exception):\n    pass\n",
        "class QuotaError(Exception):\n    pass\n",
    );
    let schema_leaf_src = concat!(
        "def make_schema():\n    return {}\n",
        "def field_spec(name):\n    return name\n",
        "def record_spec(name):\n    return name\n",
    );
    let service_src = concat!(
        "from .types import OrderRecord, LineItem, PriceQuote\n",
        "from .errors import OrderError, QuotaError\n",
        "from .schema import make_schema, field_spec, record_spec\n",
        "def run_service():\n",
        "    return (OrderRecord, LineItem, PriceQuote, OrderError, QuotaError, make_schema(), field_spec('a'), record_spec('b'))\n",
    );
    let worker_src = concat!(
        "def worker_a():\n    return worker_b()\n",
        "def worker_b():\n    return worker_a()\n",
    );

    std::fs::write(pkg.join("types.py"), types_src).expect("write types");
    std::fs::write(pkg.join("errors.py"), errors_src).expect("write errors");
    std::fs::write(pkg.join("schema.py"), schema_leaf_src).expect("write schema");
    std::fs::write(pkg.join("service.py"), service_src).expect("write service");
    std::fs::write(pkg.join("worker.py"), worker_src).expect("write worker");

    assert!(
        check_module_conductance(dir.path(), "pkg/types.py", types_src).is_none(),
        "clean types.py leaf module must pass conductance"
    );
    assert!(
        check_module_conductance(dir.path(), "pkg/errors.py", errors_src).is_none(),
        "clean errors.py leaf module must pass conductance"
    );
    assert!(
        check_module_conductance(dir.path(), "pkg/schema.py", schema_leaf_src).is_none(),
        "pure leaf module (out_degree == 0) with non-exempt filename must pass conductance"
    );

    let mut deep_src = String::from(
        "from .service import run_service\ndef evaluate_deep(x):\n    acc = run_service()\n",
    );
    for step in 0..42 {
        deep_src.push_str(&format!("    step_{step} = x + {step}\n"));
    }
    deep_src.push_str("    return (acc, step_0)\n");
    std::fs::write(pkg.join("engine.py"), &deep_src).expect("write engine");
    assert!(
        check_module_conductance(dir.path(), "pkg/engine.py", &deep_src).is_none(),
        "deep module (1 public export, >40 SLOC) must pass conductance even with out_degree > 0"
    );

    let no_import_dir = tempfile::tempdir().expect("tempdir no_import");
    let npkg = no_import_dir.path().join("npkg");
    std::fs::create_dir_all(&npkg).expect("mkdir npkg");
    let sibling_a = concat!(
        "class Client:\n",
        "    def fetch(self):\n        return self.close()\n",
        "    def close(self):\n        return 0\n",
        "def run_a():\n    return Client().fetch()\n",
    );
    let sibling_b = concat!(
        "class Pool:\n",
        "    def fetch(self):\n        return 1\n",
        "    def close(self):\n        return 2\n",
        "def run_b():\n    return Pool().fetch() + Pool().close()\n",
    );
    let sibling_c = "def other_a():\n    return other_b()\ndef other_b():\n    return other_a()\n";
    std::fs::write(npkg.join("client.py"), sibling_a).expect("write client");
    std::fs::write(npkg.join("pool.py"), sibling_b).expect("write pool");
    std::fs::write(npkg.join("other.py"), sibling_c).expect("write other");
    assert!(
        check_module_conductance(no_import_dir.path(), "npkg/client.py", sibling_a).is_none(),
        "indented class methods and non-importing siblings must not trigger conductance"
    );

    let rs_dir = tempfile::tempdir().expect("tempdir rs");
    let rpkg = rs_dir.path().join("rpkg");
    std::fs::create_dir_all(&rpkg).expect("mkdir rpkg");
    let rs_cache = concat!(
        "use super::store::{load_entry, make_key, save_entry};\n",
        "pub fn cache_root() -> &'static str { \"/tmp\" }\n",
        "pub fn read_cache() -> usize { load_entry(make_key()) }\n",
        "pub fn write_cache() -> usize { save_entry(make_key()) }\n",
    );
    let rs_lexer = "pub fn scan_a() -> usize { scan_b() }\npub fn scan_b() -> usize { scan_a() }\n";
    let rs_store = concat!(
        "use super::cache::cache_root;\n",
        "pub fn make_key() -> usize { cache_root().len() }\n",
        "pub fn load_entry(k: usize) -> usize { k }\n",
        "pub fn save_entry(k: usize) -> usize { k }\n",
    );
    std::fs::write(rpkg.join("cache.rs"), rs_cache).expect("write rs cache");
    std::fs::write(rpkg.join("lexer.rs"), rs_lexer).expect("write rs lexer");
    std::fs::write(rpkg.join("store.rs"), rs_store).expect("write rs store");
    let rs_hit = check_module_conductance(rs_dir.path(), "rpkg/store.rs", rs_store);
    assert!(
        rs_hit
            .as_deref()
            .is_some_and(|m| m.contains("loki/module-conductance:") && m.contains("cache.rs")),
        "over-split Rust module coupled via `use super::` must be flagged: {rs_hit:?}"
    );
}

#[test]
fn file_grab_bag_allows_shared_domain_type_and_flags_junk_drawer() {
    let mut intra_type_src = String::from(
        "class PaymentEvent:\n    def __init__(self, amount: int):\n        self.amount = amount\n\n",
    );
    for handler in ["handle_stripe", "handle_paypal", "handle_wire"] {
        intra_type_src.push_str(&format!("def {handler}(event: PaymentEvent) -> int:\n"));
        for step in 0..90 {
            intra_type_src.push_str(&format!("    step_{step} = event.amount + {step}\n"));
        }
        intra_type_src.push_str("    return step_0\n\n");
    }
    assert!(
        check_file_grab_bag("pkg/payments.py", &intra_type_src).is_none(),
        "sibling implementations sharing an intra-file domain type must pass check_file_grab_bag"
    );

    let mut imported_type_src = String::from("from .domain import OrderRecord\n\n");
    for handler in ["validate_order", "price_order", "format_order"] {
        imported_type_src.push_str(&format!("def {handler}(order: OrderRecord) -> int:\n"));
        for step in 0..90 {
            imported_type_src.push_str(&format!("    step_{step} = order.total + {step}\n"));
        }
        imported_type_src.push_str("    return step_0\n\n");
    }
    assert!(
        check_file_grab_bag("pkg/orders.py", &imported_type_src).is_none(),
        "sibling implementations sharing an imported domain type must pass check_file_grab_bag"
    );

    let mut rs_trait_src =
        String::from("pub trait Codec {\n    fn encode(&self, val: usize) -> usize;\n}\n\n");
    for name in ["JsonCodec", "CborCodec", "WireCodec"] {
        rs_trait_src.push_str(&format!("pub struct {name};\nimpl Codec for {name} {{\n    fn encode(&self, val: usize) -> usize {{\n"));
        for step in 0..90 {
            rs_trait_src.push_str(&format!("        let v_{step} = val + {step};\n"));
        }
        rs_trait_src.push_str("        v_0\n    }\n}\n\n");
    }
    assert!(
        check_file_grab_bag("src/codecs.rs", &rs_trait_src).is_none(),
        "Rust sibling impls sharing an intra-file trait must pass check_file_grab_bag"
    );

    let mut junk_drawer = String::from("from pathlib import Path\nfrom typing import Optional\n\n");
    for name in ["load_config", "run_subprocess", "parse_cli"] {
        junk_drawer.push_str(&format!("def {name}(raw: Optional[Path]) -> int:\n"));
        junk_drawer.push_str("    if raw is None:\n        raise ValueError('missing')\n");
        for step in 0..90 {
            junk_drawer.push_str(&format!("    x_{step} = {step} + 1\n"));
        }
        junk_drawer.push_str("    return x_0\n\n");
    }
    let hit = check_file_grab_bag("pkg/utils.py", &junk_drawer);
    assert!(
        hit.as_deref()
            .is_some_and(|m| m.contains("loki/file-grab-bag:") && m.contains("3 disconnected")),
        "true junk-drawer utils.py must still be flagged by check_file_grab_bag: {hit:?}"
    );
}

#[test]
fn kwarg_label_same_name_as_local_does_not_mark_local_mutated_and_edge_cases() {
    let py_src = concat!(
        "def send(timeout: int) -> int:\n",
        "    limit: int = MAX_LIMIT\n",
        "    x = 1\n",
        "    return dispatch(timeout=timeout, limit=limit, flag=x == PI)\n",
    );
    let m = analyze_cognitive_load_for(&lex_events(py_src, Lang::Py), Lang::Py);
    assert_eq!(
        m.mutated_vars, 0,
        "kwarg labels matching local variable names must not count as reassignments: {m:?}"
    );
    assert_eq!(
        distinct_name_slots(py_src, Lang::Py),
        3,
        "only timeout, limit, and single-letter x should receive EV_NAME slots (not int, MAX_LIMIT, PI, or kwarg labels)"
    );

    let ts_arrow =
        "const check = (name: string, limit?: number): boolean => name.length > (limit ?? 0);\n";
    assert_eq!(
        distinct_name_slots(ts_arrow, Lang::Ts),
        3,
        "TS arrow params, optional ?: type, and return type must only track check, name, limit"
    );

    let rs_closure = "fn run(items: &[u8]) -> bool { let pred = |val: &u8, cap: usize| -> bool { (*val) < cap }; pred(&items[0], MAX_CAP) }\n";
    assert_eq!(
        distinct_name_slots(rs_closure, Lang::Rs),
        4,
        "Rust closure param and return types must only track items, pred, val, cap"
    );
}
