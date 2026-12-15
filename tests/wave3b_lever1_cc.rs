use loki::cc_gauge::{
    DEFAULT_GAUGE_CC_LIMIT, analyze_bumpy_road, analyze_gauge, analyze_python_gauge,
    check_bumpy_road, check_cc_gauge,
};

#[test]
fn python_static_table_dispatch_folds_private_targets_and_reports_dummy_params() {
    let src = r#"
def _handle_alpha(ctx, _start, _token):
    if ctx and ctx.a and ctx.b:
        return 1
    if ctx.c or ctx.d:
        return 2
    return 0

def _handle_beta(ctx, _start, _token):
    if ctx and ctx.e and ctx.f:
        return 3
    if ctx.g or ctx.h:
        return 4
    return 0

def _handle_gamma(ctx, _start, _token):
    if ctx and ctx.i and ctx.j:
        return 5
    if ctx.k or ctx.m:
        return 6
    return 0

HANDLERS = {
    "alpha": _handle_alpha,
    "beta": _handle_beta,
    "gamma": _handle_gamma,
}

def dispatch(kind, ctx, start, token):
    return HANDLERS[kind](ctx, start, token)
"#;
    let gauges = analyze_python_gauge(src);
    let disp = gauges
        .iter()
        .find(|g| g.name == "dispatch")
        .expect("dispatch gauge");
    assert!(
        disp.folded_callees.iter().any(|c| c == "_handle_alpha")
            && disp.folded_callees.iter().any(|c| c == "_handle_beta")
            && disp.folded_callees.iter().any(|c| c == "_handle_gamma"),
        "expected all 3 private table targets folded into dispatch: {:?}",
        disp.folded_callees
    );
    assert!(
        disp.effective_cc > DEFAULT_GAUGE_CC_LIMIT,
        "expected folded CC* > {DEFAULT_GAUGE_CC_LIMIT}, got {}",
        disp.effective_cc
    );

    let alpha = gauges
        .iter()
        .find(|g| g.name == "_handle_alpha")
        .expect("_handle_alpha gauge");
    assert_eq!(
        alpha.dummy_table_params,
        vec!["_start".to_string(), "_token".to_string()]
    );

    let hits = check_cc_gauge("src/dispatcher.py", src, DEFAULT_GAUGE_CC_LIMIT);
    assert!(
        hits.iter()
            .any(|h| h.contains("loki/cc-gauge") && h.contains("dispatch")),
        "expected loki/cc-gauge on dispatch: {hits:?}"
    );
    assert!(
        hits.iter()
            .any(|h| h.contains("loki/dummy-table-param") && h.contains("_handle_alpha")),
        "expected loki/dummy-table-param on _handle_alpha: {hits:?}"
    );
}

#[test]
fn python_table_get_and_list_dispatch_fold() {
    let src = r#"
def _step_one(x, _pad):
    if x > 1 and x < 10:
        return 1
    if x == 20 or x == 30:
        return 2
    if x == 80 or x == 90:
        return 7
    return 0

def _step_two(x, _pad):
    if x > 2 and x < 20:
        return 3
    if x == 40 or x == 50:
        return 4
    if x == 85 or x == 95:
        return 8
    return 0

def _step_three(x, _pad):
    if x > 3 and x < 30:
        return 5
    if x == 60 or x == 70:
        return 6
    if x == 75 or x == 65:
        return 9
    return 0

STEPS = [_step_one, _step_two, _step_three]
MAP = {"a": _step_one}

def run_list(idx, x, pad):
    fn = STEPS[idx]
    return fn(x, pad)
"#;
    let gauges = analyze_python_gauge(src);
    let runner = gauges
        .iter()
        .find(|g| g.name == "run_list")
        .expect("run_list gauge");
    assert_eq!(runner.folded_callees.len(), 3);
    assert!(
        runner.effective_cc > DEFAULT_GAUGE_CC_LIMIT,
        "expected folded CC* > {DEFAULT_GAUGE_CC_LIMIT}, got {}",
        runner.effective_cc
    );

    let src_get = r#"
def _a(x, _unused):
    if x > 1 and x < 2 and x != 3:
        return 1
    if x == 4 or x == 5:
        return 2
    return 0

def _b(x, _unused):
    if x > 6 and x < 7 and x != 8:
        return 3
    if x == 9 or x == 10:
        return 4
    return 0

TABLE = {"a": _a, "b": _b}

def run_get(k, x, u):
    return TABLE.get(k)(x, u)
"#;
    let get_gauges = analyze_python_gauge(src_get);
    let run_get = get_gauges
        .iter()
        .find(|g| g.name == "run_get")
        .expect("run_get");
    assert_eq!(run_get.folded_callees.len(), 2);
}

#[test]
fn ts_rust_go_static_table_dispatch_and_dummy_params() {
    let ts_src = r#"
function handleA(ctx: Ctx, _token: string): number {
    if (ctx.a && ctx.b && ctx.c) {
        return 1;
    }
    if (ctx.d || ctx.e || ctx.z) {
        return 2;
    }
    if (ctx.a || ctx.d) {
        return 5;
    }
    return 0;
}

function handleB(ctx: Ctx, _token: string): number {
    if (ctx.f && ctx.g && ctx.h) {
        return 3;
    }
    if (ctx.i || ctx.j || ctx.y) {
        return 4;
    }
    if (ctx.f || ctx.i) {
        return 6;
    }
    return 0;
}

const handlers = {
    a: handleA,
    b: handleB,
};

export function dispatch(kind: string, ctx: Ctx, token: string): number {
    return handlers[kind]?.(ctx, token) ?? 0;
}
"#;
    let ts_gauges = analyze_gauge("src/dispatch.ts", ts_src);
    let ts_disp = ts_gauges
        .iter()
        .find(|g| g.name == "dispatch")
        .expect("ts dispatch");
    assert_eq!(ts_disp.folded_callees.len(), 2);
    assert!(
        ts_disp.effective_cc > DEFAULT_GAUGE_CC_LIMIT,
        "expected folded CC* > {DEFAULT_GAUGE_CC_LIMIT}, got {}",
        ts_disp.effective_cc
    );
    let ts_a = ts_gauges
        .iter()
        .find(|g| g.name == "handleA")
        .expect("handleA");
    assert_eq!(ts_a.dummy_table_params, vec!["_token".to_string()]);

    let rs_src = r#"
fn handle_a(ctx: &Ctx, _start: usize) -> i32 {
    if ctx.a && ctx.b && ctx.c {
        return 1;
    }
    if ctx.d || ctx.e || ctx.z {
        return 2;
    }
    if ctx.a || ctx.d {
        return 5;
    }
    0
}

fn handle_b(ctx: &Ctx, _start: usize) -> i32 {
    if ctx.f && ctx.g && ctx.h {
        return 3;
    }
    if ctx.i || ctx.j || ctx.y {
        return 4;
    }
    if ctx.f || ctx.i {
        return 6;
    }
    0
}

const HANDLERS: &[fn(&Ctx, usize) -> i32] = &[handle_a, handle_b];

pub fn dispatch(idx: usize, ctx: &Ctx, start: usize) -> i32 {
    HANDLERS[idx](ctx, start)
}
"#;
    let rs_gauges = analyze_gauge("src/dispatch.rs", rs_src);
    let rs_disp = rs_gauges
        .iter()
        .find(|g| g.name == "dispatch")
        .expect("rs dispatch");
    assert_eq!(rs_disp.folded_callees.len(), 2);
    assert!(
        rs_disp.effective_cc > DEFAULT_GAUGE_CC_LIMIT,
        "expected folded CC* > {DEFAULT_GAUGE_CC_LIMIT}, got {}",
        rs_disp.effective_cc
    );
    let rs_a = rs_gauges
        .iter()
        .find(|g| g.name == "handle_a")
        .expect("handle_a");
    assert_eq!(rs_a.dummy_table_params, vec!["_start".to_string()]);

    let rs_match_src = r#"
fn arm_a(ctx: &Ctx, _pad: usize) -> i32 {
    if ctx.a && ctx.b && ctx.c {
        return 1;
    }
    if ctx.d || ctx.e {
        return 2;
    }
    0
}

fn arm_b(ctx: &Ctx, _pad: usize) -> i32 {
    if ctx.f && ctx.g && ctx.h {
        return 3;
    }
    if ctx.i || ctx.j {
        return 4;
    }
    0
}

pub fn dispatch_match(kind: &str, ctx: &Ctx, pad: usize) -> i32 {
    let handler: fn(&Ctx, usize) -> i32 = match kind {
        "a" => arm_a,
        _ => arm_b,
    };
    handler(ctx, pad)
}
"#;
    let rs_match_gauges = analyze_gauge("src/match_dispatch.rs", rs_match_src);
    let rs_md = rs_match_gauges
        .iter()
        .find(|g| g.name == "dispatch_match")
        .expect("dispatch_match");
    assert_eq!(rs_md.folded_callees.len(), 2);

    let go_src = r#"
package worker

func handleA(ctx Ctx, _ int) int {
	if ctx.A && ctx.B && ctx.C {
		return 1
	}
	if ctx.D || ctx.E || ctx.Z {
		return 2
	}
	if ctx.A || ctx.D {
		return 5
	}
	return 0
}

func handleB(ctx Ctx, _ int) int {
	if ctx.F && ctx.G && ctx.H {
		return 3
	}
	if ctx.I || ctx.J || ctx.Y {
		return 4
	}
	if ctx.F || ctx.I {
		return 6
	}
	return 0
}

var handlers = map[string]func(Ctx, int) int{
	"a": handleA,
	"b": handleB,
}

func Dispatch(kind string, ctx Ctx, start int) int {
	if h, ok := handlers[kind]; ok {
		return h(ctx, start)
	}
	return 0
}
"#;
    let go_gauges = analyze_gauge("worker/dispatch.go", go_src);
    let go_disp = go_gauges
        .iter()
        .find(|g| g.name == "Dispatch")
        .expect("go Dispatch");
    assert_eq!(go_disp.folded_callees.len(), 2);
    assert!(
        go_disp.effective_cc > DEFAULT_GAUGE_CC_LIMIT,
        "expected folded CC* > {DEFAULT_GAUGE_CC_LIMIT}, got {}",
        go_disp.effective_cc
    );
    let go_a = go_gauges
        .iter()
        .find(|g| g.name == "handleA")
        .expect("go handleA");
    assert_eq!(go_a.dummy_table_params, vec!["_".to_string()]);
}

#[test]
fn public_route_tables_and_clean_large_targets_never_fold() {
    let py_routes = r#"
def handle_health(req):
    if req.a and req.b and req.c:
        return 200
    if req.d or req.e:
        return 201
    return 404

def handle_status(req):
    if req.f and req.g and req.h:
        return 200
    if req.i or req.j:
        return 202
    return 500

ROUTES = {
    "/health": handle_health,
    "/status": handle_status,
}

def serve(path, req):
    return ROUTES[path](req)
"#;
    let py_gauges = analyze_python_gauge(py_routes);
    let serve = py_gauges.iter().find(|g| g.name == "serve").expect("serve");
    assert!(
        serve.folded_callees.is_empty(),
        "public Python route handlers must not fold: {:?}",
        serve.folded_callees
    );

    let ts_exported_table = r#"
function routeHealth(req: Req): number {
    if (req.a && req.b && req.c) {
        return 200;
    }
    if (req.d || req.e) {
        return 201;
    }
    return 404;
}

export const ROUTES = {
    "/health": routeHealth,
};

export function serve(path: string, req: Req): number {
    return ROUTES[path](req);
}
"#;
    let ts_gauges = analyze_gauge("src/routes.ts", ts_exported_table);
    let ts_serve = ts_gauges.iter().find(|g| g.name == "serve").expect("serve");
    assert!(
        ts_serve.folded_callees.is_empty(),
        "targets in exported TS route table must not fold: {:?}",
        ts_serve.folded_callees
    );

    let py_clean_large = r#"
def _domain_handler(ctx):
    x = ctx.a
    y = ctx.b
    z = x + y
    w = z * 2
    if x > 0:
        w += 1
    if y > 0:
        w += 2
    if z > 0:
        w += 3
    return w

HANDLERS = {"a": _domain_handler}

def dispatch(k, ctx):
    return HANDLERS[k](ctx)
"#;
    let clean_gauges = analyze_python_gauge(py_clean_large);
    let disp = clean_gauges
        .iter()
        .find(|g| g.name == "dispatch")
        .expect("dispatch");
    assert!(
        disp.folded_callees.is_empty(),
        "private table target with sloc > 8, cut <= 3, and no dummy params must not fold: {:?}",
        disp.folded_callees
    );
}

#[test]
fn flat_dispatch_and_error_guard_discounts() {
    let py_match = r#"
def eval_node(node):
    match node.kind:
        case "a":
            return 1
        case "b":
            if node.flag:
                return 2
            return 3
        case "c":
            return 4
        case _:
            return 0
"#;
    let py_g = analyze_python_gauge(py_match);
    assert_eq!(
        py_g[0].dispatch_adjusted_cc, 3,
        "Python match with 3 cases + 1 nested if should be 1 (base) + 1 (match) + 1 (nested) = 3"
    );

    let rs_src = r#"
pub fn load_config(path: &str) -> Result<i32, Err> {
    let raw = read_file(path)?;
    let parsed = parse_toml(&raw)?;
    let validated = validate(&parsed)?;
    let resolved = resolve(&validated)?;
    Ok(resolved)
}

pub fn eval_kind(kind: Kind, flag: bool) -> i32 {
    match kind {
        Kind::A => 1,
        Kind::B => {
            if flag {
                2
            } else {
                3
            }
        }
        Kind::C => 4,
        Kind::D => 5,
    }
}
"#;
    let rs_g = analyze_gauge("src/cfg.rs", rs_src);
    let load = rs_g.iter().find(|g| g.name == "load_config").expect("load");
    assert_eq!(load.dispatch_adjusted_cc, 1, "Rust `?` must add 0 to CC*");
    let eval = rs_g.iter().find(|g| g.name == "eval_kind").expect("eval");
    assert_eq!(
        eval.dispatch_adjusted_cc, 3,
        "Rust match with 4 arms + 1 nested if should be 3"
    );

    let ts_src = r#"
export function readLabel(cfg: Config | undefined): string {
    const a = cfg?.meta?.title ?? cfg?.fallback?.title ?? "untitled";
    const b = cfg?.owner?.name ?? "anon";
    return a + b;
}

export function routeCode(code: string, extra: boolean): number {
    switch (code) {
        case "a":
            return 1;
        case "b":
            if (extra) {
                return 2;
            }
            return 3;
        case "c":
            return 4;
        default:
            return 0;
    }
}
"#;
    let ts_g = analyze_gauge("src/cfg.ts", ts_src);
    let label = ts_g.iter().find(|g| g.name == "readLabel").expect("label");
    assert_eq!(
        label.dispatch_adjusted_cc, 1,
        "TS `?.` and `??` must add 0 to CC*"
    );
    let route = ts_g.iter().find(|g| g.name == "routeCode").expect("route");
    assert_eq!(
        route.dispatch_adjusted_cc, 3,
        "TS switch with 3 cases + 1 nested if should be 3"
    );

    let go_src = r#"
package loader

func LoadAll(path string) (string, error) {
	a, err := readA(path)
	if err != nil {
		return "", err
	}
	b, err := readB(a)
	if err != nil {
		return "", err
	}
	if err := validate(b); err != nil {
		return "", err
	}
	return b, nil
}

func NonGuard(path string) (string, error) {
	a, err := readA(path)
	if err != nil {
		logErr(err)
		return "", err
	}
	return a, nil
}
"#;
    let go_g = analyze_gauge("loader/load.go", go_src);
    let load_all = go_g.iter().find(|g| g.name == "LoadAll").expect("LoadAll");
    assert_eq!(
        load_all.dispatch_adjusted_cc, 1,
        "Go single-return `if err != nil` guards must add 0 to CC*"
    );
    let non_guard = go_g
        .iter()
        .find(|g| g.name == "NonGuard")
        .expect("NonGuard");
    assert_eq!(
        non_guard.dispatch_adjusted_cc, 2,
        "Go multi-statement err handler must still add +1"
    );
}

#[test]
fn bumpy_road_positive_and_negative_cases_across_languages() {
    let py_bumpy_deep = r#"
def process(items):
    for item in items:
        if item.active:
            if item.ready:
                run(item)
        if item.retry:
            retry(item)
"#;
    let py_rep = analyze_bumpy_road("src/proc.py", py_bumpy_deep);
    assert_eq!(py_rep.len(), 1);
    assert_eq!(py_rep[0].bumps, 2);
    assert_eq!(py_rep[0].max_depth, 3);
    assert!(py_rep[0].is_bumpy());
    let py_hits = check_bumpy_road("src/proc.py", py_bumpy_deep);
    assert!(
        py_hits
            .iter()
            .any(|h| h.contains("loki/bumpy-road") && h.contains("process")),
        "expected bumpy-road hit: {py_hits:?}"
    );

    let rs_three_bumps = r#"
pub fn scan(items: &[Item]) {
    for item in items {
        if item.a {
            step_a(item);
        }
        if item.b {
            step_b(item);
        }
        if item.c {
            step_c(item);
        }
    }
}
"#;
    let rs_rep = analyze_bumpy_road("src/scan.rs", rs_three_bumps);
    assert_eq!(rs_rep[0].bumps, 3);
    assert_eq!(rs_rep[0].max_depth, 2);
    assert!(rs_rep[0].is_bumpy());
    assert_eq!(check_bumpy_road("src/scan.rs", rs_three_bumps).len(), 1);

    let ts_single_deep = r#"
export function singleDeep(items: Item[]) {
    for (const item of items) {
        if (item.a) {
            if (item.b) {
                if (item.c) {
                    run(item);
                }
            }
        }
    }
}
"#;
    let ts_rep = analyze_bumpy_road("src/deep.ts", ts_single_deep);
    assert_eq!(ts_rep[0].bumps, 1);
    assert_eq!(ts_rep[0].max_depth, 4);
    assert!(!ts_rep[0].is_bumpy());
    assert!(check_bumpy_road("src/deep.ts", ts_single_deep).is_empty());

    let py_two_shallow = r#"
def two_shallow(items):
    for item in items:
        if item.a:
            step_a(item)
        else:
            step_other(item)
        if item.b:
            step_b(item)
"#;
    let shallow_rep = analyze_bumpy_road("src/shallow.py", py_two_shallow);
    assert_eq!(shallow_rep[0].bumps, 2);
    assert_eq!(shallow_rep[0].max_depth, 2);
    assert!(!shallow_rep[0].is_bumpy());
    assert!(check_bumpy_road("src/shallow.py", py_two_shallow).is_empty());

    let go_err_loop = r#"
package worker

func ProcessAll(items []Item) error {
	for _, item := range items {
		if err := stepA(item); err != nil {
			return err
		}
		if err := stepB(item); err != nil {
			return err
		}
		if err := stepC(item); err != nil {
			return err
		}
	}
	return nil
}
"#;
    let go_rep = analyze_bumpy_road("worker/proc.go", go_err_loop);
    assert_eq!(go_rep[0].bumps, 0);
    assert!(check_bumpy_road("worker/proc.go", go_err_loop).is_empty());

    assert!(check_bumpy_road("tests/test_proc.py", py_bumpy_deep).is_empty());
}

#[test]
fn bumpy_road_go_semicolon_free_and_init_statements() {
    let go_src = r#"
package worker

func Aggregate(items []Item) int {
	total := 0
	for i := 0; i < len(items); i++ {
		item := items[i]
		if v := item.Val(); v > 0 {
			if v > 10 {
				total += v
			}
		}
		switch k := item.Kind(); k {
		case 1:
			total += 1
		case 2:
			total += 2
		}
	}
	return total
}

func ScanRange(items []Item) int {
	total := 0
	for _, item := range items {
		x := item.Val()
		if x > 0 {
			total += x
		}
		y := item.Weight()
		if y > 0 {
			total += y
		}
		z := item.Bonus()
		if z > 0 {
			total += z
		}
	}
	return total
}
"#;
    let reports = analyze_bumpy_road("worker/agg.go", go_src);
    let agg = reports
        .iter()
        .find(|r| r.name == "Aggregate")
        .unwrap_or_else(|| panic!("missing Aggregate in {reports:?}"));
    assert_eq!(agg.bumps, 2, "Aggregate bumps: {agg:?}");
    assert_eq!(agg.max_depth, 3, "Aggregate max_depth: {agg:?}");
    assert!(agg.is_bumpy());

    let scan = reports
        .iter()
        .find(|r| r.name == "ScanRange")
        .unwrap_or_else(|| panic!("missing ScanRange in {reports:?}"));
    assert_eq!(scan.bumps, 3, "ScanRange bumps: {scan:?}");
    assert_eq!(scan.max_depth, 2, "ScanRange max_depth: {scan:?}");
    assert!(scan.is_bumpy());

    let hits = check_bumpy_road("worker/agg.go", go_src);
    assert_eq!(hits.len(), 2, "expected 2 Go bumpy-road hits: {hits:?}");
    assert!(hits.iter().any(|h| h.contains("Aggregate")));
    assert!(hits.iter().any(|h| h.contains("ScanRange")));
}

#[test]
fn bumpy_road_ts_semicolon_free_c_style_for_and_multiline_header() {
    let ts_src = r#"
export function runBatch(items: Item[]): number {
    let total = 0
    for (let i = 0; i < items.length; i++) {
        const item = items[i]
        if (item.active &&
            item.ready) {
            if (item.priority > 1) {
                total += 1
            }
        }
        const retryable = item.retry
        if (retryable) {
            total += 2
        }
    }
    return total
}
"#;
    let reports = analyze_bumpy_road("src/batch.ts", ts_src);
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].bumps, 2, "TS bumps: {:?}", reports[0]);
    assert_eq!(reports[0].max_depth, 3, "TS max_depth: {:?}", reports[0]);
    assert!(reports[0].is_bumpy());
    let hits = check_bumpy_road("src/batch.ts", ts_src);
    assert_eq!(hits.len(), 1, "expected TS bumpy-road hit: {hits:?}");
    assert!(hits[0].contains("loki/bumpy-road") && hits[0].contains("runBatch"));
}

#[test]
fn bumpy_road_rust_expression_position_if_and_match() {
    let rs_src = r#"
pub fn score_items(items: &[Item]) -> i32 {
    let mut total = 0;
    for item in items {
        let base = if item.a {
            if item.a2 {
                10
            } else {
                5
            }
        } else {
            0
        };
        let mut extra = 0;
        extra = if item.b {
            2
        } else {
            1
        };
        total += base + extra;
    }
    total
}

pub fn dispatch_nested(kind: Kind, a: bool, b: bool, c: bool) -> i32 {
    return match kind {
        Kind::A => {
            if a { 1 } else { 2 }
        }
        Kind::B => {
            if b { 3 } else { 4 }
        }
        Kind::C => {
            if c { 5 } else { 6 }
        }
    };
}

pub fn dispatch_flat(kind: Kind) -> i32 {
    return match kind {
        Kind::A => 1,
        Kind::B => {
            let v = 2;
            v
        }
        Kind::C => 3,
    };
}
"#;
    let reports = analyze_bumpy_road("src/expr.rs", rs_src);
    let score = reports
        .iter()
        .find(|r| r.name == "score_items")
        .unwrap_or_else(|| panic!("missing score_items in {reports:?}"));
    assert_eq!(score.bumps, 2, "score_items bumps: {score:?}");
    assert_eq!(score.max_depth, 3, "score_items max_depth: {score:?}");
    assert!(score.is_bumpy());

    let nested = reports
        .iter()
        .find(|r| r.name == "dispatch_nested")
        .unwrap_or_else(|| panic!("missing dispatch_nested in {reports:?}"));
    assert_eq!(nested.bumps, 3, "dispatch_nested bumps: {nested:?}");
    assert_eq!(nested.max_depth, 2, "dispatch_nested max_depth: {nested:?}");
    assert!(nested.is_bumpy());

    let flat = reports
        .iter()
        .find(|r| r.name == "dispatch_flat")
        .unwrap_or_else(|| panic!("missing dispatch_flat in {reports:?}"));
    assert_eq!(
        flat.bumps, 0,
        "flat return match must have 0 bumps: {flat:?}"
    );
    assert_eq!(flat.max_depth, 1, "flat return match max_depth: {flat:?}");
    assert!(!flat.is_bumpy());

    let hits = check_bumpy_road("src/expr.rs", rs_src);
    assert_eq!(hits.len(), 2, "expected 2 Rust bumpy-road hits: {hits:?}");
    assert!(hits.iter().any(|h| h.contains("score_items")));
    assert!(hits.iter().any(|h| h.contains("dispatch_nested")));
}

#[test]
fn same_file_public_four_slot_cut_does_not_fold_while_five_slot_and_private_four_slot_do() {
    let src = r#"
def simulate(schedule, now, duration, mount):
    total = 0
    if schedule:
        total += 1
    if now > 0:
        total += 2
    if duration > 0:
        total += 3
    if mount:
        total += 4
    return total

def part_one(a, b, c, d, flag=False):
    acc = []
    if a and b:
        acc.append(a)
    if c:
        acc.append(c)
    if d and not flag:
        acc.append(d)
    if flag:
        acc.reverse()
    return len(acc)

def _private_four(a, b, c, d):
    score = 1
    while a > 0 and b > 0:
        score *= 2
        a -= 1
    if c > d:
        return score + c
    return score - d

def main(schedule, now, duration, mount):
    x = simulate(schedule, now, duration, mount)
    y = part_one(schedule, now, duration, mount, flag=True)
    z = _private_four(schedule, now, duration, mount)
    return x + y + z
"#;
    let gauges = analyze_python_gauge(src);
    let Some(sim) = gauges.iter().find(|g| g.name == "simulate") else {
        panic!("missing simulate in {gauges:?}");
    };
    assert_eq!(sim.cut, 4, "simulate should have cut == 4: {sim:?}");
    assert!(sim.sloc > 6, "simulate should have sloc > 6: {sim:?}");
    assert!(
        !sim.transparent,
        "same-file public function with cut == 4 and sloc > 6 must not be transparent: {sim:?}"
    );

    let Some(p1) = gauges.iter().find(|g| g.name == "part_one") else {
        panic!("missing part_one in {gauges:?}");
    };
    assert!(p1.cut >= 5, "part_one should have cut >= 5: {p1:?}");
    assert!(
        p1.transparent,
        "same-file public function with cut >= 5 must remain transparent: {p1:?}"
    );

    let Some(priv4) = gauges.iter().find(|g| g.name == "_private_four") else {
        panic!("missing _private_four in {gauges:?}");
    };
    assert_eq!(
        priv4.cut, 4,
        "_private_four should have cut == 4: {priv4:?}"
    );
    assert!(
        priv4.transparent,
        "private helper with cut == 4 must remain transparent: {priv4:?}"
    );

    let Some(main_fn) = gauges.iter().find(|g| g.name == "main") else {
        panic!("missing main in {gauges:?}");
    };
    assert!(
        !main_fn.folded_callees.iter().any(|c| c == "simulate"),
        "simulate must not fold into main: {:?}",
        main_fn.folded_callees
    );
    assert!(
        main_fn.folded_callees.iter().any(|c| c == "part_one"),
        "part_one (cut >= 5) must fold into main: {:?}",
        main_fn.folded_callees
    );
    assert!(
        main_fn.folded_callees.iter().any(|c| c == "_private_four"),
        "_private_four (private cut == 4) must fold into main: {:?}",
        main_fn.folded_callees
    );
}
