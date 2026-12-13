use loki::cohesion::{analyze_intra_file_cohesion, check_intra_file_cohesion};
use loki::integrity::{analyze_integrity, check_integrity};

fn pad_py_body(prefix: &str, lines: usize) -> String {
    (0..lines)
        .map(|i| format!("    {prefix}_v{i} = {i} + 1"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn build_py_subsystem(prefix: &str, extra_call: Option<&str>, use_carrier: bool) -> String {
    let carrier_arg = if use_carrier { ", ctx: AppContext" } else { "" };
    let mut out = String::new();
    for i in 0..5 {
        let next = (i + 1) % 5;
        let prev = (i + 4) % 5;
        let call_a = format!("{prefix}_op_{next}(x{carrier_arg})");
        let call_b = format!("{prefix}_op_{prev}(x{carrier_arg})");
        let cross = if i == 0 {
            extra_call.map(|c| format!("    {c}\n")).unwrap_or_default()
        } else {
            String::new()
        };
        let carrier_use = if use_carrier {
            "    _c = ctx.tenant_id\n"
        } else {
            ""
        };
        out.push_str(&format!(
            "def {prefix}_op_{i}(x: int{carrier_arg}) -> int:\n{carrier_use}{cross}{}\n    if x > 0:\n        return {call_a} + {call_b}\n    return x\n\n",
            pad_py_body(prefix, 20),
        ));
    }
    out
}

#[test]
fn lever3_detects_hub_and_carrier_stripped_python_monolith() {
    let mut src = String::from(
        "class AppContext:\n    tenant_id: str = ''\n    region: str = ''\n    trace_id: str = ''\n\n",
    );
    src.push_str(&build_py_subsystem("billing", None, true));
    src.push_str(&build_py_subsystem("inventory", None, true));
    src.push_str(&build_py_subsystem(
        "shipping",
        Some("inventory_op_0(x, ctx)"),
        true,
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

    let report = analyze_intra_file_cohesion("src/platform_monolith.py", &src);
    assert!(
        report.total_sloc >= 350,
        "expected >=350 SLOC, got {}",
        report.total_sloc
    );
    assert!(
        report.top_level_defs >= 15,
        "expected >=15 defs, got {}",
        report.top_level_defs
    );
    assert!(
        report.stripped_carriers.iter().any(|s| s == "AppContext"),
        "expected AppContext stripped as carrier: {:?}",
        report.stripped_carriers
    );
    assert!(
        report.stripped_hubs.iter().any(|s| s == "run_pipeline"),
        "expected run_pipeline stripped as hub: {:?}",
        report.stripped_hubs
    );
    assert!(
        report.modularity_q >= 0.35,
        "expected Q >= 0.35, got {}",
        report.modularity_q
    );
    assert!(
        report.mean_conductance <= 0.20,
        "expected mean_conductance <= 0.20, got {}",
        report.mean_conductance
    );
    assert!(report.is_dag, "expected acyclic quotient DAG");
    assert!(
        report.communities.iter().filter(|c| c.sloc >= 50).count() >= 3,
        "expected >=3 communities >=50 SLOC: {:?}",
        report.communities
    );

    let finding = check_intra_file_cohesion("src/platform_monolith.py", &src)
        .expect("expected loki/monolith-cohesion finding");
    assert!(finding.contains("loki/monolith-cohesion"), "got: {finding}");
    assert!(finding.contains("Split plan:"), "got: {finding}");
    assert!(finding.contains("DAG imports:"), "got: {finding}");
    assert!(finding.contains("public facade"), "got: {finding}");
}

#[test]
fn lever3_rust_acyclic_monolith_split_plan() {
    let mut src = String::new();
    for prefix in ["ledger", "catalog", "dispatch"] {
        for i in 0..5 {
            let next = (i + 1) % 5;
            let prev = (i + 4) % 5;
            let body: String = (0..18)
                .map(|k| format!("    let {prefix}_v{k} = x + {k};"))
                .collect::<Vec<_>>()
                .join("\n");
            src.push_str(&format!(
                "pub fn {prefix}_step_{i}(x: i32) -> i32 {{\n{body}\n    if x > 0 {{\n        return {prefix}_step_{next}(x - 1) + {prefix}_step_{prev}(x - 1);\n    }}\n    {prefix}_v0\n}}\n\n"
            ));
        }
    }
    src.push_str(
        "pub fn orchestrate_all(x: i32) -> i32 {\n\
         \x20\x20\x20\x20ledger_step_0(x) + ledger_step_1(x) + catalog_step_0(x) + catalog_step_1(x) + dispatch_step_0(x)\n\
         }\n",
    );

    let finding = check_intra_file_cohesion("src/mega_service.rs", &src)
        .expect("expected Rust monolith-cohesion finding");
    assert!(finding.contains("loki/monolith-cohesion"), "got: {finding}");
    assert!(finding.contains(".rs"), "got: {finding}");
    assert!(finding.contains("mega_service.rs"), "got: {finding}");
}

#[test]
fn lever3_tightly_coupled_deep_module_does_not_trigger() {
    let mut src = String::new();
    for i in 0..16 {
        let mut calls = String::new();
        for j in 0..16 {
            if j != i {
                calls.push_str(&format!("    acc += engine_op_{j}(x - 1)\n"));
            }
        }
        src.push_str(&format!(
            "def engine_op_{i}(x: int) -> int:\n    acc = x\n{}\n{calls}    return acc\n\n",
            pad_py_body("engine", 10),
        ));
    }

    let report = analyze_intra_file_cohesion("src/deep_engine.py", &src);
    assert!(report.total_sloc >= 350);
    assert!(report.top_level_defs >= 15);
    assert!(
        check_intra_file_cohesion("src/deep_engine.py", &src).is_none(),
        "tightly coupled deep module must not trigger: Q={}, cond={}, comms={:?}",
        report.modularity_q,
        report.mean_conductance,
        report.communities
    );
}

#[test]
fn lever3_cyclic_subsystems_do_not_trigger() {
    let mut src = String::new();
    src.push_str(&build_py_subsystem("alpha", Some("beta_op_0(x)"), false));
    src.push_str(&build_py_subsystem("beta", Some("gamma_op_0(x)"), false));
    src.push_str(&build_py_subsystem("gamma", Some("alpha_op_0(x)"), false));

    let report = analyze_intra_file_cohesion("src/cyclic_monolith.py", &src);
    assert!(report.total_sloc >= 350);
    assert!(
        !report.is_dag,
        "expected cycle to set is_dag = false: {:?}",
        report.dag_edges
    );
    assert!(
        check_intra_file_cohesion("src/cyclic_monolith.py", &src).is_none(),
        "cyclic quotient graph must not trigger monolith-cohesion"
    );
}

#[test]
fn lever3_below_gate_does_not_trigger() {
    let src = "def a():\n    return 1\ndef b():\n    return a()\n";
    assert!(check_intra_file_cohesion("src/small.py", src).is_none());
}

#[test]
fn lever4_data_clump_recurring_tuple_positive_and_negative() {
    let bad_py = "\
def create_invoice(tenant_id: str, region: str, budget_ms: int, amount: float):
    return amount

def update_invoice(tenant_id: str, region: str, budget_ms: int, status: str):
    return status

def cancel_invoice(tenant_id: str, region: str, budget_ms: int, reason: str):
    return reason
";
    let metrics = analyze_integrity("src/billing.py", bad_py);
    assert!(
        metrics.data_clump_count >= 1,
        "expected recurring tuple data clump"
    );
    assert!(
        metrics
            .findings
            .iter()
            .any(|f| f.contains("loki/data-clump"))
    );

    let clean_py = "\
def create_invoice(ctx: BillingCtx, amount: float):
    return amount

def update_invoice(ctx: BillingCtx, status: str):
    return status

def cancel_invoice(ctx: BillingCtx, reason: str):
    return reason
";
    assert_eq!(
        analyze_integrity("src/billing.py", clean_py).data_clump_count,
        0
    );
}

#[test]
fn lever4_data_clump_wide_single_use_private_helpers() {
    let bad_py = "\
def process_order(order_id, tenant, currency, items, discount):
    subtotal = _calc_subtotal(order_id, tenant, currency, items, discount)
    tax = _calc_tax(order_id, tenant, currency, items, subtotal)
    return subtotal + tax

def _calc_subtotal(order_id, tenant, currency, items, discount):
    return len(items)

def _calc_tax(order_id, tenant, currency, items, subtotal):
    return subtotal
";
    let metrics = analyze_integrity("src/orders.py", bad_py);
    assert!(
        metrics.data_clump_count >= 1,
        "expected wide single-use private helpers to trigger data-clump"
    );

    let reused_py = "\
def process_a(req_a):
    return _calc_subtotal(req_a.id, req_a.tenant, req_a.currency, req_a.items, req_a.discount)

def process_b(req_b):
    return _calc_subtotal(req_b.id, req_b.tenant, req_b.currency, req_b.items, req_b.discount)

def _calc_subtotal(order_id, tenant, currency, items, discount):
    return len(items)
";
    assert_eq!(
        analyze_integrity("src/orders.py", reused_py).data_clump_count,
        0
    );
}

#[test]
fn lever4_data_clump_consecutive_primitive_runs_across_langs() {
    let bad_py = "def connect(host: str, user: str, password: str, port: int):\n    pass\n";
    assert_eq!(analyze_integrity("src/net.py", bad_py).data_clump_count, 1);

    let bad_ts =
        "export function connect(host: string, user: string, pass: string) { return host; }\n";
    assert_eq!(analyze_integrity("src/net.ts", bad_ts).data_clump_count, 1);

    let bad_rs = "pub fn connect(host: &str, user: &str, pass: &str) {}\n";
    assert_eq!(analyze_integrity("src/net.rs", bad_rs).data_clump_count, 1);

    let bad_go = "func Connect(host, user, pass string) error { return nil }\n";
    assert_eq!(analyze_integrity("src/net.go", bad_go).data_clump_count, 1);

    // Non-FP: domain types or alternating primitives
    let good_rs = "pub fn connect(host: Host, user: User, pass: Secret) {}\n";
    assert_eq!(analyze_integrity("src/net.rs", good_rs).data_clump_count, 0);

    let good_py = "def connect(host: str, port: int, user: str):\n    pass\n";
    assert_eq!(analyze_integrity("src/net.py", good_py).data_clump_count, 0);
}

#[test]
fn lever4_temporal_state_positive_and_negative_across_langs() {
    let bad_py = "\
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
";
    let m_py = analyze_integrity("src/runner.py", bad_py);
    assert_eq!(
        m_py.temporal_state_count, 1,
        "expected Python temporal-state"
    );
    assert!(
        m_py.findings
            .iter()
            .any(|f| f.contains("loki/temporal-state"))
    );

    let bad_ts = "\
export class SessionRunner {
    items: string[] = [];
    cache: Record<string, string> = {};
    cursor = 0;
    token: string | null = null;
    label = '';
    active = false;

    start(t: string) {
        this.items = [t];
        this.token = t;
    }

    advance(k: string) {
        this.cursor += 1;
        this.cache[k] = 'v';
    }

    finalize() {
        this.label = 'done';
        this.active = false;
    }
}
";
    assert_eq!(
        analyze_integrity("src/runner.ts", bad_ts).temporal_state_count,
        1
    );

    let bad_rs = "\
impl JobState {
    pub fn new() -> Self {
        Self {
            items: Vec::new(),
            seen: HashMap::new(),
            cursor: 0,
            token: None,
            label: String::new(),
            active: false,
        }
    }
    pub fn begin(&mut self) {
        self.items.push(1);
        self.token = Some(1);
    }
    pub fn step(&mut self) {
        self.cursor += 1;
        self.seen.insert(1, 2);
    }
    pub fn finalize(&mut self) {
        self.label = String::from(\"done\");
        self.active = false;
    }
}
";
    assert_eq!(
        analyze_integrity("src/runner.rs", bad_rs).temporal_state_count,
        1
    );

    let bad_go = "\
func NewWorker() *Worker {
    return &Worker{
        items: nil,
        cache: map[string]int{},
        cursor: 0,
        token: \"\",
        label: \"\",
        active: false,
    }
}
func (w *Worker) Start() {
    w.items = []string{\"a\"}
    w.token = \"tok\"
}
func (w *Worker) Step() {
    w.cursor += 1
    w.cache[\"k\"] = 1
}
func (w *Worker) Finalize() {
    w.label = \"done\"
    w.active = false
}
";
    assert_eq!(
        analyze_integrity("src/runner.go", bad_go).temporal_state_count,
        1
    );

    // Non-FP: small struct with only 2 mutable fields
    let clean_py = "\
class Counter:
    def __init__(self):
        self.count = 0
        self.label = ''
    def start(self):
        self.count = 1
";
    assert_eq!(
        analyze_integrity("src/counter.py", clean_py).temporal_state_count,
        0
    );
}

#[test]
fn lever4_lossy_error_swallow_positive_and_exemptions() {
    let bad_py = "\
def load_archive(path):
    try:
        return read_tar(path)
    except (TarError, OSError, EOFError):
        return []

def parse_all(raw):
    try:
        return parse(raw)
    except Exception:
        return {}
";
    let m_py = analyze_integrity("src/archive.py", bad_py);
    assert_eq!(
        m_py.lossy_swallow_count, 2,
        "expected 2 Python lossy swallows"
    );

    // Exempt narrow absence checks and logged/reraised handlers
    let good_py = "\
def read_opt(path):
    try:
        return open(path).read()
    except FileNotFoundError:
        return None

def lookup(d, k):
    try:
        return d[k]
    except KeyError:
        return None

def logged(raw):
    try:
        return parse(raw)
    except Exception as exc:
        logger.warning('parse failed: %s', exc)
        return []
";
    assert_eq!(
        analyze_integrity("src/archive.py", good_py).lossy_swallow_count,
        0
    );

    let bad_ts = "export function load() { try { return read(); } catch (e) { return []; } }\n";
    assert_eq!(
        analyze_integrity("src/archive.ts", bad_ts).lossy_swallow_count,
        1
    );

    let good_ts = "export function load() { try { return read(); } catch (e) { console.error(e); return []; } }\n";
    assert_eq!(
        analyze_integrity("src/archive.ts", good_ts).lossy_swallow_count,
        0
    );

    let bad_rs = "pub fn load() -> Vec<u8> { match std::fs::read(\"x\") { Ok(v) => v, Err(_) => Vec::new() } }\n";
    assert_eq!(
        analyze_integrity("src/archive.rs", bad_rs).lossy_swallow_count,
        1
    );

    let good_rs = "pub fn load() -> Vec<u8> { match std::fs::read(\"x\") { Ok(v) => v, Err(e) if e.kind() == ErrorKind::NotFound => Vec::new(), Err(e) => { eprintln!(\"{e}\"); Vec::new() } } }\n";
    assert_eq!(
        analyze_integrity("src/archive.rs", good_rs).lossy_swallow_count,
        0
    );

    let bad_go = "func Load() ([]byte, error) { b, err := os.ReadFile(\"x\"); if err != nil { return nil, nil }; return b, nil }\n";
    assert_eq!(
        analyze_integrity("src/archive.go", bad_go).lossy_swallow_count,
        1
    );

    let good_go = "func Load() ([]byte, error) { b, err := os.ReadFile(\"x\"); if err != nil { if os.IsNotExist(err) { return nil, nil }; return nil, err }; return b, nil }\n";
    assert_eq!(
        analyze_integrity("src/archive.go", good_go).lossy_swallow_count,
        0
    );
}

#[test]
fn lever4_dict_control_flow_positive_and_deserializer_exemption() {
    let bad_py = "\
def build_decision(x: int) -> dict[str, Any]:
    return {'action': 'retry', 'count': x}

def run_step(x: int) -> int:
    res = build_decision(x)
    if res['action'] == 'retry':
        return 1
    return 0
";
    let m_py = analyze_integrity("src/flow.py", bad_py);
    assert_eq!(
        m_py.dict_control_flow_count, 1,
        "expected Python dict-control-flow"
    );
    assert!(
        m_py.findings
            .iter()
            .any(|f| f.contains("loki/dict-control-flow"))
    );

    // Exempt boundary deserializer
    let exempt_py = "\
def parse_payload(raw: str) -> dict[str, Any]:
    return json.loads(raw)

def handle(raw: str) -> int:
    payload = parse_payload(raw)
    if payload.get('kind') == 'ping':
        return 1
    return 0
";
    assert_eq!(
        analyze_integrity("src/flow.py", exempt_py).dict_control_flow_count,
        0
    );

    let bad_ts = "\
function buildDecision(x: number): Record<string, unknown> {
    return { mode: 'fast', x };
}
export function execute(x: number): number {
    const decision = buildDecision(x);
    if (decision['mode'] === 'fast') {
        return 1;
    }
    return 0;
}
";
    assert_eq!(
        analyze_integrity("src/flow.ts", bad_ts).dict_control_flow_count,
        1
    );

    let exempt_ts = "\
function decodeBody(raw: string): Record<string, unknown> {
    return JSON.parse(raw);
}
export function handle(raw: string): number {
    const body = decodeBody(raw);
    if (body['type'] === 'ok') { return 1; }
    return 0;
}
";
    assert_eq!(
        analyze_integrity("src/flow.ts", exempt_ts).dict_control_flow_count,
        0
    );

    let bad_go = "\
func buildPlan() map[string]any {
    return map[string]any{\"mode\": \"fast\"}
}
func Run() int {
    plan := buildPlan()
    if plan[\"mode\"] == \"fast\" {
        return 1
    }
    return 0
}
";
    assert_eq!(
        analyze_integrity("src/flow.go", bad_go).dict_control_flow_count,
        1
    );

    // check_integrity skips test files
    assert!(check_integrity("tests/test_flow.py", bad_py).is_empty());
    assert!(!check_integrity("src/flow.py", bad_py).is_empty());
}

#[test]
fn lever4_multibyte_utf8_before_brace_blocks_no_panic_and_accurate() {
    let go_bad = r#"package archive
// δ 🔥 本 comment with multi-byte UTF-8 before brace blocks
func Load() (string, error) {
    label := "δ 🔥 本 prefix"
    _ = label
    data, err := readFile()
    if err != nil {
        return "", nil
    }
    return data, nil
}
"#;
    assert_eq!(
        analyze_integrity("src/utf8_archive.go", go_bad).lossy_swallow_count,
        1,
        "expected Go lossy swallow detection after multi-byte UTF-8"
    );

    let go_exempt = r#"package archive
// δ 🔥 本 comment with multi-byte UTF-8 before brace blocks
func Load() (string, error) {
    label := "δ 🔥 本 prefix"
    _ = label
    data, err := readFile()
    if err != nil {
        if os.IsNotExist(err) {
            return "", nil
        }
        return "", err
    }
    return data, nil
}
"#;
    assert_eq!(
        analyze_integrity("src/utf8_archive.go", go_exempt).lossy_swallow_count,
        0,
        "expected Go IsNotExist exemption to remain accurate after multi-byte UTF-8"
    );

    let rs_bad = r#"// δ 🔥 本 comment with multi-byte UTF-8
fn load_items() -> Vec<String> {
    let _banner = "δ 🔥 本 prefix";
    let a = match read_a() {
        Ok(v) => v,
        Err(_) => {
            return Vec::new();
        }
    };
    let _b = match read_b() {
        Ok(v) => v,
        Err(_) => Vec::new(),
    };
    a
}
"#;
    assert_eq!(
        analyze_integrity("src/utf8_archive.rs", rs_bad).lossy_swallow_count,
        2,
        "expected Rust brace and expression Err(_) arms detected after multi-byte UTF-8"
    );

    let rs_exempt = r#"// δ 🔥 本 comment with multi-byte UTF-8
fn load_items() -> Result<Vec<String>, std::io::Error> {
    let _banner = "δ 🔥 本 prefix";
    match read_a() {
        Ok(v) => Ok(v),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => {
            eprintln!("failed: {e}");
            Err(e)
        }
    }
}
"#;
    assert_eq!(
        analyze_integrity("src/utf8_archive.rs", rs_exempt).lossy_swallow_count,
        0,
        "expected Rust NotFound guard and logged Err arm exempted after multi-byte UTF-8"
    );

    let ts_bad = r#"// δ 🔥 本 comment with multi-byte UTF-8
export function loadItems(): string[] {
    const label = 'δ 🔥 本 prefix';
    try {
        return fetchItems(label);
    } catch (e) {
        return [];
    }
}
"#;
    assert_eq!(
        analyze_integrity("src/utf8_archive.ts", ts_bad).lossy_swallow_count,
        1,
        "expected TS catch swallow detected after multi-byte UTF-8"
    );

    let ts_exempt = r#"// δ 🔥 本 comment with multi-byte UTF-8
export function loadItems(): string[] {
    const label = 'δ 🔥 本 prefix';
    try {
        return fetchItems(label);
    } catch (e) {
        if (String(e).includes('ENOENT')) {
            return [];
        }
        throw e;
    }
}
"#;
    assert_eq!(
        analyze_integrity("src/utf8_archive.ts", ts_exempt).lossy_swallow_count,
        0,
        "expected TS ENOENT catch exempted after multi-byte UTF-8"
    );

    let ts_decoder_utf8 = r#"// δ 🔥 本 comment with multi-byte UTF-8
function decodeBody(raw: string): Record<string, unknown> {
    const note = 'δ 🔥 本';
    void note;
    return JSON.parse(raw);
}
export function handle(raw: string): number {
    const body = decodeBody(raw);
    if (body['type'] === 'ok') { return 1; }
    return 0;
}
"#;
    assert_eq!(
        analyze_integrity("src/utf8_flow.ts", ts_decoder_utf8).dict_control_flow_count,
        0,
        "expected TS decoder raw_body slice to stay aligned after multi-byte UTF-8"
    );
}
