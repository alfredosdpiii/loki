use loki::cc_gauge::{DEFAULT_GAUGE_CC_LIMIT, check_cc_gauge, check_cc_gauge_in_package};
use loki::hdc_clone::find_hdc_clones;
use loki::wl_hash::find_package_clones;
use std::path::Path;

fn write_file(root: &Path, rel: &str, content: &str) {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        std::fs::create_dir_all(parent).expect("create parent dir");
    }
    std::fs::write(full, content).expect("write fixture file");
}

#[test]
fn hdc_clone_catches_near_clones_in_ts_rust_and_go() {
    let ts_src = r#"
export function aggregateOrders(records: Order[], limit: number): [number, string[]] {
    let total = 0;
    const accepted: string[] = [];
    for (const item of records) {
        if (item.amount <= 0) {
            continue;
        }
        if (item.amount > limit) {
            continue;
        }
        total += item.amount;
        accepted.push(item.id);
    }
    return [total, accepted];
}

export function aggregateInvoices(entries: Invoice[], cap: number): [number, string[]] {
    let running = 0;
    const kept: string[] = [];
    for (const row of entries) {
        if (row.amount <= 0) {
            continue;
        }
        if (row.amount > cap) {
            continue;
        }
        running += row.amount;
        kept.push(row.id);
    }
    return [running, kept];
}

export function parseHeader(rawLine: string): Record<string, string> {
    const idx = rawLine.indexOf(":");
    if (idx < 0) {
        throw new Error("missing colon");
    }
    const key = rawLine.slice(0, idx).trim().toLowerCase();
    const val = rawLine.slice(idx + 1).trim();
    if (!key) {
        throw new Error("empty key");
    }
    if (!val) {
        throw new Error("empty val");
    }
    return { [key]: val };
}
"#;
    for path in [
        "src/billing.ts",
        "src/billing.tsx",
        "src/billing.js",
        "src/billing.jsx",
    ] {
        let hits = find_hdc_clones(path, ts_src);
        assert_eq!(hits.len(), 1, "expected 1 clone hit for {path}: {hits:?}");
        assert!(
            hits[0].contains("loki/hdc-clone")
                && hits[0].contains("aggregateInvoices")
                && hits[0].contains("aggregateOrders"),
            "unexpected TS clone message for {path}: {hits:?}"
        );
    }
    assert!(
        find_hdc_clones("src/billing.test.ts", ts_src).is_empty(),
        "test files must be skipped by find_hdc_clones"
    );
    assert!(
        find_hdc_clones("README.md", ts_src).is_empty(),
        "unsupported extensions must be skipped by find_hdc_clones"
    );

    let rs_src = r#"
pub fn aggregate_orders(records: &[Order], limit: i64) -> (i64, Vec<String>) {
    let mut total = 0;
    let mut accepted = Vec::new();
    for item in records {
        if item.amount <= 0 {
            continue;
        }
        if item.amount > limit {
            continue;
        }
        total += item.amount;
        accepted.push(item.id.clone());
    }
    (total, accepted)
}

pub fn aggregate_invoices(entries: &[Invoice], cap: i64) -> (i64, Vec<String>) {
    let mut running = 0;
    let mut kept = Vec::new();
    for row in entries {
        if row.amount <= 0 {
            continue;
        }
        if row.amount > cap {
            continue;
        }
        running += row.amount;
        kept.push(row.id.clone());
    }
    (running, kept)
}

pub fn parse_header(raw_line: &str) -> Result<(String, String), &'static str> {
    let Some((left, right)) = raw_line.split_once(':') else {
        return Err("missing colon");
    };
    let key = left.trim().to_ascii_lowercase();
    let value = right.trim().to_string();
    if key.is_empty() {
        return Err("empty key");
    }
    if value.is_empty() {
        return Err("empty value");
    }
    Ok((key, value))
}
"#;
    let rs_hits = find_hdc_clones("src/billing.rs", rs_src);
    assert_eq!(rs_hits.len(), 1, "expected 1 Rust clone hit: {rs_hits:?}");
    assert!(
        rs_hits[0].contains("aggregate_invoices") && rs_hits[0].contains("aggregate_orders"),
        "unexpected Rust clone message: {rs_hits:?}"
    );
    assert!(
        find_hdc_clones("tests/billing_test.rs", rs_src).is_empty(),
        "Rust test files must be skipped"
    );

    let go_src = r#"
package billing

func aggregateOrders(records []Order, limit int) (int, []string) {
	total := 0
	accepted := []string{}
	for _, item := range records {
		if item.Amount <= 0 {
			continue
		}
		if item.Amount > limit {
			continue
		}
		total += item.Amount
		accepted = append(accepted, item.ID)
	}
	return total, accepted
}

func aggregateInvoices(entries []Invoice, cap int) (int, []string) {
	running := 0
	kept := []string{}
	for _, row := range entries {
		if row.Amount <= 0 {
			continue
		}
		if row.Amount > cap {
			continue
		}
		running += row.Amount
		kept = append(kept, row.ID)
	}
	return running, kept
}

func parseHeader(rawLine string) (string, string, error) {
	parts := strings.SplitN(rawLine, ":", 2)
	if len(parts) != 2 {
		return "", "", errors.New("missing colon")
	}
	key := strings.ToLower(strings.TrimSpace(parts[0]))
	value := strings.TrimSpace(parts[1])
	if key == "" {
		return "", "", errors.New("empty key")
	}
	if value == "" {
		return "", "", errors.New("empty value")
	}
	return key, value, nil
}
"#;
    let go_hits = find_hdc_clones("pkg/billing.go", go_src);
    assert_eq!(go_hits.len(), 1, "expected 1 Go clone hit: {go_hits:?}");
    assert!(
        go_hits[0].contains("aggregateInvoices") && go_hits[0].contains("aggregateOrders"),
        "unexpected Go clone message: {go_hits:?}"
    );
    assert!(
        find_hdc_clones("pkg/billing_test.go", go_src).is_empty(),
        "Go test files must be skipped"
    );
}

#[test]
fn cc_gauge_catches_shredded_helpers_in_typescript_and_js() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ts_shredded = r#"
export function orchestrate(a: number, b: number, c: number, d: number, flag = false): [number, number] {
    let x = 0;
    let y = 0;
    if (a > 0) {
        x = stepOne(a, b, c, d, flag);
    }
    if (b > 0) {
        y = stepTwo(a, b, c, d, flag);
    }
    return [x, y];
}

function stepOne(a: number, b: number, c: number, d: number, flag: boolean): number {
    if (a > 0 && b > 0 && c > 0) {
        return 1;
    }
    if (c > 0 || d > 0) {
        return 2;
    }
    if (flag && a > d) {
        return 3;
    }
    return 0;
}

const stepTwo = (a: number, b: number, c: number, d: number, flag: boolean): number => {
    if (a > 0 || b > 0) {
        return 4;
    }
    if (c > 0 && d > 0) {
        return 5;
    }
    if (flag || b > c) {
        return 6;
    }
    return 0;
};
"#;
    for rel in [
        "src/runner.ts",
        "src/runner.tsx",
        "src/runner.js",
        "src/runner.jsx",
    ] {
        write_file(dir.path(), rel, ts_shredded);
        let hits = check_cc_gauge_in_package(dir.path(), rel, ts_shredded, DEFAULT_GAUGE_CC_LIMIT);
        assert!(
            hits.iter().any(|h| h.contains("loki/cc-gauge")
                && h.contains("orchestrate")
                && h.contains("stepOne")
                && h.contains("stepTwo")),
            "expected cc-gauge hit for {rel}, got {hits:?}"
        );
    }
    assert!(
        check_cc_gauge_in_package(
            dir.path(),
            "src/runner.test.ts",
            ts_shredded,
            DEFAULT_GAUGE_CC_LIMIT
        )
        .is_empty(),
        "TS test file must be skipped"
    );

    let ts_ctx_bag = r#"
export function runBag(ctx: Record<string, any>): number {
    let total = 0;
    if (ctx.a) {
        total += phaseOne(ctx);
    }
    if (ctx.b) {
        total += phaseTwo(ctx);
    }
    return total;
}

function phaseOne(ctx: Record<string, any>): number {
    let acc = 0;
    if (ctx.a && ctx.b) {
        acc += ctx["c"];
    }
    if (ctx["d"] || ctx.e) {
        acc += ctx.a;
    }
    if (ctx.c && ctx.e) {
        acc += ctx.b;
    }
    if (ctx.a && ctx.d) {
        acc += ctx.e;
    }
    return acc;
}

function phaseTwo(ctx: Record<string, any>): number {
    let acc = 0;
    if (ctx.a || ctx.b) {
        acc += ctx["d"];
    }
    if (ctx["c"] && ctx.d) {
        acc += ctx.e;
    }
    if (ctx.b && ctx.e) {
        acc += ctx.a;
    }
    return acc;
}
"#;
    let bag_hits =
        check_cc_gauge_in_package(dir.path(), "src/bag.ts", ts_ctx_bag, DEFAULT_GAUGE_CC_LIMIT);
    assert!(
        bag_hits
            .iter()
            .any(|h| h.contains("loki/cc-gauge") && h.contains("runBag")),
        "TS context-bag helper smuggling must trigger cc-gauge: {bag_hits:?}"
    );
}

#[test]
fn cc_gauge_catches_shredded_helpers_in_rust() {
    let dir = tempfile::tempdir().expect("tempdir");
    let rs_shredded = r#"
pub fn orchestrate(a: i32, b: i32, c: i32, d: i32, flag: bool) -> (i32, i32) {
    let mut x = 0;
    let mut y = 0;
    if a > 0 {
        x = step_one(a, b, c, d, flag);
    }
    if b > 0 {
        y = step_two(a, b, c, d, flag);
    }
    (x, y)
}

fn step_one(a: i32, b: i32, c: i32, d: i32, flag: bool) -> i32 {
    if a > 0 && b > 0 && c > 0 {
        return 1;
    }
    if c > 0 || d > 0 {
        return 2;
    }
    if flag && a > d {
        return 3;
    }
    0
}

fn step_two(a: i32, b: i32, c: i32, d: i32, flag: bool) -> i32 {
    if a > 0 || b > 0 {
        return 4;
    }
    if c > 0 && d > 0 {
        return 5;
    }
    if flag || b > c {
        return 6;
    }
    0
}

#[cfg(test)]
mod tests {
    fn ignored_orchestrate(a: i32, b: i32, c: i32, d: i32, flag: bool) -> i32 {
        if a > 0 { ignored_a(a, b, c, d, flag) } else { ignored_b(a, b, c, d, flag) }
    }
    fn ignored_a(a: i32, b: i32, c: i32, d: i32, flag: bool) -> i32 {
        if a > 0 && b > 0 && c > 0 && d > 0 && flag { 1 } else { 0 }
    }
    fn ignored_b(a: i32, b: i32, c: i32, d: i32, flag: bool) -> i32 {
        if a > 0 || b > 0 || c > 0 || d > 0 || flag { 2 } else { 0 }
    }
}
"#;
    write_file(dir.path(), "src/pipeline.rs", rs_shredded);
    let hits = check_cc_gauge_in_package(
        dir.path(),
        "src/pipeline.rs",
        rs_shredded,
        DEFAULT_GAUGE_CC_LIMIT,
    );
    assert!(
        hits.iter().any(|h| h.contains("loki/cc-gauge")
            && h.contains("orchestrate")
            && h.contains("step_one")
            && h.contains("step_two")),
        "expected Rust cc-gauge finding: {hits:?}"
    );
    assert!(
        !hits.iter().any(|h| h.contains("ignored_orchestrate")),
        "#[cfg(test)] items must be excluded: {hits:?}"
    );

    let rs_impl_bag = r#"
struct Runner;

impl Runner {
    pub fn execute(&self, ctx: &Bag) -> i32 {
        let mut total = 0;
        if ctx.a > 0 {
            total += self.part_one(ctx);
        }
        if ctx.b > 0 {
            total += self.part_two(ctx);
        }
        total
    }

    fn part_one(&self, ctx: &Bag) -> i32 {
        let mut acc = 0;
        if ctx.a > 0 && ctx.b > 0 {
            acc += ctx.c;
        }
        if ctx.d > 0 || ctx.e > 0 {
            acc += ctx.a;
        }
        if ctx.c > 0 && ctx.e > 0 {
            acc += ctx.b;
        }
        if ctx.a > 0 && ctx.d > 0 {
            acc += ctx.e;
        }
        acc
    }

    fn part_two(&self, ctx: &Bag) -> i32 {
        let mut acc = 0;
        if ctx.a > 0 || ctx.b > 0 {
            acc += ctx.d;
        }
        if ctx.c > 0 && ctx.d > 0 {
            acc += ctx.e;
        }
        if ctx.b > 0 && ctx.e > 0 {
            acc += ctx.a;
        }
        acc
    }
}
"#;
    let impl_hits = check_cc_gauge("src/runner.rs", rs_impl_bag, DEFAULT_GAUGE_CC_LIMIT);
    assert!(
        impl_hits
            .iter()
            .any(|h| h.contains("loki/cc-gauge") && h.contains("Runner::execute")),
        "Rust impl method context-bag folding must trigger cc-gauge: {impl_hits:?}"
    );
}

#[test]
fn cc_gauge_catches_shredded_helpers_in_go() {
    let dir = tempfile::tempdir().expect("tempdir");
    let go_shredded = r#"
package worker

func Orchestrate(a, b, c, d int, flag bool) (int, int) {
	x := 0
	y := 0
	if a > 0 {
		x = stepOne(a, b, c, d, flag)
	}
	if b > 0 {
		y = stepTwo(a, b, c, d, flag)
	}
	return x, y
}

func stepOne(a, b, c, d int, flag bool) int {
	if a > 0 && b > 0 && c > 0 {
		return 1
	}
	if c > 0 || d > 0 {
		return 2
	}
	if flag && a > d {
		return 3
	}
	return 0
}

func stepTwo(a, b, c, d int, flag bool) int {
	if a > 0 || b > 0 {
		return 4
	}
	if c > 0 && d > 0 {
		return 5
	}
	if flag || b > c {
		return 6
	}
	return 0
}
"#;
    write_file(dir.path(), "worker/orchestrate.go", go_shredded);
    let hits = check_cc_gauge_in_package(
        dir.path(),
        "worker/orchestrate.go",
        go_shredded,
        DEFAULT_GAUGE_CC_LIMIT,
    );
    assert!(
        hits.iter().any(|h| h.contains("loki/cc-gauge")
            && h.contains("Orchestrate")
            && h.contains("stepOne")
            && h.contains("stepTwo")),
        "expected Go cc-gauge finding: {hits:?}"
    );
    assert!(
        check_cc_gauge_in_package(
            dir.path(),
            "worker/orchestrate_test.go",
            go_shredded,
            DEFAULT_GAUGE_CC_LIMIT,
        )
        .is_empty(),
        "Go test file must be skipped"
    );

    let go_receiver_bag = r#"
package worker

func (s *Service) Process(ctx map[string]int) int {
	total := 0
	if ctx["a"] > 0 {
		total += s.partOne(ctx)
	}
	if ctx["b"] > 0 {
		total += s.partTwo(ctx)
	}
	return total
}

func (s *Service) partOne(ctx map[string]int) int {
	acc := 0
	if ctx["a"] > 0 && ctx["b"] > 0 {
		acc += ctx["c"]
	}
	if ctx["d"] > 0 || ctx["e"] > 0 {
		acc += ctx["a"]
	}
	if ctx["c"] > 0 && ctx["e"] > 0 {
		acc += ctx["b"]
	}
	if ctx["a"] > 0 && ctx["d"] > 0 {
		acc += ctx["e"]
	}
	return acc
}

func (s *Service) partTwo(ctx map[string]int) int {
	acc := 0
	if ctx["a"] > 0 || ctx["b"] > 0 {
		acc += ctx["d"]
	}
	if ctx["c"] > 0 && ctx["d"] > 0 {
		acc += ctx["e"]
	}
	if ctx["b"] > 0 && ctx["e"] > 0 {
		acc += ctx["a"]
	}
	return acc
}
"#;
    let recv_hits = check_cc_gauge("worker/service.go", go_receiver_bag, DEFAULT_GAUGE_CC_LIMIT);
    assert!(
        recv_hits
            .iter()
            .any(|h| h.contains("loki/cc-gauge") && h.contains("Service::Process")),
        "Go receiver method context-bag folding must trigger cc-gauge: {recv_hits:?}"
    );

    let go_clean = r#"
package worker

func Price(order Order) int {
	return computePrice(order)
}

func computePrice(order Order) int {
	subtotal := order.Amount
	if subtotal > 100 {
		subtotal -= 10
	}
	if order.Vip {
		subtotal -= 5
	}
	if order.Tax > 0 {
		subtotal += order.Tax
	}
	return subtotal
}
"#;
    assert!(
        check_cc_gauge("worker/clean.go", go_clean, DEFAULT_GAUGE_CC_LIMIT).is_empty(),
        "narrow-cut >=7-sloc Go domain helper must not trigger cc-gauge"
    );
}

#[test]
fn wl_hash_find_package_clones_detects_sibling_clone_and_ignores_distinct_and_tests() {
    let dir = tempfile::tempdir().expect("tempdir");

    let target_ts = r#"
export function scoreOrders(records: Order[], threshold: number): number[] {
    const kept: number[] = [];
    let sum = 0;
    for (const item of records) {
        if (item.amount <= 0) {
            continue;
        }
        if (item.amount > threshold) {
            sum += item.amount;
        } else {
            sum += 1;
        }
        kept.push(sum);
    }
    return kept;
}

export function formatBanner(title: string, width: number): string {
    const clean = title.trim();
    if (clean.length >= width) {
        return clean.slice(0, width);
    }
    const pad = width - clean.length;
    const left = Math.floor(pad / 2);
    const right = pad - left;
    const prefix = " ".repeat(left);
    const suffix = " ".repeat(right);
    const merged = prefix + clean + suffix;
    return merged.toUpperCase();
}
"#;

    let sibling_clone_ts = r#"
export function scoreInvoices(entries: Invoice[], ceiling: number): number[] {
    const out: number[] = [];
    let running = 0;
    for (const row of entries) {
        if (row.amount <= 0) {
            continue;
        }
        if (row.amount > ceiling) {
            running += row.amount;
        } else {
            running += 1;
        }
        out.push(running);
    }
    return out;
}
"#;

    let sibling_distinct_ts = r##"
export function parseConfigLine(raw: string): Record<string, string> {
    const result: Record<string, string> = {};
    try {
        const trimmed = raw.trim();
        switch (trimmed[0]) {
            case "#":
                return result;
            case "[":
                result["section"] = trimmed;
                return result;
            default:
                result["value"] = trimmed;
                return result;
        }
    } catch (err) {
        result["error"] = String(err);
        return result;
    }
}
"##;

    write_file(dir.path(), "pkg/orders.ts", target_ts);
    write_file(dir.path(), "pkg/invoices.ts", sibling_clone_ts);
    write_file(dir.path(), "pkg/config.ts", sibling_distinct_ts);
    write_file(dir.path(), "pkg/orders.test.ts", sibling_clone_ts);
    write_file(dir.path(), "pkg/other.rs", sibling_clone_ts);

    let hits = find_package_clones(dir.path(), "pkg/orders.ts", target_ts);
    assert_eq!(
        hits.len(),
        1,
        "expected exactly 1 package clone hint: {hits:?}"
    );
    assert!(
        hits[0].contains("loki/package-clone")
            && hits[0].contains("scoreOrders")
            && hits[0].contains("scoreInvoices")
            && hits[0].contains("pkg/invoices.ts"),
        "unexpected package-clone hint: {hits:?}"
    );

    assert!(
        find_package_clones(dir.path(), "pkg/config.ts", sibling_distinct_ts).is_empty(),
        "distinct sibling function must not trigger package-clone"
    );

    let test_only_dir = tempfile::tempdir().expect("tempdir");
    write_file(test_only_dir.path(), "pkg/orders.ts", target_ts);
    write_file(
        test_only_dir.path(),
        "pkg/invoices.test.ts",
        sibling_clone_ts,
    );
    write_file(test_only_dir.path(), "pkg/invoices.js", sibling_clone_ts);
    assert!(
        find_package_clones(test_only_dir.path(), "pkg/orders.ts", target_ts).is_empty(),
        "test siblings and different-extension siblings must be ignored"
    );
    assert!(
        find_package_clones(dir.path(), "pkg/orders.test.ts", target_ts).is_empty(),
        "test target path must be skipped"
    );
}
