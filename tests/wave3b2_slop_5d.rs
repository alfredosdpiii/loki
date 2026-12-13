use loki::proc::Deadline;
use loki::slop::slop_measure;
use std::process::Command;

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
            "def {prefix}_op_{i}(x: int, ctx: AppContext) -> int:\n\
             \x20\x20\x20\x20_c = ctx.tenant_id\n\
             {cross}{}\n\
             \x20\x20\x20\x20if x > 0:\n\
             \x20\x20\x20\x20\x20\x20\x20\x20return {prefix}_op_{next}(x, ctx) + {prefix}_op_{prev}(x, ctx)\n\
             \x20\x20\x20\x20return x\n\n",
            pad_py_body(prefix, 20),
        ));
    }
    out
}

#[test]
fn clean_well_factored_code_scores_zero_with_no_breach_floor() {
    let dir = tempfile::tempdir().unwrap();
    let files = vec![
        (
            "src/math.py".to_string(),
            concat!(
                "def add(a: int, b: int) -> int:\n",
                "    return a + b\n\n",
                "def _format_label(name: str, count: int) -> str:\n",
                "    return f'{name}: {count}'\n\n",
                "def render_badge(name: str, count: int) -> str:\n",
                "    if count <= 0:\n",
                "        return name\n",
                "    return _format_label(name, count)\n",
            )
            .to_string(),
        ),
        (
            "tests/test_math.py".to_string(),
            "from src.math import add, _format_label\n\ndef test_add():\n    assert add(1, 2) == 3\n    assert _format_label('ok', 1) == 'ok: 1'\n"
                .to_string(),
        ),
    ];

    let report = slop_measure(dir.path(), &files, Deadline::none()).expect("slop_measure");
    assert_eq!(report["index"], 0, "clean code should score 0: {report}");
    assert_eq!(
        report["breach_floor"], 0,
        "clean code should have breach_floor == 0: {report}"
    );
    for dim in [
        "complexity-erosion",
        "fragmentation",
        "cohesion",
        "duplication",
        "boundary-integrity",
    ] {
        assert_eq!(
            report["dimensions"][dim]["points"].as_f64().unwrap(),
            0.0,
            "expected {dim} points == 0.0: {report}"
        );
        assert!(
            !report["dimensions"][dim]["breach"].as_bool().unwrap(),
            "expected {dim} breach == false: {report}"
        );
        assert_eq!(
            report["contributions"][dim].as_f64().unwrap(),
            0.0,
            "expected {dim} contribution == 0.0: {report}"
        );
    }
    assert!(report["metrics"].is_object());
    assert!(report["hotspots"].is_array());
    assert!(report["clone_groups"].is_array());
    assert!(report["import_cycles"].is_array());
}

#[test]
fn compliance_shaped_lasagna_scores_materially_above_zero() {
    let dir = tempfile::tempdir().unwrap();
    // Low raw CC in every function, 0 clones, 0 import cycles,
    // but high single-use micro-helper fraction + dummy table params + lossy error swallows.
    let lasagna = concat!(
        "def _step_a(x):\n",
        "    return x.strip()\n\n",
        "def _step_b(x):\n",
        "    return x.lower()\n\n",
        "def _step_c(x):\n",
        "    return x.replace(' ', '-')\n\n",
        "def _step_d(x):\n",
        "    return x[:40]\n\n",
        "def _step_e(x):\n",
        "    return x.rstrip('-')\n\n",
        "def _step_f(x):\n",
        "    return x.lstrip('-')\n\n",
        "def _handle_alpha(ctx, _unused_tok, _unused_pos):\n",
        "    try:\n",
        "        return int(ctx)\n",
        "    except Exception:\n",
        "        return 0\n\n",
        "def _handle_beta(ctx, _unused_tok, _unused_pos):\n",
        "    try:\n",
        "        return int(ctx) + 1\n",
        "    except Exception:\n",
        "        return 0\n\n",
        "TABLE = {\n",
        "    'a': _handle_alpha,\n",
        "    'b': _handle_beta,\n",
        "}\n\n",
        "def run_pipeline(raw, kind):\n",
        "    v = _step_f(_step_e(_step_d(_step_c(_step_b(_step_a(raw))))))\n",
        "    fn = TABLE.get(kind)\n",
        "    if fn is not None:\n",
        "        return fn(v, None, 0)\n",
        "    return v\n",
    );
    let files = vec![("src/lasagna.py".to_string(), lasagna.to_string())];

    let report = slop_measure(dir.path(), &files, Deadline::none()).expect("slop_measure");
    let index = report["index"].as_i64().unwrap();
    let frag_pts = report["dimensions"]["fragmentation"]["points"]
        .as_f64()
        .unwrap();
    let integ_pts = report["dimensions"]["boundary-integrity"]["points"]
        .as_f64()
        .unwrap();

    assert_eq!(report["metrics"]["eroded_functions"], 0);
    assert_eq!(report["metrics"]["clone_groups"], 0);
    assert_eq!(report["metrics"]["cycle_groups"], 0);
    assert!(
        index >= 15,
        "compliance-shaped lasagna must score materially > 0, got index={index}: {report}"
    );
    assert!(
        frag_pts > 0.0,
        "expected fragmentation points > 0, got {frag_pts}: {report}"
    );
    assert!(
        integ_pts > 0.0,
        "expected boundary-integrity points > 0, got {integ_pts}: {report}"
    );
    assert!(
        report["metrics"]["micro_helpers"].as_u64().unwrap() > 0,
        "expected micro_helpers > 0: {report}"
    );
    assert!(
        report["metrics"]["dummy_table_params"].as_u64().unwrap() > 0,
        "expected dummy_table_params > 0: {report}"
    );
    assert!(
        report["metrics"]["lossy_swallows"].as_u64().unwrap() > 0,
        "expected lossy_swallows > 0: {report}"
    );
}

#[test]
fn single_file_monolith_raises_cohesion_dimension() {
    let dir = tempfile::tempdir().unwrap();
    let mut monolith = String::from(
        "class AppContext:\n    tenant_id: str = ''\n    region: str = ''\n    trace_id: str = ''\n\n",
    );
    monolith.push_str(&build_py_subsystem("billing", None));
    monolith.push_str(&build_py_subsystem("inventory", None));
    monolith.push_str(&build_py_subsystem(
        "shipping",
        Some("inventory_op_0(x, ctx)"),
    ));
    monolith.push_str(
        "def run_pipeline(x: int, ctx: AppContext) -> int:\n\
         \x20\x20\x20\x20a = billing_op_0(x, ctx)\n\
         \x20\x20\x20\x20b = billing_op_1(a, ctx)\n\
         \x20\x20\x20\x20c = inventory_op_0(b, ctx)\n\
         \x20\x20\x20\x20d = inventory_op_1(c, ctx)\n\
         \x20\x20\x20\x20e = shipping_op_0(d, ctx)\n\
         \x20\x20\x20\x20return e\n",
    );
    let files = vec![("src/monolith.py".to_string(), monolith)];

    let report = slop_measure(dir.path(), &files, Deadline::none()).expect("slop_measure");
    let cohesion_pts = report["dimensions"]["cohesion"]["points"].as_f64().unwrap();
    assert_eq!(report["metrics"]["cycle_groups"], 0);
    assert_eq!(report["metrics"]["monolith_files"], 1);
    assert!(
        cohesion_pts > 0.0,
        "single-file monolith must raise cohesion > 0, got {cohesion_pts}: {report}"
    );
    assert!(
        report["index"].as_i64().unwrap() > 0,
        "single-file monolith must raise index > 0: {report}"
    );
}

#[test]
fn bumpy_road_function_raises_complexity_erosion() {
    let dir = tempfile::tempdir().unwrap();
    // 2 separate deep nesting bumps (depth >= 3) with raw CC <= 10.
    let bumpy = concat!(
        "def process_batches(batches, flags):\n",
        "    out = []\n",
        "    for batch in batches:\n",
        "        for item in batch:\n",
        "            if item > 0:\n",
        "                out.append(item)\n",
        "    total = 0\n",
        "    for flag in flags:\n",
        "        if flag:\n",
        "            for val in out:\n",
        "                total += val\n",
        "    return total\n",
    );
    let files = vec![("src/bumpy.py".to_string(), bumpy.to_string())];

    let report = slop_measure(dir.path(), &files, Deadline::none()).expect("slop_measure");
    let cc_pts = report["dimensions"]["complexity-erosion"]["points"]
        .as_f64()
        .unwrap();
    assert_eq!(report["metrics"]["eroded_functions"], 0);
    assert_eq!(report["metrics"]["bumpy_road_functions"], 1);
    assert!(
        cc_pts > 0.0,
        "bumpy-road function must raise complexity-erosion > 0, got {cc_pts}: {report}"
    );
    assert!(
        report["index"].as_i64().unwrap() > 0,
        "bumpy-road function must raise index > 0: {report}"
    );
}

#[test]
fn red_single_dimension_breach_triggers_non_compensatory_floor() {
    let dir = tempfile::tempdir().unwrap();
    // Trigger a red breach in boundary-integrity alone (all other 4 dimensions == 0).
    let integrity_breach = concat!(
        "def load_a(raw):\n",
        "    try:\n",
        "        return int(raw)\n",
        "    except Exception:\n",
        "        return 0\n\n",
        "def load_b(raw):\n",
        "    try:\n",
        "        return float(raw)\n",
        "    except Exception:\n",
        "        return 0.0\n\n",
        "def load_c(raw):\n",
        "    try:\n",
        "        return str(raw).strip()\n",
        "    except Exception:\n",
        "        return ''\n\n",
        "def load_d(raw):\n",
        "    try:\n",
        "        return bool(int(raw))\n",
        "    except Exception:\n",
        "        return False\n",
    );
    let files = vec![("src/swallows.py".to_string(), integrity_breach.to_string())];

    let report = slop_measure(dir.path(), &files, Deadline::none()).expect("slop_measure");
    let integ_dim = &report["dimensions"]["boundary-integrity"];
    let integ_pts = integ_dim["points"].as_f64().unwrap();
    let breach_floor = report["breach_floor"].as_i64().unwrap();
    let index = report["index"].as_i64().unwrap();
    let weighted_sum: f64 = report["contributions"]
        .as_object()
        .unwrap()
        .values()
        .filter_map(|v| v.as_f64())
        .sum();

    assert!(
        integ_pts >= 60.0,
        "expected boundary-integrity points >= 60.0, got {integ_pts}: {report}"
    );
    assert_eq!(integ_dim["breach"], true);
    assert_eq!(
        breach_floor,
        (integ_pts * 0.5).round() as i64,
        "expected breach_floor == round(max_red_points * 0.5): {report}"
    );
    assert!(breach_floor > 0);
    assert!(
        index >= breach_floor,
        "expected index ({index}) >= breach_floor ({breach_floor}): {report}"
    );
    assert!(
        (index as f64) > weighted_sum,
        "non-compensatory floor should lift index ({index}) above weighted sum ({weighted_sum}): {report}"
    );

    // Also verify human-readable CLI output prints all 5 dimensions and breach-floor.
    std::fs::create_dir_all(dir.path().join("src")).unwrap();
    std::fs::write(dir.path().join("src/swallows.py"), integrity_breach).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_loki"))
        .args(["--root", dir.path().to_str().unwrap(), "slop"])
        .output()
        .expect("loki slop");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    for label in [
        "complexity-erosion",
        "fragmentation",
        "cohesion",
        "duplication",
        "boundary-integrity",
        "breach-floor",
    ] {
        assert!(
            stdout.contains(label),
            "expected CLI output to contain `{label}`, got:\n{stdout}"
        );
    }
}
