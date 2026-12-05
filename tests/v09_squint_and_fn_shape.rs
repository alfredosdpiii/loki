use loki::fn_shape_model::{FnSample, FnVerdict, MaskedRidgeModel};
use loki::py;
use loki::role_knn::LangFamily;
use loki::shape::extract_shapes;
use loki::squint_jepa::{
    LATENT_DIM, SquintJepaModel, SquintVerdict, extract_line_profile, representation_health,
};

fn make_clean_fn(repo: &str, path: &str, idx: usize) -> FnSample {
    let body = format!(
        concat!(
            "def clean_worker_{idx}(items, limit):\n",
            "    total = 0\n",
            "    for item in items:\n",
            "        if item > limit:\n",
            "            total += item\n",
            "        else:\n",
            "            total += 1\n",
            "    adjusted = total + {idx}\n",
            "    if adjusted < 0:\n",
            "        return 0\n",
            "    return adjusted\n",
        ),
        idx = idx
    );
    let shape = extract_shapes(&body).into_iter().next().expect("shape");
    FnSample::from_shape(repo, path, &shape)
}

#[test]
fn masked_ridge_flags_slop() {
    let train: Vec<FnSample> = (0..40)
        .map(|idx| make_clean_fn("human_a", "src/core.py", idx))
        .collect();
    let cal: Vec<FnSample> = (0..25)
        .map(|idx| make_clean_fn("human_cal", "src/cal.py", idx))
        .collect();

    let mut model = MaskedRidgeModel::fit_default(&train);
    model.calibrate_mondrian(&cal, 0.05);

    let json = model.to_json().expect("serialize");
    let loaded = MaskedRidgeModel::from_json(&json).expect("deserialize");

    let uncalibrated = loaded.evaluate(LangFamily::Other, 15, &train[0].features);
    assert!(matches!(uncalibrated, FnVerdict::Abstain { .. }));

    let slop_code = concat!(
        "def arrow_slop(a, b, c, d, e, f):\n",
        "    if a:\n",
        "        if b:\n",
        "            if c:\n",
        "                if d:\n",
        "                    if e:\n",
        "                        try:\n",
        "                            for x in f:\n",
        "                                for y in x:\n",
        "                                    if y > 0:\n",
        "                                        return y\n",
        "                        except Exception:\n",
        "                            return 0\n",
        "    return 0\n",
    );
    let slop_shape = extract_shapes(slop_code)
        .into_iter()
        .next()
        .expect("slop shape");
    let slop_sample = FnSample::from_shape("agent", "src/slop.py", &slop_shape);
    let verdict = loaded.evaluate(LangFamily::Python, slop_shape.sloc, &slop_sample.features);
    assert!(
        matches!(verdict, FnVerdict::Anomalous { .. }),
        "expected Anomalous for arrow_slop, got {verdict:?}"
    );
}

#[test]
fn squint_jepa_roundtrip() {
    let mut model = SquintJepaModel::new_init(7);
    let sample_code = concat!(
        "pub fn compute(items: &[i32]) -> i32 {\n",
        "    let mut acc = 0;\n",
        "    for item in items {\n",
        "        if *item > 0 {\n",
        "            acc += *item;\n",
        "        } else {\n",
        "            acc -= 1;\n",
        "        }\n",
        "    }\n",
        "    if acc < 0 {\n",
        "        return 0;\n",
        "    }\n",
        "    acc\n",
        "}\n",
    );
    let lines = py::splitlines(sample_code, false);
    let profile = extract_line_profile(&lines);
    assert_eq!(profile.len(), lines.len());

    let cal_items: Vec<_> = (0..20)
        .map(|_| (LangFamily::Rust, profile.clone()))
        .collect();
    model.calibrate_mondrian(&cal_items, 0.05);

    let json = model.to_json().expect("serialize squint");
    let loaded = SquintJepaModel::from_json(&json).expect("deserialize squint");

    let rust_verdict = loaded.evaluate(LangFamily::Rust, &lines);
    assert!(matches!(rust_verdict, SquintVerdict::Covered { .. }));

    let other_verdict = loaded.evaluate(LangFamily::Other, &lines);
    assert!(matches!(other_verdict, SquintVerdict::Abstain { .. }));

    let mut orthogonal = Vec::new();
    for idx in 0..LATENT_DIM {
        let mut unit = [0.0f32; LATENT_DIM];
        unit[idx] = 1.0;
        orthogonal.push(unit);
    }
    let (eff_rank, off_corr) = representation_health(&orthogonal);
    assert!(eff_rank > 14.0, "expected near-full rank, got {eff_rank}");
    assert!(
        off_corr < 0.15,
        "expected low off-diag corr, got {off_corr}"
    );
}

#[test]
fn embedded_advisories_flag_slop() {
    let slop_py = concat!(
        "def handle_event(req, cfg, ctx, state, flags):\n",
        "    total = 0\n",
        "    if req is not None:\n",
        "        if cfg is not None:\n",
        "            if ctx is not None:\n",
        "                if state is not None:\n",
        "                    if flags is not None:\n",
        "                        try:\n",
        "                            for item in req:\n",
        "                                for sub in item:\n",
        "                                    if sub > 0:\n",
        "                                        total += sub\n",
        "                        except Exception:\n",
        "                            pass\n",
        "    return total\n",
    );
    let fn_notes = loki::fn_shape_model::check_fn_shape_outliers("src/event.py", slop_py);
    assert!(
        fn_notes
            .iter()
            .any(|note| note.contains("loki/fn-shape-outlier")),
        "expected fn-shape-outlier advisory, got {fn_notes:?}"
    );

    let squint_notes = loki::squint_jepa::check_squint_anomalies("src/event.py", slop_py);
    assert!(
        squint_notes
            .iter()
            .any(|note| note.contains("loki/squint-anomaly")),
        "expected squint-anomaly advisory, got {squint_notes:?}"
    );

    assert!(
        loki::fn_shape_model::check_fn_shape_outliers("tests/test_event.py", slop_py).is_empty()
    );
    assert!(loki::squint_jepa::check_squint_anomalies("tests/test_event.py", slop_py).is_empty());
    assert!(loki::fn_shape_model::check_fn_shape_outliers("src/event.go", slop_py).is_empty());
    assert!(loki::squint_jepa::check_squint_anomalies("src/event.go", slop_py).is_empty());
}

#[test]
fn shape_extracts_async_ts_functions() {
    let ts_code = concat!(
        "export async function handleWebhook(req: string): Promise<string> {\n",
        "  if (!req) { return 'bad'; }\n",
        "  return req;\n",
        "}\n",
        "async function helperSync(x: number): Promise<number> {\n",
        "  return x + 1;\n",
        "}\n",
    );
    let names: Vec<String> = extract_shapes(ts_code)
        .into_iter()
        .map(|shape| shape.name)
        .collect();
    assert_eq!(names, vec!["handleWebhook", "helperSync"]);
}

#[test]
fn wl_hash_flags_clones() {
    let cloned_py = concat!(
        "def process_orders(orders, limit):\n",
        "    total = 0\n",
        "    for order in orders:\n",
        "        if order > limit:\n",
        "            total += order\n",
        "        else:\n",
        "            total += 1\n",
        "    if total < 0:\n",
        "        return 0\n",
        "    result = total * 2\n",
        "    return result\n",
        "\n",
        "def compute_invoices(invoices, cap):\n",
        "    acc = 0\n",
        "    for inv in invoices:\n",
        "        if inv > cap:\n",
        "            acc += inv\n",
        "        else:\n",
        "            acc += 1\n",
        "    if acc < 0:\n",
        "        return 0\n",
        "    final_val = acc * 2\n",
        "    return final_val\n",
    );
    let notes = loki::wl_hash::find_intra_file_clones("src/billing.py", cloned_py);
    assert!(
        notes
            .iter()
            .any(|note| note.contains("loki/wl-structural-clone")),
        "expected wl-structural-clone advisory, got {notes:?}"
    );
    assert!(loki::wl_hash::find_intra_file_clones("tests/test_billing.py", cloned_py).is_empty());
}
