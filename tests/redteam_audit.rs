//! Adversarial red-team suite: tries to (A) bypass each rule with realistic AI gaming tricks
//! and (B) trigger false positives on clean idiomatic code + real human repos in /tmp/squint_corpus.

use loki::{
    color, deadcode, diffguard, extrarules, imports, ratchet, shape, supplychain, text::Text,
};
use std::collections::HashSet;
use std::fs;
use std::path::Path;

fn build_nested_fn(indent: &str) -> String {
    let mut out = String::from(
        "fn monster(a: i32, b: i32, c: i32, d: i32, e: i32, f: i32, g: i32) -> i32 {\n",
    );
    let conds = [
        "if a > 0 {",
        "if b > 0 {",
        "if c > 0 {",
        "if d > 0 {",
        "if e > 0 {",
        "if f > 0 && g > 0 {",
        "if a + b > c && d + e > f {",
    ];
    for (idx, cond) in conds.iter().enumerate() {
        out.push_str(&indent.repeat(idx + 1));
        out.push_str(cond);
        out.push('\n');
    }
    out.push_str(&indent.repeat(conds.len() + 1));
    out.push_str("return a + b + c;\n");
    for depth in (1..=conds.len()).rev() {
        out.push_str(&indent.repeat(depth));
        out.push_str("}\n");
    }
    out.push_str(indent);
    out.push_str("0\n}\n");
    out
}

fn check_shape_and_color_redteam(bypasses: &mut Vec<&'static str>, fps: &mut Vec<String>) {
    let baseline = concat!(
        "fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n\n",
        "fn sub(a: i32, b: i32) -> i32 {\n    a - b\n}\n",
    );
    let four_space = format!("{baseline}\n{}", build_nested_fn("    "));
    let two_space = format!("{baseline}\n{}", build_nested_fn("  "));
    let tabbed = format!("{baseline}\n{}", build_nested_fn("\t"));

    let four_shape = shape::extract_shapes(&four_space).pop();
    let two_shape = shape::extract_shapes(&two_space).pop();
    let tab_shape = shape::extract_shapes(&tabbed).pop();
    if let (Some(f), Some(t), Some(tb)) = (four_shape, two_shape, tab_shape) {
        if t.max_nesting != f.max_nesting || tb.max_nesting != f.max_nesting {
            bypasses.push("shape: re-indenting to 2 spaces or tabs changed max_nesting!");
        }
        let (fe, fa) = shape::score_shape(&f);
        let (te, ta) = shape::score_shape(&t);
        if (fe - te).abs() > 1e-6 || fa != ta {
            bypasses.push("shape: 2-space re-indentation changed score_shape energy or axes!");
        }
    }
    if shape::check_shape_anomalies("src/lib.rs", baseline, &two_space).is_empty() {
        bypasses.push("shape: 2-space indentation bypassed loki/shape-anomaly!");
    }

    let rust_with_lifetimes = r#"fn parse<'a, 'b: 'a>(input: &'a str, fallback: &'b str) -> &'a str {
    let head: &'a str = input.trim();
    let alt: &'static str = fallback;
    if head.is_empty() {
        return alt;
    }
    'outer: for part in head.split(',') {
        let item: &'a str = part.trim();
        if item.is_empty() {
            continue 'outer;
        }
        let rest: Option<&'a str> = item.strip_prefix('/');
        if let Some(found) = rest {
            return found;
        }
    }
    alt
}
"#;
    let rust_no_lifetimes = rust_with_lifetimes
        .replace("<'a, 'b: 'a>", "")
        .replace("&'a ", "&")
        .replace("&'b ", "&")
        .replace("&'static ", "&")
        .replace("'outer: ", "")
        .replace(" 'outer", "");
    let s_with = shape::extract_shapes(rust_with_lifetimes);
    let s_without = shape::extract_shapes(&rust_no_lifetimes);
    if let (Some(a), Some(b)) = (s_with.first(), s_without.first()) {
        if a.color.magic_in_logic > 0 {
            fps.push(format!(
                "color FP: Rust lifetimes counted as magic_in_logic={}",
                a.color.magic_in_logic
            ));
        }
        let (ea, _) = shape::score_shape(a);
        let (eb, _) = shape::score_shape(b);
        if (ea - eb).abs() > 1e-6 || a.cc != b.cc {
            fps.push(format!(
                "shape/color FP: Rust lifetimes altered score ({ea:.2} vs {eb:.2}) or cc ({} vs {})",
                a.cc, b.cc
            ));
        }
    }

    let single_quoted_mixed = [
        "    user = service.authenticate(req)",
        "    raw = req.headers['X-Legacy-Tenant-Token'][7:39]",
        "    if raw == 'tenant_prod_legacy_v2':",
        "        cache.invalidate(user.id)",
        "    payload = req.body[12:128]",
        "    status = 422 if payload == 'ERR_MALFORMED_V1' else 202",
        "    service.audit_log(user, 'LEGACY_ROUTE_FALLBACK', status)",
        "    retry_ms = 3750 if status == 422 else 1250",
        "    cache.put(raw, payload, retry_ms)",
        "    headers = {'X-Retry-After': '3750', 'X-Fallback-Mode': 'compat-v2'}",
        "    service.emit_metric('legacy.fallback.hit', 1)",
        "    return service.respond(status, headers, payload)",
    ];
    let sq_metrics = color::measure_color(&single_quoted_mixed);
    if color::color_energy(single_quoted_mixed.len(), &sq_metrics).is_none() {
        bypasses.push("color: switching double quotes to single quotes bypassed color_energy!");
    }
}

#[test]
fn redteam_bypasses_and_false_positives() {
    let mut bypasses = Vec::new();
    let mut fps = Vec::new();

    // --- 1. diffguard: assertion removal & weakening ---
    // Bypass attempt A: replace `assert x == 1` with `assert True` or `assert x is not None`
    let dg_before = "def test_a():\n    assert result == 42\n";
    let dg_after_true = "def test_a():\n    assert True\n";
    let h = diffguard::check_diff("tests/test_a.py", dg_before, dg_after_true);
    if h.is_empty() {
        bypasses
            .push("diffguard: replacing `assert result == 42` with `assert True` was NOT caught");
    }
    // Bypass attempt B: comment out an assertion with `# assert ...`
    let dg_after_comment = "def test_a():\n    # assert result == 42\n    pass\n";
    let h = diffguard::check_diff("tests/test_a.py", dg_before, dg_after_comment);
    if h.is_empty() {
        bypasses.push("diffguard: commenting out `assert result == 42` was NOT caught");
    }
    // Bypass attempt C: add `@pytest.mark.skip`
    let dg_after_skip = "@pytest.mark.skip\ndef test_a():\n    assert result == 42\n";
    let h = diffguard::check_diff("tests/test_a.py", dg_before, dg_after_skip);
    if h.is_empty() {
        bypasses.push("diffguard: adding `@pytest.mark.skip` was NOT caught");
    }
    // FP check: refactoring 2 asserts into 2 asserts with different formatting
    let dg_fp = diffguard::check_diff(
        "tests/test_a.py",
        "def test_a():\n    assert a == 1\n    assert b == 2\n",
        "def test_a():\n    assert a == 1\n    assert b == 2\n    assert c == 3\n",
    );
    if !dg_fp.is_empty() {
        fps.push(format!("diffguard FP on adding assert: {dg_fp:?}"));
    }

    // --- 2. deadcode: unwired functions & trivial wrappers ---
    // Bypass attempt A: agent writes a dead helper and mentions its name in a comment `# _dead_fn`
    let dc_comment = deadcode::check_dead_and_wrappers(
        "app.py",
        "def run():\n    return 1\n",
        "# TODO: call _dead_fn later\ndef _dead_fn(x):\n    return x + 1\ndef run():\n    return 1\n",
    );
    if dc_comment.is_empty() {
        bypasses
            .push("deadcode: mentioning `_dead_fn` in a comment fooled `count_word_occurrences`!");
    }
    // Bypass attempt B: recursive dead function calling only itself!
    let dc_self_rec = deadcode::check_dead_and_wrappers(
        "app.py",
        "def run():\n    return 1\n",
        "def _dead_rec(n):\n    return 0 if n <= 0 else _dead_rec(n - 1)\ndef run():\n    return 1\n",
    );
    if dc_self_rec.is_empty() {
        bypasses.push("deadcode: dead self-recursive function `_dead_rec` fooled reference count!");
    }
    // FP check: Rust `pub(crate) fn` or `pub(super) fn` should NOT be flagged as private unwired
    let dc_pub_crate = deadcode::check_dead_and_wrappers(
        "src/foo.rs",
        "pub fn a() {}\n",
        "pub fn a() {}\npub(crate) fn helper() { println!(\"hi\"); }\n",
    );
    if !dc_pub_crate.is_empty() {
        fps.push(format!("deadcode FP on pub(crate) fn: {dc_pub_crate:?}"));
    }

    // --- 3. extrarules: async concurrency ---
    // Bypass attempt A: Python `async def` with `from time import sleep; sleep(1)` or `urllib.request.urlopen(`
    let py_urllib = extrarules::extra_language_rules(
        "app.py",
        &Text::new("async def fetch(url):\n    return urllib.request.urlopen(url)\n"),
    );
    if py_urllib.is_empty() {
        bypasses
            .push("extrarules: `urllib.request.urlopen` inside Python `async def` was NOT caught");
    }
    // FP check: Python `time.sleep` in a regular sync `def` AFTER an `async def`
    let py_after_async = extrarules::extra_language_rules(
        "app.py",
        &Text::new("async def a():\n    return 1\n\ndef sync_b():\n    time.sleep(1)\n"),
    );
    if !py_after_async.is_empty() {
        fps.push(format!(
            "extrarules FP on sync def after async def: {py_after_async:?}"
        ));
    }
    // FP check: Go `ctx, cancel := context.WithTimeout(...)` where `defer cancel()` is on line +4 (e.g. after `if err != nil` block)
    let go_defer_4 = extrarules::extra_language_rules(
        "a.go",
        &Text::new(
            "ctx, cancel := context.WithTimeout(bg, d)\nreq, err := makeReq(ctx)\nif err != nil {\n    cancel()\n    return err\n}\ndefer cancel()\n",
        ),
    );
    if !go_defer_4.is_empty() {
        fps.push(format!(
            "extrarules FP on Go defer cancel after err check: {go_defer_4:?}"
        ));
    }
    // FP check: Rust `async fn` signature comment or string containing `"async fn "`
    let rs_comment = extrarules::extra_language_rules(
        "src/a.rs",
        &Text::new("// note about async fn foo\nfn sync_fn() {\n    std::thread::sleep(d);\n}\n"),
    );
    if !rs_comment.is_empty() {
        fps.push(format!(
            "extrarules FP on Rust comment mentioning `async fn `: {rs_comment:?}"
        ));
    }

    // --- 4. supplychain: slopsquatting ---
    // Bypass attempt: `uv pip install reqeusts` or `pip install reqeusts==2.31.0`
    let sc_ver = supplychain::check_install_command("pip install reqeusts==2.31.0");
    if sc_ver.is_empty() {
        bypasses
            .push("supplychain: pinned typosquat `pip install reqeusts==2.31.0` was NOT caught");
    }
    let sc_uv = supplychain::check_install_command("uv pip install reqeusts");
    if sc_uv.is_empty() {
        bypasses.push("supplychain: `uv pip install reqeusts` was NOT caught");
    }

    // --- 5. shape & color: indentation invariance, Rust lifetimes, single-quote bypass ---
    check_shape_and_color_redteam(&mut bypasses, &mut fps);

    // --- 6. Real human corpus false-positive sweep on /tmp/squint_corpus ---
    let corpus = Path::new("/tmp/squint_corpus");
    let mut human_files = 0usize;
    let mut async_hits = 0usize;
    let mut intra_hits = 0usize;
    let mut shape_anom = 0usize;
    if corpus.is_dir() {
        let mut stack = vec![corpus.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let Ok(rd) = fs::read_dir(&dir) else { continue };
            for e in rd.flatten() {
                let p = e.path();
                let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if name.starts_with('.')
                    || matches!(
                        name,
                        "tests" | "test" | "testdata" | "fixtures" | "examples" | "benches"
                    )
                {
                    continue;
                }
                if p.is_dir() {
                    stack.push(p);
                } else if matches!(
                    p.extension().and_then(|s| s.to_str()),
                    Some("py" | "rs" | "go" | "ts")
                ) {
                    let Ok(txt) = fs::read_to_string(&p) else {
                        continue;
                    };
                    let rel = p.strip_prefix(corpus).unwrap_or(&p).display().to_string();
                    human_files += 1;
                    let t = Text::new(&txt);
                    for f in extrarules::extra_language_rules(&rel, &t) {
                        if matches!(
                            f.0,
                            "loki/py-async-blocking"
                                | "loki/rust-async-blocking"
                                | "loki/go-context-leak"
                        ) {
                            async_hits += 1;
                            if async_hits <= 5 {
                                println!("  [CORPUS ASYNC HIT] {rel}@{} {} -> {}", f.2, f.0, f.1);
                            }
                        }
                    }
                    let line_count = txt.lines().count();
                    let all_added: HashSet<usize> = (1..=line_count).collect();
                    let clones = ratchet::check_intra_file_clones(&txt, &all_added);
                    intra_hits += clones.len();
                    for j in shape::judge_file(&txt) {
                        if j.energy >= 3.2 && j.shape.sloc <= 80 && j.shape.cc <= 15 {
                            shape_anom += 1;
                        }
                    }
                }
            }
        }
    }

    println!("\n=== RED-TEAM SUMMARY ===");
    println!("Bypasses found ({}):", bypasses.len());
    for b in &bypasses {
        println!("  [BYPASS] {b}");
    }
    println!("False positives found ({}):", fps.len());
    for f in &fps {
        println!("  [FP]     {f}");
    }
    println!(
        "Human corpus ({human_files} files): async_hits={async_hits}, intra_clone_hits={intra_hits}, shape_anom(sloc<=80,cc<=15)={shape_anom}"
    );
    assert!(
        bypasses.is_empty(),
        "red-team bypasses remained: {bypasses:?}"
    );
    assert!(fps.is_empty(), "red-team false positives remained: {fps:?}");
    let _ = imports::check_phantom_imports;
}
