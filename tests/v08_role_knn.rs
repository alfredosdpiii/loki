use loki::graph_jepa::NODE_DIM;
use loki::role_knn::AbstainReason;
use loki::role_knn::GalleryEntry;
use loki::role_knn::LangFamily;
use loki::role_knn::ModuleRole;
use loki::role_knn::RoleKnnModel;
use loki::role_knn::RoleVerdict;
use loki::role_knn::format_role_explanation;

fn make_entry(repo: &str, path: &str, role: ModuleRole, base: f32) -> GalleryEntry {
    let mut features = [base; NODE_DIM];
    features[1] = 0.15;
    features[13] = 0.05;
    GalleryEntry {
        repo: repo.into(),
        rel_path: path.into(),
        lang: LangFamily::TsJs,
        role,
        features,
    }
}

#[test]
fn abstains_on_sparse_stratum() {
    let gallery = vec![make_entry("r1", "src/a.ts", ModuleRole::Facade, 1.0)];
    let model = RoleKnnModel::fit_gallery(&gallery, 60);
    let verdict = model.evaluate(LangFamily::TsJs, ModuleRole::Facade, &[1.0; NODE_DIM], None);
    assert!(matches!(
        verdict,
        RoleVerdict::Abstain {
            reason: AbstainReason::InsufficientPeers,
            ..
        }
    ));
}

#[test]
fn mondrian_explains_outlier() {
    let mut gallery = Vec::new();
    for repo_idx in 0..3 {
        for item in 0..5 {
            let repo = format!("repo_{repo_idx}");
            let path = format!("src/mod_{item}.ts");
            let jitter = (item as f32) * 0.05;
            gallery.push(make_entry(
                &repo,
                &path,
                ModuleRole::CoreLogic,
                1.0 + jitter,
            ));
        }
    }

    let mut cal = Vec::new();
    for item in 0..10 {
        let jitter = (item as f32) * 0.04;
        cal.push(make_entry(
            "cal_repo",
            &format!("src/c_{item}.ts"),
            ModuleRole::CoreLogic,
            1.0 + jitter,
        ));
    }

    let mut model = RoleKnnModel::fit_gallery(&gallery, 60).with_support_bounds(10, 2);
    model.calibrate_mondrian(&cal, 0.05);

    let normal = make_entry("test_repo", "src/ok.ts", ModuleRole::CoreLogic, 1.05);
    let ok_verdict = model.evaluate(
        normal.lang,
        normal.role,
        &normal.features,
        Some("test_repo"),
    );
    assert!(
        matches!(ok_verdict, RoleVerdict::Covered { .. }),
        "{ok_verdict:?}"
    );

    let mut outlier_feats = [1.05f32; NODE_DIM];
    outlier_feats[1] = 0.95;
    outlier_feats[13] = 0.88;
    let out_verdict = model.evaluate(
        LangFamily::TsJs,
        ModuleRole::CoreLogic,
        &outlier_feats,
        Some("test_repo"),
    );
    assert!(
        matches!(out_verdict, RoleVerdict::Anomalous { .. }),
        "{out_verdict:?}"
    );

    let note = format_role_explanation("src/sprawl.ts", &out_verdict).expect("explanation");
    assert!(note.contains("loki/role-outlier"), "{note}");
    assert!(note.contains("vs peer"), "{note}");
}

#[test]
fn embedded_model_covers_ts() {
    let model = loki::role_knn::embedded_model().expect("embedded role gallery");
    let json = model.to_json().expect("serialize embedded model");
    let roundtrip = RoleKnnModel::from_json(&json).expect("deserialize embedded model");

    let ts_verdict = roundtrip.evaluate(
        LangFamily::TsJs,
        ModuleRole::CoreLogic,
        &[1.0; NODE_DIM],
        Some("unseen_ts_repo"),
    );
    assert!(
        !matches!(ts_verdict, RoleVerdict::Abstain { .. }),
        "calibrated TS CoreLogic should not abstain, got {ts_verdict:?}"
    );

    let other_verdict = roundtrip.evaluate(
        LangFamily::Other,
        ModuleRole::CoreLogic,
        &[1.0; NODE_DIM],
        Some("unseen_other_repo"),
    );
    assert!(
        matches!(other_verdict, RoleVerdict::Abstain { .. }),
        "uncalibrated Other language must abstain, got {other_verdict:?}"
    );
}

#[test]
fn written_slop_flags_complex_tests() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let init = std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(tmp.path())
        .status()
        .expect("git init");
    assert!(init.success());
    let commit = std::process::Command::new("git")
        .args([
            "-c",
            "user.email=test@example.com",
            "-c",
            "user.name=Test",
            "commit",
            "--allow-empty",
            "-q",
            "-m",
            "init",
        ])
        .current_dir(tmp.path())
        .status()
        .expect("git commit");
    assert!(commit.success());
    let tests_dir = tmp.path().join("tests");
    std::fs::create_dir_all(&tests_dir).expect("mkdir tests");
    let test_file = tests_dir.join("test_complex.py");
    let code = concat!(
        "def test_kitchen_sink(a, b, c, d, e, f, g, h, i, j, k):\n",
        "    total = 0\n",
        "    if a: total += 1\n",
        "    if b: total += 1\n",
        "    if c: total += 1\n",
        "    if d: total += 1\n",
        "    if e: total += 1\n",
        "    if f: total += 1\n",
        "    if g: total += 1\n",
        "    if h: total += 1\n",
        "    if i: total += 1\n",
        "    if j: total += 1\n",
        "    if k: total += 1\n",
        "    return total\n",
    );
    std::fs::write(&test_file, code).expect("write test file");

    let notes = loki::slop::written_slop(tmp.path(), &[test_file], loki::proc::Deadline::hook())
        .expect("written_slop");
    assert!(
        notes
            .iter()
            .any(|note| note.contains("loki/slop-complexity") && note.contains("test_kitchen_sink")),
        "expected loki/slop-complexity on test file, got {notes:?}"
    );
}
