use loki::monotone::FileScore;
use loki::monotone::check_edit_fidelity;
use loki::monotone::load_flagged_lines;
use loki::monotone::record_and_check_monotone;
use loki::monotone::score_from_findings;
use tempfile::TempDir;

fn numbered_lines(count: usize) -> Vec<String> {
    (1..=count)
        .map(|i| format!("let line_{i} = {i};"))
        .collect()
}

#[test]
fn edit_fidelity_blast_radius() {
    let base_lines = numbered_lines(60);
    let before = base_lines.join("\n");

    let mut targeted = base_lines.clone();
    targeted[19] = "let line_20 = 200;".into();
    assert!(check_edit_fidelity("src/app.rs", &before, &targeted.join("\n"), &[20]).is_empty());

    let deleted = base_lines[..25].join("\n");
    let del_hits = check_edit_fidelity("src/app.rs", &before, &deleted, &[20]);
    assert!(
        del_hits.iter().any(|h| h.contains("deleted")),
        "{del_hits:?}"
    );

    let mut wide = base_lines;
    for item in wide.iter_mut().skip(25) {
        *item = format!("{item} // rewritten");
    }
    let wide_hits = check_edit_fidelity("src/app.rs", &before, &wide.join("\n"), &[5]);
    assert!(
        wide_hits
            .iter()
            .any(|h| h.contains("outside the flagged span")),
        "{wide_hits:?}"
    );
}

#[test]
fn monotone_regression_lifecycle() {
    let tmp = TempDir::new().expect("tempdir");
    let git_dir = tmp.path();

    let initial = FileScore {
        errors: 2,
        high_cc: 1,
        max_shape_energy_x100: 460,
    };
    assert!(record_and_check_monotone(git_dir, "src/a.py", initial, &[12, 40]).is_none());
    assert_eq!(load_flagged_lines(git_dir, "src/a.py"), vec![12, 40]);

    let improved = FileScore {
        errors: 1,
        high_cc: 1,
        max_shape_energy_x100: 420,
    };
    assert!(record_and_check_monotone(git_dir, "src/a.py", improved, &[12]).is_none());

    let regressed = FileScore {
        errors: 3,
        high_cc: 2,
        max_shape_energy_x100: 510,
    };
    let reg = record_and_check_monotone(git_dir, "src/a.py", regressed, &[12, 22, 35])
        .expect("strict regression must emit loki/monotone-regression");
    assert!(reg.contains("loki/monotone-regression"), "{reg}");
    assert!(reg.contains("regression #1"), "{reg}");

    assert!(record_and_check_monotone(git_dir, "src/a.py", FileScore::ZERO, &[]).is_none());
    assert!(load_flagged_lines(git_dir, "src/a.py").is_empty());
}

#[test]
fn extract_score_from_findings() {
    let blocking = vec![
        "src/a.py:15: loki/slop-complexity: cyclomatic complexity 14 > 10".to_string(),
        "src/a.py:42: loki/shape-anomaly: System-1 code-shape energy 4.75 (jepa 0.90σ)".to_string(),
        "src/other.py:3: loki/slop-complexity: cyclomatic complexity 12 > 10".to_string(),
    ];
    let (score, lines) = score_from_findings("src/a.py", &blocking, &[]);
    assert_eq!(
        score,
        FileScore {
            errors: 2,
            high_cc: 1,
            max_shape_energy_x100: 475,
        }
    );
    assert_eq!(lines, vec![15, 42]);
}
