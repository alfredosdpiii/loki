use std::path::PathBuf;
use std::process::Command;

use loki::diag::ActionableDiag;
use loki::proc::Deadline;
use loki::py;
use loki::role_knn::LangFamily;
use loki::shape::{
    check_shape_anomalies, extract_function_bodies, judge_file_for_path, score_shape,
};
use loki::slop::written_slop;
use loki::squint_jepa::squint_excess_z;
use tempfile::TempDir;

fn init_temp_repo() -> TempDir {
    let dir = TempDir::new().expect("tempdir");
    let run = |args: &[&str]| {
        let status = Command::new("git")
            .current_dir(dir.path())
            .args(args)
            .status()
            .expect("git");
        assert!(status.success(), "git {args:?} failed");
    };
    run(&["init", "-q"]);
    run(&["config", "user.email", "test@example.com"]);
    run(&["config", "user.name", "test"]);
    std::fs::write(dir.path().join("README.md"), "seed\n").expect("seed");
    run(&["add", "README.md"]);
    run(&["commit", "-q", "-m", "init"]);
    dir
}

fn write_repo_file(repo: &TempDir, rel: &str, content: &str) -> PathBuf {
    let path = repo.path().join(rel);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("mkdir");
    }
    std::fs::write(&path, content).expect("write");
    path
}

#[test]
fn actionable_diag_format_structural_preserves_format_line() {
    let diag = ActionableDiag {
        path: "src/app.py",
        line: 17,
        rule: "loki/slop-complexity",
        observed: "CC=13 on `dispatch`",
        expected: "CC<=10",
        fix: "extract lines 20..30 -> helper(items) -> (total) [cc_delta=-4]",
    };
    let line = diag.format_line();
    assert_eq!(
        line,
        "src/app.py:17: loki/slop-complexity: observed CC=13 on `dispatch` (expected CC<=10) | Fix: extract lines 20..30 -> helper(items) -> (total) [cc_delta=-4]"
    );
    assert!(!line.contains("| Avoid:"));

    let structural =
        diag.format_structural("do not extract wide-cut (cut>3) or <=6-line single-caller helpers");
    assert_eq!(
        structural,
        "src/app.py:17: loki/slop-complexity: observed CC=13 on `dispatch` (expected CC<=10) | Fix: extract lines 20..30 -> helper(items) -> (total) [cc_delta=-4] | Avoid: do not extract wide-cut (cut>3) or <=6-line single-caller helpers"
    );
}

#[test]
fn slop_complexity_emits_structured_diag_for_extract_and_fallback_paths() {
    let repo = init_temp_repo();

    let extractable = "\
def score_orders(rows, flag, strict):
    total = 0
    for row in rows:
        if row > 0 and flag:
            total += row
        elif row < 0 and strict:
            total -= row
        elif row == 0:
            total += 1
        if row > 10 and strict:
            total += 2
        if row < -10 and flag:
            total -= 2
    if total > 100 and flag:
        total += 10
    if total < -100 and strict:
        total -= 10
    if total > 50 and strict:
        total += 5
    if total < -50 and flag:
        total -= 5
    return total
";
    let extract_path = write_repo_file(&repo, "extractable.py", extractable);
    let extract_notes =
        written_slop(repo.path(), &[extract_path], Deadline::hook()).expect("written_slop");
    let extract_diag = extract_notes
        .iter()
        .find(|n| n.contains("loki/slop-complexity") && n.contains("score_orders"))
        .unwrap_or_else(|| {
            panic!("expected loki/slop-complexity on score_orders, got: {extract_notes:?}")
        });
    assert!(
        extract_diag.contains("observed CC="),
        "expected observed CC= in {extract_diag}"
    );
    assert!(
        extract_diag.contains("(expected CC<=15)"),
        "expected (expected CC<=15) in {extract_diag}"
    );
    assert!(
        extract_diag.contains("| Fix: extract lines "),
        "expected ranked extract fix in {extract_diag}"
    );
    assert!(
        extract_diag
            .contains("| Avoid: do not extract wide-cut (cut>3) or <=6-line single-caller helpers"),
        "expected Avoid clause in {extract_diag}"
    );

    let wide_cut = "\
def wide_branching(alpha, beta, gamma, delta, epsilon):
    out = 0
    if alpha > 0 and beta > 0 and gamma > 0:
        if delta > 0 and epsilon > 0:
            out += alpha + beta + gamma + delta + epsilon
        elif delta < 0 or epsilon < 0:
            out += alpha - beta + gamma - delta + epsilon
        if alpha > beta and gamma > delta:
            out += epsilon
        if beta > gamma or delta > epsilon:
            out -= alpha
        if alpha + beta > gamma + delta and epsilon != 0:
            out += 1
        if alpha < delta and beta < epsilon:
            out -= gamma
        if gamma < epsilon or alpha < beta:
            out += delta
    return out
";
    let wide_path = write_repo_file(&repo, "wide_cut.py", wide_cut);
    let wide_notes =
        written_slop(repo.path(), &[wide_path], Deadline::hook()).expect("written_slop");
    let wide_diag = wide_notes
        .iter()
        .find(|n| n.contains("loki/slop-complexity") && n.contains("wide_branching"))
        .unwrap_or_else(|| {
            panic!("expected loki/slop-complexity on wide_branching, got: {wide_notes:?}")
        });
    assert!(
        wide_diag.contains("observed CC="),
        "expected observed CC= in {wide_diag}"
    );
    assert!(
        wide_diag.contains("(expected CC<=15)"),
        "expected (expected CC<=15) in {wide_diag}"
    );
    assert!(
        wide_diag.contains("| Fix: flatten nested branches with early returns or a dispatch table"),
        "expected ranked flatten fallback fix in {wide_diag}"
    );
    assert!(
        wide_diag
            .contains("| Avoid: do not extract wide-cut (cut>3) or <=6-line single-caller helpers"),
        "expected Avoid clause in {wide_diag}"
    );
}

#[test]
fn shape_energy_is_unaffected_by_squint_jepa_formatter_noise() {
    let four_space = concat!(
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
    let two_space: String = four_space
        .lines()
        .map(|line| {
            let spaces = line.bytes().take_while(|b| *b == b' ').count();
            format!("{}{}", " ".repeat(spaces / 2), &line[spaces..])
        })
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";

    let four_lines = py::splitlines(four_space, false);
    let four_bodies = extract_function_bodies(&four_lines);
    assert_eq!(four_bodies.len(), 1);
    let squint_four = squint_excess_z(LangFamily::Python, four_bodies[0].1);
    assert!(
        squint_four > 0.0,
        "precondition: embedded Squint-JEPA must produce positive excess z on fixture, got {squint_four}"
    );

    let two_lines = py::splitlines(&two_space, false);
    let two_bodies = extract_function_bodies(&two_lines);
    assert_eq!(two_bodies.len(), 1);
    let squint_two = squint_excess_z(LangFamily::Python, two_bodies[0].1);
    assert!(
        (squint_four - squint_two).abs() > 1e-6 || squint_two > 0.0,
        "precondition: Squint-JEPA signal should be active across formatter variants (4sp={squint_four}, 2sp={squint_two})"
    );

    let judged_four = judge_file_for_path("src/event.py", four_space);
    let judged_two = judge_file_for_path("src/event.py", &two_space);
    assert_eq!(judged_four.len(), 1);
    assert_eq!(judged_two.len(), 1);

    let (base_four, _) = score_shape(&judged_four[0].shape);
    let (base_two, _) = score_shape(&judged_two[0].shape);
    assert!(
        judged_four[0].jepa_z.abs() < 1e-9 && judged_two[0].jepa_z.abs() < 1e-9,
        "judge_file_for_path must zero jepa_z: 4sp={}, 2sp={}",
        judged_four[0].jepa_z,
        judged_two[0].jepa_z
    );
    assert!(
        (judged_four[0].energy - base_four).abs() < 1e-9,
        "shape energy must equal clean-manifold base energy without 0.5*jepa_z: energy={}, base={base_four}",
        judged_four[0].energy
    );
    assert!(
        (judged_two[0].energy - base_two).abs() < 1e-9,
        "2-space shape energy must equal clean-manifold base energy: energy={}, base={base_two}",
        judged_two[0].energy
    );
    assert!(
        (judged_four[0].energy - judged_two[0].energy).abs() < 1e-9,
        "formatter indentation change must not alter shape energy: 4sp={}, 2sp={}",
        judged_four[0].energy,
        judged_two[0].energy
    );
    assert!(
        check_shape_anomalies("src/event.py", four_space, &two_space).is_empty(),
        "formatter-only diff must not emit loki/shape-anomaly"
    );
}
