use std::collections::BTreeSet;

use loki::cognitive::{
    analyze_cognitive_load_for, analyze_file_fragmentation, check_cognitive_load,
};
use loki::event_lex::{Lang, lex_events};

const ARCHIVER: &str = concat!(
    "def pack(self, paths, dest):\n",
    "    count = 0\n",
    "    skipped = 0\n",
    "    size = 0\n",
    "    errors = 0\n",
    "    with tarfile.open(dest, 'w:gz') as tar:\n",
    "        for path in paths:\n",
    "            if not os.path.exists(path):\n",
    "                skipped += 1\n",
    "                continue\n",
    "            tar.add(path)\n",
    "            count += 1\n",
    "            size += os.path.getsize(path)\n",
    "    self.total = count\n",
    "    self.zone = dt.timezone.utc\n",
    "    errors += skipped\n",
    "    return count, skipped, size, errors\n",
);

#[test]
fn receivers_module_prefixes_and_counters_do_not_trigger_cognitive_load() {
    let metrics = analyze_cognitive_load_for(&lex_events(ARCHIVER, Lang::Py), Lang::Py);
    assert!(
        metrics.control_flow <= 15,
        "fixture must stay under the control-flow limit: {metrics:?}"
    );
    assert_eq!(
        metrics.peak_live_vars, 7,
        "paths, dest, 4 counters and tar overlap; self, tarfile, os and dt are not locals: {metrics:?}"
    );
    assert_eq!(
        metrics.mutated_vars, 4,
        "count, skipped, size and errors are each written twice"
    );
    assert!(
        check_cognitive_load("pkg/archive.py", ARCHIVER).is_empty(),
        "flat archiver must not be flagged"
    );
}

#[test]
fn deep_control_flow_still_triggers_cognitive_load() {
    let nested = concat!(
        "def route(items, mode):\n",
        "    out = []\n",
        "    for item in items:\n",
        "        if item:\n",
        "            for part in item:\n",
        "                if part and mode:\n",
        "                    while part:\n",
        "                        if part > 1:\n",
        "                            out.append(part)\n",
        "                        part -= 1\n",
        "                elif mode or part:\n",
        "                    out.append(0)\n",
        "    return out\n",
    );
    let metrics = analyze_cognitive_load_for(&lex_events(nested, Lang::Py), Lang::Py);
    assert!(
        metrics.control_flow > 15,
        "fixture must exceed the limit: {metrics:?}"
    );
    let hits = check_cognitive_load("pkg/route.py", nested);
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert!(hits[0].contains("loki/cognitive-load:"), "{hits:?}");
    assert!(
        hits[0].contains("peak live locals "),
        "live locals stay as context: {hits:?}"
    );
}

#[test]
fn stdlib_heavy_cli_has_no_concept_overload() {
    let mut src = String::from("from __future__ import annotations\n");
    for module in [
        "argparse",
        "json",
        "os",
        "sys",
        "re",
        "shutil",
        "tarfile",
        "hashlib",
        "tempfile",
        "subprocess",
        "logging",
        "time",
        "csv",
        "uuid",
        "glob",
    ] {
        src.push_str(&format!("import {module}\n"));
    }
    src.push_str("from pathlib import Path\nfrom typing import Any\n");
    src.push_str("def main(argv: list[str]) -> int:\n    return len(argv)\n");
    let hits = check_cognitive_load("tools/release.py", &src);
    assert!(
        !hits.iter().any(|h| h.contains("loki/concept-overload")),
        "stdlib imports must not count toward concept overload: {hits:?}"
    );

    let mut external = String::new();
    for idx in 0..16 {
        external.push_str(&format!("import vendor_{idx}\n"));
    }
    external.push_str("def main(argv):\n    return len(argv)\n");
    assert!(
        check_cognitive_load("tools/glue.py", &external)
            .iter()
            .any(|h| h.contains("loki/concept-overload")),
        "16 third-party imports must still be flagged"
    );
}

#[test]
fn unprefixed_single_caller_helpers_without_dunder_all_are_fragmentation_candidates() {
    let src = [
        "def trim(s):",
        "    return s.strip()",
        "def downcase(s):",
        "    return s.lower()",
        "def split_words(s):",
        "    return s.split()",
        "def join_dash(items):",
        "    return '-'.join(items)",
        "def slugify(raw):",
        "    return join_dash(split_words(downcase(trim(raw))))",
        "def main():",
        "    print(slugify(' A b '))",
        "def test_slugify():",
        "    assert slugify('a') == 'a'",
    ]
    .join("\n");
    let report = analyze_file_fragmentation("pkg/slug.py", &src, &BTreeSet::new());
    assert_eq!(report.callable_defs, 7);
    assert_eq!(
        report.single_use_micro,
        vec!["trim", "downcase", "split_words", "join_dash"],
        "unprefixed helpers must not escape detection; main and test_* stay entrypoints"
    );
}
