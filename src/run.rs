//! The `loki` checks as library calls, for a host that runs the engine in-process instead of as
//! `python loki.py ...`: each returns a [`Report`] or the [`CheckError`] that stopped it; `main.rs` renders them.

use crate::config::{self, Config};
use crate::{CheckError, MAX_VIOLATIONS, hook_report, protect_path, resolve};
use serde_json::Value;
use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};

/// What a finished check found: findings that block, then warnings (advisories and `NOT CHECKED` notes, in the
/// order the checks made them, each once). Blocking findings stop at [`MAX_VIOLATIONS`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    pub blocking: Vec<String>,
    pub warnings: Vec<String>,
}

pub const NOT_CHECKED: &str = "NOT CHECKED";
/// The line a failed check puts between its blocking findings and its advisories.
const ADVISORY_LABEL: &str = "loki: advisory (not blocking):";

impl Report {
    pub fn new(mut blocking: Vec<String>, mut warnings: Vec<String>) -> Self {
        blocking.truncate(MAX_VIOLATIONS);
        let mut seen = Vec::new();
        warnings.retain(|w| {
            !seen.contains(w) && {
                seen.push(w.clone());
                true
            }
        });
        Report { blocking, warnings }
    }

    pub fn blocked(&self) -> bool {
        !self.blocking.is_empty()
    }

    /// Blocked only by changes to the `.loki/` policy itself (see [`crate::git::is_policy_change`]).
    pub fn blocked_by_policy_changes(&self) -> bool {
        self.blocked()
            && self
                .blocking
                .iter()
                .all(|finding| crate::git::is_policy_change(finding))
    }

    /// Warnings that are findings, not missing coverage.
    pub fn advisory(&self) -> impl Iterator<Item = &String> {
        self.warnings.iter().filter(|w| !w.starts_with(NOT_CHECKED))
    }

    /// Checks that could not run (`NOT CHECKED ...`).
    pub fn not_checked(&self) -> impl Iterator<Item = &String> {
        self.warnings.iter().filter(|w| w.starts_with(NOT_CHECKED))
    }

    /// What a blocked check says: the blocking findings, then (labelled) the advisories, then the unchecked notes,
    /// at most [`MAX_VIOLATIONS`] lines.
    pub fn refusal_lines(&self) -> Vec<String> {
        let advisory: Vec<&String> = self.advisory().collect();
        let label = (!advisory.is_empty()).then(|| ADVISORY_LABEL.to_string());
        self.blocking
            .iter()
            .cloned()
            .chain(label)
            .chain(advisory.into_iter().cloned())
            .chain(self.not_checked().cloned())
            .take(MAX_VIOLATIONS)
            .collect()
    }

    /// The `--format json` document of `command`.
    pub fn json(&self, command: &str) -> Value {
        hook_report(command, &self.blocking, &self.warnings, None)
    }
}

/// The evidence of a check that raised: `kind` for a `ValueError` (`invalid-input`, `invalid-policy`), else
/// `guard-error`.
pub fn failure_evidence(error: &CheckError, kind: &str) {
    crate::evidence::finding(
        if matches!(error, CheckError::Value(_)) {
            kind
        } else {
            "guard-error"
        },
        None,
    );
}

/// `load_config` with loki.py's error kinds.
pub fn load(root: &Path) -> Result<Config, CheckError> {
    config::load_config(root).map_err(|e| match e {
        config::ConfigError::Invalid(m) => CheckError::Value(m),
        config::ConfigError::Guard(kind, m) => CheckError::Guard(kind, m),
    })
}

/// A write's preview: the harness `mode` (`ultron`, `claude`, ...) and its envelope.
pub type Preview<'a> = (&'a str, &'a Value);

/// `loki --root ROOT protect --file F... [--preview HOST]`: refuse protected or out-of-root targets, then preview
/// the write.
pub fn protect(
    root: &Path,
    files: &[String],
    preview: Option<Preview>,
) -> Result<Report, CheckError> {
    let root = resolve(root);
    let config = load(&root).inspect_err(|error| failure_evidence(error, "invalid-policy"))?;
    protect_with(&root, &config, files, preview)
}

/// [`protect`] of a host's write of `content` to `file` (relative to `root`): the preview checks the content the
/// file would have.
pub fn protect_write(root: &Path, file: &str, content: &str) -> Result<Report, CheckError> {
    let envelope = serde_json::json!({"tool_name": "write", "tool_input": {"content": content}});
    protect(root, &[file.to_string()], Some(("ultron", &envelope)))
}

/// [`protect`] with the policy already loaded from the resolved `root`.
pub fn protect_with(
    root: &Path,
    config: &Config,
    files: &[String],
    preview: Option<Preview>,
) -> Result<Report, CheckError> {
    let checked = || -> Result<Report, CheckError> {
        let deadline = crate::proc::Deadline::hook();
        let paths = file_paths(files)?;
        crate::evidence::targets(&paths);
        let mut warnings = Vec::new();
        let messages = protect_violations(
            root,
            config,
            &paths,
            preview.map(|(_, payload)| payload),
            preview.map_or("", |(mode, _)| mode),
            deadline,
            &mut warnings,
        )?;
        Ok(Report::new(messages, warnings))
    };
    checked().inspect_err(|error| failure_evidence(error, "invalid-input"))
}

/// The `--file` arguments, validated, without repeats.
pub fn file_paths(files: &[String]) -> Result<Vec<String>, CheckError> {
    let mut paths: Vec<String> = Vec::new();
    for path in files {
        crate::valid_path(path)?;
        if !paths.contains(path) {
            paths.push(path.clone());
        }
    }
    Ok(paths)
}

fn has_typescript_target(targets: &[PathBuf]) -> bool {
    targets.iter().any(|t| {
        let name = t
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        name.rfind('.')
            .filter(|&i| i > 0)
            .is_some_and(|i| crate::typescript::TYPESCRIPT_SUFFIXES.contains(&&name[i..]))
    })
}

pub const SHAPE_BLOCK_ENERGY: f64 = 4.5;
const THRASH_BACKOFF_WINDOW_SECS: u64 = 600;
const THRASH_BACKOFF_MIN_EDITS: usize = 5;
pub const MAX_CONSECUTIVE_RULE_STRIKES: usize = 2;

const SLOP_BLOCK_HYGIENE_RULES: [&str; 31] = [
    ": loki/positional-record:",
    ": loki/ambiguous-none-on-error:",
    ": loki/dual-fallback-parser:",
    ": loki/ts-any-dodge:",
    ": loki/ts-suppression-no-reason:",
    ": loki/go-any-sprawl:",
    ": loki/go-unchecked-type-assert:",
    ": loki/local-taint-sql:",
    ": loki/local-taint-cmd:",
    ": loki/rebuilt-dispatch-table:",
    ": loki/data-clump:",
    ": loki/stringly-typed-record:",
    ": loki/untyped-record-field:",
    ": loki/untyped-object-signature:",
    ": loki/untyped-callable:",
    ": loki/python-cast-dodge:",
    ": loki/mixed-raw-parsed-field:",
    ": loki/anonymous-dispatch-handler:",
    ": loki/file-fragmentation:",
    ": loki/unwired-function:",
    ": loki/trivial-wrapper:",
    ": loki/micro-helper-sprawl:",
    ": loki/duplicate-symbol:",
    ": loki/arch-boundary:",
    ": loki/banned-package:",
    ": loki/package-cycle:",
    ": loki/cc-gauge:",
    ": loki/shallow-module:",
    ": loki/cognitive-load:",
    ": loki/module-conductance:",
    ": loki/file-grab-bag:",
];

fn is_tier0_note(note: &str) -> bool {
    note.contains(": loki/arch-boundary:")
        || note.contains(": loki/banned-package:")
        || crate::telemetry::extract_rule_id(note).is_some_and(config::is_immutable_rule)
}

fn hygiene_rule_blocks(note: &str) -> bool {
    SLOP_BLOCK_HYGIENE_RULES
        .iter()
        .any(|rule| note.contains(rule))
}

fn is_demoted_in_config(note: &str, warn_rules: &[String]) -> bool {
    !is_tier0_note(note)
        && crate::telemetry::extract_rule_id(note)
            .is_some_and(|rule| warn_rules.iter().any(|w| w == rule))
}

fn is_tier2_thrash_demoted(note: &str, recent_edits: &HashMap<String, usize>) -> bool {
    !is_tier0_note(note)
        && crate::telemetry::extract_note_path(note)
            .and_then(|path| recent_edits.get(path))
            .is_some_and(|&count| count >= THRASH_BACKOFF_MIN_EDITS)
}

fn is_tier2_strike_demoted(note: &str, strikes: &HashMap<(String, String, String), usize>) -> bool {
    !is_tier0_note(note)
        && !crate::obligations::is_deferred_structural_note(note)
        && crate::telemetry::strike_key(note)
            .and_then(|key| strikes.get(&key))
            .is_some_and(|&count| count >= MAX_CONSECUTIVE_RULE_STRIKES)
}

pub(crate) fn git_dir_for(root: &Path) -> Option<PathBuf> {
    let raw = crate::git::git_output(
        root,
        &["rev-parse", "--absolute-git-dir"],
        crate::proc::Deadline::after(2.0),
        None,
    )
    .ok()?;
    let text = String::from_utf8_lossy(&raw).trim().to_string();
    (!text.is_empty()).then(|| PathBuf::from(text))
}

#[derive(Default)]
struct StageSink {
    messages: Vec<String>,
    warnings: Vec<String>,
    strike_demoted: Vec<String>,
}

fn partition_hygiene_notes_with(
    notes: Vec<String>,
    block_slop: bool,
    warn_rules: &[String],
    is_demoted: impl Fn(&str) -> bool,
    sink: &mut StageSink,
) {
    for note in notes {
        if is_tier0_note(&note) {
            sink.messages.push(note);
        } else if is_demoted_in_config(&note, warn_rules) {
            sink.warnings.push(note);
        } else if block_slop && hygiene_rule_blocks(&note) {
            if is_demoted(&note) {
                sink.strike_demoted.push(note.clone());
                sink.warnings.push(note);
            } else {
                sink.messages.push(note);
            }
        } else {
            sink.warnings.push(note);
        }
    }
}

/// 3-tier adaptive gating for hygiene notes (legacy edit-count signature kept for callers/tests).
pub fn partition_hygiene_notes_adaptive(
    notes: Vec<String>,
    block_slop: bool,
    warn_rules: &[String],
    recent_edits: &HashMap<String, usize>,
    messages: &mut Vec<String>,
    warnings: &mut Vec<String>,
) {
    let mut sink = StageSink::default();
    partition_hygiene_notes_with(
        notes,
        block_slop,
        warn_rules,
        |note| is_tier2_thrash_demoted(note, recent_edits),
        &mut sink,
    );
    messages.extend(sink.messages);
    warnings.extend(sink.warnings);
}

fn partition_hygiene_notes_by_strikes(
    notes: Vec<String>,
    block_slop: bool,
    warn_rules: &[String],
    strikes: &HashMap<(String, String, String), usize>,
    sink: &mut StageSink,
) {
    partition_hygiene_notes_with(
        notes,
        block_slop,
        warn_rules,
        |note| is_tier2_strike_demoted(note, strikes),
        sink,
    );
}

fn collect_file_hygiene(
    root: &Path,
    rel: &str,
    before: Option<&str>,
    after: &str,
    notes: &mut Vec<String>,
    warnings: &mut Vec<String>,
) {
    notes.extend(crate::graph_jepa::check_graph_and_package(
        root, rel, before, after,
    ));
    notes.extend(crate::pre_pr::net_new_structural(
        before,
        crate::role_knn::check_role_outlier(root, rel, after)
            .into_iter()
            .collect(),
        |prev| {
            let prev_notes: Vec<String> = crate::role_knn::check_role_outlier(root, rel, prev)
                .into_iter()
                .collect();
            let _ = crate::graph_jepa::RepoGraph::load_or_update(root, rel, after);
            prev_notes
        },
    ));
    notes.extend(crate::pre_pr::net_new_structural(
        before,
        crate::wl_hash::find_intra_file_clones(rel, after),
        |prev| crate::wl_hash::find_intra_file_clones(rel, prev),
    ));
    warnings.extend(crate::pre_pr::net_new_structural(
        before,
        crate::wl_hash::find_package_clones(root, rel, after),
        |prev| crate::wl_hash::find_package_clones(root, rel, prev),
    ));
    warnings.extend(crate::pre_pr::net_new_structural(
        before,
        crate::wl_hash::find_template_clones(root, rel, after),
        |prev| crate::wl_hash::find_template_clones(root, rel, prev),
    ));
    notes.extend(crate::pre_pr::net_new_structural(
        before,
        crate::hdc_clone::find_hdc_clones(rel, after),
        |prev| crate::hdc_clone::find_hdc_clones(rel, prev),
    ));
    if !crate::testgate::is_test_path(rel)
        && let Some(lang) = crate::event_lex::Lang::from_path(rel)
        && crate::pre_pr::has_inline_candidate_fn(before, after)
    {
        let helpers = crate::hdc_clone::load_head_helper_sketches_for_langs(root, rel, &[lang]);
        warnings.extend(crate::pre_pr::net_new_inline_reinventions(
            rel, before, after, &helpers,
        ));
    }
    warnings.extend(crate::pre_pr::net_new_structural(
        before,
        crate::verifier_lock::check_mdl_boilerplate(rel, after),
        |prev| crate::verifier_lock::check_mdl_boilerplate(rel, prev),
    ));
    notes.extend(crate::pre_pr::net_new_structural(
        before,
        crate::cognitive::check_cognitive_load(rel, after),
        |prev| crate::cognitive::check_cognitive_load(rel, prev),
    ));
    warnings.extend(crate::cognitive::check_package_fragmentation(
        root,
        rel,
        before.unwrap_or(""),
        after,
    ));
    notes.extend(crate::pre_pr::net_new_structural(
        before,
        crate::cognitive::check_module_conductance(root, rel, after)
            .into_iter()
            .collect(),
        |prev| {
            crate::cognitive::check_module_conductance(root, rel, prev)
                .into_iter()
                .collect()
        },
    ));
    notes.extend(crate::pre_pr::net_new_structural(
        before,
        crate::cognitive::check_file_grab_bag(rel, after)
            .into_iter()
            .collect(),
        |prev| {
            crate::cognitive::check_file_grab_bag(rel, prev)
                .into_iter()
                .collect()
        },
    ));
    warnings.extend(crate::cognitive::check_stray_layer_import(root, rel, after));
    warnings.extend(crate::cognitive::check_monolithic_test_file(
        root, rel, after,
    ));
    let (ds_block, ds_warn) = crate::design_slop::check_design_slop(root, rel, before, after);
    notes.extend(ds_block);
    warnings.extend(ds_warn);
    let fmt = |f: crate::datamodel::DataModelFinding| {
        format!("{rel}:{}: {}: {}", f.line, f.rule, f.message)
    };
    notes.extend(
        crate::datamodel::check_loose_python_types(rel, before.unwrap_or(""), after)
            .into_iter()
            .map(fmt),
    );
    notes.extend(
        crate::datamodel::check_loose_ts_types(rel, before.unwrap_or(""), after)
            .into_iter()
            .map(fmt),
    );
    notes.extend(
        crate::datamodel::check_loose_go_types(rel, before.unwrap_or(""), after)
            .into_iter()
            .map(fmt),
    );
    let (df_block, df_warn) = crate::dataflow::check_dataflow(rel, before, after);
    notes.extend(df_block);
    warnings.extend(df_warn);
    let (api_block, api_warn) = crate::api_contract::check_api_contracts(rel, before, after);
    notes.extend(api_block);
    warnings.extend(api_warn);
    notes.extend(
        crate::datamodel::check_anonymous_dispatch_handlers(rel, before.unwrap_or(""), after)
            .into_iter()
            .map(fmt),
    );
    warnings.extend(
        crate::datamodel::check_lossy_error_boundary(rel, before.unwrap_or(""), after)
            .into_iter()
            .map(fmt),
    );
    notes.extend(crate::pre_pr::net_new_structural(
        before,
        crate::cc_gauge::check_cc_gauge_in_package(
            root,
            rel,
            after,
            crate::cc_gauge::DEFAULT_GAUGE_CC_LIMIT,
        ),
        |prev| {
            crate::cc_gauge::check_cc_gauge_in_package(
                root,
                rel,
                prev,
                crate::cc_gauge::DEFAULT_GAUGE_CC_LIMIT,
            )
        },
    ));
    notes.extend(crate::pre_pr::net_new_structural(
        before,
        crate::cc_gauge::check_unexercised_surface_in_package(root, rel, after),
        |prev| crate::cc_gauge::check_unexercised_surface_in_package(root, rel, prev),
    ));
}

fn collect_written_hygiene(
    root: &Path,
    config: &Config,
    targets: &[PathBuf],
    strikes: &HashMap<(String, String, String), usize>,
    sink: &mut StageSink,
) -> Result<(), CheckError> {
    let env_level = std::env::var(crate::hygiene::HYGIENE_ENV).ok();
    let level = crate::hygiene::level(env_level.as_deref(), config);
    if level == crate::hygiene::Level::Off {
        return Ok(());
    }
    let relatives: Vec<String> = targets
        .iter()
        .filter_map(|p| {
            p.strip_prefix(root)
                .ok()
                .map(|r| r.to_string_lossy().into_owned())
        })
        .collect();
    if relatives.is_empty() {
        return Ok(());
    }
    let block_shape = config::slop_block(config).map_err(CheckError::Value)?;
    let warn_rules = config::rules_warn(config).map_err(CheckError::Value)?;
    let mut notes = crate::hygiene::written(root, &relatives, level);
    for rel in &relatives {
        let Ok(after) = std::fs::read_to_string(root.join(rel)) else {
            continue;
        };
        let before = crate::git::head_text(root, rel, crate::proc::Deadline::hook()).ok();
        collect_file_hygiene(
            root,
            rel,
            before.as_deref(),
            &after,
            &mut notes,
            &mut sink.warnings,
        );
    }
    partition_hygiene_notes_by_strikes(notes, block_shape, &warn_rules, strikes, sink);
    Ok(())
}

fn collect_written_slop(
    root: &Path,
    config: &Config,
    targets: &[PathBuf],
    deadline: crate::proc::Deadline,
    strikes: &HashMap<(String, String, String), usize>,
    sink: &mut StageSink,
) -> Result<(), CheckError> {
    let excludes = config::slop_excludes(config).map_err(CheckError::Value)?;
    let notes = match crate::slop::written_slop_with(root, targets, &excludes, deadline) {
        Ok(notes) => notes,
        Err(error) if matches!(error, CheckError::Value(_)) || error.is_os() => {
            vec![format!("NOT CHECKED slop: {}", error.message())]
        }
        Err(other) => return Err(other),
    };
    if !config::slop_block(config).map_err(CheckError::Value)? {
        sink.warnings.extend(notes);
        return Ok(());
    }
    let warn_rules = config::rules_warn(config).map_err(CheckError::Value)?;
    for note in notes {
        if note.contains("NOT CHECKED") || is_demoted_in_config(&note, &warn_rules) {
            sink.warnings.push(note);
        } else if is_tier2_strike_demoted(&note, strikes) {
            sink.strike_demoted.push(note.clone());
            sink.warnings.push(note);
        } else {
            sink.messages.push(note);
        }
    }
    Ok(())
}

fn check_targets(
    root: &Path,
    config: &Config,
    targets: &[PathBuf],
    python: Option<&str>,
    deadline: crate::proc::Deadline,
    warnings: &mut Vec<String>,
) -> Result<Vec<String>, CheckError> {
    let strict = crate::strict();
    let mut batch = crate::hook::Batch::default();
    let mut messages = Vec::new();
    for target in targets {
        messages.extend(crate::hook::check_file(
            target, root, config, strict, deadline, warnings, targets, &mut batch, python,
        )?);
    }
    Ok(messages)
}

struct StageOut {
    result: Result<StageSink, CheckError>,
    evidence: Option<crate::evidence::Evidence>,
}

fn run_stage(
    recording: bool,
    f: impl FnOnce(&mut StageSink) -> Result<(), CheckError>,
) -> StageOut {
    if recording {
        crate::evidence::start();
    }
    let mut sink = StageSink::default();
    let result = f(&mut sink).map(|()| sink);
    StageOut {
        result,
        evidence: crate::evidence::take(),
    }
}

fn apply_stage(out: StageOut, sink: &mut StageSink) -> Result<(), CheckError> {
    if let Some(ev) = out.evidence {
        crate::evidence::merge(ev);
    }
    let stage = out.result?;
    sink.warnings.extend(stage.warnings);
    sink.strike_demoted.extend(stage.strike_demoted);
    sink.messages.extend(stage.messages);
    Ok(())
}

fn run_parallel_hook_checks(
    root: &Path,
    config: &Config,
    targets: &[PathBuf],
    python: Option<&str>,
    deadline: crate::proc::Deadline,
    strikes: &HashMap<(String, String, String), usize>,
    sink: &mut StageSink,
) -> Result<(), CheckError> {
    let recording = crate::evidence::active();
    let run_ts = has_typescript_target(targets);
    let ts_deadline = crate::typescript::typescript_deadline(config, deadline, Some(12.0));
    let stages = std::thread::scope(|s| {
        let ts = run_ts.then(|| {
            s.spawn(move || {
                run_stage(recording, |out| {
                    out.messages = crate::typescript::typescript_findings(
                        root,
                        config,
                        ts_deadline,
                        Some(targets),
                        &mut out.warnings,
                    )?;
                    Ok(())
                })
            })
        });
        let slop = s.spawn(move || {
            run_stage(recording, |out| {
                collect_written_slop(root, config, targets, deadline, strikes, out)
            })
        });
        let hyg = s.spawn(move || {
            run_stage(recording, |out| {
                collect_written_hygiene(root, config, targets, strikes, out)
            })
        });
        let tgt = s.spawn(move || {
            run_stage(recording, |out| {
                out.messages =
                    check_targets(root, config, targets, python, deadline, &mut out.warnings)?;
                Ok(())
            })
        });
        [
            ts.map(|h| h.join().expect("typescript hook thread")),
            Some(slop.join().expect("slop hook thread")),
            Some(hyg.join().expect("hygiene hook thread")),
            Some(tgt.join().expect("targets hook thread")),
        ]
    });
    for stage in stages.into_iter().flatten() {
        apply_stage(stage, sink)?;
    }
    Ok(())
}

fn maybe_generated_cache(path: &str) -> bool {
    let name = Path::new(path).file_name();
    name.is_some()
        && crate::git::GENERATED_INDEX_CACHES
            .iter()
            .any(|cache| Path::new(cache).file_name() == name)
}

fn is_ordinary_file(meta: &std::fs::Metadata) -> bool {
    if !meta.file_type().is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() != 1 {
            return false;
        }
    }
    true
}

fn exact_generated_cache(resolved_root: &Path, path: &str) -> Option<(PathBuf, &'static str)> {
    if !maybe_generated_cache(path)
        || crate::valid_path(path).is_err()
        || path.ends_with('/')
        || path.ends_with('\\')
        || Path::new(path)
            .components()
            .any(|component| matches!(component, Component::ParentDir))
    {
        return None;
    }
    let lexical = crate::lexical_path(resolved_root, path);
    if lexical != crate::abspath(resolved_root, path) {
        return None;
    }
    let relative = lexical.strip_prefix(resolved_root).ok()?;
    let matched = crate::git::GENERATED_INDEX_CACHES
        .iter()
        .copied()
        .find(|&cache| relative == Path::new(cache))?;
    Some((lexical, matched))
}

fn is_untracked_generated_cache(
    resolved_root: &Path,
    path: &str,
    deadline: crate::proc::Deadline,
) -> bool {
    let Some((lexical, matched)) = exact_generated_cache(resolved_root, path) else {
        return false;
    };
    let raw_target = resolved_root.join(path);
    if resolve(&raw_target) != lexical {
        return false;
    }
    let loki_dir_ok = std::fs::symlink_metadata(resolved_root.join(".loki"))
        .is_ok_and(|meta| meta.file_type().is_dir());
    let target_ok =
        std::fs::symlink_metadata(&raw_target).is_ok_and(|meta| is_ordinary_file(&meta));
    loki_dir_ok
        && target_ok
        && crate::git::is_untracked_in_repo(resolved_root, matched, deadline).unwrap_or(false)
}

fn filter_generated_caches<'a>(
    root: &Path,
    paths: &'a [String],
    deadline: crate::proc::Deadline,
) -> std::borrow::Cow<'a, [String]> {
    if !paths.iter().any(|path| maybe_generated_cache(path)) {
        return std::borrow::Cow::Borrowed(paths);
    }
    let resolved_root = resolve(root);
    std::borrow::Cow::Owned(
        paths
            .iter()
            .filter(|path| !is_untracked_generated_cache(&resolved_root, path, deadline))
            .cloned()
            .collect(),
    )
}

fn relative_posix(root: &Path, target: &Path) -> String {
    target
        .strip_prefix(root)
        .map(|r| r.to_string_lossy().replace('\\', "/"))
        .unwrap_or_else(|_| target.to_string_lossy().into_owned())
}

fn collect_written_tier0_security(
    root: &Path,
    targets: &[PathBuf],
    deadline: crate::proc::Deadline,
) -> Vec<String> {
    let mut violations = Vec::new();
    for target in targets {
        let rel = relative_posix(root, target);
        let Ok(after) = std::fs::read_to_string(target) else {
            continue;
        };
        let before = crate::git::head_text(root, &rel, deadline).ok();
        let before_str = before.as_deref().unwrap_or("");
        violations.extend(crate::trojan::check_invisible_unicode(&rel, &after));
        violations.extend(crate::trojan::check_cuckoo_config(&rel, before_str, &after));
        violations.extend(crate::trojan::check_slopsquatting(
            root, &rel, before_str, &after,
        ));
        violations.extend(crate::reward_hack::check_reward_hacking(
            root,
            &rel,
            before.as_deref().filter(|s| !s.is_empty()),
            &after,
        ));
    }
    violations
}

fn defer_file_obligations(
    ledger: &mut crate::obligations::ObligationLedger,
    rel: &str,
    bucket: &[String],
    messages: &mut Vec<String>,
    warnings: &mut Vec<String>,
) -> Vec<String> {
    if bucket.is_empty() && !ledger.open.iter().any(|ob| ob.file == rel) {
        return Vec::new();
    }
    let verdict = ledger.admit(rel, bucket);
    warnings.extend(
        verdict
            .deferred
            .into_iter()
            .map(|ob| format!("{} (deferred obligation)", ob.message)),
    );
    let (aged_out, kept): (Vec<String>, Vec<String>) = verdict
        .deny
        .into_iter()
        .partition(|d| d.contains(" | obligation aged out after "));
    messages.extend(kept);
    aged_out
}

fn defer_hook_obligations(
    gd: &Path,
    rels: &[String],
    messages: &mut Vec<String>,
    structural: Option<&[String]>,
    warnings: &mut Vec<String>,
) -> Vec<String> {
    let mut ledger = crate::obligations::ObligationLedger::load(gd);
    if messages.is_empty()
        && structural.is_none_or(<[String]>::is_empty)
        && !rels
            .iter()
            .any(|r| ledger.open.iter().any(|o| o.file == *r))
    {
        return Vec::new();
    }
    let mut aged_out = Vec::new();
    let incoming = std::mem::take(messages);
    if rels.len() <= 1 {
        let primary = rels.first().map_or("", String::as_str);
        aged_out = defer_file_obligations(&mut ledger, primary, &incoming, messages, warnings);
    } else {
        let mut rest = incoming;
        for rel in rels {
            let (bucket, next): (Vec<String>, Vec<String>) = rest.into_iter().partition(|n| {
                crate::settle::parse_site(n).map(|(f, _, _)| f) == Some(rel.as_str())
            });
            rest = next;
            aged_out.extend(defer_file_obligations(
                &mut ledger,
                rel,
                &bucket,
                messages,
                warnings,
            ));
        }
        messages.extend(rest);
    }
    let structural = structural.unwrap_or_default();
    for (i, rel) in rels.iter().enumerate() {
        let owned: Vec<String> = structural
            .iter()
            .filter(|n| {
                let file = crate::settle::parse_site(n).map(|(f, _, _)| f);
                file == Some(rel.as_str()) || (i == 0 && !rels.iter().any(|r| file == Some(r)))
            })
            .cloned()
            .collect();
        ledger.defer_structural(rel, &owned);
    }
    for rel in rels {
        warnings.extend(ledger.breakpoint_advisories(rel));
    }
    if !structural.is_empty() {
        warnings.push(format!(
            "loki: {} structural obligation(s) deferred to Stop",
            structural.len()
        ));
    }
    let _ = ledger.save(gd);
    aged_out
}

fn record_hook_telemetry(
    gd: &Path,
    rel_targets: &[String],
    messages: &[String],
    warnings: &[String],
    held: &[&[String]],
) {
    crate::telemetry::record_notes_with_stage(gd, messages, "hook", "blocked");
    let adv: Vec<String> = warnings
        .iter()
        .filter(|w| !w.starts_with(NOT_CHECKED))
        .cloned()
        .collect();
    crate::telemetry::record_notes_with_stage(gd, &adv, "hook", "warned");
    if messages.is_empty() && held.iter().all(|notes| notes.is_empty()) {
        crate::telemetry::record_clean(gd, "hook", rel_targets);
    }
}

/// `hook`'s check of written files: protected paths, then (when none is protected) the write guardrails, the
/// TypeScript checks, written slop and each file's analyzers. `python` is `--python`.
pub fn hook_violations(
    root: &Path,
    config: &Config,
    paths: &[String],
    python: Option<&str>,
    deadline: crate::proc::Deadline,
    warnings: &mut Vec<String>,
) -> Result<Vec<String>, CheckError> {
    let checked_paths = filter_generated_caches(root, paths, deadline);
    if !paths.is_empty() && checked_paths.is_empty() {
        return Ok(Vec::new());
    }
    let mut messages = protected(root, config, &checked_paths)?;
    if !messages.is_empty() {
        return Ok(messages);
    }
    let targets: Vec<PathBuf> = checked_paths
        .iter()
        .map(|p| crate::abspath(root, p))
        .collect();
    let git_dir = git_dir_for(root);
    let rel_targets: Vec<String> = targets.iter().map(|t| relative_posix(root, t)).collect();
    let strikes = git_dir
        .as_deref()
        .map(|gd| crate::telemetry::recent_blocked_strikes(gd, THRASH_BACKOFF_WINDOW_SECS))
        .unwrap_or_default();
    let mut strike_demoted = Vec::new();
    let mut checked_files = false;
    let mut tier0_security = collect_written_tier0_security(root, &targets, deadline);
    messages.extend(crate::hook::write_guardrail_violations(
        &targets,
        root,
        config,
        deadline,
        Some(&mut *warnings),
    )?);
    if messages.is_empty() {
        checked_files = true;
        crate::hook::self_heal_python_files(root, &targets, deadline);
        let mut sink = StageSink::default();
        run_parallel_hook_checks(
            root, config, &targets, python, deadline, &strikes, &mut sink,
        )?;
        warnings.extend(sink.warnings);
        strike_demoted.extend(sink.strike_demoted);
        messages.extend(sink.messages);
    }
    let warn_rules = config::rules_warn(config).map_err(CheckError::Value)?;
    if !warn_rules.is_empty() {
        let mut kept = Vec::with_capacity(messages.len());
        for msg in messages {
            if is_demoted_in_config(&msg, &warn_rules) {
                warnings.push(msg);
            } else {
                kept.push(msg);
            }
        }
        messages = kept;
    }
    let (mut structural, rest): (Vec<String>, Vec<String>) = messages
        .into_iter()
        .partition(|m| crate::obligations::is_deferred_structural_note(m));
    messages = rest;
    structural.sort();
    structural.dedup();
    let aged_out = git_dir
        .as_deref()
        .map(|gd| {
            defer_hook_obligations(
                gd,
                &rel_targets,
                &mut messages,
                checked_files.then_some(structural.as_slice()),
                warnings,
            )
        })
        .unwrap_or_default();
    if !messages.is_empty() {
        let edit_round = messages
            .iter()
            .filter(|m| !is_tier0_note(m))
            .filter_map(|m| {
                crate::telemetry::strike_key(m).and_then(|key| strikes.get(&key).copied())
            })
            .max()
            .unwrap_or(0) as u32;
        let settled = crate::settle::net(&messages, edit_round);
        warnings.extend(settled.advisory);
        messages = settled.blocking;
    }
    if !tier0_security.is_empty() {
        tier0_security.extend(messages);
        messages = tier0_security;
    }
    messages.extend(aged_out);
    if let Some(ref gd) = git_dir {
        let target_refs: Vec<&Path> = targets.iter().map(PathBuf::as_path).collect();
        messages.extend(crate::verifier_lock::check_verifier_lock(
            root,
            gd,
            &target_refs,
        ));
        for rel in &rel_targets {
            let (sc_block, sc_warn) = crate::scope_guard::check_scope_creep(root, gd, rel);
            messages.extend(sc_block);
            warnings.extend(sc_warn);
        }
        for rel in &rel_targets {
            let scored: Vec<String> = messages.iter().chain(&structural).cloned().collect();
            let (score, flagged_lines) =
                crate::monotone::score_from_findings(rel, &scored, warnings);
            if let Some(reg) =
                crate::monotone::record_and_check_monotone(gd, rel, score, &flagged_lines)
            {
                warnings.push(reg);
            }
        }
        crate::telemetry::record_notes_with_stage(gd, &structural, "hook", "deferred");
        record_hook_telemetry(
            gd,
            &rel_targets,
            &messages,
            warnings,
            &[&strike_demoted, &structural],
        );
    }
    Ok(messages)
}

/// `loki --root ROOT hook --file F... [--python P]`: the post-write check of written files. `python` is the
/// project's interpreter (`LOKI_PYTHON` of the engine's environment), which import checks ask.
pub fn hook(root: &Path, files: &[String], python: Option<&str>) -> Result<Report, CheckError> {
    let root = resolve(root);
    let config = load(&root).inspect_err(|error| failure_evidence(error, "invalid-policy"))?;
    let mut warnings = Vec::new();
    file_paths(files)
        .and_then(|paths| {
            crate::evidence::targets(&paths);
            hook_violations(
                &root,
                &config,
                &paths,
                python,
                crate::proc::Deadline::hook(),
                &mut warnings,
            )
        })
        .map(|messages| Report::new(messages, warnings))
        .inspect_err(|error| failure_evidence(error, "invalid-input"))
}

/// The protected-path refusals for `paths`.
pub fn protected(
    root: &Path,
    config: &Config,
    paths: &[String],
) -> Result<Vec<String>, CheckError> {
    let mut messages = Vec::new();
    for path in paths {
        messages.extend(protect_path(path, root, config)?);
    }
    Ok(messages)
}

/// `protect`'s check: protected paths, then (when none is protected) the preview of the write in `mode`.
pub fn protect_violations(
    root: &Path,
    config: &Config,
    paths: &[String],
    payload: Option<&Value>,
    mode: &str,
    deadline: crate::proc::Deadline,
    warnings: &mut Vec<String>,
) -> Result<Vec<String>, CheckError> {
    let mut messages = protected(root, config, paths)?;
    if messages.is_empty() {
        messages.extend(crate::preview_violations(
            root, paths, payload, mode, deadline, warnings, config,
        )?);
    }
    Ok(messages)
}

#[cfg(test)]
mod tests {
    use super::{
        StageSink, collect_file_hygiene, collect_written_hygiene, partition_hygiene_notes_adaptive,
    };
    use std::collections::HashMap;

    #[test]
    fn blocks_positional_records_and_keeps_shape_advisory() {
        let high_shape =
            "app.py:12: loki/shape-anomaly: System-1 code-shape energy 4.65 (jepa 0.80σ)";
        let mid_shape =
            "app.py:20: loki/shape-anomaly: System-1 code-shape energy 4.25 (jepa 0.30σ)";
        let positional = "pipe.py:10: loki/positional-record: positional tuple indexing on `node`";
        let dispatch = "pipe.py:72: loki/rebuilt-dispatch-table: dispatch table rebuilt";
        let sprawl = "pipe.py:14: loki/micro-helper-sprawl: added 3 single-use helpers";
        let thrash = "app.py:4: loki/edit-thrash: edited 4 times";
        let notes = [high_shape, mid_shape, positional, dispatch, sprawl, thrash]
            .map(String::from)
            .to_vec();

        let empty_edits = HashMap::new();
        let (mut msgs, mut warns) = (Vec::new(), Vec::new());
        partition_hygiene_notes_adaptive(
            notes.clone(),
            true,
            &[],
            &empty_edits,
            &mut msgs,
            &mut warns,
        );
        assert_eq!(msgs.len(), 3);
        assert!(msgs.iter().any(|m| m.contains("loki/positional-record:")));
        assert!(
            msgs.iter()
                .any(|m| m.contains("loki/rebuilt-dispatch-table:"))
        );
        assert!(msgs.iter().any(|m| m.contains("loki/micro-helper-sprawl:")));
        assert_eq!(warns.len(), 3);
        assert!(warns.iter().any(|w| w.contains("energy 4.65")));
        assert!(warns.iter().any(|w| w.contains("energy 4.25")));
        assert!(warns.iter().any(|w| w.contains("loki/edit-thrash:")));

        let (mut msgs, mut warns) = (Vec::new(), Vec::new());
        partition_hygiene_notes_adaptive(notes, false, &[], &empty_edits, &mut msgs, &mut warns);
        assert!(msgs.is_empty());
        assert_eq!(warns.len(), 6);
    }

    #[test]
    fn partitions_complexity_rules_and_keeps_concept_overload_advisory() {
        let cc_gauge =
            "pipe.py:167: loki/cc-gauge: `read_block` has raw CC 2 but gauge-invariant CC* 19";
        let shallow = "wrap.py:1: loki/shallow-module: 6 public functions with mean SLOC 2.0";
        let cognitive =
            "lex.py:155: loki/cognitive-load: `tokenize` has cognitive complexity 18 (limit 15)";
        let concept = "runner.py:1: loki/concept-overload: imports 18 distinct modules (limit 14)";
        let indirection = "chain.py:1: loki/indirection-chain: pass-through chain `a -> b -> c`";
        let notes = [cc_gauge, shallow, cognitive, concept, indirection]
            .map(String::from)
            .to_vec();

        let empty_edits = HashMap::new();
        let (mut msgs, mut warns) = (Vec::new(), Vec::new());
        partition_hygiene_notes_adaptive(
            notes.clone(),
            true,
            &[],
            &empty_edits,
            &mut msgs,
            &mut warns,
        );
        assert_eq!(msgs.len(), 3);
        assert!(msgs.iter().any(|m| m.contains("loki/cc-gauge:")));
        assert!(msgs.iter().any(|m| m.contains("loki/shallow-module:")));
        assert!(msgs.iter().any(|m| m.contains("loki/cognitive-load:")));
        assert_eq!(warns.len(), 2);
        assert!(warns.iter().any(|w| w.contains("loki/concept-overload:")));
        assert!(warns.iter().any(|w| w.contains("loki/indirection-chain:")));

        let demoted = vec!["loki/cc-gauge".to_string()];
        let (mut msgs, mut warns) = (Vec::new(), Vec::new());
        partition_hygiene_notes_adaptive(
            notes,
            true,
            &demoted,
            &empty_edits,
            &mut msgs,
            &mut warns,
        );
        assert_eq!(msgs.len(), 2);
        assert_eq!(warns.len(), 3);
        assert!(warns.iter().any(|w| w.contains("loki/cc-gauge:")));
    }

    #[test]
    fn package_clone_is_advisory_and_net_new_filtered() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pkg = dir.path().join("pkg");
        std::fs::create_dir_all(&pkg).expect("mkdir pkg");
        let sibling = r#"export function aggregateInvoices(items: number[]): number {
  let total = 0;
  let discount = 0;
  for (const item of items) {
    if (item > 100) {
      discount += item * 0.1;
      total += item - item * 0.1;
    } else if (item > 50) {
      discount += item * 0.05;
      total += item - item * 0.05;
    } else {
      total += item;
    }
  }
  return total - discount;
}
"#;
        let target = r#"export function aggregateOrders(rows: number[]): number {
  let sum = 0;
  let rebate = 0;
  for (const row of rows) {
    if (row > 100) {
      rebate += row * 0.1;
      sum += row - row * 0.1;
    } else if (row > 50) {
      rebate += row * 0.05;
      sum += row - row * 0.05;
    } else {
      sum += row;
    }
  }
  return sum - rebate;
}
"#;
        std::fs::write(pkg.join("invoices.ts"), sibling).expect("write sibling");
        std::fs::write(pkg.join("orders.ts"), target).expect("write target");

        let (mut notes, mut warnings) = (Vec::new(), Vec::new());
        collect_file_hygiene(
            dir.path(),
            "pkg/orders.ts",
            Some(
                "export function noop(): number { return 0; }
",
            ),
            target,
            &mut notes,
            &mut warnings,
        );
        assert!(
            warnings.iter().any(|w| w.contains("loki/package-clone:")),
            "expected advisory loki/package-clone warning, got warnings={warnings:?}"
        );
        assert!(
            !notes.iter().any(|n| n.contains("loki/package-clone:")),
            "loki/package-clone must stay strictly advisory (not in notes): {notes:?}"
        );

        let (mut prev_notes, mut prev_warnings) = (Vec::new(), Vec::new());
        collect_file_hygiene(
            dir.path(),
            "pkg/orders.ts",
            Some(target),
            target,
            &mut prev_notes,
            &mut prev_warnings,
        );
        assert!(
            !prev_warnings
                .iter()
                .any(|w| w.contains("loki/package-clone:")),
            "pre-existing package clone should be filtered out by net-new check: {prev_warnings:?}"
        );
    }

    #[test]
    fn template_clone_is_advisory_and_net_new() {
        let dir = tempfile::tempdir().expect("tempdir");
        let tpl = dir.path().join("templates");
        std::fs::create_dir_all(&tpl).expect("mkdir");
        let block: String = (0..12)
            .map(|i| format!("<input name=\"f{i}\">\n"))
            .collect();
        let create = format!("<h1>Create</h1>\n{block}");
        std::fs::write(
            tpl.join("query_edit.html"),
            format!("<h1>Edit</h1>\n{block}"),
        )
        .expect("write");
        std::fs::write(tpl.join("query_create.html"), &create).expect("write");

        let (mut notes, mut warnings) = (Vec::new(), Vec::new());
        collect_file_hygiene(
            dir.path(),
            "templates/query_create.html",
            Some("<h1>Create</h1>\n"),
            &create,
            &mut notes,
            &mut warnings,
        );
        assert!(
            warnings.iter().any(|w| w.contains("loki/template-clone:")),
            "expected advisory warning: {warnings:?}"
        );
        assert!(
            !notes.iter().any(|n| n.contains("loki/template-clone:")),
            "must not block: {notes:?}"
        );

        let (mut notes, mut warnings) = (Vec::new(), Vec::new());
        collect_file_hygiene(
            dir.path(),
            "templates/query_create.html",
            Some(&create),
            &create,
            &mut notes,
            &mut warnings,
        );
        assert!(
            !warnings.iter().any(|w| w.contains("loki/template-clone:")),
            "pre-existing clone must be filtered: {warnings:?}"
        );
    }

    #[test]
    fn written_hygiene_runs_in_repo_without_commits() {
        let dir = tempfile::tempdir().expect("tempdir");
        let init = std::process::Command::new("git")
            .args(["init", "-q"])
            .current_dir(dir.path())
            .status()
            .expect("git init");
        assert!(init.success());
        let tpl = dir.path().join("templates");
        std::fs::create_dir_all(&tpl).expect("mkdir");
        let block: String = (0..12)
            .map(|i| format!("<input name=\"f{i}\">\n"))
            .collect();
        std::fs::write(
            tpl.join("query_edit.html"),
            format!("<h1>Edit</h1>\n{block}"),
        )
        .expect("write");
        let target = tpl.join("query_create.html");
        std::fs::write(&target, format!("<h1>Create</h1>\n{block}")).expect("write");

        let mut sink = StageSink::default();
        collect_written_hygiene(
            dir.path(),
            &crate::config::Config::new(),
            &[target],
            &HashMap::new(),
            &mut sink,
        )
        .expect("hygiene");
        assert!(
            sink.warnings
                .iter()
                .chain(&sink.messages)
                .any(|w| w.contains("loki/template-clone:")),
            "unborn HEAD must not skip per-file hygiene: {:?} {:?}",
            sink.warnings,
            sink.messages
        );
    }
}
