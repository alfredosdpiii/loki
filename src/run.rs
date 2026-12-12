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

fn shape_anomaly_blocks(note: &str) -> bool {
    let Some((_, rest)) = note.split_once("loki/shape-anomaly: System-1 code-shape energy ") else {
        return false;
    };
    rest.split_whitespace()
        .next()
        .and_then(|num| num.parse::<f64>().ok())
        .is_some_and(|e| e >= SHAPE_BLOCK_ENERGY)
}

const SLOP_BLOCK_HYGIENE_RULES: [&str; 25] = [
    ": loki/positional-record:",
    ": loki/rebuilt-dispatch-table:",
    ": loki/data-clump:",
    ": loki/stringly-typed-record:",
    ": loki/untyped-record-field:",
    ": loki/untyped-object-signature:",
    ": loki/untyped-callable:",
    ": loki/python-cast-dodge:",
    ": loki/mixed-raw-parsed-field:",
    ": loki/mutable-call-state:",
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
    ": loki/concept-overload:",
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

/// 3-tier adaptive gating for hygiene notes:
/// - Tier 0 (immutable) always blocks.
/// - Tier 1/2 rules listed in `rules.warn` demote to warnings.
/// - Tier 2 structural rules (`shape-anomaly >= 4.5` and sprawl rules) auto-demote to warnings
///   when the file has `>= 5` recent edits in the last 10 minutes.
pub fn partition_hygiene_notes_adaptive(
    notes: Vec<String>,
    block_slop: bool,
    warn_rules: &[String],
    recent_edits: &HashMap<String, usize>,
    messages: &mut Vec<String>,
    warnings: &mut Vec<String>,
) {
    for note in notes {
        if is_tier0_note(&note) {
            messages.push(note);
        } else if is_demoted_in_config(&note, warn_rules) {
            warnings.push(note);
        } else if block_slop && (shape_anomaly_blocks(&note) || hygiene_rule_blocks(&note)) {
            if is_tier2_thrash_demoted(&note, recent_edits) {
                warnings.push(note);
            } else {
                messages.push(note);
            }
        } else {
            warnings.push(note);
        }
    }
}

fn collect_written_hygiene(
    root: &Path,
    config: &Config,
    targets: &[PathBuf],
    messages: &mut Vec<String>,
    warnings: &mut Vec<String>,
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
    let recent_edits = git_dir_for(root)
        .as_deref()
        .map(|gd| crate::telemetry::recent_edit_counts(gd, THRASH_BACKOFF_WINDOW_SECS))
        .unwrap_or_default();
    let mut notes = crate::hygiene::written(root, &relatives, level);
    for rel in &relatives {
        if let Ok(after) = std::fs::read_to_string(root.join(rel)) {
            let before = crate::git::head_text(root, rel, crate::proc::Deadline::hook()).ok();
            notes.extend(crate::graph_jepa::check_graph_and_package(
                root,
                rel,
                before.as_deref(),
                &after,
            ));
            if let Some(outlier) = crate::role_knn::check_role_outlier(root, rel, &after) {
                notes.push(outlier);
            }
            notes.extend(crate::fn_shape_model::check_fn_shape_outliers(rel, &after));
            notes.extend(crate::squint_jepa::check_squint_anomalies(rel, &after));
            notes.extend(crate::wl_hash::find_intra_file_clones(rel, &after));
            notes.extend(crate::hdc_clone::find_hdc_clones(rel, &after));
            warnings.extend(crate::scope_ssm::check_scope_ssm_shadow(rel, &after));
            warnings.extend(crate::verifier_lock::check_mdl_boilerplate(rel, &after));
            notes.extend(crate::cognitive::check_cognitive_load(rel, &after));
            if let Some(frag) = crate::cognitive::check_package_fragmentation(
                root,
                rel,
                before.as_deref().unwrap_or(""),
                &after,
            ) {
                warnings.push(frag);
            }
            if let Some(cond) = crate::cognitive::check_module_conductance(root, rel, &after) {
                notes.push(cond);
            }
            if let Some(grab) = crate::cognitive::check_file_grab_bag(rel, &after) {
                notes.push(grab);
            }
            warnings.extend(crate::cognitive::check_stray_layer_import(
                root, rel, &after,
            ));
            if let Some(mono) = crate::cognitive::check_monolithic_test_file(root, rel, &after) {
                warnings.push(mono);
            }
            for f in crate::datamodel::check_loose_python_types(
                rel,
                before.as_deref().unwrap_or(""),
                &after,
            ) {
                notes.push(format!("{rel}:{}: {}: {}", f.line, f.rule, f.message));
            }
            for f in crate::datamodel::check_mutable_call_state(
                rel,
                before.as_deref().unwrap_or(""),
                &after,
            ) {
                notes.push(format!("{rel}:{}: {}: {}", f.line, f.rule, f.message));
            }
            for f in crate::datamodel::check_anonymous_dispatch_handlers(
                rel,
                before.as_deref().unwrap_or(""),
                &after,
            ) {
                notes.push(format!("{rel}:{}: {}: {}", f.line, f.rule, f.message));
            }
            notes.extend(crate::cc_gauge::check_cc_gauge_in_package(
                root,
                rel,
                &after,
                crate::cc_gauge::DEFAULT_GAUGE_CC_LIMIT,
            ));
        }
    }
    partition_hygiene_notes_adaptive(
        notes,
        block_shape,
        &warn_rules,
        &recent_edits,
        messages,
        warnings,
    );
    Ok(())
}

fn collect_written_slop(
    root: &Path,
    config: &Config,
    targets: &[PathBuf],
    deadline: crate::proc::Deadline,
    messages: &mut Vec<String>,
    warnings: &mut Vec<String>,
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
        warnings.extend(notes);
        return Ok(());
    }
    let warn_rules = config::rules_warn(config).map_err(CheckError::Value)?;
    let recent_edits = git_dir_for(root)
        .as_deref()
        .map(|gd| crate::telemetry::recent_edit_counts(gd, THRASH_BACKOFF_WINDOW_SECS))
        .unwrap_or_default();
    for note in notes {
        let is_complexity = note.contains("loki/slop-complexity");
        if note.contains("NOT CHECKED")
            || is_demoted_in_config(&note, &warn_rules)
            || (!is_complexity && is_tier2_thrash_demoted(&note, &recent_edits))
        {
            warnings.push(note);
        } else {
            messages.push(note);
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
    messages: Result<Vec<String>, CheckError>,
    warnings: Vec<String>,
    evidence: Option<crate::evidence::Evidence>,
}

fn run_stage(
    recording: bool,
    f: impl FnOnce(&mut Vec<String>) -> Result<Vec<String>, CheckError>,
) -> StageOut {
    if recording {
        crate::evidence::start();
    }
    let mut warnings = Vec::new();
    let messages = f(&mut warnings);
    StageOut {
        messages,
        warnings,
        evidence: crate::evidence::take(),
    }
}

fn apply_stage(
    out: StageOut,
    messages: &mut Vec<String>,
    warnings: &mut Vec<String>,
) -> Result<(), CheckError> {
    if let Some(ev) = out.evidence {
        crate::evidence::merge(ev);
    }
    warnings.extend(out.warnings);
    messages.extend(out.messages?);
    Ok(())
}

fn run_parallel_hook_checks(
    root: &Path,
    config: &Config,
    targets: &[PathBuf],
    python: Option<&str>,
    deadline: crate::proc::Deadline,
    warnings: &mut Vec<String>,
) -> Result<Vec<String>, CheckError> {
    let recording = crate::evidence::active();
    let run_ts = has_typescript_target(targets);
    let ts_deadline = deadline.capped(12.0);
    let stages = std::thread::scope(|s| {
        let ts = run_ts.then(|| {
            s.spawn(move || {
                run_stage(recording, |w| {
                    crate::typescript::typescript_findings(root, config, ts_deadline, w)
                })
            })
        });
        let slop = s.spawn(move || {
            run_stage(recording, |w| {
                let mut m = Vec::new();
                collect_written_slop(root, config, targets, deadline, &mut m, w)?;
                Ok(m)
            })
        });
        let hyg = s.spawn(move || {
            run_stage(recording, |w| {
                let mut m = Vec::new();
                collect_written_hygiene(root, config, targets, &mut m, w)?;
                Ok(m)
            })
        });
        let tgt = s.spawn(move || {
            run_stage(recording, |w| {
                check_targets(root, config, targets, python, deadline, w)
            })
        });
        [
            ts.map(|h| h.join().expect("typescript hook thread")),
            Some(slop.join().expect("slop hook thread")),
            Some(hyg.join().expect("hygiene hook thread")),
            Some(tgt.join().expect("targets hook thread")),
        ]
    });
    let mut messages = Vec::new();
    for stage in stages.into_iter().flatten() {
        apply_stage(stage, &mut messages, warnings)?;
    }
    Ok(messages)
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
    messages.extend(crate::hook::write_guardrail_violations(
        &targets,
        root,
        config,
        deadline,
        Some(&mut *warnings),
    )?);
    if messages.is_empty() {
        crate::hook::self_heal_python_files(root, &targets, deadline);
        messages.extend(run_parallel_hook_checks(
            root, config, &targets, python, deadline, warnings,
        )?);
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
    if !messages.is_empty() {
        let settled = crate::settle::net(&messages, 0);
        warnings.extend(settled.advisory);
        messages = settled.blocking;
    }
    if let Some(gd) = git_dir_for(root) {
        let target_refs: Vec<&Path> = targets.iter().map(PathBuf::as_path).collect();
        messages.extend(crate::verifier_lock::check_verifier_lock(
            root,
            &gd,
            &target_refs,
        ));
        for target in &targets {
            let rel = target
                .strip_prefix(root)
                .map(|r| r.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| target.to_string_lossy().into_owned());
            let (score, flagged_lines) =
                crate::monotone::score_from_findings(&rel, &messages, warnings);
            if let Some(reg) =
                crate::monotone::record_and_check_monotone(&gd, &rel, score, &flagged_lines)
            {
                warnings.push(reg);
            }
        }
        crate::telemetry::record_notes_with_stage(&gd, &messages, "hook", "blocked");
        let adv: Vec<String> = warnings
            .iter()
            .filter(|w| !w.starts_with(NOT_CHECKED))
            .cloned()
            .collect();
        crate::telemetry::record_notes_with_stage(&gd, &adv, "hook", "warned");
        if messages.is_empty() {
            crate::telemetry::record_clean(&gd, "hook", &checked_paths);
        }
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
    use super::partition_hygiene_notes_adaptive;
    use std::collections::HashMap;

    #[test]
    fn blocks_shape_and_positional_records() {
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
        assert_eq!(msgs.len(), 4);
        assert!(msgs.iter().any(|m| m.contains("energy 4.65")));
        assert!(msgs.iter().any(|m| m.contains("loki/positional-record:")));
        assert!(
            msgs.iter()
                .any(|m| m.contains("loki/rebuilt-dispatch-table:"))
        );
        assert!(msgs.iter().any(|m| m.contains("loki/micro-helper-sprawl:")));
        assert_eq!(warns.len(), 2);
        assert!(warns.iter().any(|w| w.contains("energy 4.25")));
        assert!(warns.iter().any(|w| w.contains("loki/edit-thrash:")));

        let (mut msgs, mut warns) = (Vec::new(), Vec::new());
        partition_hygiene_notes_adaptive(notes, false, &[], &empty_edits, &mut msgs, &mut warns);
        assert!(msgs.is_empty());
        assert_eq!(warns.len(), 6);
    }

    #[test]
    fn blocks_promoted_complexity_rules() {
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
        assert_eq!(msgs.len(), 4);
        assert!(msgs.iter().any(|m| m.contains("loki/cc-gauge:")));
        assert!(msgs.iter().any(|m| m.contains("loki/shallow-module:")));
        assert!(msgs.iter().any(|m| m.contains("loki/cognitive-load:")));
        assert!(msgs.iter().any(|m| m.contains("loki/concept-overload:")));
        assert_eq!(warns.len(), 1);
        assert!(warns[0].contains("loki/indirection-chain:"));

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
        assert_eq!(msgs.len(), 3);
        assert_eq!(warns.len(), 2);
        assert!(warns.iter().any(|w| w.contains("loki/cc-gauge:")));
    }
}
