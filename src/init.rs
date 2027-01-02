//! `loki init` without `--minimal` (loki.py `install_target`, `install_shell_guard`, `install_managed`): the engine
//! and policy in `.loki/`, the agent hooks (Claude Code, Codex, Factory, Pi, OMP), the Oxlint plugin and
//! configuration, Ruff/golangci-lint/Credo configuration and the CI workflow, all under the target repository.
//!
//! The templates, shims and the vendored anti-slop Oxlint plugin are those of the pinned engine's upstream commit
//! (alfredosdpiii/loki d7a6fa0, `init-assets/`), compiled in: the Rust engine has no template directory on disk, so
//! the "reconcile with" notices name the template by its path in the engine source (`templates/<name>`).

use crate::py;
use crate::scan::TEMPLATE;
use regex::Regex;
use serde_json::{Map, Value, json};
use std::path::{Path, PathBuf};

macro_rules! asset {
    ($path:literal) => {
        ($path, include_bytes!(concat!("../", $path)).as_slice())
    };
}

const AGY_HOOKS: &[u8] = include_bytes!("../templates/agy-hooks.json");
const CLAUDE_SETTINGS: &[u8] = include_bytes!("../templates/claude-settings.fragment.json");
const CODEX_HOOKS: &[u8] = include_bytes!("../templates/codex-hooks.json");
const CURSOR_HOOKS: &[u8] = include_bytes!("../templates/cursor-hooks.json");
const WINDSURF_HOOKS: &[u8] = include_bytes!("../templates/windsurf-hooks.json");
const OPENCODE_HOOKS: &[u8] = include_bytes!("../templates/opencode-hooks.json");
const COPILOT_HOOKS: &[u8] = include_bytes!("../templates/copilot-hooks.json");
const GEMINI_HOOKS: &[u8] = include_bytes!("../templates/gemini-hooks.json");
const FACTORY_HOOKS: &[u8] = include_bytes!("../templates/factory-hooks.json");
const OXLINTRC: &[u8] = include_bytes!("../templates/.oxlintrc.json");
const CREDO: &[u8] = include_bytes!("../templates/.credo.exs");
const SHIM: &[u8] = include_bytes!("../shim/loki.ts");
const OMP_SHIM: &str = include_str!("../shim/loki-omp.ts");

/// Owned configuration files written only when absent: destination, template name, template.
const OWNED_TEMPLATES: [(&str, &str, &[u8]); 2] = [
    (
        ".golangci.yml",
        ".golangci.yml",
        include_bytes!("../templates/.golangci.yml"),
    ),
    (
        ".github/workflows/loki.yml",
        "loki.yml",
        include_bytes!("../templates/loki.yml"),
    ),
];

/// `vendor/anti-slop`, installed as `.loki/oxlint/anti-slop`.
const ANTI_SLOP: [(&str, &[u8]); 37] = [
    asset!("vendor/anti-slop/LICENSE"),
    asset!("vendor/anti-slop/index.ts"),
    asset!("vendor/anti-slop/effect.ts"),
    asset!("vendor/anti-slop/react-effects.ts"),
    asset!("vendor/anti-slop/rules/no-array-filter-map.ts"),
    asset!("vendor/anti-slop/rules/no-barrel-reexport-star.ts"),
    asset!("vendor/anti-slop/rules/no-boolean-flag-params.ts"),
    asset!("vendor/anti-slop/rules/no-chained-type-assertions.ts"),
    asset!("vendor/anti-slop/rules/no-conditional-empty-object-spread.ts"),
    asset!("vendor/anti-slop/rules/no-direct-use-effect.ts"),
    asset!("vendor/anti-slop/rules/no-dynamic-delete.ts"),
    asset!("vendor/anti-slop/rules/no-json-parse-cast.ts"),
    asset!("vendor/anti-slop/rules/no-known-value-widening.ts"),
    asset!("vendor/anti-slop/rules/no-module-mocking.ts"),
    asset!("vendor/anti-slop/rules/no-object-parameters.ts"),
    asset!("vendor/anti-slop/rules/no-pass-through-wrapper.ts"),
    asset!("vendor/anti-slop/rules/no-reduce-accumulator-copy.ts"),
    asset!("vendor/anti-slop/rules/no-reflect-apply.ts"),
    asset!("vendor/anti-slop/rules/no-reflect-get.ts"),
    asset!("vendor/anti-slop/rules/no-runtime-typeof.ts"),
    asset!("vendor/anti-slop/rules/no-shape-in-symbol-names.ts"),
    asset!("vendor/anti-slop/rules/no-silent-catch-fallback.ts"),
    asset!("vendor/anti-slop/rules/no-type-predicate-without-check.ts"),
    asset!("vendor/anti-slop/rules/no-unknown-parameters.ts"),
    asset!("vendor/anti-slop/rules/no-unknown-returns.ts"),
    asset!("vendor/anti-slop/rules/no-unknown-type-aliases.ts"),
    asset!("vendor/anti-slop/rules/no-unsafe-dictionary-type.ts"),
    asset!("vendor/anti-slop/rules/no-widen-then-assert.ts"),
    asset!("vendor/anti-slop/rules/require-safety-comment-for-type-assertion.ts"),
    asset!("vendor/anti-slop/rules/effect/no-manual-effect-error-tag.ts"),
    asset!("vendor/anti-slop/rules/effect/no-manual-tag-comparison.ts"),
    asset!("vendor/anti-slop/rules/effect/no-manual-tagged-construction.ts"),
    asset!("vendor/anti-slop/rules/effect/no-service-constructor-imports.ts"),
    asset!("vendor/anti-slop/rules/effect/prefer-effect-match.ts"),
    asset!("vendor/anti-slop/shared/dictionary-types.ts"),
    asset!("vendor/anti-slop/shared/lexical-type-parameters.ts"),
    asset!("vendor/anti-slop/shared/reflect-method.ts"),
];

/// `vendor/landmines`, installed as `.loki/oxlint/landmines`.
/// Stands in for `@oxlint/plugins` so the vendored plugins load without `node_modules`; installed as
/// `.loki/oxlint/oxlint-shim.ts`.
const OXLINT_SHIM: &[u8] = include_bytes!("../vendor/oxlint-shim.ts");

const LANDMINES: [(&str, &[u8]); 18] = [
    asset!("vendor/landmines/LICENSE"),
    asset!("vendor/landmines/UPSTREAM.md"),
    asset!("vendor/landmines/lib/allowlist.ts"),
    asset!("vendor/landmines/lib/test-owner.ts"),
    asset!("vendor/landmines/plugins/structure.ts"),
    asset!("vendor/landmines/plugins/style.ts"),
    asset!("vendor/landmines/plugins/testing.ts"),
    asset!("vendor/landmines/plugins/types.ts"),
    asset!("vendor/landmines/rules/colocated-tests.ts"),
    asset!("vendor/landmines/rules/no-comments.ts"),
    asset!("vendor/landmines/rules/no-explicit-return-types.ts"),
    asset!("vendor/landmines/rules/no-fixed-sleep.ts"),
    asset!("vendor/landmines/rules/no-flake-masking.ts"),
    asset!("vendor/landmines/rules/no-test-doubles.ts"),
    asset!("vendor/landmines/rules/no-unsignaled-poll.ts"),
    asset!("vendor/landmines/rules/package-exports.ts"),
    asset!("vendor/landmines/rules/strict-msw.ts"),
    asset!("vendor/landmines/rules/test-file-names.ts"),
];

/// An error loki.py's `init` catches (`OSError`, `ValueError`): printed as `loki: {error}`, exit 1.
pub type InitError = String;

fn os(error: std::io::Error, path: &Path) -> InitError {
    py::os_error(&error, path.to_str())
}

fn mkdir(path: &Path) -> Result<(), InitError> {
    std::fs::create_dir_all(path).map_err(|e| os(e, path))
}

fn write(path: &Path, bytes: &[u8]) -> Result<(), InitError> {
    std::fs::write(path, bytes).map_err(|e| os(e, path))
}

/// `Path.write_text` after `parent.mkdir(parents=True, exist_ok=True)`.
fn write_in(path: &Path, bytes: &[u8]) -> Result<(), InitError> {
    if let Some(parent) = path.parent() {
        mkdir(parent)?;
    }
    write(path, bytes)
}

fn read_text(path: &Path) -> Result<String, InitError> {
    crate::proc::read_text(path)
}

/// `read_json_object`: `{}` when `path` is not a file.
fn read_json_object(path: &Path) -> Result<Map<String, Value>, InitError> {
    if !path.is_file() {
        return Ok(Map::new());
    }
    let text = read_text(path)?;
    match serde_json::from_str::<Value>(&text) {
        Ok(Value::Object(map)) => Ok(map),
        Ok(_) => Err(format!("{}: expected a JSON object", path.display())),
        Err(error) => Err(format!(
            "{}: invalid JSON: {}",
            path.display(),
            crate::pyjson::error_text(&text, &error)
        )),
    }
}

fn template(bytes: &[u8]) -> Map<String, Value> {
    match serde_json::from_slice(bytes) {
        Ok(Value::Object(map)) => map,
        _ => unreachable!("installer templates are JSON objects"),
    }
}

/// `write_json`: `json.dumps(value, indent=2) + "\n"`.
fn write_json(path: &Path, value: Map<String, Value>) -> Result<(), InitError> {
    write_in(
        path,
        format!("{}\n", py::dumps_indent(&Value::Object(value))).as_bytes(),
    )
}

/// `merge_hook_config`: the fragment's `hooks` merged into the document's `hooks`.
pub fn merge_hook_config(
    mut existing: Map<String, Value>,
    fragment: &Map<String, Value>,
) -> Result<Map<String, Value>, InitError> {
    let hooks = existing.entry("hooks").or_insert_with(|| json!({}));
    let Value::Object(hooks) = hooks else {
        return Err("hooks must be a JSON object".into());
    };
    let Some(Value::Object(fragment_hooks)) = fragment.get("hooks") else {
        return Err("template hooks must be a JSON object".into());
    };
    merge_factory_hooks(hooks, fragment_hooks)?;
    Ok(existing)
}

fn owned_handler(handler: &Value) -> bool {
    handler
        .get("command")
        .and_then(Value::as_str)
        .is_some_and(|command| {
            command.contains(".loki/loki.py") || command.contains(".loki/loki.json")
        })
}

/// `merge_factory_hooks`: per event, previous Loki handlers are dropped (an entry left without handlers goes) and
/// the template's entries appended.
pub fn merge_factory_hooks(
    existing: &mut Map<String, Value>,
    fragment: &Map<String, Value>,
) -> Result<(), InitError> {
    for (event, entries) in fragment {
        let current = existing.entry(event.clone()).or_insert_with(|| json!([]));
        let (Value::Array(current), Value::Array(entries)) = (current, entries) else {
            return Err(format!("{event} must be a JSON array"));
        };
        let mut retained = Vec::new();
        for entry in current.iter() {
            match entry.get("hooks") {
                Some(Value::Array(handlers)) if entry.is_object() => {
                    let kept: Vec<Value> = handlers
                        .iter()
                        .filter(|h| !owned_handler(h))
                        .cloned()
                        .collect();
                    if !kept.is_empty() {
                        let mut entry = entry.clone();
                        entry["hooks"] = Value::Array(kept);
                        retained.push(entry);
                    }
                }
                _ => retained.push(entry.clone()),
            }
        }
        retained.extend(entries.iter().cloned());
        *current = retained;
    }
    Ok(())
}

/// `merge_oxlint`: list fields gain the template's missing items, object fields its keys.
pub fn merge_oxlint(
    mut existing: Map<String, Value>,
    template: &Map<String, Value>,
) -> Result<Map<String, Value>, InitError> {
    for field in ["ignorePatterns", "plugins", "jsPlugins"] {
        let Some(Value::Array(incoming)) = template.get(field) else {
            continue;
        };
        let Value::Array(current) = existing.entry(field).or_insert_with(|| json!([])) else {
            return Err(format!("{field} must be a JSON array"));
        };
        for item in incoming {
            if !current.contains(item) {
                current.push(item.clone());
            }
        }
    }
    for field in ["categories", "rules"] {
        let Some(Value::Object(incoming)) = template.get(field) else {
            continue;
        };
        let Value::Object(current) = existing.entry(field).or_insert_with(|| json!({})) else {
            return Err(format!("{field} must be a JSON object"));
        };
        for (key, value) in incoming {
            current.insert(key.clone(), value.clone());
        }
    }
    Ok(existing)
}

/// `copy_owned` of a file: kept when present unless `force`.
fn copy_owned(bytes: &[u8], target: &Path, force: bool) -> Result<(), InitError> {
    if target.exists() && !force {
        return Ok(());
    }
    write_in(target, bytes)
}

/// `copy_owned` of a directory: replaced as a whole with `force`.
fn copy_owned_tree(
    files: &[(&str, &[u8])],
    prefix: &str,
    target: &Path,
    force: bool,
) -> Result<(), InitError> {
    if target.exists() {
        if !force {
            return Ok(());
        }
        std::fs::remove_dir_all(target).map_err(|e| os(e, target))?;
    }
    for (path, bytes) in files {
        let relative = path.strip_prefix(prefix).unwrap_or(path);
        write_in(&target.join(relative), bytes)?;
    }
    Ok(())
}

static FEATURES_HEADER: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
    Regex::new(r"(?m)^\s*\[features\][ \t]*(?:#[^\n]*)?(?:\n|$)").expect("static pattern")
});

/// `enable_codex_hooks`: `features.hooks = true` in `.codex/config.toml`, only where the edit keeps the existing
/// layout and parses to exactly the intended document.
pub fn enable_codex_hooks(target: &Path) -> Result<(), InitError> {
    let path = target.join(".codex/config.toml");
    let text = if path.exists() {
        read_text(&path)?
    } else {
        String::new()
    };
    let document: toml::Table = toml::from_str(&text).map_err(|e| e.message().to_string())?;
    let features = match document.get("features") {
        None => toml::Table::new(),
        Some(toml::Value::Table(table)) => table.clone(),
        Some(_) => return Err("Codex features must be a TOML table".into()),
    };
    if features.get("hooks") == Some(&toml::Value::Boolean(true)) {
        return Ok(());
    }
    if features.contains_key("hooks") {
        println!(
            "SKIP Codex hooks activation: existing features.hooks is not true; enable it explicitly in .codex/config.toml."
        );
        return Ok(());
    }
    let mut expected = document.clone();
    let mut wanted = features;
    wanted.insert("hooks".into(), toml::Value::Boolean(true));
    expected.insert("features".into(), toml::Value::Table(wanted));
    let candidates: Vec<String> = if !document.contains_key("features") {
        vec![format!("{text}\n[features]\nhooks = true\n")]
    } else {
        FEATURES_HEADER
            .find_iter(&text)
            .map(|found| {
                format!(
                    "{}\nhooks = true\n{}",
                    &text[..found.end()],
                    &text[found.end()..]
                )
            })
            .collect()
    };
    let valid: Vec<&String> = candidates
        .iter()
        .filter(|candidate| {
            toml::from_str::<toml::Table>(candidate).is_ok_and(|parsed| parsed == expected)
        })
        .collect();
    if valid.len() != 1 {
        println!(
            "SKIP Codex hooks activation: preserve existing TOML layout; set features.hooks = true manually in .codex/config.toml."
        );
        return Ok(());
    }
    write_in(&path, valid[0].as_bytes())
}

/// `target.expanduser().resolve()`.
pub fn expand_target(target: &str) -> PathBuf {
    let expanded = match (target.strip_prefix('~'), std::env::var("HOME")) {
        (Some(rest), Ok(home)) if rest.is_empty() || rest.starts_with('/') => {
            format!("{home}{rest}")
        }
        _ => target.to_string(),
    };
    crate::resolve(Path::new(&expanded))
}

fn install_oxlint_plugins(oxlint_dir: &Path, force: bool) -> Result<(), InitError> {
    let shim = oxlint_dir.join("oxlint-shim.ts");
    if force || !shim.exists() {
        write_in(&shim, OXLINT_SHIM)?;
    }
    copy_owned_tree(
        &ANTI_SLOP,
        "vendor/anti-slop/",
        &oxlint_dir.join("anti-slop"),
        force,
    )?;
    copy_owned_tree(
        &LANDMINES,
        "vendor/landmines/",
        &oxlint_dir.join("landmines"),
        force,
    )
}

fn install_vendored_assets(target: &Path, force: bool) -> Result<(), InitError> {
    install_oxlint_plugins(&target.join(".loki/oxlint"), force)?;
    let config_path = target.join(".loki/loki.json");
    if !config_path.exists() {
        write(&config_path, TEMPLATE)?;
    }
    write(
        &target.join(".loki/.version"),
        format!("{}\n", crate::VERSION).as_bytes(),
    )?;
    Ok(())
}

fn refresh_oxlint_plugins(root: &Path, loki_dir: &Path) -> Result<(), InitError> {
    install_oxlint_plugins(&loki_dir.join("oxlint"), true)?;
    if root.join(".oxlintrc.json").is_file() {
        install_oxlint_config(root)?;
    }
    Ok(())
}

/// Non-destructively upgrades vendored Oxlint plugins (`.loki/oxlint/*`) and merges missing
/// template entries into `.oxlintrc.json` whenever `.loki/.version` differs from `crate::VERSION`
/// (or `force` is true). Leaves `.loki/loki.json` and `.loki/learned-rules.toml` untouched.
/// Returns `Ok(true)` if an upgrade was performed, `Ok(false)` if already up to date.
pub fn upgrade_assets(root: &Path, force: bool) -> Result<bool, InitError> {
    let loki_dir = root.join(".loki");
    let version_file = loki_dir.join(".version");
    let current = std::fs::read_to_string(&version_file).unwrap_or_default();
    if !loki_dir.is_dir() || (!force && current.trim() == crate::VERSION) {
        return Ok(false);
    }
    if loki_dir.join("oxlint").is_dir() || root.join(".oxlintrc.json").is_file() {
        refresh_oxlint_plugins(root, &loki_dir)?;
    }
    write(&version_file, format!("{}\n", crate::VERSION).as_bytes())?;
    Ok(true)
}

fn install_shims(target: &Path) -> Result<(), InitError> {
    copy_owned(SHIM, &target.join(".pi/extensions/loki.ts"), true)?;
    copy_owned(SHIM, &target.join(".loki/loki-shim.ts"), true)?;
    let marker = "from \"./loki.ts\"";
    if OMP_SHIM.matches(marker).count() != 1 {
        return Err("OMP shared import marker must occur exactly once".into());
    }
    write_in(
        &target.join(".omp/extensions/loki.ts"),
        OMP_SHIM
            .replace(marker, "from \"../../.loki/loki-shim.ts\"")
            .as_bytes(),
    )
}

fn install_agy_hooks(target: &Path) -> Result<(), InitError> {
    let destination = target.join(".agents/hooks.json");
    let mut existing = read_json_object(&destination)?;
    let fragment = template(AGY_HOOKS);
    let Some(loki_group) = fragment.get("loki") else {
        return Err("template agy hooks must contain a loki object".into());
    };
    existing.insert("loki".into(), loki_group.clone());
    write_json(&destination, existing)
}

fn install_agent_hooks(target: &Path) -> Result<(), InitError> {
    for (destination, fragment) in [
        (".claude/settings.json", CLAUDE_SETTINGS),
        (".codex/hooks.json", CODEX_HOOKS),
        (".cursor/hooks.json", CURSOR_HOOKS),
        (".windsurf/hooks.json", WINDSURF_HOOKS),
        (".opencode/hooks.json", OPENCODE_HOOKS),
        (".github/hooks/loki.json", COPILOT_HOOKS),
        (".gemini/settings.json", GEMINI_HOOKS),
    ] {
        let destination = target.join(destination);
        let existing = read_json_object(&destination)?;
        write_json(
            &destination,
            merge_hook_config(existing, &template(fragment))?,
        )?;
    }
    enable_codex_hooks(target)?;
    install_agy_hooks(target)?;
    let factory = target.join(".factory/hooks.json");
    let mut hooks = read_json_object(&factory)?;
    merge_factory_hooks(&mut hooks, &template(FACTORY_HOOKS))?;
    write_json(&factory, hooks)?;
    install_shims(target)
}

pub(crate) fn js_install_command(target: &Path) -> &'static str {
    let has = |name: &str| target.join(name).exists();
    if has("bun.lock") || has("bun.lockb") {
        "bun add -d oxlint"
    } else if has("pnpm-lock.yaml") {
        "pnpm add -D oxlint"
    } else if has("yarn.lock") {
        "yarn add -D oxlint"
    } else {
        "npm i -D oxlint"
    }
}

fn install_oxlint_config(target: &Path) -> Result<(), InitError> {
    let oxlint_json = target.join(".oxlintrc.json");
    if oxlint_json.is_file() || !target.join("oxlint.config.ts").is_file() {
        let existing = read_json_object(&oxlint_json)?;
        write_json(&oxlint_json, merge_oxlint(existing, &template(OXLINTRC))?)?;
    } else {
        println!(
            "SKIP oxlint.config.ts (merge these template fields manually: ignorePatterns, jsPlugins, plugins, categories, rules)"
        );
        println!("  template: templates/.oxlintrc.json");
    }
    Ok(())
}

fn install_credo_config(target: &Path) -> Result<(), InitError> {
    if !target.join("mix.exs").is_file() {
        return Ok(());
    }
    let credo = target.join(".credo.exs");
    if credo.exists() {
        println!("SKIP .credo.exs (exists; reconcile with templates/.credo.exs)");
    } else {
        write(&credo, CREDO)?;
    }
    Ok(())
}

fn install_linter_configs(target: &Path) -> Result<(), InitError> {
    install_oxlint_config(target)?;
    for (relative, name, bytes) in OWNED_TEMPLATES {
        let destination = target.join(relative);
        if destination.exists() {
            println!("SKIP {relative} (exists; reconcile with templates/{name})");
            continue;
        }
        write_in(&destination, bytes)?;
    }
    install_ruff_config(target)?;
    install_credo_config(target)?;
    if target.join("package.json").is_file() {
        println!(
            "Install JavaScript guardrail dependencies: {}",
            js_install_command(target)
        );
    }
    Ok(())
}

const RUFF_TOML: &[u8] = include_bytes!("../templates/.ruff.toml");
const PY_TYPE_CONFIGS: [&str; 4] = ["mypy.ini", ".mypy.ini", "pyrightconfig.json", "ty.toml"];
const PYPROJECT: &str = "pyproject.toml";
const PY_TYPE_SECTIONS: [&str; 3] = ["[tool.mypy]", "[tool.pyright]", "[tool.ty]"];
const MAX_SAMPLED_PY_FILES: usize = 40;
const MAX_SAMPLED_PY_BYTES: u64 = 128 * 1024;
const DEF_HEADER_MAX_LINES: usize = 6;

fn install_ruff_config(target: &Path) -> Result<(), InitError> {
    let ruff = target.join(".ruff.toml");
    if ruff.exists() {
        println!("SKIP .ruff.toml (exists; reconcile with templates/.ruff.toml)");
        return Ok(());
    }
    write_in(&ruff, &ruff_config_bytes(target))
}

/// `.ruff.toml` for `target`: the `ANN` rules only where the repo already types its Python.
fn ruff_config_bytes(target: &Path) -> Vec<u8> {
    if repo_uses_python_types(target) {
        return RUFF_TOML.to_vec();
    }
    strip_ann_from_ruff_toml(&String::from_utf8_lossy(RUFF_TOML)).into_bytes()
}

/// Removes `"ANN"` elements from TOML arrays, with the comma that separated them.
fn strip_ann_from_ruff_toml(raw: &str) -> String {
    const ANN: &str = "\"ANN\"";
    let mut out = raw.to_string();
    let mut from = 0;
    while let Some(off) = out[from..].find(ANN) {
        let start = from + off;
        let end = start + ANN.len();
        let before = out[..start].trim_end();
        if !(before.ends_with('[') || before.ends_with(',')) {
            from = end;
            continue;
        }
        let after = out[end..].trim_start();
        let (cut_start, cut_end) = match after.strip_prefix(',') {
            Some(rest) => (start, out.len() - rest.trim_start().len()),
            None if before.ends_with(',') => (before[..before.len() - 1].trim_end().len(), end),
            None => (start, end),
        };
        out.replace_range(cut_start..cut_end, "");
        from = cut_start;
    }
    out
}

/// Whether the repo at `root` opts into Python typing: a type-checker config,
/// a `py.typed` marker, or production defs that mostly annotate return types.
pub fn repo_uses_python_types(root: &Path) -> bool {
    if PY_TYPE_CONFIGS.iter().any(|name| root.join(name).is_file()) {
        return true;
    }
    let pyproject = std::fs::read_to_string(root.join(PYPROJECT)).unwrap_or_default();
    if pyproject
        .lines()
        .any(|line| PY_TYPE_SECTIONS.contains(&line.trim()))
    {
        return true;
    }
    if has_py_typed(root, 2) {
        return true;
    }
    let (total, annotated) = sample_python_files(root)
        .iter()
        .filter_map(|path| std::fs::read_to_string(path).ok())
        .map(|text| count_def_annotations(&text))
        .fold((0, 0), |(t, a), (dt, da)| (t + dt, a + da));
    total > 0 && annotated * 10 >= total * 3
}

fn skipped_python_dir(name: &str) -> bool {
    name.starts_with('.')
        || name.contains("venv")
        || matches!(
            name,
            "node_modules" | "target" | "__pycache__" | "site-packages"
        )
}

fn sampled_python_dir(name: &str) -> bool {
    !skipped_python_dir(name) && !matches!(name, "test" | "tests" | "testing")
}

fn sampled_python_file(entry: &std::fs::DirEntry) -> bool {
    let name = entry.file_name();
    let name = name.to_string_lossy();
    name.ends_with(".py")
        && !name.starts_with("test_")
        && !name.ends_with("_test.py")
        && name != "conftest.py"
        && entry
            .metadata()
            .is_ok_and(|m| m.is_file() && m.len() <= MAX_SAMPLED_PY_BYTES)
}

fn sorted_entries(dir: &Path) -> Vec<std::fs::DirEntry> {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .map(|it| it.filter_map(Result::ok).collect())
        .unwrap_or_default();
    entries.sort_by_key(std::fs::DirEntry::file_name);
    entries
}

fn subdirs(dir: &Path, keep: fn(&str) -> bool) -> impl Iterator<Item = PathBuf> {
    sorted_entries(dir).into_iter().filter_map(move |entry| {
        let is_dir = entry.file_type().is_ok_and(|t| t.is_dir());
        (is_dir && keep(&entry.file_name().to_string_lossy())).then(|| entry.path())
    })
}

fn has_py_typed(dir: &Path, depth: usize) -> bool {
    dir.join("py.typed").is_file()
        || (depth > 0
            && subdirs(dir, |name| !skipped_python_dir(name))
                .any(|sub| has_py_typed(&sub, depth - 1)))
}

/// Breadth-first, so shallow production modules are sampled before deep ones.
fn sample_python_files(root: &Path) -> Vec<PathBuf> {
    let mut sampled = Vec::new();
    let mut queue = std::collections::VecDeque::from([root.to_path_buf()]);
    while let Some(dir) = queue.pop_front()
        && sampled.len() < MAX_SAMPLED_PY_FILES
    {
        let files = sorted_entries(&dir).into_iter().filter(sampled_python_file);
        sampled.extend(files.map(|entry| entry.path()));
        queue.extend(subdirs(&dir, sampled_python_dir));
    }
    sampled.truncate(MAX_SAMPLED_PY_FILES);
    sampled
}

/// `(defs, defs with a return annotation)` in one Python source.
fn count_def_annotations(text: &str) -> (usize, usize) {
    let lines: Vec<&str> = text.lines().collect();
    let headers = lines.iter().enumerate().filter(|(_, line)| {
        let trimmed = line.trim_start();
        trimmed.starts_with("def ") || trimmed.starts_with("async def ")
    });
    let mut total = 0;
    let mut annotated = 0;
    for (i, _) in headers {
        total += 1;
        if def_header(&lines[i..]).contains(")->") {
            annotated += 1;
        }
    }
    (total, annotated)
}

/// The def header starting at `lines[0]`, whitespace removed, through its closing `:`.
fn def_header(lines: &[&str]) -> String {
    let mut header = String::new();
    for line in lines.iter().take(DEF_HEADER_MAX_LINES) {
        header.extend(line.chars().filter(|c| !c.is_whitespace()));
        if line
            .split('#')
            .next()
            .unwrap_or("")
            .trim_end()
            .ends_with(':')
        {
            break;
        }
    }
    header
}

fn install_single_host_hook(target: &Path, host: &str) -> Result<(), InitError> {
    match host {
        "claude" => {
            let dest = target.join(".claude/settings.json");
            let existing = read_json_object(&dest)?;
            write_json(
                &dest,
                merge_hook_config(existing, &template(CLAUDE_SETTINGS))?,
            )
        }
        "codex" => {
            let dest = target.join(".codex/hooks.json");
            let existing = read_json_object(&dest)?;
            write_json(&dest, merge_hook_config(existing, &template(CODEX_HOOKS))?)?;
            enable_codex_hooks(target)
        }
        "cursor" => {
            let dest = target.join(".cursor/hooks.json");
            let existing = read_json_object(&dest)?;
            write_json(&dest, merge_hook_config(existing, &template(CURSOR_HOOKS))?)
        }
        "windsurf" => {
            let dest = target.join(".windsurf/hooks.json");
            let existing = read_json_object(&dest)?;
            write_json(
                &dest,
                merge_hook_config(existing, &template(WINDSURF_HOOKS))?,
            )
        }
        "opencode" => {
            let dest = target.join(".opencode/hooks.json");
            let existing = read_json_object(&dest)?;
            write_json(
                &dest,
                merge_hook_config(existing, &template(OPENCODE_HOOKS))?,
            )
        }
        "copilot" => {
            let dest = target.join(".github/hooks/loki.json");
            let existing = read_json_object(&dest)?;
            write_json(
                &dest,
                merge_hook_config(existing, &template(COPILOT_HOOKS))?,
            )
        }
        "gemini" => {
            let dest = target.join(".gemini/settings.json");
            let existing = read_json_object(&dest)?;
            write_json(&dest, merge_hook_config(existing, &template(GEMINI_HOOKS))?)
        }
        "agy" => install_agy_hooks(target),
        "factory" => {
            let factory = target.join(".factory/hooks.json");
            let mut hooks = read_json_object(&factory)?;
            merge_factory_hooks(&mut hooks, &template(FACTORY_HOOKS))?;
            write_json(&factory, hooks)
        }
        "pi" | "omp" => install_shims(target),
        other => Err(format!(
            "unknown --host `{other}` (expected claude, codex, cursor, windsurf, opencode, copilot, gemini, agy, factory, pi, or omp)"
        )),
    }
}

/// Installs `.loki/` core assets plus ONLY the requested host(s) (comma-separated, e.g. `copilot,gemini`),
/// skipping TypeScript oxlint plugins when no `package.json` or `tsconfig.json` is present.
pub fn install_target_for_host(target: &str, host_spec: &str, force: bool) -> Result<(), InitError> {
    let hosts: Vec<&str> = host_spec
        .split(',')
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .collect();
    if hosts.is_empty() {
        return Err("empty --host value".into());
    }
    let target = expand_target(target);
    mkdir(&target)?;
    let has_js = target.join("package.json").is_file() || target.join("tsconfig.json").is_file();
    if has_js {
        install_vendored_assets(&target, force)?;
        install_oxlint_config(&target)?;
    } else {
        mkdir(&target.join(".loki"))?;
        let config_path = target.join(".loki/loki.json");
        if !config_path.exists() {
            write(&config_path, TEMPLATE)?;
        }
        write(
            &target.join(".loki/.version"),
            format!("{}\n", crate::VERSION).as_bytes(),
        )?;
    }
    for host in &hosts {
        install_single_host_hook(&target, host)?;
    }
    println!("Installed loki guardrails for host(s): {}.", hosts.join(", "));
    Ok(())
}

/// `install_target`: everything `init` installs without `--minimal`.
pub fn install_target(target: &str, force: bool) -> Result<(), InitError> {
    let target = expand_target(target);
    mkdir(&target)?;
    install_vendored_assets(&target, force)?;
    install_agent_hooks(&target)?;
    install_linter_configs(&target)?;
    println!("Installed loki project guardrails.");
    println!("Antigravity (agy): project hooks are installed in .agents/hooks.json.");
    println!("Codex: run /hooks and approve the project hooks.");
    println!("Factory: project hooks are installed in .factory/hooks.json.");
    println!(
        "Cursor / Windsurf / OpenCode / Copilot / Gemini: project hooks are installed in .cursor/, .windsurf/, .opencode/, .github/hooks/, .gemini/."
    );
    println!("Pi: accept the project trust prompt.");
    println!("Claude Code and OMP: no trust action required.");
    println!(
        "Policy bootstrap or upgrade changes require independent review; scan reports them until accepted into the base."
    );
    println!("Verify: loki scan");
    Ok(())
}

const SHELL_MARKER: &str = "  for (const phase of [prePhase, \"tool_result\"]) {";
const SHELL_REGISTRATION: &str = r#"  api.on("tool_call", async (event, ctx) => {
    if (!event || typeof event !== "object" || !("toolName" in event)) return;
    if (event.toolName !== "bash") return;
    try {
      const input = "input" in event ? event.input : undefined;
      const result = spawnSync(lokiBin(),
        [...checkerArgs(root), "shell", "--harness", "omp"],
        {cwd:root, encoding:"utf8", timeout:30000,
         input:JSON.stringify({cwd:ctx?.cwd, tool_name:"Bash", tool_input:input})});
      if (result.error || result.signal || result.status !== 0) {
        return {block:true,
          reason:result.stderr?.trim() || "loki: shell checker unavailable"};
      }
    } catch { return {block:true, reason:"loki: invalid shell event"}; }
  });
"#;

fn is_shell_guard_entry(entry: &Value) -> bool {
    matches!(
        entry.get("matcher").and_then(Value::as_str),
        Some("Bash" | "Bash|exec_command|shell" | "Execute" | "run_command")
    ) && entry
        .get("hooks")
        .and_then(Value::as_array)
        .is_some_and(|handlers| {
            handlers.iter().any(|handler| {
                let cmd = handler.get("command").and_then(Value::as_str).unwrap_or("");
                cmd.contains(" shell --harness ") || cmd.contains(" shell-writes --harness ")
            })
        })
}

/// `missing_engine_guard`: shell prefix for an owned hook that passes with a note on a branch without Loki, that is a
/// checkout whose HEAD has no `.loki/loki.json` while another ref does.
pub fn missing_engine_guard(root: &str) -> String {
    format!(
        "R={root}; [ -f \"$R/.loki/loki.json\" ] || git -C \"$R\" cat-file -e HEAD:.loki/loki.json 2>/dev/null || \
         [ -z \"$(git -C \"$R\" rev-list -1 --all -- .loki/loki.json 2>/dev/null)\" ] || \
         {{ printf '%s\\n' 'loki: .loki/loki.json is not on this branch; Loki did not check this' >&2; exit 0; }}; "
    )
}

fn shell_guard_groups<'a>(
    document: &'a mut Map<String, Value>,
    harness: &str,
) -> Result<&'a mut Map<String, Value>, InitError> {
    let key = match harness {
        "claude" | "codex" | "cursor" | "windsurf" | "opencode" => "hooks",
        "agy" => "loki",
        _ => return Ok(document),
    };
    match document.get_mut(key) {
        Some(Value::Object(groups)) => Ok(groups),
        _ => Err(format!("{key} must be a JSON object")),
    }
}

fn shell_guard_command(root: &Path, harness: &str) -> String {
    use crate::shell::shlex_quote as quote;
    let quoted_root = quote(&root.to_string_lossy());
    if harness == "agy" {
        return format!(
            "R={quoted_root}; [ -f \"$R/.loki/loki.json\" ] || git -C \"$R\" cat-file -e HEAD:.loki/loki.json 2>/dev/null || \
             [ -z \"$(git -C \"$R\" rev-list -1 --all -- .loki/loki.json 2>/dev/null)\" ] || \
             {{ printf '%s\\n' 'loki: .loki/loki.json is not on this branch; Loki did not check this' >&2; printf '{{\"decision\":\"allow\"}}\\n'; exit 0; }}; \
             loki --root {quoted_root} shell --harness agy || {{ printf '%s\\n' '{{\"decision\":\"deny\",\"reason\":\"loki: shell guard failed\"}}'; exit 0; }}"
        );
    }
    format!(
        "{}loki --root {quoted_root} shell --harness {harness} || {{ printf '%s\\n' 'loki: shell guard failed' >&2; exit 2; }}",
        missing_engine_guard(&quoted_root),
    )
}

fn install_harness_shell_guard(
    root: &Path,
    relative: &str,
    harness: &str,
) -> Result<(), InitError> {
    let path = root.join(relative);
    let mut document = read_json_object(&path)?;
    let command = shell_guard_command(root, harness);
    let groups = shell_guard_groups(&mut document, harness)?;
    let Value::Array(entries) = groups.entry("PreToolUse").or_insert_with(|| json!([])) else {
        return Err("PreToolUse must be a JSON array".into());
    };
    entries.retain(|entry| !is_shell_guard_entry(entry));
    let matcher = match harness {
        "factory" => "Execute",
        "agy" => "run_command",
        "codex" => "Bash|exec_command|shell",
        "cursor" => "Bash|Shell|run_terminal_cmd",
        "windsurf" => "Bash|run_command",
        "opencode" => "Bash|bash",
        _ => "Bash",
    };
    entries.push(json!({
        "matcher": matcher,
        "hooks": [{"type": "command", "command": command, "timeout": 30}],
    }));
    write_json(&path, document)
}

fn install_shim_shell_guard(root: &Path, relative: &str) -> Result<(), InitError> {
    let path = root.join(relative);
    let source = read_text(&path)?;
    if source.matches(SHELL_MARKER).count() != 1 {
        return Err("shell adapter registration marker unavailable".into());
    }
    let updated = source.replace(SHELL_MARKER, &format!("{SHELL_REGISTRATION}{SHELL_MARKER}"));
    write(&path, updated.as_bytes())
}

/// `install_shell_guard`: a `shell` pre-tool hook for Antigravity, Claude Code, Codex and Factory, replacing an
/// earlier one, and the shell registration in the Pi/OMP shims.
pub fn install_shell_guard(root: &Path) -> Result<(), InitError> {
    for (relative, harness) in [
        (".agents/hooks.json", "agy"),
        (".claude/settings.json", "claude"),
        (".codex/hooks.json", "codex"),
        (".cursor/hooks.json", "cursor"),
        (".windsurf/hooks.json", "windsurf"),
        (".opencode/hooks.json", "opencode"),
        (".factory/hooks.json", "factory"),
    ] {
        install_harness_shell_guard(root, relative, harness)?;
    }
    for relative in [".pi/extensions/loki.ts", ".loki/loki-shim.ts"] {
        install_shim_shell_guard(root, relative)?;
    }
    Ok(())
}

fn write_managed_release(destination: &Path) -> Result<PathBuf, InitError> {
    use std::os::unix::fs::PermissionsExt;
    let current = std::env::current_exe().map_err(|e| os(e, Path::new("loki")))?;
    let binary = std::fs::read(&current).map_err(|e| os(e, &current))?;
    let digest = crate::compat::sha256_hex(&binary);
    let release = destination.join(digest);
    mkdir(&release)?;
    let engine = release.join("loki");
    if engine.exists() {
        if std::fs::read(&engine).map_err(|e| os(e, &engine))? != binary {
            return Err("managed release content mismatch".into());
        }
    } else {
        write(&engine, &binary)?;
    }
    std::fs::set_permissions(&engine, std::fs::Permissions::from_mode(0o555))
        .map_err(|e| os(e, &engine))?;
    Ok(engine)
}

fn managed_fallback(operation: &str, harness: &str) -> &'static str {
    if operation == "read-context" {
        return "{ printf '{}\\n'; exit 0; }";
    }
    if harness != "agy" {
        return "{ printf '%s\\n' 'loki: hook command failed' >&2; exit 2; }";
    }
    match operation {
        "protect" | "shell" | "shell-writes" => {
            "{ printf '%s\\n' '{\"decision\":\"deny\",\"reason\":\"loki: hook command failed\"}'; exit 0; }"
        }
        "hook" => "{ printf '%s\\n' 'loki: hook command failed' >&2; printf '{}\\n'; exit 0; }",
        _ => "{ printf '%s\\n' 'loki: context unavailable' >&2; exit 2; }",
    }
}

fn rewrite_hook_handler(
    handler: &mut Value,
    event: &str,
    harness: &str,
    engine_text: &str,
    root_text: &str,
) -> Result<(), InitError> {
    use crate::shell::shlex_quote as quote;
    let command = handler.get("command").and_then(Value::as_str).unwrap_or("");
    if !command.contains(".loki/loki.json") {
        return Ok(());
    }
    let operations: Vec<&str> = [
        "context",
        "protect",
        "hook",
        "read-context",
        "shell",
        "shell-writes",
        "verify",
    ]
    .into_iter()
    .filter(|name| command.contains(&format!(" {name} --")))
    .collect();
    let [operation] = operations[..] else {
        return Err("unrecognized owned hook command".into());
    };
    let arguments = if operation == "context" && harness == "agy" {
        format!("--event {} --host agy", quote(event))
    } else if operation == "context" {
        format!("--event {}", quote(event))
    } else {
        format!("--harness {harness}")
    };
    let fallback = managed_fallback(operation, harness);
    handler["command"] = json!(format!(
        "{} --root {} {operation} {arguments} || {fallback} # .loki/loki.json managed engine",
        quote(engine_text),
        quote(root_text),
    ));
    Ok(())
}

fn rewrite_event_entries(
    entries: &mut [Value],
    event: &str,
    harness: &str,
    engine_text: &str,
    root_text: &str,
) -> Result<(), InitError> {
    for entry in entries.iter_mut() {
        if let Some(Value::Array(handlers)) = entry.get_mut("hooks") {
            for handler in handlers.iter_mut() {
                rewrite_hook_handler(handler, event, harness, engine_text, root_text)?;
            }
        } else if entry.get("command").is_some() {
            rewrite_hook_handler(entry, event, harness, engine_text, root_text)?;
        }
    }
    Ok(())
}

fn rewrite_harness_hooks(
    root: &Path,
    relative: &str,
    harness: &str,
    engine_text: &str,
    root_text: &str,
) -> Result<(), InitError> {
    let path = root.join(relative);
    let mut document = read_json_object(&path)?;
    let groups = if harness == "agy" {
        document.get_mut("loki").and_then(Value::as_object_mut)
    } else if matches!(document.get("hooks"), Some(Value::Object(_))) {
        document.get_mut("hooks").and_then(Value::as_object_mut)
    } else if document.contains_key("hooks") {
        None
    } else {
        Some(&mut document)
    };
    for (event, entries) in groups.into_iter().flatten() {
        let Value::Array(entries) = entries else {
            continue;
        };
        rewrite_event_entries(entries, event, harness, engine_text, root_text)?;
    }
    write_json(&path, document)
}

fn rewrite_shim_engine(root: &Path, relative: &str, engine_text: &str) -> Result<(), InitError> {
    let path = root.join(relative);
    let source = read_text(&path)?;
    let marker = "process.env.LOKI_BIN || \"loki\"";
    if source.matches(marker).count() != 1 {
        return Err("shared adapter engine marker unavailable".into());
    }
    write(
        &path,
        source
            .replace(marker, &py::dumps(&json!(engine_text)))
            .as_bytes(),
    )
}

/// `install_managed`: the `loki` binary as a read-only release outside the repository (named by its sha256), and
/// every owned hook command and shim pointed at it.
pub fn install_managed(root: &Path, destination: &Path) -> Result<(), InitError> {
    if destination.starts_with(root) {
        return Err("managed engine must be outside the repository".into());
    }
    let engine = write_managed_release(destination)?;
    let engine_text = engine.to_string_lossy().into_owned();
    let root_text = root.to_string_lossy().into_owned();
    for (relative, harness) in [
        (".agents/hooks.json", "agy"),
        (".claude/settings.json", "claude"),
        (".codex/hooks.json", "codex"),
        (".cursor/hooks.json", "cursor"),
        (".windsurf/hooks.json", "windsurf"),
        (".opencode/hooks.json", "opencode"),
        (".factory/hooks.json", "factory"),
    ] {
        rewrite_harness_hooks(root, relative, harness, &engine_text, &root_text)?;
    }
    for relative in [".pi/extensions/loki.ts", ".loki/loki-shim.ts"] {
        rewrite_shim_engine(root, relative, &engine_text)?;
    }
    println!("Managed engine: {engine_text}");
    println!("Owner-writable installation is not an OS security boundary.");
    Ok(())
}

/// `init` without `--minimal`: the target install, then the shell guard and the managed engine when asked.
pub fn init(
    dir: &str,
    force: bool,
    shell_guard: bool,
    managed_dir: Option<&str>,
) -> Result<(), InitError> {
    install_target(dir, force)?;
    let root = || crate::resolve(Path::new(dir));
    if shell_guard {
        install_shell_guard(&root())?;
    }
    if let Some(managed) = managed_dir {
        install_managed(&root(), &crate::resolve(Path::new(managed)))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repo(files: &[(&str, &str)]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("tempdir");
        for (path, text) in files {
            let path = dir.path().join(path);
            std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
            std::fs::write(path, text).expect("write");
        }
        dir
    }

    fn ruff(dir: &tempfile::TempDir) -> String {
        String::from_utf8(ruff_config_bytes(dir.path())).expect("utf8")
    }

    const UNTYPED: &str =
        "def a(x):\n    return x\n\nasync def b(y):\n    return y\n\ndef c():\n    pass\n";

    #[test]
    fn empty_repo_is_untyped_and_ruff_drops_ann() {
        let dir = repo(&[]);
        assert!(!repo_uses_python_types(dir.path()), "no evidence of typing");
        let config = ruff(&dir);
        assert!(
            !config.contains("\"ANN\""),
            "ANN stripped everywhere: {config}"
        );
        assert!(
            config.contains("\"BLE001\"]"),
            "other select rules kept: {config}"
        );
        assert!(
            config.contains("\"tests/**\" = [\"S101\"]"),
            "per-file ignores kept: {config}"
        );
    }

    #[test]
    fn install_writes_adaptive_ruff_config() {
        let dir = repo(&[("pkg/app.py", UNTYPED)]);
        install_ruff_config(dir.path()).expect("install");
        let written = std::fs::read_to_string(dir.path().join(".ruff.toml")).expect("read");
        assert_eq!(written, ruff(&dir), "install writes the adaptive config");
        assert!(
            !written.contains("\"ANN\""),
            "untyped repo gets no ANN: {written}"
        );
    }

    #[test]
    fn strip_ann_handles_every_array_position() {
        for (raw, want) in [
            ("a = [\"ANN\", \"E\"]", "a = [\"E\"]"),
            ("a = [\"E\", \"ANN\", \"F\"]", "a = [\"E\", \"F\"]"),
            ("a = [\"S101\",\"ANN\"]", "a = [\"S101\"]"),
            ("a = [\"S101\" ,  \"ANN\" ]", "a = [\"S101\" ]"),
            ("a = [\"ANN\"]", "a = []"),
            (
                "# keep \"ANN\" in comments\na = [\"ANN\" , \"E\"]",
                "# keep \"ANN\" in comments\na = [\"E\"]",
            ),
        ] {
            assert_eq!(strip_ann_from_ruff_toml(raw), want, "input: {raw}");
        }
        let stripped = strip_ann_from_ruff_toml(&String::from_utf8_lossy(RUFF_TOML));
        toml::from_str::<toml::Value>(&stripped).expect("stripped template is valid TOML");
        assert!(!stripped.contains("\"ANN\""), "{stripped}");
    }

    #[test]
    fn untyped_sources_are_untyped() {
        let dir = repo(&[("pkg/app.py", UNTYPED)]);
        assert!(!repo_uses_python_types(dir.path()));
    }

    #[test]
    fn type_checker_configs_mark_repo_typed() {
        for name in PY_TYPE_CONFIGS {
            let dir = repo(&[(name, ""), ("app.py", UNTYPED)]);
            assert!(
                repo_uses_python_types(dir.path()),
                "{name} should mark typed"
            );
        }
        for section in PY_TYPE_SECTIONS {
            let text = format!("[project]\nname = \"x\"\n\n{section}\nstrict = true\n");
            let dir = repo(&[(PYPROJECT, &text), ("app.py", UNTYPED)]);
            assert!(
                repo_uses_python_types(dir.path()),
                "{section} should mark typed"
            );
        }
        let dir = repo(&[(PYPROJECT, "[tool.ruff]\nline-length = 100\n")]);
        assert!(
            !repo_uses_python_types(dir.path()),
            "unrelated tool sections do not count"
        );
    }

    #[test]
    fn py_typed_marker_within_two_levels_marks_typed() {
        let dir = repo(&[("src/pkg/py.typed", ""), ("src/pkg/app.py", UNTYPED)]);
        assert!(repo_uses_python_types(dir.path()));
        let deep = repo(&[("a/b/c/py.typed", "")]);
        assert!(
            !repo_uses_python_types(deep.path()),
            "three levels deep is out of range"
        );
        let hidden = repo(&[(".venv/pkg/py.typed", "")]);
        assert!(
            !repo_uses_python_types(hidden.path()),
            "venv markers are ignored"
        );
    }

    #[test]
    fn mostly_annotated_defs_mark_typed_and_keep_ann() {
        let source = "def a(x: int) -> int:\n    return x\n\nasync def b(\n    y: str,\n    z: str,\n) -> str:\n    return y\n\ndef c(x):\n    return x\n";
        let dir = repo(&[("pkg/app.py", source)]);
        assert_eq!(count_def_annotations(source), (3, 2));
        assert!(repo_uses_python_types(dir.path()));
        let config = ruff(&dir);
        assert_eq!(
            config.as_bytes(),
            RUFF_TOML,
            "typed repo gets the template as-is"
        );
        assert!(config.contains("\"ANN\"]"));
    }

    #[test]
    fn sparsely_annotated_legacy_repo_is_untyped() {
        let mut source = String::from("def typed(x) -> int:\n    return x\n");
        for i in 0..9 {
            source.push_str(&format!(
                "\nclass View{i}:\n    async def get(self, request):\n        return None\n"
            ));
        }
        let dir = repo(&[("datasette/views.py", &source)]);
        assert_eq!(count_def_annotations(&source), (10, 1));
        assert!(
            !repo_uses_python_types(dir.path()),
            "10% annotated is below the bar"
        );
    }

    #[test]
    fn test_files_are_not_sampled() {
        let typed = "def t() -> None:\n    pass\n";
        let dir = repo(&[
            ("tests/test_a.py", typed),
            ("test_b.py", typed),
            ("pkg/b_test.py", typed),
            ("pkg/app.py", UNTYPED),
        ]);
        assert!(!repo_uses_python_types(dir.path()));
    }
}
