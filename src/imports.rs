//! Phantom relative import guard: verifies that newly added relative imports in Python,
//! JS/TS, and Rust (`mod foo;`) actually resolve to a file on disk inside the workspace.

use crate::py;
use regex::Regex;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

/// One phantom import finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportFinding {
    pub line: usize,
    pub rule: &'static str,
    pub message: String,
}

static JS_REL_IMPORT: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"(?:import\b[^'"]*\bfrom\s*|require\s*\(\s*)['"](\.\.?/[^'"]+)['"]"#).ok()
});
static PY_REL_IMPORT: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"^\s*from\s+(\.+)([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)?\s+import\b").ok()
});
static RUST_MOD_DECL: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([a-zA-Z_]\w*)\s*;").ok());

fn js_target_exists(base_dir: &Path, spec: &str) -> bool {
    let raw = base_dir.join(spec);
    if raw.is_file() {
        return true;
    }
    let stripped = spec
        .strip_suffix(".js")
        .or_else(|| spec.strip_suffix(".mjs"))
        .or_else(|| spec.strip_suffix(".cjs"))
        .unwrap_or(spec);
    let stem = base_dir.join(stripped);
    const EXTS: [&str; 6] = ["ts", "tsx", "js", "jsx", "mjs", "cjs"];
    if EXTS.iter().any(|ext| stem.with_extension(ext).is_file()) {
        return true;
    }
    EXTS.iter()
        .any(|ext| stem.join(format!("index.{ext}")).is_file())
}

fn py_target_exists(base_dir: &Path, dots: usize, module: &str) -> bool {
    let mut dir: PathBuf = base_dir.to_path_buf();
    for _ in 1..dots {
        let Some(parent) = dir.parent() else {
            return true;
        };
        dir = parent.to_path_buf();
    }
    if module.is_empty() {
        return dir.join("__init__.py").is_file() || dir.is_dir();
    }
    let rel: PathBuf = module.split('.').collect();
    let target = dir.join(rel);
    target.with_extension("py").is_file() || target.join("__init__.py").is_file()
}

fn rust_mod_exists(file_path: &Path, mod_name: &str) -> bool {
    let Some(dir) = file_path.parent() else {
        return true;
    };
    if dir.join(format!("{mod_name}.rs")).is_file() || dir.join(mod_name).join("mod.rs").is_file() {
        return true;
    }
    if let Some(stem) = file_path.file_stem().and_then(|s| s.to_str()) {
        let sub = dir.join(stem);
        if sub.join(format!("{mod_name}.rs")).is_file()
            || sub.join(mod_name).join("mod.rs").is_file()
        {
            return true;
        }
    }
    false
}

fn check_js_import(base_dir: &Path, raw: &str, line_no: usize) -> Option<ImportFinding> {
    let caps = JS_REL_IMPORT.as_ref()?.captures(raw)?;
    let spec = caps.get(1)?.as_str();
    (!js_target_exists(base_dir, spec)).then(|| ImportFinding {
        line: line_no,
        rule: "loki/phantom-import",
        message: format!(
            "relative import `{spec}` does not resolve to an existing file in this workspace"
        ),
    })
}

fn check_py_import(base_dir: &Path, raw: &str, line_no: usize) -> Option<ImportFinding> {
    let caps = PY_REL_IMPORT.as_ref()?.captures(raw)?;
    let dots = caps.get(1).map_or(1, |m| m.as_str().len());
    let module = caps.get(2).map_or("", |m| m.as_str());
    (!module.is_empty() && !py_target_exists(base_dir, dots, module)).then(|| ImportFinding {
        line: line_no,
        rule: "loki/phantom-import",
        message: format!(
            "relative Python import `{}{module}` does not resolve to an existing module",
            ".".repeat(dots)
        ),
    })
}

fn check_rust_mod(file_path: &Path, raw: &str, line_no: usize) -> Option<ImportFinding> {
    let caps = RUST_MOD_DECL.as_ref()?.captures(raw)?;
    let name = caps.get(1)?.as_str();
    (!rust_mod_exists(file_path, name)).then(|| ImportFinding {
        line: line_no,
        rule: "loki/phantom-import",
        message: format!("`mod {name};` has no matching `{name}.rs` or `{name}/mod.rs` file"),
    })
}

/// Checks newly added lines in `relative` (under `root`) for relative imports pointing at
/// non-existent sibling modules.
pub fn check_phantom_imports(
    root: &Path,
    relative: &str,
    after: &str,
    added_lines: &HashSet<usize>,
) -> Vec<ImportFinding> {
    let file_path = root.join(relative);
    let Some(base_dir) = file_path.parent() else {
        return Vec::new();
    };
    let suffix = crate::rules::suffix(relative);
    let lines = py::splitlines(after, false);
    let mut out = Vec::new();
    for &line_no in added_lines {
        let Some(raw) = lines.get(line_no.saturating_sub(1)) else {
            continue;
        };
        let hit = match suffix.as_deref() {
            Some(".ts" | ".tsx" | ".js" | ".jsx" | ".mjs" | ".cjs") => {
                check_js_import(base_dir, raw, line_no)
            }
            Some(".py") => check_py_import(base_dir, raw, line_no),
            Some(".rs") => check_rust_mod(&file_path, raw, line_no),
            _ => None,
        };
        if let Some(finding) = hit {
            out.push(finding);
        }
    }
    out.sort_by_key(|f| f.line);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_missing_relative_imports_and_allows_existing() {
        let tmp = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(tmp.path().join("src")).unwrap();
        std::fs::write(tmp.path().join("src/utils.ts"), "export const x = 1;\n").unwrap();
        std::fs::write(tmp.path().join("src/real.py"), "x = 1\n").unwrap();
        std::fs::write(tmp.path().join("src/good.rs"), "pub fn ok() {}\n").unwrap();

        let ts_code = "import { x } from './utils';\nimport { y } from './missing';\n";
        let added: HashSet<usize> = [1, 2].into_iter().collect();
        let hits = check_phantom_imports(tmp.path(), "src/app.ts", ts_code, &added);
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert_eq!(hits[0].line, 2);

        let py_code = "from .real import x\nfrom .ghost import y\n";
        let py_hits = check_phantom_imports(tmp.path(), "src/app.py", py_code, &added);
        assert_eq!(py_hits.len(), 1, "{py_hits:?}");
        assert_eq!(py_hits[0].line, 2);

        let rs_code = "mod good;\nmod nonexistent;\n";
        let rs_hits = check_phantom_imports(tmp.path(), "src/lib.rs", rs_code, &added);
        assert_eq!(rs_hits.len(), 1, "{rs_hits:?}");
        assert_eq!(rs_hits[0].line, 2);
    }
}
