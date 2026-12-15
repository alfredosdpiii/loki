//! Project-wide TypeScript checks: net-new compiler and type-aware diagnostics,
//! run through the project's own `typescript.js` with loki.py's checker script.

use crate::config::Config;
use crate::git::{self, FileChange, git_output};
use crate::hook::possibly_existing;
use crate::proc::{self, Deadline};
use crate::py::{self, Counter};
use crate::{CheckError, resolve};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

pub const TYPESCRIPT_SUFFIXES: [&str; 8] =
    [".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"];

const CHECKER: &str = r#"
const path = require('node:path');
const fs = require('node:fs');
const crypto = require('node:crypto');
const parsedFiles = new Map();
const sha = text => crypto.createHash('sha256').update(text).digest('hex');

function isThenable(checker, type) {
  return (type.isUnion() ? type.types : [type]).some(part => {
    const then = part.getProperty('then');
    return then !== undefined && checker.getTypeOfSymbol(then).getCallSignatures().length > 0;
  });
}

// Type-aware findings that plain linters without type information cannot see.
function semanticFindings(ts, program, root, focusSet) {
  const checker = program.getTypeChecker();
  const found = [];
  for (const file of program.getSourceFiles()) {
    const relative = path.relative(root, file.fileName);
    if (file.isDeclarationFile || relative.startsWith('..') ||
        relative.split(path.sep).includes('node_modules')) continue;
    if (focusSet.size > 0 && !focusSet.has(path.resolve(file.fileName))) continue;
    const visit = node => {
      if (ts.isExpressionStatement(node)) {
        const expression = node.expression;
        const callee = ts.isCallExpression(expression) &&
          ts.isPropertyAccessExpression(expression.expression)
          ? expression.expression.name.text : '';
        const handled = callee === 'catch' ||
          (callee === 'then' && expression.arguments.length > 1);
        if (!ts.isVoidExpression(expression) && !ts.isAwaitExpression(expression) &&
            !handled && (ts.isCallExpression(expression) || ts.isNewExpression(expression)) &&
            isThenable(checker, checker.getTypeAtLocation(expression))) {
          found.push([file, node, 'loki/floating-promise',
            'floating promise: this Promise is not awaited, returned, voided or ' +
            'handled with .catch, so its rejection is lost']);
        }
      }
      if (ts.isCallExpression(node) && node.arguments.length === 0 &&
          ts.isPropertyAccessExpression(node.expression) &&
          node.expression.name.text === 'sort') {
        const receiver = checker.getTypeAtLocation(node.expression.expression);
        const element = checker.isArrayType(receiver)
          ? checker.getTypeArguments(receiver)[0] : undefined;
        if (element && (element.flags & (ts.TypeFlags.NumberLike | ts.TypeFlags.BigIntLike))) {
          found.push([file, node, 'loki/numeric-sort',
            'numeric array sorted without a comparator is ordered lexicographically ' +
            '(10 before 9); pass (a, b) => a - b']);
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(file);
  }
  return found.map(([file, node, code, message]) => {
    const line = file.getLineAndCharacterOfPosition(node.getStart(file)).line;
    return [path.relative(root, file.fileName), code, message,
      file.text.split(/\r?\n/)[line].trim(), line];
  });
}

function referencePath(ts, ref, dir) {
  const target = path.resolve(dir, ref.path);
  if (typeof ts.resolveProjectReferencePath === 'function')
    return path.resolve(ts.resolveProjectReferencePath({path: target}));
  return /\.json$/.test(target) ? target : path.join(target, 'tsconfig.json');
}

// New proposed files: match them against include/exclude from an empty shadow tree.
function shadowFiles(ts, env, config, configPath) {
  const {root, shadow, proposed} = env;
  if (!shadow) return [];
  try {
    const shadowDir = path.join(shadow, path.relative(root, path.dirname(configPath)));
    const extra = ts.parseJsonConfigFileContent(config, ts.sys, shadowDir,
      {noEmit:true}, path.join(shadowDir, path.basename(configPath)));
    return extra.fileNames.map(file => path.join(root, path.relative(shadow, file)))
      .filter(proposed);
  } catch {
    // Unmatched new files are reported as uncovered and checked after the write.
    return [];
  }
}

function configErrors(ts, diagnostics) {
  if (diagnostics.length) throw new Error(diagnostics.map(d =>
    ts.flattenDiagnosticMessageText(d.messageText, '\n')).join('\n'));
}

function parseConfig(ts, env, configPath) {
  env.confined(configPath);
  const loaded = ts.readConfigFile(configPath, env.readConfig);
  configErrors(ts, loaded.error ? [loaded.error] : []);
  const parsed = ts.parseJsonConfigFileContent(loaded.config, env.configHost,
    path.dirname(configPath), {noEmit:true}, configPath);
  return {config: loaded.config, parsed};
}

function parseNode(ts, env, configPath) {
  const {config, parsed} = parseConfig(ts, env, configPath);
  const references = (parsed.projectReferences || config.references || [])
    .map(ref => referencePath(ts, ref, path.dirname(configPath)));
  references.forEach(env.confined);
  // A solution config or a referenced project may have no inputs of its own.
  const optional = references.length > 0 || configPath !== env.top;
  configErrors(ts, parsed.errors.filter(d => !(optional && (d.code === 18002 || d.code === 18003))));
  // Default type roots walk up past the repository; keep them inside it.
  if (parsed.options.typeRoots === undefined)
    parsed.options.typeRoots = [path.join(env.root, 'node_modules', '@types')];
  const fileNames = parsed.fileNames.map(f => path.resolve(f));
  for (const file of shadowFiles(ts, env, config, configPath))
    if (!fileNames.includes(file)) fileNames.push(file);
  return {configPath, configDir: path.dirname(configPath), parsed, fileNames, references,
    reverseRefs: []};
}

// Every config reachable from tsconfig.json through `references`; cycles end at `visited`.
function loadGraph(ts, env) {
  const nodes = new Map();
  const queue = [env.top];
  while (queue.length) {
    const configPath = queue.shift();
    if (nodes.has(configPath)) continue;
    const node = parseNode(ts, env, configPath);
    nodes.set(configPath, node);
    queue.push(...node.references);
  }
  for (const node of nodes.values())
    for (const ref of node.references) nodes.get(ref).reverseRefs.push(node.configPath);
  return nodes;
}

function selectProjects(nodes, focusSet) {
  const candidates = [...nodes.values()].filter(node => node.fileNames.length > 0);
  if (focusSet.size === 0) return candidates;
  const selected = new Set();
  const queue = candidates.filter(node => node.fileNames.some(f => focusSet.has(f)))
    .map(node => node.configPath);
  while (queue.length) {
    const next = queue.shift();
    if (selected.has(next)) continue;
    selected.add(next);
    queue.push(...nodes.get(next).reverseRefs);
  }
  const chosen = candidates.filter(node => selected.has(node.configPath));
  return chosen.length ? chosen : candidates;
}

function inside(root, file) {
  const relative = path.relative(root, path.resolve(file));
  return !(relative === '..' || relative.startsWith('../') || path.isAbsolute(relative));
}

function check(compilerPath, root, trustedPath, overridesPath, shadow, focusJson,
               buildInfoDir, writeBuildInfo) {
  const ts = require(compilerPath);
  const confined = file => {
    if (!inside(root, file))
      throw new Error('TypeScript configuration escapes isolated workspace');
  };
  // Committed config bytes, keyed by absolute path; uncommitted configs never steer the check.
  const trusted = trustedPath ? new Map(Object.entries(
    JSON.parse(fs.readFileSync(trustedPath, 'utf8'))).map(([k, v]) => [path.join(root, k), v]))
    : null;
  const dependency = file => path.relative(root, path.resolve(file)).split(path.sep)
    .includes('node_modules');
  const readConfig = file => {
    confined(file);
    const full = path.resolve(file);
    if (!trusted || dependency(full)) return ts.sys.readFile(full);
    return trusted.get(full);
  };
  const configHost = {...ts.sys,
    readFile: readConfig,
    fileExists(file) {
      confined(file);
      const full = path.resolve(file);
      if (trusted && trusted.has(full)) return true;
      if (trusted && !dependency(full) && /\.json$/.test(full)) return false;
      return ts.sys.fileExists(full);
    }
  };
  // Proposed contents for pre-write checks, keyed by absolute path; never written.
  const overrides = overridesPath ? JSON.parse(fs.readFileSync(overridesPath, 'utf8')) : {};
  const hasOverrides = Object.keys(overrides).length > 0;
  const proposed = file => Object.hasOwn(overrides, path.resolve(file));
  const focusSet = new Set(JSON.parse(focusJson || '[]').map(f => path.resolve(root, f)));
  const top = path.join(root, 'tsconfig.json');
  const nodes = loadGraph(ts, {root, top, shadow, proposed, confined, readConfig, configHost});
  const compilerRoot = path.dirname(path.dirname(path.resolve(compilerPath)));
  const readable = file => {
    const full = path.resolve(file);
    if (full.startsWith(compilerRoot + path.sep)) return;
    confined(full);
  };
  const incremental = typeof ts.createIncrementalProgram === 'function' &&
    typeof ts.createIncrementalCompilerHost === 'function' && !!buildInfoDir &&
    !inside(root, buildInfoDir);
  const counts = new Map();
  const programs = [];
  for (const node of selectProjects(nodes, focusSet)) {
    const buildInfoPath = incremental ? path.join(path.resolve(buildInfoDir),
      sha(path.relative(root, node.configPath)).slice(0, 32) + '.tsbuildinfo') : '';
    const options = incremental
      ? {...node.parsed.options, noEmit: true, incremental: true, composite: false,
         tsBuildInfoFile: buildInfoPath}
      : {...node.parsed.options, noEmit: true, incremental: false, composite: false};
    const host = incremental ? ts.createIncrementalCompilerHost(options)
      : ts.createCompilerHost(options);
    const originalRead = host.readFile;
    const originalExists = host.fileExists;
    host.fileExists = file => {
      if (proposed(file)) return true;
      if (buildInfoPath && path.resolve(file) === buildInfoPath) return fs.existsSync(buildInfoPath);
      try { readable(file); } catch { return false; }
      return originalExists(file);
    };
    host.readFile = file => {
      if (proposed(file)) return overrides[path.resolve(file)];
      if (buildInfoPath && path.resolve(file) === buildInfoPath)
        return fs.existsSync(buildInfoPath) ? fs.readFileSync(buildInfoPath, 'utf8') : undefined;
      readable(file);
      return originalRead(file);
    };
    // Only the cache's own .tsbuildinfo is ever written, and never for a proposed tree.
    host.writeFile = (file, data) => {
      if (hasOverrides || writeBuildInfo !== '1' || !buildInfoPath ||
          path.resolve(file) !== buildInfoPath) return;
      fs.mkdirSync(path.dirname(buildInfoPath), {recursive: true});
      fs.writeFileSync(buildInfoPath, data);
    };
    host.getSourceFile = (file, version) => {
      const text = host.readFile(file);
      if (text === undefined) return undefined;
      const key = `${JSON.stringify(version)}\0${file}`;
      const cached = parsedFiles.get(key);
      if (cached !== undefined && cached.text === text) return cached;
      if (parsedFiles.size > 20000) parsedFiles.clear();
      const parsedFile = ts.createSourceFile(file, text, version);
      parsedFile.version = sha(text);
      parsedFiles.set(key, parsedFile);
      return parsedFile;
    };
    let program;
    let found;
    if (incremental) {
      const builder = ts.createIncrementalProgram({rootNames: node.fileNames, options, host});
      program = builder.getProgram();
      found = ts.getPreEmitDiagnostics(builder);
      if (!hasOverrides && writeBuildInfo === '1') builder.emit();
    } else {
      program = ts.createProgram(node.fileNames, options, host);
      found = ts.getPreEmitDiagnostics(program);
    }
    programs.push(program);
    const local = new Map();
    const diagnostics = found.map(d => {
      const file = d.file ? path.relative(root, d.file.fileName) : '';
      const line = d.file && d.start !== undefined
        ? d.file.getLineAndCharacterOfPosition(d.start).line : -1;
      const text = line >= 0 ? d.file.text.split(/\r?\n/)[line].trim() : '';
      return [file, d.code, ts.flattenDiagnosticMessageText(d.messageText, '\n'), text,
        line];
    });
    for (const item of [...diagnostics, ...semanticFindings(ts, program, root, focusSet)]) {
      const key = JSON.stringify(item);
      local.set(key, (local.get(key) || 0) + 1);
    }
    // A file shared by several projects reports its diagnostics once.
    for (const [key, count] of local) counts.set(key, Math.max(counts.get(key) || 0, count));
  }
  const uncovered = Object.keys(overrides).filter(file =>
    /\.[cm]?tsx?$/.test(file) && !programs.some(program => program.getSourceFile(file)));
  const diagnostics = [];
  for (const [key, count] of counts)
    for (let i = 0; i < count; i++) diagnostics.push(JSON.parse(key));
  return {diagnostics, uncovered};
}

console.log(JSON.stringify(check(...process.argv.slice(1, 9))));
"#;

use crate::invalid;

/// The project's `typescript.js`, else the one beside `tsc` on PATH.
pub fn typescript_compiler(root: &Path) -> Option<PathBuf> {
    let local = root.join("node_modules/typescript/lib/typescript.js");
    if local.is_file() {
        return Some(local);
    }
    let tsc = proc::which("tsc")?;
    let compiler = resolve(Path::new(&tsc))
        .parent()?
        .parent()?
        .join("lib/typescript.js");
    compiler.is_file().then_some(compiler)
}

/// `(file, code, message, line text)`; code is the JSON value (number or rule name).
type Key = (String, String, String, String);

struct Report {
    found: Counter<Key>,
    lines: HashMap<Key, i64>,
    uncovered: Vec<Value>,
}

fn code_text(code: &Value) -> String {
    match code {
        Value::String(s) => format!("s:{s}"),
        other => format!("n:{other}"),
    }
}

/// One checker run: the workspace it checks and what steers it.
struct Invocation<'a> {
    compiler: &'a Path,
    workspace: &'a Path,
    trusted: Option<&'a Path>,
    overrides: Option<&'a Path>,
    shadow: Option<&'a Path>,
    focus: &'a [String],
    build_info: Option<&'a Path>,
}

fn diagnostics(run: &Invocation<'_>, deadline: Deadline) -> Result<Report, CheckError> {
    let text = |p: Option<&Path>| {
        p.map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default()
    };
    let command = vec![
        "node".to_string(),
        "-e".into(),
        CHECKER.into(),
        resolve(run.compiler).to_string_lossy().into_owned(),
        run.workspace.to_string_lossy().into_owned(),
        text(run.trusted),
        text(run.overrides),
        text(run.shadow),
        serde_json::to_string(run.focus).unwrap_or_else(|_| "[]".into()),
        text(run.build_info),
        if run.overrides.is_none() { "1" } else { "0" }.into(),
    ];
    let result = proc::run(&command, run.workspace, None, &[], deadline.timeout()?)?;
    if result.code != 0 {
        return Err(invalid(format!(
            "typescript: checker unavailable: {}",
            py::strip(&proc::text(&result.stderr))
        )));
    }
    let stdout = proc::text(&result.stdout);
    let report: Value = serde_json::from_str(&stdout)
        .map_err(|e| invalid(crate::pyjson::error_text(&stdout, &e)))?;
    let mut found = Counter::new();
    let mut lines = HashMap::new();
    for item in report["diagnostics"].as_array().into_iter().flatten() {
        let key = (
            item[0].as_str().unwrap_or("").to_string(),
            code_text(&item[1]),
            item[2].as_str().unwrap_or("").to_string(),
            item[3].as_str().unwrap_or("").to_string(),
        );
        found.add(key.clone());
        lines
            .entry(key)
            .or_insert(item[4].as_i64().unwrap_or(0) + 1);
    }
    let uncovered = report["uncovered"].as_array().cloned().unwrap_or_default();
    Ok(Report {
        found,
        lines,
        uncovered,
    })
}

/// `~/.cache/loki/typescript/<repo_id>`: per-repository cache, never inside the repository.
fn cache_dir(root: &Path) -> PathBuf {
    let identity = crate::compat::sha256_hex(resolve(root).as_os_str().as_encoded_bytes());
    let home = PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| "/".into()));
    home.join(".cache/loki/typescript").join(&identity[..16])
}

/// The marker naming one exact candidate tree: base, configs, focus and changes.
fn typescript_state(
    root: &Path,
    base: &str,
    trusted: &TrustedConfigs,
    focus: &[String],
    changes: &[FileChange],
    overrides: Option<&BTreeMap<String, String>>,
) -> PathBuf {
    use sha2::{Digest, Sha256};
    let mut files: BTreeMap<String, Option<Vec<u8>>> = changes
        .iter()
        .map(|c| (c.path.clone(), c.after.clone()))
        .collect();
    for (name, text) in overrides.into_iter().flatten() {
        files.insert(name.clone(), Some(text.clone().into_bytes()));
    }
    let mut digest = Sha256::new();
    digest.update(format!("{base}\0{}\0{}\0", trusted.digest, focus.join("\0")).as_bytes());
    for (name, content) in &files {
        digest.update(crate::compat::sha256(name.as_bytes()));
        match content {
            None => digest.update(b"-"),
            Some(bytes) => digest.update(crate::compat::sha256(bytes)),
        }
    }
    cache_dir(root).join(crate::compat::hex(&digest.finalize()))
}

static JSONC_TOKEN: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
    regex::Regex::new(r#"(?s)"(?:\\.|[^"\\])*"|//[^\n]*|/\*.*?\*/|,\s*[}\]]"#).expect("valid regex")
});

/// `strip_jsonc`: tsconfig's JSON dialect as plain JSON: comments and trailing commas dropped.
pub fn strip_jsonc(text: &str) -> String {
    JSONC_TOKEN
        .replace_all(text, |c: &regex::Captures<'_>| match c[0].as_bytes()[0] {
            b'"' => c[0].to_string(),
            b',' => c[0][1..].to_string(),
            _ => String::new(),
        })
        .into_owned()
}

/// Committed configs reachable from `tsconfig.json` through relative `extends` and `references`.
struct TrustedConfigs {
    files: BTreeMap<String, Vec<u8>>,
    /// Every config path a change could use to steer the check; `None` when the root config is unreadable,
    /// which makes every JSON file one.
    protected: Option<HashSet<String>>,
    digest: String,
}

/// A config's relative `extends` and `references` targets, as candidate repository paths.
/// Package names resolve into node_modules, which is refused separately.
fn config_links(dir: &str, raw: &[u8]) -> Option<Result<Vec<Vec<String>>, String>> {
    let config: Value = serde_json::from_str(&strip_jsonc(&String::from_utf8_lossy(raw))).ok()?;
    let extends = match config.get("extends") {
        Some(Value::Array(items)) => items.clone(),
        Some(other) => vec![other.clone()],
        None => vec![],
    };
    let references = config.get("references").and_then(Value::as_array);
    let extends = extends
        .iter()
        .filter_map(Value::as_str)
        .filter(|t| t.starts_with('.') || t.starts_with('/'))
        .map(|t| (t, false));
    let references = references
        .into_iter()
        .flatten()
        .filter_map(|r| r["path"].as_str())
        .map(|t| (t, true));
    let mut links = Vec::new();
    for (target, reference) in extends.chain(references) {
        let path = crate::slop::normpath(&format!("{dir}/{target}"));
        if path == ".." || path.starts_with("../") || path.starts_with('/') {
            return Some(Err(format!(
                "typescript: {target}: TypeScript configuration escapes the repository"
            )));
        }
        links.push(match (reference, path.ends_with(".json")) {
            (true, false) => vec![format!("{path}/tsconfig.json")],
            (_, true) => vec![path],
            (false, false) => vec![path.clone(), format!("{path}.json")],
        });
    }
    Some(Ok(links))
}

fn trusted_configs(
    root: &Path,
    base: &str,
    deadline: Deadline,
) -> Result<Result<TrustedConfigs, String>, CheckError> {
    let mut files = BTreeMap::new();
    let mut protected = HashSet::from(["tsconfig.json".to_string()]);
    let mut queue = vec![vec!["tsconfig.json".to_string()]];
    let mut readable = true;
    while let Some(candidates) = queue.pop() {
        for name in &candidates {
            protected.insert(name.clone());
        }
        let mut found = None;
        for name in &candidates {
            if files.contains_key(name) {
                break;
            }
            if let Some(raw) = read_base_file(root, base, name, deadline)? {
                found = Some((name, raw));
                break;
            }
        }
        let Some((name, raw)) = found else {
            continue;
        };
        let dir = name.rsplit_once('/').map_or(".", |(d, _)| d);
        match config_links(dir, &raw) {
            Some(Ok(links)) => queue.extend(links),
            Some(Err(message)) => return Ok(Err(message)),
            None => readable &= name != "tsconfig.json",
        }
        files.insert(name.clone(), raw);
    }
    if !files.contains_key("tsconfig.json") {
        return Ok(Err("typescript: committed tsconfig.json required".into()));
    }
    Ok(Ok(TrustedConfigs {
        digest: files_digest(&files),
        files,
        protected: readable.then_some(protected),
    }))
}

fn files_digest(files: &BTreeMap<String, Vec<u8>>) -> String {
    use sha2::{Digest, Sha256};
    let mut digest = Sha256::new();
    for (name, bytes) in files {
        digest.update(crate::compat::sha256(name.as_bytes()));
        digest.update(crate::compat::sha256(bytes));
    }
    crate::compat::hex(&digest.finalize())
}

/// `typescript_config_json`: whether a JSON file can change compiler options or module resolution.
fn typescript_config_json(name: &str, protected: Option<&HashSet<String>>) -> bool {
    let base = name.rsplit('/').next().unwrap_or(name);
    name.ends_with(".json")
        && protected.is_none_or(|protected| {
            protected.contains(name)
                || base == "package.json"
                || base.starts_with("tsconfig")
                || base.starts_with("jsconfig")
        })
}

fn report_setup(notices: Option<&mut Vec<String>>, message: String) -> Vec<String> {
    match notices {
        None => vec![message],
        Some(list) => {
            list.push(message);
            vec![]
        }
    }
}

fn read_base_file(
    root: &Path,
    base: &str,
    path: &str,
    deadline: Deadline,
) -> Result<Option<Vec<u8>>, CheckError> {
    match git_output(
        root,
        &["cat-file", "blob", &format!("{base}:{path}")],
        deadline,
        None,
    ) {
        Ok(raw) => Ok(Some(raw)),
        Err(CheckError::Value(_)) => Ok(None),
        Err(other) => Err(other),
    }
}

fn check_config_and_deps(
    changes: &[FileChange],
    overrides: Option<&BTreeMap<String, String>>,
    protected: Option<&HashSet<String>>,
) -> Option<String> {
    let names = changes
        .iter()
        .map(|c| c.path.as_str())
        .chain(overrides.into_iter().flatten().map(|(k, _)| k.as_str()));
    for name in names {
        if typescript_config_json(name, protected) {
            return Some(format!(
                "{name}: JSON/config change requires separate review"
            ));
        }
        if name.starts_with("node_modules/") {
            return Some("typescript: dependency changes require separate review".into());
        }
    }
    None
}

enum Prepared {
    Ready {
        compiler: PathBuf,
        base: String,
        trusted: TrustedConfigs,
        changes: Vec<FileChange>,
    },
    Setup(String),
    Findings(Vec<String>),
}

fn prepare_typescript_check(
    root: &Path,
    overrides: Option<&BTreeMap<String, String>>,
    deadline: Deadline,
) -> Result<Prepared, CheckError> {
    let Some(compiler) = typescript_compiler(root) else {
        return Ok(Prepared::Setup(
            "typescript: required TypeScript compiler is missing".into(),
        ));
    };
    let (base, changes) = git::git_changes(root, None, deadline)?;
    let Some(base) = base else {
        return Ok(Prepared::Setup(
            "typescript: committed base required".into(),
        ));
    };
    let policy = git::base_policy(root, Some(&base), deadline)?.unwrap_or_default();
    let findings = git::protected_change_violations(&changes, &policy)?;
    if !findings.is_empty() {
        return Ok(Prepared::Findings(findings));
    }
    let trusted = match trusted_configs(root, &base, deadline)? {
        Ok(trusted) => trusted,
        Err(message) => return Ok(Prepared::Setup(message)),
    };
    if let Some(message) = check_config_and_deps(&changes, overrides, trusted.protected.as_ref()) {
        return Ok(Prepared::Setup(message));
    }
    Ok(Prepared::Ready {
        compiler,
        base,
        trusted,
        changes,
    })
}

fn write_overrides(
    root: &Path,
    dir: &Path,
    overrides: &BTreeMap<String, String>,
) -> Result<(PathBuf, Option<PathBuf>), CheckError> {
    let os = |e: std::io::Error| CheckError::os(&e, None);
    let path = dir.join("overrides.json");
    let map: Map<String, Value> = overrides
        .iter()
        .map(|(name, text)| {
            (
                root.join(name).to_string_lossy().into_owned(),
                Value::String(text.clone()),
            )
        })
        .collect();
    std::fs::write(&path, py::dumps(&Value::Object(map))).map_err(os)?;
    let tree = dir.join("shadow");
    for name in overrides.keys() {
        if !root.join(name).exists() {
            let file = tree.join(name);
            if let Some(parent) = file.parent() {
                std::fs::create_dir_all(parent).map_err(os)?;
            }
            std::fs::write(&file, b"").map_err(os)?;
        }
    }
    Ok((path, tree.is_dir().then_some(tree)))
}

fn touch_marker(marker: &Path) -> Result<(), CheckError> {
    let os = |e: std::io::Error| CheckError::os(&e, None);
    if let Some(parent) = marker.parent() {
        std::fs::create_dir_all(parent).map_err(os)?;
    }
    std::fs::write(marker, b"").map_err(os)
}

fn load_base_texts(
    root: &Path,
    base: &str,
    found: &Counter<Key>,
    deadline: Deadline,
) -> Result<HashMap<String, String>, CheckError> {
    let mut texts = HashMap::new();
    for key in found.keys() {
        if key.0.is_empty() || texts.contains_key(&key.0) {
            continue;
        }
        let text = read_base_file(root, base, &key.0, deadline)?
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .unwrap_or_default();
        texts.insert(key.0.clone(), text);
    }
    Ok(texts)
}

/// What a baseline cache entry is valid for: any change in these is a different baseline.
struct BaselineKey<'a> {
    base: &'a str,
    compiler: &'a Path,
    trusted_digest: &'a str,
    focus: &'a [String],
}

fn baseline_cache_path(root: &Path, key: &BaselineKey<'_>) -> PathBuf {
    let compiler = resolve(key.compiler);
    let meta = std::fs::metadata(&compiler).ok();
    let modified = meta
        .as_ref()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos());
    let identity = serde_json::json!([
        key.base,
        compiler.to_string_lossy(),
        modified.to_string(),
        meta.map_or(0, |m| m.len()),
        key.trusted_digest,
        key.focus,
        crate::compat::sha256_hex(CHECKER),
    ]);
    cache_dir(root).join("baseline").join(format!(
        "{}.json",
        crate::compat::sha256_hex(identity.to_string())
    ))
}

fn read_baseline(path: &Path) -> Option<Counter<Key>> {
    let entries: Vec<(String, String, String, String, i64)> =
        serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
    let mut found = Counter::new();
    for (file, code, message, text, count) in entries {
        found.add_n((file, code, message, text), count);
    }
    Some(found)
}

fn write_baseline(path: &Path, found: &Counter<Key>) -> std::io::Result<()> {
    use std::io::Write;
    let entries: Vec<(&str, &str, &str, &str, i64)> = found
        .keys()
        .map(|k| {
            (
                k.0.as_str(),
                k.1.as_str(),
                k.2.as_str(),
                k.3.as_str(),
                found.get(k),
            )
        })
        .collect();
    let parent = path.parent().unwrap_or(Path::new("."));
    std::fs::create_dir_all(parent)?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    temporary.write_all(serde_json::json!(entries).to_string().as_bytes())?;
    temporary.persist(path).map_err(|e| e.error)?;
    Ok(())
}

fn baseline_diagnostics(
    root: &Path,
    key: &BaselineKey<'_>,
    dir: &Path,
    after: &Report,
    deadline: Deadline,
) -> Result<Counter<Key>, CheckError> {
    let texts = load_base_texts(root, key.base, &after.found, deadline)?;
    if !possibly_existing(
        after.found.keys().map(|k| (k.0.as_str(), k.3.as_str())),
        &texts,
    ) {
        return Ok(Counter::new());
    }
    let cached = baseline_cache_path(root, key);
    if let Some(found) = read_baseline(&cached) {
        return Ok(found);
    }
    let before = dir.join("before");
    git::materialize_base(root, key.base, &before, deadline)?;
    if root.join("node_modules").is_dir() {
        std::os::unix::fs::symlink(
            resolve(&root.join("node_modules")),
            before.join("node_modules"),
        )
        .map_err(|e| CheckError::os(&e, None))?;
    }
    let run = Invocation {
        compiler: key.compiler,
        workspace: &before,
        trusted: None,
        overrides: None,
        shadow: None,
        focus: key.focus,
        build_info: None,
    };
    let found = diagnostics(&run, deadline)?.found;
    // A baseline that cannot be cached is recomputed by the next check.
    write_baseline(&cached, &found).ok();
    Ok(found)
}

fn format_findings(after: &Report, previous: &Counter<Key>) -> Vec<String> {
    let mut findings = Vec::new();
    for (key, count) in after.found.minus(previous) {
        let (label, code) = match key.1.split_once(':') {
            Some(("s", name)) => (name.to_string(), name),
            Some((_, number)) => (format!("TS{number}"), number),
            None => (key.1.clone(), key.1.as_str()),
        };
        crate::evidence::finding(&format!("typescript:{code}"), Some(&key.0));
        for _ in 0..count {
            findings.push(format!(
                "{}:{}: {label}: {}",
                key.0, after.lines[&key], key.2
            ));
        }
    }
    findings
}

struct CheckDir {
    directory: tempfile::TempDir,
    trusted: PathBuf,
    proposed: Option<PathBuf>,
    shadow: Option<PathBuf>,
}

fn prepare_check_dir(
    root: &Path,
    trusted: &TrustedConfigs,
    overrides: Option<&BTreeMap<String, String>>,
) -> Result<CheckDir, CheckError> {
    let os = |e: std::io::Error| CheckError::os(&e, None);
    let directory = tempfile::Builder::new()
        .prefix("loki-typescript-")
        .tempdir()
        .map_err(os)?;
    let map: Map<String, Value> = trusted
        .files
        .iter()
        .map(|(name, bytes)| {
            (
                name.clone(),
                Value::String(String::from_utf8_lossy(bytes).into_owned()),
            )
        })
        .collect();
    let trusted_path = directory.path().join("trusted.json");
    std::fs::write(&trusted_path, Value::Object(map).to_string()).map_err(os)?;
    let (proposed, shadow) = match overrides {
        Some(overrides) => {
            let (p, s) = write_overrides(root, directory.path(), overrides)?;
            (Some(p), s)
        }
        None => (None, None),
    };
    Ok(CheckDir {
        directory,
        trusted: trusted_path,
        proposed,
        shadow,
    })
}

struct Candidate<'a> {
    compiler: &'a Path,
    base: &'a str,
    trusted: &'a TrustedConfigs,
    focus: &'a [String],
    marker: &'a Path,
}

fn run_typescript_check(
    root: &Path,
    candidate: &Candidate<'_>,
    overrides: Option<&BTreeMap<String, String>>,
    deadline: Deadline,
) -> Result<Vec<String>, CheckError> {
    let dir = prepare_check_dir(root, candidate.trusted, overrides)?;
    let build_info = cache_dir(root).join("buildinfo");
    let run = Invocation {
        compiler: candidate.compiler,
        workspace: root,
        trusted: Some(&dir.trusted),
        overrides: dir.proposed.as_deref(),
        shadow: dir.shadow.as_deref(),
        focus: candidate.focus,
        build_info: Some(&build_info),
    };
    let after = diagnostics(&run, deadline)?;
    if after.found.is_empty() {
        if overrides.is_some() && after.uncovered.is_empty() {
            touch_marker(candidate.marker)?;
        }
        return Ok(vec![]);
    }
    let key = BaselineKey {
        base: candidate.base,
        compiler: candidate.compiler,
        trusted_digest: &candidate.trusted.digest,
        focus: candidate.focus,
    };
    let previous = baseline_diagnostics(root, &key, dir.directory.path(), &after, deadline)?;
    Ok(format_findings(&after, &previous))
}

/// Repository paths of the TypeScript files a check focuses on, sorted; empty checks every project.
fn focus_scope(root: &Path, targets: Option<&[PathBuf]>) -> Vec<String> {
    let root = resolve(root);
    let mut focus: Vec<String> = targets
        .into_iter()
        .flatten()
        .filter_map(|target| {
            let full = if target.is_absolute() {
                target.clone()
            } else {
                root.join(target)
            };
            let relative = full
                .strip_prefix(&root)
                .ok()?
                .to_string_lossy()
                .into_owned();
            let suffix = crate::rules::suffix(&relative)?;
            TYPESCRIPT_SUFFIXES
                .contains(&suffix.as_str())
                .then_some(relative)
        })
        .collect();
    focus.sort();
    focus.dedup();
    focus
}

/// Net-new project type errors, using the committed tsconfig.json and the configs it reaches.
pub fn typescript_violations(
    root: &Path,
    deadline: Deadline,
    notices: Option<&mut Vec<String>>,
    overrides: Option<&BTreeMap<String, String>>,
    targets: Option<&[PathBuf]>,
) -> Result<Vec<String>, CheckError> {
    let (compiler, base, trusted, changes) =
        match prepare_typescript_check(root, overrides, deadline)? {
            Prepared::Ready {
                compiler,
                base,
                trusted,
                changes,
            } => (compiler, base, trusted, changes),
            Prepared::Setup(message) => return Ok(report_setup(notices, message)),
            Prepared::Findings(findings) => return Ok(findings),
        };
    for (name, bytes) in &trusted.files {
        crate::evidence::policy("base", name, Some(bytes), Some(&base));
    }
    let focus = focus_scope(root, targets);
    let marker = typescript_state(root, &base, &trusted, &focus, &changes, overrides);
    if overrides.is_none() && marker.is_file() {
        return Ok(vec![]);
    }
    let candidate = Candidate {
        compiler: &compiler,
        base: &base,
        trusted: &trusted,
        focus: &focus,
        marker: &marker,
    };
    run_typescript_check(root, &candidate, overrides, deadline)
}

/// The TypeScript check's deadline: `typescript_timeout_secs`, else an explicit `LOKI_HOOK_TIMEOUT` hook
/// deadline, else `base` capped to `default_cap` seconds.
pub fn typescript_deadline(config: &Config, base: Deadline, default_cap: Option<f64>) -> Deadline {
    if let Some(seconds) = crate::config::typescript_timeout_secs(config) {
        return Deadline::after(seconds);
    }
    if Deadline::hook_timeout_from_env().is_some() && base.0.is_some() {
        return base;
    }
    match default_cap {
        Some(cap) => base.capped(cap),
        None => base,
    }
}

/// Type-check proposed TypeScript before it lands.
pub fn preview_typescript(
    root: &Path,
    config: &Config,
    changes: &[(String, String, String)],
    deadline: Deadline,
) -> Result<Vec<String>, CheckError> {
    if config.get("typescript_check") == Some(&Value::Bool(false))
        || !root.join("tsconfig.json").is_file()
    {
        return Ok(vec![]);
    }
    let overrides: BTreeMap<String, String> = changes
        .iter()
        .filter(|(name, _, _)| {
            crate::rules::suffix(name).is_some_and(|s| TYPESCRIPT_SUFFIXES.contains(&s.as_str()))
        })
        .map(|(name, _, new)| (name.clone(), new.clone()))
        .collect();
    if overrides.is_empty() {
        return Ok(vec![]);
    }
    let targets: Vec<PathBuf> = overrides.keys().map(PathBuf::from).collect();
    let deadline = typescript_deadline(config, deadline, None);
    let mut notices = Vec::new();
    match typescript_violations(
        root,
        deadline,
        Some(&mut notices),
        Some(&overrides),
        Some(&targets),
    ) {
        Err(e) if matches!(e, CheckError::Value(_)) || e.is_os() || e.is_timeout() => Ok(vec![]),
        other => other,
    }
}

/// `typescript_findings`: explicit true/false wins; by default, committed projects. `targets` narrows the
/// check to the projects holding those files and the projects that reference them.
pub fn typescript_findings(
    root: &Path,
    config: &Config,
    deadline: Deadline,
    targets: Option<&[PathBuf]>,
    warnings: &mut Vec<String>,
) -> Result<Vec<String>, CheckError> {
    if let Some(setting) = config.get("typescript_check") {
        return if setting == &Value::Bool(true) {
            typescript_violations(root, deadline, None, None, targets)
        } else {
            Ok(vec![])
        };
    }
    if !root.join("tsconfig.json").is_file() {
        return Ok(vec![]);
    }
    let mut notices = Vec::new();
    let findings = match typescript_violations(root, deadline, Some(&mut notices), None, targets) {
        Ok(findings) => findings,
        Err(e) if matches!(e, CheckError::Value(_)) || e.is_os() || e.is_timeout() => {
            notices.push(py::strip(e.message()).chars().take(300).collect());
            vec![]
        }
        Err(other) => return Err(other),
    };
    let messages: Vec<String> = notices
        .iter()
        .map(|n| format!("NOT CHECKED typescript types: {n}"))
        .collect();
    if crate::strict() {
        return Ok(findings.into_iter().chain(messages).collect());
    }
    warnings.extend(messages);
    Ok(findings)
}

#[cfg(test)]
mod jsonc_tests {
    #[test]
    fn commented_tsconfig_still_names_its_extends_and_references() {
        let raw = b"{\n  // base\n  \"extends\": \"./base\", /* \"./x\" */\n  \"a\": \"//no\",\n  \"references\": [{\"path\": \"./packages/web\"}, {\"path\": \"./tsconfig.app.json\"},],\n}";
        let links = super::config_links("configs", raw)
            .expect("parses")
            .expect("confined");
        assert_eq!(
            links,
            [
                vec!["configs/base".to_string(), "configs/base.json".to_string()],
                vec!["configs/packages/web/tsconfig.json".to_string()],
                vec!["configs/tsconfig.app.json".to_string()],
            ]
        );
    }

    #[test]
    fn escaping_reference_is_refused() {
        let raw = br#"{"references": [{"path": "../outside/tsconfig.json"}]}"#;
        assert!(super::config_links(".", raw).expect("parses").is_err());
    }
}
