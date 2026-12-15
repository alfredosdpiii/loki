//! TypeScript project references, the configurable check timeout, and the incremental and baseline caches.

use serde_json::{Value, json};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// A compiler shim without `createIncrementalProgram` or `resolveProjectReferencePath`: every file mentioning
/// `missingSymbol` gets TS2322, and each program's root names are logged to `MOCK_TS_LOG`.
const MOCK_TS: &str = r#"
const fs = require('node:fs');
const path = require('node:path');
const jsonc = text => JSON.parse(text.replace(/\/\/[^\n]*/g, '').replace(/,(\s*[}\]])/g, '$1'));
const walk = dir => !fs.existsSync(dir) ? [] : fs.statSync(dir).isFile() ? [dir] :
  fs.readdirSync(dir).flatMap(name => walk(path.join(dir, name)));
module.exports = {
  sys: {
    readFile: p => (fs.existsSync(p) ? fs.readFileSync(p, 'utf8') : undefined),
    fileExists: p => fs.existsSync(p),
  },
  readConfigFile: (p, read) => {
    const text = read(p);
    return text === undefined ? {error: {messageText: `cannot read ${p}`}} : {config: jsonc(text)};
  },
  parseJsonConfigFileContent: (cfg, host, dir) => {
    let config = cfg;
    if (typeof cfg.extends === 'string') {
      const base = jsonc(host.readFile(path.resolve(dir, cfg.extends)));
      config = {...base, ...cfg};
    }
    const files = (config.files || []).map(f => path.resolve(dir, f));
    const included = config.files ? [] : (config.include || ['.']).flatMap(i => walk(path.resolve(dir, i)))
      .filter(f => /\.ts$/.test(f) && !f.includes('node_modules'));
    return {
      options: {noEmit: true},
      fileNames: [...files, ...included],
      projectReferences: (cfg.references || []).map(r => ({path: path.resolve(dir, r.path)})),
      errors: [],
    };
  },
  createCompilerHost: () => ({
    readFile: p => (fs.existsSync(p) ? fs.readFileSync(p, 'utf8') : undefined),
    fileExists: p => fs.existsSync(p),
  }),
  createSourceFile: (fileName, text) => ({
    fileName, text, isDeclarationFile: false,
    getLineAndCharacterOfPosition: pos => ({line: text.slice(0, pos).split('\n').length - 1, character: 0}),
    getStart: () => 0,
  }),
  createProgram: (fileNames, _opts, host) => {
    if (process.env.MOCK_TS_LOG) fs.appendFileSync(process.env.MOCK_TS_LOG, JSON.stringify(fileNames) + '\n');
    const sfs = fileNames.map(f => host.getSourceFile(f, 1)).filter(Boolean);
    return {
      getSourceFiles: () => sfs,
      getSourceFile: f => sfs.find(sf => sf.fileName === f),
      getTypeChecker: () => ({}),
    };
  },
  getPreEmitDiagnostics: program => program.getSourceFiles().flatMap(sf => {
    const idx = sf.text.indexOf('missingSymbol');
    return idx < 0 ? [] : [{file: sf, start: idx, code: 2322, messageText: "Type 'missingSymbol' is not assignable to type 'number'."}];
  }),
  flattenDiagnosticMessageText: msg => String(msg),
  forEachChild: () => {},
  isExpressionStatement: () => false,
  isCallExpression: () => false,
  isPropertyAccessExpression: () => false,
  TypeFlags: {NumberLike: 1, BigIntLike: 2},
};
"#;

#[derive(Clone, Copy, PartialEq)]
enum Compiler {
    Mock,
    Real,
}

/// A real `typescript` package from `LOKI_TEST_TYPESCRIPT` or the global npm root; tests that need it skip when
/// neither has one.
fn real_ts() -> Option<&'static Path> {
    static FOUND: std::sync::OnceLock<Option<PathBuf>> = std::sync::OnceLock::new();
    FOUND
        .get_or_init(|| {
            let dir = std::env::var_os("LOKI_TEST_TYPESCRIPT")
                .map(PathBuf::from)
                .or_else(|| {
                    let out = Command::new("npm").args(["root", "-g"]).output().ok()?;
                    out.status.success().then(|| {
                        PathBuf::from(String::from_utf8_lossy(&out.stdout).trim())
                            .join("typescript")
                    })
                })?;
            dir.join("lib/typescript.js").is_file().then_some(dir)
        })
        .as_deref()
}

fn real_available() -> bool {
    real_ts().is_some()
}

fn compilers() -> Vec<Compiler> {
    let mut all = vec![Compiler::Mock];
    if real_available() {
        all.push(Compiler::Real);
    }
    all
}

fn git(dir: &Path, args: &[&str]) {
    let status = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "test")
        .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
        .env("GIT_COMMITTER_NAME", "test")
        .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
        .status()
        .expect("git runs");
    assert!(status.success(), "git {args:?} failed");
}

struct Repo {
    dir: tempfile::TempDir,
    home: tempfile::TempDir,
    log: PathBuf,
}

impl Repo {
    fn new(compiler: Compiler, files: &[(&str, &str)]) -> Repo {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = tempfile::tempdir().expect("home");
        let root = dir.path();
        git(root, &["init", "-q"]);
        let mut all: Vec<(&str, &str)> = vec![
            (".loki/loki.json", r#"{"typescript_check": true}"#),
            ("node_modules/.keep", ""),
        ];
        if compiler == Compiler::Mock {
            all.push(("node_modules/typescript/lib/typescript.js", MOCK_TS));
        }
        all.extend_from_slice(files);
        for (rel, content) in all {
            let path = root.join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).expect("mkdir");
            std::fs::write(path, content).expect("write");
        }
        if compiler == Compiler::Real {
            std::os::unix::fs::symlink(
                real_ts().expect("real typescript"),
                root.join("node_modules/typescript"),
            )
            .expect("link");
        }
        std::fs::write(root.join(".gitignore"), "node_modules/\n").expect("gitignore");
        git(root, &["add", "-A"]);
        git(root, &["commit", "-qm", "init"]);
        let log = home.path().join("programs.log");
        Repo { dir, home, log }
    }

    fn root(&self) -> &Path {
        self.dir.path()
    }

    fn write(&self, rel: &str, text: &str) {
        std::fs::write(self.root().join(rel), text).expect("write");
    }

    fn loki(&self, args: &[&str], stdin: Option<&Value>, env: &[(&str, &str)]) -> (i32, String) {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_loki"));
        cmd.arg("--root")
            .arg(self.root())
            .args(args)
            .current_dir(self.root())
            .env("LOKI_DAEMON", "0")
            .env("HOME", self.home.path())
            .env("MOCK_TS_LOG", &self.log)
            .env_remove("LOKI_HOOK_TIMEOUT")
            .env_remove("LOKI_PRE_WRITE")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in env {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().expect("spawn loki");
        let payload = stdin.map(Value::to_string).unwrap_or_default();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(payload.as_bytes())
            .unwrap();
        let out: Output = child.wait_with_output().expect("wait");
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        (out.status.code().unwrap_or(-1), text)
    }

    fn hook(&self, rel: &str) -> (i32, String) {
        let payload = json!({"cwd": self.root(), "hook_event_name": "PostToolUse", "tool_name": "Write",
            "tool_input": {"file_path": rel}});
        self.loki(&["hook", "--harness", "claude"], Some(&payload), &[])
    }

    fn protect(&self, rel: &str, content: &str) -> (i32, String) {
        let payload = json!({"cwd": self.root(), "hook_event_name": "PreToolUse", "tool_name": "Write",
            "tool_input": {"file_path": self.root().join(rel), "content": content}});
        self.loki(&["protect", "--harness", "claude"], Some(&payload), &[])
    }

    fn scan(&self) -> (i32, String) {
        self.loki(&["scan"], None, &[])
    }

    fn programs(&self) -> Vec<Vec<String>> {
        std::fs::read_to_string(&self.log)
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str(l).expect("log line"))
            .collect()
    }

    fn cache_files(&self, suffix: &str) -> Vec<PathBuf> {
        files_under(&self.home.path().join(".cache/loki/typescript"), suffix)
    }
}

fn files_under(dir: &Path, suffix: &str) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return vec![];
    };
    let mut found = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() && !path.is_symlink() {
            found.extend(files_under(&path, suffix));
        } else if path.to_string_lossy().ends_with(suffix) {
            found.push(path);
        }
    }
    found.sort();
    found
}

const STRICT: &str = r#""compilerOptions": {"strict": true, "target": "ES2022", "module": "ESNext",
  "moduleResolution": "bundler", "lib": ["ES2022"], "types": [], "noEmit": true}"#;

fn project(include: &str, references: &[&str]) -> String {
    let refs: Vec<String> = references
        .iter()
        .map(|r| format!(r#"{{"path": "{r}"}}"#))
        .collect();
    format!(
        "{{\n  // a JSONC comment\n  {STRICT},\n  \"include\": [\"{include}\"],\n  \"references\": [{}],\n}}",
        refs.join(", ")
    )
}

const SOLUTION: &str = "{\n  // Vite's solution config\n  \"files\": [],\n  \"references\": [{\"path\": \"./tsconfig.app.json\"}, {\"path\": \"./tsconfig.node.json\"},],\n}";

fn bad_line(compiler: Compiler) -> &'static str {
    match compiler {
        Compiler::Mock => "export const answer = missingSymbol;\n",
        Compiler::Real => "export const answer: number = \"not a number\";\n",
    }
}

fn vite(compiler: Compiler) -> Repo {
    let app = project("src", &[]);
    let node = project("vite.config.ts", &[]);
    Repo::new(
        compiler,
        &[
            ("tsconfig.json", SOLUTION),
            ("tsconfig.app.json", &app),
            ("tsconfig.node.json", &node),
            ("src/app.ts", "export const answer: number = 42;\n"),
            ("vite.config.ts", "export const config = {};\n"),
        ],
    )
}

#[test]
fn solution_style_config_catches_errors_in_hook_protect_and_scan() {
    for compiler in compilers() {
        let repo = vite(compiler);
        let code = "TS2322";
        let (exit, out) = repo.protect("src/app.ts", bad_line(compiler));
        assert_eq!(
            exit, 2,
            "protect must block the referenced project's error: {out}"
        );
        assert!(
            out.contains(&format!("src/app.ts:1: {code}")),
            "protect: {out}"
        );

        repo.write("src/app.ts", bad_line(compiler));
        let (exit, out) = repo.hook("src/app.ts");
        assert_eq!(
            exit, 2,
            "hook must report the referenced project's error: {out}"
        );
        assert!(
            out.contains(&format!("src/app.ts:1: {code}")),
            "hook: {out}"
        );

        let (_, out) = repo.scan();
        assert!(
            out.contains(&format!("src/app.ts:1: {code}")),
            "scan: {out}"
        );
    }
}

#[test]
fn directory_diamond_and_cyclic_references_terminate_and_report_once() {
    for compiler in compilers() {
        let shared = project(".", &["../web"]);
        let web = project(".", &["../shared"]);
        let api = project(".", &["../shared"]);
        let both = project("../shared", &[]);
        let repo = Repo::new(
            compiler,
            &[
                (
                    "tsconfig.json",
                    r#"{"files": [], "references": [{"path": "./packages/web"}, {"path": "./packages/api"}, {"path": "./packages/both"}]}"#,
                ),
                ("packages/web/tsconfig.json", &web),
                ("packages/web/index.ts", "export const web = 1;\n"),
                ("packages/api/tsconfig.json", &api),
                ("packages/api/index.ts", "export const api = 1;\n"),
                ("packages/shared/tsconfig.json", &shared),
                ("packages/shared/util.ts", "export const util = 1;\n"),
                ("packages/both/tsconfig.json", &both),
            ],
        );
        repo.write("packages/shared/util.ts", bad_line(compiler));
        let (exit, out) = repo.hook("packages/shared/util.ts");
        assert_eq!(exit, 2, "{out}");
        let code = "TS2322";
        let hits = out
            .matches(&format!("packages/shared/util.ts:1: {code}"))
            .count();
        assert_eq!(hits, 1, "a file in several projects reports once: {out}");
    }
}

#[test]
fn escaping_reference_is_rejected() {
    let repo = Repo::new(
        Compiler::Mock,
        &[
            (
                "tsconfig.json",
                r#"{"files": [], "references": [{"path": "../outside/tsconfig.json"}]}"#,
            ),
            ("src/app.ts", "export const ok = 1;\n"),
        ],
    );
    repo.write("src/app.ts", "export const ok = 2;\n");
    let (exit, out) = repo.hook("src/app.ts");
    assert_eq!(exit, 2, "{out}");
    assert!(out.contains("escapes the repository"), "{out}");
    assert!(repo.programs().is_empty(), "no program may be built: {out}");
}

#[test]
fn extensionless_relative_extends_resolves_the_json_sibling() {
    if !real_available() {
        return;
    }
    let base = format!("{{{STRICT}}}");
    let repo = Repo::new(
        Compiler::Real,
        &[
            (
                "tsconfig.json",
                r#"{"extends": "./base", "include": ["src"]}"#,
            ),
            ("base.json", &base),
            ("src/app.ts", "export const answer: number = 42;\n"),
        ],
    );
    repo.write("src/app.ts", bad_line(Compiler::Real));
    let (exit, out) = repo.hook("src/app.ts");
    assert_eq!(exit, 2, "hook must report the type error: {out}");
    assert!(out.contains("src/app.ts:1: TS2322"), "hook: {out}");
    assert!(!out.contains("checker unavailable"), "hook: {out}");

    let (_, out) = repo.scan();
    assert!(out.contains("src/app.ts:1: TS2322"), "scan: {out}");
    assert!(!out.contains("not found"), "scan: {out}");
}

#[test]
fn array_extends_and_directory_named_like_a_config_resolve_to_committed_json() {
    if !real_available() {
        return;
    }
    let strict = format!("{{{STRICT}}}");
    let repo = Repo::new(
        Compiler::Real,
        &[
            (
                "tsconfig.json",
                r#"{"extends": ["./base", "./configs/extra"], "include": ["src"]}"#,
            ),
            ("base.json", &strict),
            ("base/readme.txt", "a directory sharing the extends name\n"),
            (
                "configs/extra.json",
                r#"{"compilerOptions": {"noUnusedLocals": true}}"#,
            ),
            ("src/app.ts", "export const answer: number = 42;\n"),
        ],
    );
    repo.write("src/app.ts", bad_line(Compiler::Real));
    let (exit, out) = repo.hook("src/app.ts");
    assert_eq!(exit, 2, "hook must report the type error: {out}");
    assert!(out.contains("src/app.ts:1: TS2322"), "hook: {out}");

    let (_, out) = repo.scan();
    assert!(out.contains("src/app.ts:1: TS2322"), "scan: {out}");
}

#[test]
fn uncommitted_referenced_config_requires_review_and_committed_bytes_steer() {
    let app = project("../src", &[]);
    let repo = Repo::new(
        Compiler::Mock,
        &[
            (
                "tsconfig.json",
                r#"{"files": [], "references": [{"path": "./configs/app.json"}]}"#,
            ),
            ("configs/app.json", &app),
            ("src/app.ts", "export const ok = 1;\n"),
            ("other/x.ts", "export const x = missingSymbol;\n"),
        ],
    );
    repo.write("configs/app.json", &project("../other", &[]));
    repo.write("src/app.ts", "export const ok = 2;\n");
    let (exit, out) = repo.hook("src/app.ts");
    assert_eq!(exit, 2, "{out}");
    assert!(
        out.contains("configs/app.json: JSON/config change requires separate review"),
        "{out}"
    );

    git(repo.root(), &["checkout", "-q", "configs/app.json"]);
    let (exit, out) = repo.hook("src/app.ts");
    assert_eq!(exit, 0, "the committed reference checks src only: {out}");
    assert!(
        repo.programs()
            .iter()
            .flatten()
            .all(|f| !f.contains("/other/"))
    );
}

#[test]
fn edits_check_their_project_and_its_dependents_only() {
    let app = project("src", &[]);
    let node = project("vite.config.ts", &[]);
    let test = project("test", &["./tsconfig.app.json"]);
    let repo = Repo::new(
        Compiler::Mock,
        &[
            (
                "tsconfig.json",
                r#"{"files": [], "references": [{"path": "./tsconfig.app.json"}, {"path": "./tsconfig.node.json"}, {"path": "./tsconfig.test.json"}]}"#,
            ),
            ("tsconfig.app.json", &app),
            ("tsconfig.node.json", &node),
            ("tsconfig.test.json", &test),
            ("src/app.ts", "export const a = 1;\n"),
            ("test/app.test.ts", "export const t = 1;\n"),
            ("vite.config.ts", "export const c = 1;\n"),
        ],
    );
    repo.write("src/app.ts", "export const a = 2;\n");
    let (exit, out) = repo.hook("src/app.ts");
    assert_eq!(exit, 0, "{out}");
    let programs = repo.programs();
    let checked: Vec<&String> = programs.iter().flatten().collect();
    assert!(
        checked.iter().any(|f| f.ends_with("/src/app.ts")),
        "{programs:?}"
    );
    assert!(
        checked.iter().any(|f| f.ends_with("/test/app.test.ts")),
        "dependent project: {programs:?}"
    );
    assert!(
        !checked.iter().any(|f| f.ends_with("/vite.config.ts")),
        "unrelated project: {programs:?}"
    );

    std::fs::remove_file(&repo.log).ok();
    repo.scan();
    let checked: Vec<String> = repo.programs().into_iter().flatten().collect();
    assert!(
        checked.iter().any(|f| f.ends_with("/vite.config.ts")),
        "scan checks every project"
    );
}

#[test]
fn typescript_timeout_secs_is_validated() {
    use loki::config::{typescript_timeout_secs, validate_config};
    for good in [json!(1), json!(30.5), json!(600)] {
        let config = validate_config(&json!({"typescript_timeout_secs": good})).expect("valid");
        assert_eq!(typescript_timeout_secs(&config), good.as_f64());
    }
    for bad in [
        json!(0),
        json!(-1),
        json!(601),
        json!("30"),
        json!(true),
        json!(null),
    ] {
        let error = validate_config(&json!({"typescript_timeout_secs": bad})).unwrap_err();
        assert!(error.contains("typescript_timeout_secs"), "{bad}: {error}");
    }
}

#[test]
fn deadline_precedence_and_daemon_request_timeout() {
    use loki::proc::{Deadline, parse_hook_timeout};
    use loki::typescript::typescript_deadline;
    use std::time::Duration;
    let left = |d: Deadline| d.timeout().expect("time left");
    let configured =
        loki::config::validate_config(&json!({"typescript_timeout_secs": 300})).unwrap();
    assert!(
        left(Deadline::after(500.0)) > 499.0,
        "explicit deadlines are no longer clamped to 120s"
    );
    assert!(
        left(typescript_deadline(
            &configured,
            Deadline::after(30.0),
            Some(12.0)
        )) > 299.0
    );
    assert_eq!(
        left(typescript_deadline(
            &loki::config::Config::new(),
            Deadline::none(),
            None
        )),
        120.0
    );
    assert_eq!(parse_hook_timeout(" 45 "), Some(45.0));
    assert_eq!(parse_hook_timeout("5000"), Some(600.0));
    assert_eq!(parse_hook_timeout("0"), None);
    assert_eq!(parse_hook_timeout("NaN"), None);

    let dir = tempfile::tempdir().unwrap();
    let env = |v: &str| vec![("LOKI_HOOK_TIMEOUT".to_string(), v.to_string())];
    assert_eq!(
        loki::daemon::request_timeout(dir.path(), &[]),
        Duration::from_secs(60)
    );
    assert_eq!(
        loki::daemon::request_timeout(dir.path(), &env("30")),
        Duration::from_secs(60)
    );
    assert_eq!(
        loki::daemon::request_timeout(dir.path(), &env("120")),
        Duration::from_secs(130)
    );
    assert_eq!(
        loki::daemon::request_timeout(dir.path(), &env("5000")),
        Duration::from_secs(610)
    );
    std::fs::create_dir_all(dir.path().join(".loki")).unwrap();
    std::fs::write(
        dir.path().join(".loki/loki.json"),
        r#"{"typescript_timeout_secs": 300}"#,
    )
    .unwrap();
    assert_eq!(
        loki::daemon::request_timeout(dir.path(), &[]),
        Duration::from_secs(310)
    );
}

fn slow_vite(sleep_ms: u64, config: &str) -> Repo {
    let repo = vite(Compiler::Mock);
    let slow = format!(
        "Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, {sleep_ms});\n{MOCK_TS}"
    );
    repo.write("node_modules/typescript/lib/typescript.js", &slow);
    repo.write(".loki/loki.json", config);
    git(
        repo.root(),
        &["commit", "-q", "--allow-empty", "-am", "slow"],
    );
    repo.write("src/app.ts", bad_line(Compiler::Mock));
    repo
}

#[test]
fn hook_timeout_env_lifts_the_default_cap_and_config_wins_over_it() {
    let repo = slow_vite(13_000, r#"{"typescript_check": true}"#);
    let payload = json!({"cwd": repo.root(), "hook_event_name": "PostToolUse", "tool_name": "Write",
        "tool_input": {"file_path": "src/app.ts"}});
    let hook =
        |env: &[(&str, &str)]| repo.loki(&["hook", "--harness", "claude"], Some(&payload), env);
    let (_, out) = hook(&[]);
    assert!(
        out.contains("timed out after"),
        "the default 12s hook cap stops a 13s compiler: {out}"
    );
    let (exit, out) = hook(&[("LOKI_HOOK_TIMEOUT", "30")]);
    assert_eq!(exit, 2, "{out}");
    assert!(
        out.contains("src/app.ts:1: TS2322"),
        "LOKI_HOOK_TIMEOUT=30 lets it finish: {out}"
    );

    let repo = slow_vite(
        3_000,
        r#"{"typescript_check": true, "typescript_timeout_secs": 1}"#,
    );
    let (_, out) = repo.loki(&["hook", "--harness", "claude"], Some(&json!({"cwd": repo.root(),
        "hook_event_name": "PostToolUse", "tool_name": "Write", "tool_input": {"file_path": "src/app.ts"}})),
        &[("LOKI_HOOK_TIMEOUT", "30")]);
    assert!(
        out.contains("timed out after"),
        "typescript_timeout_secs beats LOKI_HOOK_TIMEOUT: {out}"
    );
}

#[test]
fn incremental_build_info_stays_in_the_cache_and_previews_never_write_it() {
    if !real_available() {
        return;
    }
    let repo = vite(Compiler::Real);
    repo.write("src/app.ts", "export const answer: number = 43;\n");
    let (exit, out) = repo.hook("src/app.ts");
    assert_eq!(exit, 0, "{out}");
    let infos = repo.cache_files(".tsbuildinfo");
    assert!(
        !infos.is_empty(),
        "the disk check persists .tsbuildinfo under HOME/.cache/loki/typescript"
    );
    assert!(
        files_under(repo.root(), ".tsbuildinfo").is_empty(),
        "never inside the repository"
    );
    let stamp = |paths: &[PathBuf]| -> Vec<(PathBuf, Vec<u8>)> {
        paths
            .iter()
            .map(|p| (p.clone(), std::fs::read(p).unwrap()))
            .collect()
    };
    let before = stamp(&infos);
    let (exit, out) = repo.protect("src/app.ts", bad_line(Compiler::Real));
    assert_eq!(exit, 2, "{out}");
    assert_eq!(
        stamp(&repo.cache_files(".tsbuildinfo")),
        before,
        "a preview leaves the cache as it was"
    );
    assert!(files_under(repo.root(), ".tsbuildinfo").is_empty());
}

#[test]
fn baseline_diagnostics_are_cached_per_commit() {
    let repo = Repo::new(
        Compiler::Mock,
        &[
            (
                "tsconfig.json",
                r#"{"files": [], "references": [{"path": "./tsconfig.app.json"}]}"#,
            ),
            ("tsconfig.app.json", r#"{"include": ["src"]}"#),
            ("src/app.ts", "export const old = missingSymbol;\n"),
        ],
    );
    let baseline_runs = || {
        repo.programs()
            .iter()
            .filter(|p| p.iter().any(|f| f.contains("/before/")))
            .count()
    };
    repo.write(
        "src/app.ts",
        "export const old = missingSymbol;\nexport const a = 1;\n",
    );
    let (exit, out) = repo.hook("src/app.ts");
    assert_eq!(exit, 0, "the existing error is not new: {out}");
    assert_eq!(baseline_runs(), 1);
    assert_eq!(repo.cache_files(".json").len(), 1, "one baseline entry");

    repo.write(
        "src/app.ts",
        "export const old = missingSymbol;\nexport const a = 2;\n",
    );
    let (exit, out) = repo.hook("src/app.ts");
    assert_eq!(exit, 0, "{out}");
    assert_eq!(
        baseline_runs(),
        1,
        "the second edit reuses the cached HEAD baseline"
    );

    for entry in repo.cache_files(".json") {
        std::fs::write(entry, "{corrupt").unwrap();
    }
    repo.write(
        "src/app.ts",
        "export const old = missingSymbol;\nexport const a = 3;\n",
    );
    let (exit, out) = repo.hook("src/app.ts");
    assert_eq!(exit, 0, "a corrupt entry is recomputed: {out}");
    assert_eq!(baseline_runs(), 2);

    git(repo.root(), &["commit", "-qam", "next"]);
    repo.write(
        "src/app.ts",
        "export const old = missingSymbol;\nexport const a = 4;\n",
    );
    repo.hook("src/app.ts");
    assert_eq!(baseline_runs(), 3, "a new commit is a new baseline");
}
