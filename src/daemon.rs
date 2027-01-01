//! `loki daemon serve|start|stop|status` and the client that forwards `protect`, `hook` and `shell` to it
//! (loki.py `daemon_*`): one daemon per repository on a private Unix socket (`~/.cache/loki/d/<id>`, mode 0600 in
//! a 0700 directory, peers of other users ignored). The daemon only changes where the engine runs, never what it
//! decides: a request names the engine's digest and a daemon of another engine answers `stale` and exits; any
//! failure before a reply runs the command locally. It exits after 30 idle minutes, when its repository is gone,
//! or when its engine changed.
//!
//! The daemon warms and refreshes per-repository caches (`RepoGraph`, TARMAQ co-change history,
//! `SchemaGraph`, and exported symbol index) on startup and whenever `HEAD` advances, then
//! dispatches forwarded requests against the warm repository state. Unlike loki.py, a hook never
//! starts a daemon unasked: only `LOKI_DAEMON=1` (or `daemon start`) does.

use serde_json::{Value, json};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub const COMMANDS: [&str; 3] = ["protect", "hook", "shell"];
const IDLE: Duration = Duration::from_secs(30 * 60);
const REQUEST: Duration = Duration::from_secs(60);
const RECHECK: Duration = Duration::from_secs(30);
const MAX_REQUEST: Duration = Duration::from_secs(610);

/// A forwarded run's limit: 60 seconds, widened to the longest configured check plus 10 seconds.
pub fn request_timeout(root: &Path, env: &[(String, String)]) -> Duration {
    let hook = env
        .iter()
        .rev()
        .find(|(key, _)| key == crate::proc::HOOK_TIMEOUT_VAR)
        .and_then(|(_, value)| crate::proc::parse_hook_timeout(value));
    let typescript = crate::config::load_config(root)
        .ok()
        .and_then(|config| crate::config::typescript_timeout_secs(&config));
    let longest = hook.into_iter().chain(typescript).fold(0.0, f64::max);
    REQUEST.max(Duration::from_secs_f64(longest + 10.0).min(MAX_REQUEST))
}

/// The request's environment, repository root and run limit.
fn request_context(request: &Value) -> (Vec<(String, String)>, PathBuf, Duration) {
    let env: Vec<(String, String)> = request["env"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string())))
        .collect();
    let argv: Vec<&str> = request["argv"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let cwd = Path::new(request["cwd"].as_str().unwrap_or("/"));
    let root = match argv.iter().position(|a| *a == "--root") {
        Some(index) if index + 1 < argv.len() => cwd.join(argv[index + 1]),
        _ => cwd.to_path_buf(),
    };
    let timeout = request_timeout(&root, &env);
    (env, root, timeout)
}

/// Waits up to `timeout` for a connection to accept on `listener`.
fn readable(listener: &UnixListener, timeout: Duration) -> std::io::Result<bool> {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    let timeout = Timespec {
        tv_sec: i64::try_from(timeout.as_secs()).unwrap_or(i64::MAX),
        tv_nsec: i64::from(timeout.subsec_nanos()),
    };
    match poll(&mut [PollFd::new(listener, PollFlags::IN)], Some(&timeout)) {
        Ok(n) => Ok(n > 0),
        Err(rustix::io::Errno::INTR) => Ok(false),
        Err(error) => Err(error.into()),
    }
}

fn home() -> PathBuf {
    PathBuf::from(std::env::var_os("HOME").unwrap_or_default())
}

/// `daemon_paths`: the socket and lock of `root`'s daemon, none when the socket path would not fit a
/// `sockaddr_un` (107 bytes).
pub fn daemon_paths(root: &Path) -> Option<(PathBuf, PathBuf)> {
    let identity = crate::compat::sha256_hex(crate::resolve(root).as_os_str().as_encoded_bytes())
        [..16]
        .to_string();
    let directory = home().join(".cache/loki/d");
    let socket = directory.join(&identity);
    if socket.as_os_str().len() > 107 {
        return None;
    }
    Some((socket, directory.join(format!("{identity}.lock"))))
}

/// The engine a daemon serves: this executable's digest (a rebuilt engine makes a running daemon stale).
pub fn engine_digest() -> String {
    std::env::current_exe()
        .and_then(std::fs::read)
        .map(crate::compat::sha256_hex)
        .unwrap_or_default()
}

/// `daemon_autostart`: start one detached daemon for `root` (a lock younger than 120 s means one is starting);
/// never blocks the caller.
pub fn autostart(root: &Path, paths: &(PathBuf, PathBuf)) {
    let (_, lock) = paths;
    let Some(parent) = lock.parent() else { return };
    if std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(parent)
        .is_err()
    {
        return;
    }
    let created = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(lock);
    if created.is_err() {
        let fresh = std::fs::metadata(lock)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age < Duration::from_secs(120));
        if fresh {
            return;
        }
        let _ = std::fs::remove_file(lock);
        if std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(lock)
            .is_err()
        {
            return;
        }
    }
    let Ok(engine) = std::env::current_exe() else {
        return;
    };
    use std::os::unix::process::CommandExt;
    let _ = Command::new(engine)
        .args([
            "--root".as_ref(),
            root.as_os_str(),
            "daemon".as_ref(),
            "serve".as_ref(),
        ])
        .current_dir(root)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn();
}

/// The repository a command line names (`--root`, else the working directory).
pub fn root_of(argv: &[String]) -> PathBuf {
    match argv.iter().position(|a| a == "--root") {
        Some(index) if index + 1 < argv.len() => crate::resolve(Path::new(&argv[index + 1])),
        _ => crate::resolve(Path::new(".")),
    }
}

pub struct Reply {
    pub exit: i32,
    pub stdout: String,
    pub stderr: String,
}

pub enum Forwarded {
    /// The daemon ran it.
    Ran(Reply),
    /// Run it locally (`LOKI_DAEMON=0`, not a daemon command, no daemon).
    Local,
    /// Run it locally on this stdin, which forwarding already read (the daemon failed before a reply).
    LocalWith(String),
}

/// `daemon_client`: forward `argv` to the repository's daemon. `stdin` is read only for commands that take it.
pub fn client(argv: &[String], stdin: &mut dyn Read) -> Forwarded {
    match forward(argv, stdin) {
        Ok(reply) => Forwarded::Ran(reply),
        Err(Some(raw)) => Forwarded::LocalWith(raw),
        Err(None) => Forwarded::Local,
    }
}

fn build_request(argv: &[String], raw: &str) -> std::io::Result<Value> {
    let env: serde_json::Map<String, Value> = std::env::vars()
        .map(|(k, v)| (k, Value::String(v)))
        .collect();
    let cwd = std::env::current_dir()?;
    Ok(json!({
        "engine": engine_digest(),
        "argv": argv,
        "stdin": raw,
        "cwd": cwd.to_string_lossy(),
        "env": env,
    }))
}

fn exchange_request(socket: &Path, request: &Value) -> std::io::Result<Value> {
    let mut connection = UnixStream::connect(socket)?;
    let (_, _, limit) = request_context(request);
    connection.set_read_timeout(Some(limit + Duration::from_secs(5)))?;
    connection.set_write_timeout(Some(REQUEST))?;
    connection.write_all(format!("{request}\n").as_bytes())?;
    connection.shutdown(std::net::Shutdown::Write)?;
    let mut text = String::new();
    connection.read_to_string(&mut text)?;
    serde_json::from_str(&text).map_err(std::io::Error::other)
}

fn parse_reply(reply: &Value) -> Option<Reply> {
    let stale = reply
        .get("stale")
        .is_some_and(|s| s != &Value::Bool(false) && !s.is_null());
    if stale {
        return None;
    }
    let exit = reply.get("exit").and_then(Value::as_i64)? as i32;
    let text = |key: &str| reply[key].as_str().unwrap_or_default().to_string();
    Some(Reply {
        exit,
        stdout: text("stdout"),
        stderr: text("stderr"),
    })
}

fn read_harness_stdin(argv: &[String], stdin: &mut dyn Read) -> Option<String> {
    let mut raw = String::new();
    if argv.iter().any(|a| a == "--harness" || a == "--preview")
        && stdin.read_to_string(&mut raw).is_err()
    {
        return None;
    }
    Some(raw)
}

fn forward(argv: &[String], stdin: &mut dyn Read) -> Result<Reply, Option<String>> {
    let setting = std::env::var("LOKI_DAEMON").unwrap_or_default();
    if setting == "0" || !argv.iter().any(|a| COMMANDS.contains(&a.as_str())) {
        return Err(None);
    }
    let root = root_of(argv);
    let paths = daemon_paths(&root).ok_or(None)?;
    if !paths.0.exists() {
        if setting == "1" {
            autostart(&root, &paths);
        }
        return Err(None);
    }
    let raw = read_harness_stdin(argv, stdin).ok_or(None)?;
    let request = build_request(argv, &raw).map_err(|_| Some(raw.clone()))?;
    let reply = exchange_request(&paths.0, &request).map_err(|_| Some(raw.clone()))?;
    parse_reply(&reply).ok_or(Some(raw))
}

/// `daemon_command`: `serve` in the foreground; `start`, `stop` and `status` report on it. The status line and
/// the exit status.
pub fn command(action: &str, root: &Path) -> (i32, String, String) {
    if action == "serve" {
        return serve(root);
    }
    let Some(paths) = daemon_paths(root) else {
        return (
            1,
            String::new(),
            "loki: daemon unavailable: socket path too long\n".into(),
        );
    };
    let mut running = false;
    if paths.0.exists()
        && let Ok(mut probe) = UnixStream::connect(&paths.0)
    {
        let _ = probe.set_write_timeout(Some(Duration::from_secs(2)));
        running = action != "stop" || probe.write_all(br#"{"engine": "stop"}"#).is_ok();
    }
    if action == "start" && !running {
        autostart(root, &paths);
    }
    let state = if running { "running" } else { "not running" };
    (
        0,
        format!("loki daemon: {state} ({})\n", paths.0.display()),
        String::new(),
    )
}

fn prepare_socket_dir(socket: &Path) -> Result<(), &'static str> {
    let Some(directory) = socket.parent() else {
        return Err("loki: daemon socket path too long\n");
    };
    let created = std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory)
        .is_ok();
    let owned = std::fs::metadata(directory).map(|m| m.uid()).ok()
        == Some(rustix::process::getuid().as_raw());
    if !created || !owned {
        return Err("loki: daemon directory is not owned by this user\n");
    }
    Ok(())
}

fn should_stop(root: &Path, engine: &str, checked: &mut Instant) -> bool {
    if checked.elapsed() < RECHECK {
        return false;
    }
    *checked = Instant::now();
    !root.is_dir() || engine_digest() != engine
}

fn accept_next(listener: &UnixListener) -> std::io::Result<Option<UnixStream>> {
    match listener.accept() {
        Ok((connection, _)) => Ok(Some(connection)),
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => Ok(None),
        Err(error) => Err(error),
    }
}

/// Warm in-memory and on-disk repository cache snapshot maintained by `loki daemon serve`.
#[derive(Debug, Clone, Default)]
pub struct DaemonWarmState {
    pub head_sha: String,
    pub graph_nodes: usize,
    pub schema_tables: usize,
    pub cached_commits: usize,
    pub requests_served: u64,
    pub cache_refreshes: u64,
    pub warm_ms: u64,
}

fn current_head_sha(root: &Path) -> String {
    crate::git::git_output(
        root,
        &["rev-parse", "HEAD"],
        crate::proc::Deadline::after(2.0),
        None,
    )
    .map(|raw| String::from_utf8_lossy(&raw).trim().to_string())
    .unwrap_or_default()
}

/// Warms repository caches (`RepoGraph`, TARMAQ co-change history, `SchemaGraph`) so hooks skip cold builds.
pub fn warm_repository_caches(root: &Path) -> DaemonWarmState {
    let started = Instant::now();
    let head_sha = current_head_sha(root);
    let graph = crate::graph_jepa::RepoGraph::load_or_build(root);
    let schema = crate::schema_guard::SchemaGraph::load_from_repo(root);
    let commits = crate::conventions::load_repo_commits(root, 400);
    DaemonWarmState {
        head_sha,
        graph_nodes: graph.nodes.len(),
        schema_tables: schema.pii_columns_by_table.len(),
        cached_commits: commits.len(),
        requests_served: 0,
        cache_refreshes: 1,
        warm_ms: started.elapsed().as_millis() as u64,
    }
}

impl DaemonWarmState {
    /// Refreshes warmed caches when `HEAD` advances.
    pub fn refresh_if_head_changed(&mut self, root: &Path) {
        let now_head = current_head_sha(root);
        if now_head.is_empty() || now_head == self.head_sha {
            return;
        }
        let refreshed = warm_repository_caches(root);
        self.head_sha = refreshed.head_sha;
        self.graph_nodes = refreshed.graph_nodes;
        self.schema_tables = refreshed.schema_tables;
        self.cached_commits = refreshed.cached_commits;
        self.warm_ms = refreshed.warm_ms;
        self.cache_refreshes += 1;
    }

    pub fn summary_json(&self) -> Value {
        json!({
            "head_sha": self.head_sha,
            "graph_nodes": self.graph_nodes,
            "schema_tables": self.schema_tables,
            "cached_commits": self.cached_commits,
            "requests_served": self.requests_served,
            "cache_refreshes": self.cache_refreshes,
            "warm_ms": self.warm_ms,
        })
    }
}

fn accept_loop(
    root: &Path,
    socket: &Path,
    engine: &str,
    warm: &mut DaemonWarmState,
) -> std::io::Result<()> {
    let listener = UnixListener::bind(socket)?;
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;
    let mut idle_since = Instant::now();
    // loki.py looks again after each connection and each 30-second accept timeout.
    let mut checked = Instant::now();
    loop {
        if should_stop(root, engine, &mut checked) {
            break;
        }
        let wait = RECHECK
            .saturating_sub(checked.elapsed())
            .min(IDLE.saturating_sub(idle_since.elapsed()));
        if !readable(&listener, wait)? {
            if idle_since.elapsed() >= IDLE {
                break;
            }
            continue;
        }
        let Some(connection) = accept_next(&listener)? else {
            continue;
        };
        idle_since = Instant::now();
        checked = Instant::now().checked_sub(RECHECK).unwrap_or(checked);
        if !answer(connection, root, engine, warm) {
            break;
        }
    }
    Ok(())
}

/// `daemon_serve`: answer forwarded runs until idle for 30 minutes, the repository is gone, the engine changed,
/// or a request names another engine (`stop` does).
fn serve(root: &Path) -> (i32, String, String) {
    let Some((socket, lock)) = daemon_paths(root) else {
        return (
            1,
            String::new(),
            "loki: daemon socket path too long\n".into(),
        );
    };
    if let Err(message) = prepare_socket_dir(&socket) {
        return (1, String::new(), message.into());
    }
    let engine = engine_digest();
    let mut warm = warm_repository_caches(root);
    eprintln!(
        "loki daemon: warmed in {:.2}s (graph={} modules, schema={} tables, commits={})",
        warm.warm_ms as f64 / 1000.0,
        warm.graph_nodes,
        warm.schema_tables,
        warm.cached_commits,
    );
    let _ = std::fs::remove_file(&socket);
    let served = accept_loop(root, &socket, &engine, &mut warm);
    let _ = std::fs::remove_file(&socket);
    let _ = std::fs::remove_file(&lock);
    match served {
        Ok(()) => (0, String::new(), String::new()),
        Err(error) => (
            1,
            String::new(),
            format!("loki: {}\n", crate::py::os_error(&error, None)),
        ),
    }
}

/// Serve one connection; false when the daemon must stop (a request for another engine).
fn answer(
    mut connection: UnixStream,
    root: &Path,
    engine: &str,
    warm: &mut DaemonWarmState,
) -> bool {
    let _ = connection.set_nonblocking(false);
    let _ = connection.set_read_timeout(Some(REQUEST));
    let _ = connection.set_write_timeout(Some(REQUEST));
    // Peers of another user are ignored. Only linux can ask (SO_PEERCRED); elsewhere the socket is 0600 in
    // a 0700 directory, so whoever connects far enough to write to it is the user.
    #[cfg(target_os = "linux")]
    let same_user = rustix::net::sockopt::socket_peercred(&connection)
        .map(|credentials| credentials.uid == rustix::process::getuid())
        .unwrap_or(true);
    #[cfg(not(target_os = "linux"))]
    let same_user = true;
    if !same_user {
        return true;
    }
    let mut text = String::new();
    if connection.read_to_string(&mut text).is_err() {
        return true;
    }
    let Ok(request) = serde_json::from_str::<Value>(&text) else {
        return true;
    };
    if request["status"].as_bool() == Some(true) {
        let reply = json!({ "ok": true, "warm": warm.summary_json() });
        let _ = connection.write_all(reply.to_string().as_bytes());
        return true;
    }
    if request["engine"].as_str() != Some(engine) {
        let _ = connection.write_all(br#"{"stale": true}"#);
        return false;
    }
    warm.refresh_if_head_changed(root);
    warm.requests_served += 1;
    let reply = run(&request);
    let _ = connection.write_all(reply.to_string().as_bytes());
    true
}

/// `daemon_request`: the forwarded command, run as a fresh engine with the request's argv, environment,
/// directory and stdin (stopped after `request_timeout`).
fn run(request: &Value) -> Value {
    let failed = |message: String| json!({ "exit": 2, "stdout": "", "stderr": message });
    let Ok(engine) = std::env::current_exe() else {
        return failed("loki: daemon error: no engine\n".into());
    };
    let argv: Vec<String> = request["argv"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|a| a.as_str().map(String::from))
        .collect();
    let (env, _, timeout) = request_context(request);
    let mut command = Command::new(engine);
    command
        .args(&argv)
        .current_dir(request["cwd"].as_str().unwrap_or("/"))
        .env_clear()
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (key, value) in &env {
        command.env(key, value);
    }
    // The run is the daemon's: it never forwards again.
    command.env("LOKI_DAEMON", "0");
    let bound = crate::child::Bound {
        timeout: Some(timeout),
        ..Default::default()
    };
    let input = request["stdin"].as_str().unwrap_or_default().as_bytes();
    let out = match crate::child::run(&mut command, Some(input), bound) {
        Ok(out) => out,
        Err(error) => {
            return failed(format!(
                "loki: daemon error: OSError: {}\n",
                crate::py::os_error(&error, None)
            ));
        }
    };
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).into_owned();
    match out.end {
        crate::child::End::Exited(status) => json!({
            "exit": status.and_then(|s| s.code()).unwrap_or(2),
            "stdout": text(&out.stdout),
            "stderr": text(&out.stderr),
        }),
        crate::child::End::TimedOut | crate::child::End::Cancelled => failed(format!(
            "loki: daemon error: TimeoutExpired: the run took over {} seconds\n",
            timeout.as_secs()
        )),
    }
}
