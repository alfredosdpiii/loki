//! High-precision deterministic rule packs for SQL/migrations, React/JSX, Shell/Bash,
//! Dockerfiles, Kotlin, Swift, and C/C++.

use crate::rules::Finding;
use crate::text::Text;
use regex::Regex;
use std::sync::LazyLock;

fn opt_re(pattern: &str) -> Option<Regex> {
    Regex::new(pattern).ok()
}

static SQL_DESTRUCTIVE: LazyLock<Option<Regex>> =
    LazyLock::new(|| opt_re(r"(?im)^\s*(?:DROP\s+(?:TABLE|COLUMN|DATABASE)|TRUNCATE\s+TABLE)\b"));
static SQL_CREATE_INDEX: LazyLock<Option<Regex>> =
    LazyLock::new(|| opt_re(r"(?im)^\s*CREATE\s+(?:UNIQUE\s+)?INDEX\b"));
static SQL_UNBOUNDED_MUT: LazyLock<Option<Regex>> =
    LazyLock::new(|| opt_re(r"(?im)^\s*(?:DELETE\s+FROM|UPDATE\s+\w+\s+SET)\b[^;]*;"));
static SQL_NOT_NULL: LazyLock<Option<Regex>> = LazyLock::new(|| {
    opt_re(r"(?im)^\s*ALTER\s+TABLE\b[^;]*\bADD\s+(?:COLUMN\s+)?\w+[^;]*\bNOT\s+NULL\b[^;]*;")
});
static SQL_SELECT_STAR: LazyLock<Option<Regex>> =
    LazyLock::new(|| opt_re(r"(?i)\bSELECT\s+\*\s+FROM\b"));

static SH_UNQUOTED_RM: LazyLock<Option<Regex>> =
    LazyLock::new(|| opt_re(r#"(?m)\brm\s+-[a-zA-Z]*r[a-zA-Z]*f?\s+\$(?:\{?[A-Za-z_]\w*\}?)"#));
static SH_LOCAL_MASK_EXIT: LazyLock<Option<Regex>> =
    LazyLock::new(|| opt_re(r"(?m)^\s*(?:local|export|readonly)\s+[A-Za-z_]\w*=\$\("));
static SH_UNCHECKED_CD: LazyLock<Option<Regex>> =
    LazyLock::new(|| opt_re(r"(?m)^\s*cd\s+[^\n|&;]+$"));
static SH_UNQUOTED_DESTRUCTIVE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    opt_re(r#"(?m)^\s*(?:cp|mv|chmod|chown)\s+(?:-[a-zA-Z]+\s+)*\$(?:\{?[A-Za-z_]\w*\}?)(?:\s|$)"#)
});
static DOCKER_LATEST: LazyLock<Option<Regex>> =
    LazyLock::new(|| opt_re(r"(?im)^\s*FROM\s+\S+:latest(?:\s|$)"));
static DOCKER_CURL_PIPE: LazyLock<Option<Regex>> =
    LazyLock::new(|| opt_re(r"(?i)\b(?:curl|wget)\b[^|\n]*\|\s*(?:ba)?sh\b"));
static GH_UNPINNED_ACTION: LazyLock<Option<Regex>> = LazyLock::new(|| {
    opt_re(r"(?im)^\s*-?\s*uses:\s*[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@(?:main|master|latest)\b")
});
static PY_HTTP_CALL: LazyLock<Option<Regex>> = LazyLock::new(|| {
    opt_re(
        r"\b(?:requests|httpx)\.(?:get|post|put|delete|patch|head|request)\s*\(|\burllib\.request\.urlopen\s*\(",
    )
});

static REACT_DIRECT_USE_EFFECT: LazyLock<Option<Regex>> =
    LazyLock::new(|| opt_re(r"\b(?:React\.)?useEffect\s*\("));
static REACT_EFFECT_SET: LazyLock<Option<Regex>> = LazyLock::new(|| {
    opt_re(r"\buseEffect\s*\(\s*\(\s*\)\s*=>\s*\{\s*set[A-Z]\w*\s*\([^)]*\)\s*;?\s*\}\s*,")
});
static REACT_INDEX_KEY: LazyLock<Option<Regex>> =
    LazyLock::new(|| opt_re(r"\bkey=\{\s*(?:i|idx|index)\s*\}"));
static REACT_UNCLEANED_EFFECT: LazyLock<Option<Regex>> = LazyLock::new(|| {
    opt_re(
        r"\buseEffect\s*\(\s*\(\s*\)\s*=>\s*\{[^}]*(?:addEventListener|setInterval|\.subscribe)\s*\([^}]*\}\s*,",
    )
});

static KT_GLOBAL_SCOPE: LazyLock<Option<Regex>> =
    LazyLock::new(|| opt_re(r"\bGlobalScope\s*\.\s*(?:launch|async)\b"));
static KT_FORCE_UNWRAP: LazyLock<Option<Regex>> = LazyLock::new(|| opt_re(r"[a-zA-Z0-9_\)\]]!!"));
static SWIFT_MAIN_SYNC: LazyLock<Option<Regex>> =
    LazyLock::new(|| opt_re(r"\bDispatchQueue\s*\.\s*main\s*\.\s*sync\b"));
static SWIFT_SILENT_TRY: LazyLock<Option<Regex>> =
    LazyLock::new(|| opt_re(r"(?m)^\s*(?:let\s+_\s*=\s*)?try\?\s+"));
static CPP_SWALLOWED_CATCH: LazyLock<Option<Regex>> =
    LazyLock::new(|| opt_re(r"\bcatch\s*\(\s*\.\.\.\s*\)\s*\{\s*\}"));
static CPP_UNSAFE_CSTR: LazyLock<Option<Regex>> =
    LazyLock::new(|| opt_re(r"\b(?:gets|strcpy|strcat|sprintf)\s*\("));

fn has_safety_comment_before(text: &Text, byte_start: usize) -> bool {
    let prefix = &text.s[..byte_start];
    prefix
        .rsplit('\n')
        .skip(1)
        .take(2)
        .any(|line| line.to_ascii_uppercase().contains("SAFETY:"))
}

fn push_matches(
    re: Option<&Regex>,
    text: &Text,
    rule: &'static str,
    msg: &str,
    out: &mut Vec<Finding>,
) {
    let Some(re) = re else { return };
    for m in re.find_iter(&text.s) {
        out.push((rule, msg.into(), text.index(m.start())));
    }
}

fn push_unless_contains(
    re: Option<&Regex>,
    text: &Text,
    needle_upper: &str,
    rule: &'static str,
    msg: &str,
    out: &mut Vec<Finding>,
) {
    let Some(re) = re else { return };
    for m in re.find_iter(&text.s) {
        if !m.as_str().to_ascii_uppercase().contains(needle_upper) {
            out.push((rule, msg.into(), text.index(m.start())));
        }
    }
}

fn sql_rules(text: &Text, out: &mut Vec<Finding>) {
    if let Some(re) = SQL_DESTRUCTIVE.as_ref() {
        for m in re.find_iter(&text.s) {
            if !has_safety_comment_before(text, m.start()) {
                out.push((
                    "loki/sql-destructive-migration",
                    "destructive SQL migration (DROP TABLE/COLUMN or TRUNCATE) without a `-- SAFETY:` comment".into(),
                    text.index(m.start()),
                ));
            }
        }
    }
    if let Some(re) = SQL_CREATE_INDEX.as_ref() {
        for m in re.find_iter(&text.s) {
            let line = text.s[m.start()..].lines().next().unwrap_or("");
            if !line.to_ascii_uppercase().contains("CONCURRENTLY") {
                out.push((
                    "loki/sql-blocking-index",
                    "CREATE INDEX without CONCURRENTLY locks table writes in production; add CONCURRENTLY".into(),
                    text.index(m.start()),
                ));
            }
        }
    }
    push_unless_contains(
        SQL_UNBOUNDED_MUT.as_ref(),
        text,
        "WHERE",
        "loki/sql-unbounded-mutation",
        "UPDATE or DELETE statement without a WHERE clause affects every row in the table",
        out,
    );
    push_unless_contains(
        SQL_NOT_NULL.as_ref(),
        text,
        "DEFAULT",
        "loki/sql-not-null-no-default",
        "ALTER TABLE ADD COLUMN NOT NULL without DEFAULT fails on populated tables; add DEFAULT or backfill first",
        out,
    );
    push_matches(
        SQL_SELECT_STAR.as_ref(),
        text,
        "loki/sql-select-star",
        "SELECT * couples queries to column order and over-fetches; list explicit columns",
        out,
    );
}

fn shell_and_docker_rules(relative: &str, text: &Text, out: &mut Vec<Finding>) {
    let base = relative.rsplit('/').next().unwrap_or(relative);
    let is_docker = base.starts_with("Dockerfile") || base.ends_with(".dockerfile");
    if is_docker {
        push_matches(
            DOCKER_LATEST.as_ref(),
            text,
            "loki/docker-latest-tag",
            "FROM ...:latest produces non-reproducible images; pin an explicit version or digest",
            out,
        );
        push_matches(
            DOCKER_CURL_PIPE.as_ref(),
            text,
            "loki/docker-curl-pipe-sh",
            "piping curl/wget directly into sh executes unverified remote code; download and verify a checksum",
            out,
        );
        let upper = text.s.to_ascii_uppercase();
        if (upper.contains("\nCMD ") || upper.contains("\nENTRYPOINT "))
            && !upper.contains("\nUSER ")
        {
            out.push((
                "loki/docker-root-user",
                "Dockerfile runs CMD/ENTRYPOINT as root with no USER instruction; switch to a non-root USER".into(),
                0,
            ));
        }
        return;
    }
    if text.s.starts_with("#!/") && text.s.lines().count() >= 5 && !text.s.contains("set -e") {
        out.push((
            "loki/sh-missing-strict-mode",
            "shell script missing `set -euo pipefail`; errors in commands or pipelines will fail silently".into(),
            0,
        ));
    }
    push_matches(
        SH_UNQUOTED_RM.as_ref(),
        text,
        "loki/sh-unquoted-rm",
        "unquoted variable in `rm -rf $VAR` can wipe unintended paths when empty; quote `\"${VAR:?}\"`",
        out,
    );
    push_matches(
        SH_LOCAL_MASK_EXIT.as_ref(),
        text,
        "loki/sh-local-mask-exit",
        "`local`/`export` with `$(...)` masks the command substitution's non-zero exit code (SC2155); declare first, then assign on the next line",
        out,
    );
    if let Some(re) = SH_UNCHECKED_CD.as_ref() {
        for m in re.find_iter(&text.s) {
            let line = m.as_str().trim();
            if !line.contains('#') && !line.ends_with('\\') {
                out.push((
                    "loki/sh-unchecked-cd",
                    "bare `cd` without `|| exit 1` continues running in the wrong directory if it fails (SC2164)".into(),
                    text.index(m.start()),
                ));
            }
        }
    }
    push_matches(
        SH_UNQUOTED_DESTRUCTIVE.as_ref(),
        text,
        "loki/sh-unquoted-var-destructive",
        "unquoted variable expansion in `cp`/`mv`/`chmod`/`chown` breaks on spaces or globs (SC2086); quote `\"$VAR\"`",
        out,
    );
}

fn react_rules(relative: &str, text: &Text, out: &mut Vec<Finding>) {
    let is_mount_helper =
        relative.contains("useMountEffect") || text.s.contains("function useMountEffect");
    if !is_mount_helper {
        push_matches(
            REACT_DIRECT_USE_EFFECT.as_ref(),
            text,
            "loki/react-no-direct-use-effect",
            "avoid direct `useEffect`; derive state during render, use a query library or event handler, reset with `key`, or wrap mount-only sync in `useMountEffect`",
            out,
        );
    }
    push_matches(
        REACT_EFFECT_SET.as_ref(),
        text,
        "loki/react-effect-derived-state",
        "useEffect only sets derived state; compute the value during render instead of triggering an extra render pass",
        out,
    );
    push_matches(
        REACT_INDEX_KEY.as_ref(),
        text,
        "loki/react-index-key",
        "array index used as React `key={index}` breaks reconciliation on reorder/insert; use a stable item ID",
        out,
    );
    if let Some(re) = REACT_UNCLEANED_EFFECT.as_ref() {
        for m in re.find_iter(&text.s) {
            if !m.as_str().contains("return ") {
                out.push((
                    "loki/react-uncleaned-effect",
                    "useEffect registers a listener/timer/subscription without returning a cleanup function (memory leak)".into(),
                    text.index(m.start()),
                ));
            }
        }
    }
}

fn mobile_and_cpp_rules(relative: &str, suffix: Option<&str>, text: &Text, out: &mut Vec<Finding>) {
    let in_test = crate::jsrules::TEST_PATH.is_match(relative);
    match suffix {
        Some(".kt" | ".kts") => {
            push_matches(
                KT_GLOBAL_SCOPE.as_ref(),
                text,
                "loki/kotlin-global-scope",
                "GlobalScope.launch/async breaks structured concurrency and leaks coroutines; use a scoped CoroutineScope",
                out,
            );
            if !in_test {
                push_matches(
                    KT_FORCE_UNWRAP.as_ref(),
                    text,
                    "loki/kotlin-force-unwrap",
                    "Kotlin `!!` force-unwrap throws NullPointerException in production; use `?.`, `?:`, or requireNotNull",
                    out,
                );
            }
        }
        Some(".swift") => {
            push_matches(
                SWIFT_MAIN_SYNC.as_ref(),
                text,
                "loki/swift-main-sync",
                "DispatchQueue.main.sync deadlocks if called from the main thread; use async or MainActor",
                out,
            );
            push_matches(
                SWIFT_SILENT_TRY.as_ref(),
                text,
                "loki/swift-silent-try",
                "discarded `try?` silently swallows Swift errors; handle with `do { try ... } catch` or propagate",
                out,
            );
        }
        Some(".c" | ".cc" | ".cpp" | ".cxx" | ".h" | ".hpp") => {
            push_matches(
                CPP_SWALLOWED_CATCH.as_ref(),
                text,
                "loki/cpp-swallowed-catch",
                "empty `catch (...) {}` silently swallows all C++ exceptions; log or handle specific exception types",
                out,
            );
            push_matches(
                CPP_UNSAFE_CSTR.as_ref(),
                text,
                "loki/cpp-unsafe-cstr",
                "unbounded C string function (gets/strcpy/strcat/sprintf) risks buffer overflow; use snprintf/std::string",
                out,
            );
        }
        _ => {}
    }
}

fn py_async_blocking(text: &Text, out: &mut Vec<Finding>) {
    const BLOCKING: [&str; 9] = [
        "time.sleep(",
        "urllib.request.urlopen(",
        "requests.get(",
        "requests.post(",
        "requests.put(",
        "requests.delete(",
        "requests.patch(",
        "requests.head(",
        "requests.request(",
    ];
    let mut async_indent: Option<usize> = None;
    let mut byte_off = 0usize;
    for raw in text.s.split_inclusive('\n') {
        let trimmed = raw.trim();
        let indent = raw.len() - raw.trim_start().len();
        if trimmed.starts_with("async def ") {
            async_indent = Some(indent);
        } else if !trimmed.is_empty() && !trimmed.starts_with('#') {
            if async_indent.is_some_and(|ai| indent <= ai) {
                async_indent = None;
            }
            if async_indent.is_some() && BLOCKING.iter().any(|b| trimmed.contains(b)) {
                out.push((
                    "loki/py-async-blocking",
                    "blocking I/O or time.sleep inside `async def` stalls the event loop; use `asyncio.sleep` or an async client".into(),
                    text.index(byte_off),
                ));
            }
        }
        byte_off += raw.len();
    }
}

fn rust_async_blocking(text: &Text, out: &mut Vec<Finding>) {
    let mut in_async = false;
    let mut brace_depth = 0isize;
    let mut byte_off = 0usize;
    for raw in text.s.split_inclusive('\n') {
        let trimmed = raw.trim();
        if !trimmed.starts_with("//") && trimmed.contains("async fn ") {
            in_async = true;
            brace_depth = 0;
        }
        if in_async {
            brace_depth += trimmed.matches('{').count() as isize;
            brace_depth -= trimmed.matches('}').count() as isize;
            if trimmed.contains("thread::sleep(") {
                out.push((
                    "loki/rust-async-blocking",
                    "`std::thread::sleep` inside `async fn` blocks the executor thread; use `tokio::time::sleep`".into(),
                    text.index(byte_off),
                ));
            }
            if brace_depth <= 0 && trimmed.contains('}') {
                in_async = false;
            }
        }
        byte_off += raw.len();
    }
}

fn go_context_leak(text: &Text, out: &mut Vec<Finding>) {
    const CTX_FNS: [&str; 3] = [
        "context.WithTimeout(",
        "context.WithDeadline(",
        "context.WithCancel(",
    ];
    let lines: Vec<&str> = text.s.split_inclusive('\n').collect();
    let mut byte_off = 0usize;
    for (i, raw) in lines.iter().enumerate() {
        let trimmed = raw.trim();
        if !trimmed.starts_with("//") && CTX_FNS.iter().any(|c| trimmed.contains(c)) {
            let has_cancel = lines[i + 1..(i + 11).min(lines.len())].iter().any(|l| {
                let lt = l.trim();
                lt.starts_with("defer ") || lt.contains("cancel()")
            });
            if !has_cancel {
                out.push((
                    "loki/go-context-leak",
                    "context cancel function not deferred within 3 lines; add `defer cancel()` to prevent timer/goroutine leaks".into(),
                    text.index(byte_off),
                ));
            }
        }
        byte_off += raw.len();
    }
}

fn py_http_missing_timeout(text: &Text, out: &mut Vec<Finding>) {
    let Some(re) = PY_HTTP_CALL.as_ref() else {
        return;
    };
    let lines: Vec<&str> = text.s.split_inclusive('\n').collect();
    let mut byte_off = 0usize;
    for (i, raw) in lines.iter().enumerate() {
        let trimmed = raw.trim();
        if !trimmed.starts_with('#') && re.is_match(trimmed) {
            let window = lines[i..(i + 5).min(lines.len())].concat();
            if !window.contains("timeout=") && !window.contains("timeout =") {
                out.push((
                    "loki/http-missing-timeout",
                    "HTTP request without explicit timeout can hang workers indefinitely; pass `timeout=10.0`".into(),
                    text.index(byte_off),
                ));
            }
        }
        byte_off += raw.len();
    }
}

fn unbounded_read_rules(suffix: Option<&str>, text: &Text, out: &mut Vec<Finding>) {
    let lines: Vec<&str> = text.s.split_inclusive('\n').collect();
    let mut byte_off = 0usize;
    for (i, raw) in lines.iter().enumerate() {
        let trimmed = raw.trim();
        if suffix == Some(".go")
            && !trimmed.starts_with("//")
            && trimmed.contains("io.ReadAll(")
            && !lines[i.saturating_sub(2)..=i]
                .concat()
                .contains("LimitReader")
        {
            out.push((
                "loki/unbounded-read",
                "unbounded `io.ReadAll` can OOM on large payloads; wrap reader in `io.LimitReader(r, maxBytes)`".into(),
                text.index(byte_off),
            ));
        }
        if suffix == Some(".py")
            && !trimmed.starts_with('#')
            && trimmed.contains(".fetchall()")
            && !lines[i.saturating_sub(5)..=i]
                .concat()
                .to_ascii_uppercase()
                .contains("LIMIT")
        {
            out.push((
                "loki/unbounded-read",
                "unbounded `.fetchall()` loads the full result set into memory; add `LIMIT` or use `.fetchmany(batch_size)`".into(),
                text.index(byte_off),
            ));
        }
        byte_off += raw.len();
    }
}

fn is_loop_header(trimmed: &str, suffix: Option<&str>) -> bool {
    match suffix {
        Some(".py") => trimmed.starts_with("for ") || trimmed.starts_with("while "),
        Some(".ts" | ".tsx" | ".js" | ".jsx") => {
            trimmed.starts_with("for ")
                || trimmed.starts_with("for(")
                || trimmed.starts_with("while ")
        }
        Some(".ex") => trimmed.contains("Enum.each(") || trimmed.contains("Enum.map("),
        _ => false,
    }
}

fn n_plus_one_query_rules(suffix: Option<&str>, text: &Text, out: &mut Vec<Finding>) {
    const DB_CALLS: [&str; 7] = [
        ".execute(",
        ".findUnique(",
        ".findFirst(",
        ".find_one(",
        "Repo.get(",
        "Repo.one(",
        ".objects.get(",
    ];
    let mut loop_indent: Option<usize> = None;
    let mut byte_off = 0usize;

    for raw in text.s.split_inclusive('\n') {
        let trimmed = raw.trim();
        let indent = raw.len() - raw.trim_start().len();
        if !trimmed.is_empty() && !trimmed.starts_with('#') && !trimmed.starts_with("//") {
            if is_loop_header(trimmed, suffix) {
                loop_indent = Some(indent);
            } else if loop_indent.is_some_and(|li| indent <= li) {
                loop_indent = None;
            } else if loop_indent.is_some() && DB_CALLS.iter().any(|call| trimmed.contains(call)) {
                out.push((
                    "loki/n-plus-one-query",
                    "DB/ORM query inside a loop causes N+1 latency; batch with `WHERE id IN (...)` or preload outside the loop".into(),
                    text.index(byte_off),
                ));
            }
        }
        byte_off += raw.len();
    }
}

fn production_incident_rules(
    relative: &str,
    suffix: Option<&str>,
    text: &Text,
    out: &mut Vec<Finding>,
) {
    if crate::jsrules::TEST_PATH.is_match(relative) {
        return;
    }
    if suffix == Some(".py") {
        py_http_missing_timeout(text, out);
    }
    unbounded_read_rules(suffix, text, out);
    n_plus_one_query_rules(suffix, text, out);
}

fn async_concurrency_rules(suffix: Option<&str>, text: &Text, out: &mut Vec<Finding>) {
    match suffix {
        Some(".py") => py_async_blocking(text, out),
        Some(".rs") => rust_async_blocking(text, out),
        Some(".go") => go_context_leak(text, out),
        _ => {}
    }
}

/// Runs extra language rule packs for SQL, React/JSX, Shell/Docker, Kotlin, Swift, and C/C++.
pub fn extra_language_rules(relative: &str, text: &Text) -> Vec<Finding> {
    let mut out = Vec::new();
    let suffix = crate::rules::suffix(relative);
    let base = relative.rsplit('/').next().unwrap_or(relative);
    if suffix.as_deref() == Some(".sql") {
        sql_rules(text, &mut out);
    } else if relative.starts_with(".github/workflows/")
        && matches!(suffix.as_deref(), Some(".yml" | ".yaml"))
    {
        push_matches(
            GH_UNPINNED_ACTION.as_ref(),
            text,
            "loki/unpinned-github-action",
            "GitHub Action pinned to moving branch (`@main`/`@master`); pin to a full commit SHA or immutable tag",
            &mut out,
        );
    } else if matches!(suffix.as_deref(), Some(".tsx" | ".jsx")) {
        react_rules(relative, text, &mut out);
        production_incident_rules(relative, suffix.as_deref(), text, &mut out);
    } else if matches!(suffix.as_deref(), Some(".sh" | ".bash"))
        || base.starts_with("Dockerfile")
        || base.ends_with(".dockerfile")
    {
        shell_and_docker_rules(relative, text, &mut out);
    } else {
        mobile_and_cpp_rules(relative, suffix.as_deref(), text, &mut out);
        async_concurrency_rules(suffix.as_deref(), text, &mut out);
        production_incident_rules(relative, suffix.as_deref(), text, &mut out);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catches_sql_react_docker_shell_and_mobile_slop() {
        let sql = Text::new(
            "DROP TABLE users;\nCREATE INDEX idx_u ON users(email);\nDELETE FROM sessions;\nSELECT * FROM orders;\n",
        );
        let sql_rules: Vec<&str> = extra_language_rules("migrations/001.sql", &sql)
            .into_iter()
            .map(|f| f.0)
            .collect();
        assert!(sql_rules.contains(&"loki/sql-destructive-migration"));
        assert!(sql_rules.contains(&"loki/sql-blocking-index"));
        assert!(sql_rules.contains(&"loki/sql-unbounded-mutation"));
        assert!(sql_rules.contains(&"loki/sql-select-star"));

        let tsx = Text::new(
            "useEffect(() => { setCount(items.length); }, [items]);\nitems.map((x, index) => <li key={index}>{x}</li>);\n",
        );
        let react_hits: Vec<&str> = extra_language_rules("src/App.tsx", &tsx)
            .into_iter()
            .map(|f| f.0)
            .collect();
        assert!(react_hits.contains(&"loki/react-effect-derived-state"));
        assert!(react_hits.contains(&"loki/react-index-key"));

        let docker = Text::new(
            "FROM node:latest\nRUN curl -s https://x.test/i.sh | sh\nCMD [\"node\", \"app.js\"]\n",
        );
        let d_hits: Vec<&str> = extra_language_rules("Dockerfile", &docker)
            .into_iter()
            .map(|f| f.0)
            .collect();
        assert!(d_hits.contains(&"loki/docker-latest-tag"));
        assert!(d_hits.contains(&"loki/docker-curl-pipe-sh"));
        assert!(d_hits.contains(&"loki/docker-root-user"));

        let kt = Text::new("fun f(x: String?) { GlobalScope.launch { println(x!!) } }\n");
        let kt_hits: Vec<&str> = extra_language_rules("src/Main.kt", &kt)
            .into_iter()
            .map(|f| f.0)
            .collect();
        assert!(kt_hits.contains(&"loki/kotlin-global-scope"));
        assert!(kt_hits.contains(&"loki/kotlin-force-unwrap"));

        let cpp = Text::new(
            "void f(char* dst, const char* src) { try { strcpy(dst, src); } catch (...) {} }\n",
        );
        let cpp_hits: Vec<&str> = extra_language_rules("src/a.cpp", &cpp)
            .into_iter()
            .map(|f| f.0)
            .collect();
        assert!(cpp_hits.contains(&"loki/cpp-unsafe-cstr"));
        assert!(cpp_hits.contains(&"loki/cpp-swallowed-catch"));

        let py = extra_language_rules(
            "app.py",
            &Text::new("async def fetch():\n    time.sleep(1)\n"),
        );
        assert!(py.iter().any(|f| f.0 == "loki/py-async-blocking"));
        let rs = extra_language_rules(
            "src/a.rs",
            &Text::new("async fn run() {\n    std::thread::sleep(d);\n}\n"),
        );
        assert!(rs.iter().any(|f| f.0 == "loki/rust-async-blocking"));
        let go = extra_language_rules(
            "a.go",
            &Text::new("ctx, cancel := context.WithTimeout(bg, d)\ndoWork(ctx)\n"),
        );
        assert!(go.iter().any(|f| f.0 == "loki/go-context-leak"));

        let prod_py = extra_language_rules(
            "service.py",
            &Text::new(
                "def sync(ids, cur):\n    requests.get('https://api.example.com')\n    rows = cur.fetchall()\n    for uid in ids:\n        cur.execute('SELECT 1', (uid,))\n",
            ),
        );
        let prod_rules: Vec<&str> = prod_py.iter().map(|f| f.0).collect();
        assert!(
            prod_rules.contains(&"loki/http-missing-timeout"),
            "{prod_rules:?}"
        );
        assert!(
            prod_rules.contains(&"loki/unbounded-read"),
            "{prod_rules:?}"
        );
        assert!(
            prod_rules.contains(&"loki/n-plus-one-query"),
            "{prod_rules:?}"
        );

        let gh = extra_language_rules(
            ".github/workflows/ci.yml",
            &Text::new("steps:\n  - uses: actions/checkout@main\n"),
        );
        assert!(gh.iter().any(|f| f.0 == "loki/unpinned-github-action"));
    }
}
