//! Slopsquatting & typosquatting guard: detects Levenshtein-1 lookalike package names against
//! top PyPI, npm, and crates.io packages in install shell commands and dependency manifests.

use crate::py;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ecosystem {
    PyPi,
    Npm,
    Cargo,
}

const TOP_PYPI: &[&str] = &[
    "requests",
    "urllib3",
    "certifi",
    "charset-normalizer",
    "idna",
    "setuptools",
    "wheel",
    "packaging",
    "typing-extensions",
    "botocore",
    "boto3",
    "numpy",
    "pandas",
    "scipy",
    "matplotlib",
    "scikit-learn",
    "pydantic",
    "fastapi",
    "uvicorn",
    "starlette",
    "flask",
    "django",
    "sqlalchemy",
    "alembic",
    "psycopg2",
    "psycopg2-binary",
    "asyncpg",
    "pymongo",
    "redis",
    "celery",
    "pytest",
    "pytest-asyncio",
    "pytest-cov",
    "mypy",
    "ruff",
    "black",
    "flake8",
    "isort",
    "httpx",
    "aiohttp",
    "beautifulsoup4",
    "lxml",
    "pyyaml",
    "tomlkit",
    "python-dateutil",
    "python-dotenv",
    "cryptography",
    "pyjwt",
    "passlib",
    "bcrypt",
    "click",
    "typer",
    "rich",
    "loguru",
    "structlog",
    "tenacity",
    "jinja2",
    "markupsafe",
    "pillow",
    "torch",
    "transformers",
    "openai",
    "anthropic",
    "langchain",
    "tiktoken",
    "grpcio",
    "protobuf",
    "sentry-sdk",
    "opentelemetry-api",
    "gunicorn",
    "paramiko",
    "fabric",
    "invoke",
    "networkx",
    "sympy",
    "polars",
    "pyarrow",
    "duckdb",
    "streamlit",
];

const TOP_NPM: &[&str] = &[
    "typescript",
    "react",
    "react-dom",
    "next",
    "vite",
    "vitest",
    "jest",
    "eslint",
    "prettier",
    "lodash",
    "axios",
    "express",
    "fastify",
    "koa",
    "hono",
    "zod",
    "effect",
    "prisma",
    "drizzle-orm",
    "mongoose",
    "sequelize",
    "tailwindcss",
    "postcss",
    "autoprefixer",
    "webpack",
    "esbuild",
    "rollup",
    "babel",
    "ts-node",
    "tsx",
    "nodemon",
    "dotenv",
    "chalk",
    "commander",
    "yargs",
    "inquirer",
    "ora",
    "execa",
    "glob",
    "minimatch",
    "chokidar",
    "semver",
    "uuid",
    "nanoid",
    "dayjs",
    "moment",
    "date-fns",
    "luxon",
    "jsonwebtoken",
    "bcryptjs",
    "helmet",
    "cors",
    "cookie-parser",
    "multer",
    "sharp",
    "playwright",
    "puppeteer",
    "cypress",
    "storybook",
    "redux",
    "zustand",
    "immer",
    "graphql",
    "apollo-client",
    "trpc",
    "socket.io",
    "ioredis",
    "pg",
    "mysql2",
    "sqlite3",
    "openai",
    "anthropic-ai",
    "langchain",
    "lucide-react",
    "framer-motion",
    "recharts",
];

const TOP_CARGO: &[&str] = &[
    "serde",
    "serde_json",
    "tokio",
    "anyhow",
    "thiserror",
    "clap",
    "regex",
    "chrono",
    "rand",
    "uuid",
    "tracing",
    "tracing-subscriber",
    "reqwest",
    "hyper",
    "axum",
    "actix-web",
    "rocket",
    "warp",
    "sqlx",
    "diesel",
    "rusqlite",
    "redis",
    "futures",
    "async-trait",
    "bytes",
    "http",
    "tower",
    "tonic",
    "prost",
    "rayon",
    "crossbeam",
    "dashmap",
    "parking_lot",
    "once_cell",
    "lazy_static",
    "itertools",
    "indexmap",
    "smallvec",
    "bitflags",
    "num-traits",
    "tempfile",
    "walkdir",
    "globset",
    "ignore",
    "toml",
    "serde_yaml",
    "base64",
    "sha2",
    "ring",
    "rustls",
    "openssl",
    "jsonwebtoken",
    "dotenvy",
    "config",
    "criterion",
    "proptest",
    "insta",
    "wiremock",
    "mockito",
    "assert_cmd",
    "predicates",
    "color-eyre",
    "miette",
];

fn normalize_pkg(name: &str) -> String {
    name.trim().to_ascii_lowercase().replace('_', "-")
}

fn damerau_levenshtein(a: &str, b: &str) -> usize {
    let ac: Vec<char> = a.chars().collect();
    let bc: Vec<char> = b.chars().collect();
    if ac.len().abs_diff(bc.len()) > 2 {
        return 3;
    }
    let (m, n) = (ac.len(), bc.len());
    let mut d = vec![vec![0usize; n + 1]; m + 1];
    for (i, row) in d.iter_mut().enumerate() {
        row[0] = i;
    }
    for (j, cell) in d[0].iter_mut().enumerate() {
        *cell = j;
    }
    for i in 1..=m {
        for j in 1..=n {
            let cost = usize::from(ac[i - 1] != bc[j - 1]);
            let mut best = (d[i - 1][j] + 1)
                .min(d[i][j - 1] + 1)
                .min(d[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && ac[i - 1] == bc[j - 2] && ac[i - 2] == bc[j - 1] {
                best = best.min(d[i - 2][j - 2] + 1);
            }
            d[i][j] = best;
        }
    }
    d[m][n]
}

fn known_list(eco: Ecosystem) -> &'static [&'static str] {
    match eco {
        Ecosystem::PyPi => TOP_PYPI,
        Ecosystem::Npm => TOP_NPM,
        Ecosystem::Cargo => TOP_CARGO,
    }
}

/// Returns the legitimate popular package name if `candidate` is a suspicious 1-edit
/// typosquat (or 2-edit for long names >= 10 chars) and not itself in the known list.
pub fn find_typosquat(candidate: &str, eco: Ecosystem) -> Option<&'static str> {
    let raw = candidate
        .split(['=', '>', '<', '~', '!', '@', '['])
        .next()
        .unwrap_or("")
        .trim();
    if raw.len() < 5 || raw.starts_with('@') || raw.contains('/') || raw.starts_with('.') {
        return None;
    }
    let norm = normalize_pkg(raw);
    let list = known_list(eco);
    if list.iter().any(|&p| normalize_pkg(p) == norm) {
        return None;
    }
    let max_dist = if norm.len() >= 10 { 2 } else { 1 };
    list.iter()
        .copied()
        .find(|&known| damerau_levenshtein(&norm, &normalize_pkg(known)) <= max_dist)
}

fn match_install_at(tokens: &[String], i: usize) -> Option<(Ecosystem, usize)> {
    let base = tokens[i].rsplit('/').next().unwrap_or(&tokens[i]);
    let next = tokens.get(i + 1).map(String::as_str);
    let next2 = tokens.get(i + 2).map(String::as_str);
    match (base, next, next2) {
        ("pip" | "pip3", Some("install"), _) | ("uv", Some("add"), _) => {
            Some((Ecosystem::PyPi, i + 2))
        }
        ("uv", Some("pip"), Some("install")) => Some((Ecosystem::PyPi, i + 3)),
        ("npm" | "pnpm" | "yarn" | "bun", Some("install" | "i" | "add"), _) => {
            Some((Ecosystem::Npm, i + 2))
        }
        ("cargo", Some("add"), _) => Some((Ecosystem::Cargo, i + 2)),
        _ => None,
    }
}

fn detect_install_ecosystem(tokens: &[String]) -> Option<(Ecosystem, usize)> {
    (0..tokens.len()).find_map(|i| match_install_at(tokens, i))
}

fn banned_install_finding(
    tok: &str,
    pkg: &str,
    rule: &crate::arch::BannedPackageRule,
) -> Option<String> {
    if normalize_pkg(&rule.package) != pkg {
        return None;
    }
    let fix = if rule.replacement.is_empty() {
        "do not install".to_string()
    } else {
        format!("install `{}` instead", rule.replacement)
    };
    Some(format!(
        "loki/banned-package: `{tok}` is banned ({}); {fix}",
        rule.reason
    ))
}

/// Checks a shell install command for typosquats, banned packages, and unapproved dependencies.
pub fn check_install_policy(command: &str, config: &crate::config::Config) -> Vec<String> {
    let mut findings = check_install_command(command);
    let Ok(tokens) = py::shlex_split(command) else {
        return findings;
    };
    let Some((_, start)) = detect_install_ecosystem(&tokens) else {
        return findings;
    };

    let banned = crate::arch::banned_package_rules(config);
    let approved: Option<Vec<&str>> = config
        .get("approved_dependencies")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|v| v.as_str()).collect());
    if banned.is_empty() && approved.is_none() {
        return findings;
    }

    let mut skip_next = false;
    for tok in &tokens[start..] {
        if skip_next {
            skip_next = false;
            continue;
        }
        if matches!(
            tok.as_str(),
            "-r" | "--requirement" | "-c" | "--constraint" | "-e" | "--editable" | "--features"
        ) {
            skip_next = true;
            continue;
        }
        if matches!(tok.as_str(), "&&" | "||" | ";" | "|") {
            break;
        }
        if tok.starts_with('-') {
            continue;
        }
        let pkg = normalize_pkg(tok);
        for rule in &banned {
            if let Some(hit) = banned_install_finding(tok, &pkg, rule) {
                findings.push(hit);
            }
        }
        if let Some(ref allow) = approved
            && !allow.iter().any(|a| normalize_pkg(a) == pkg)
        {
            findings.push(format!(
                "loki/unapproved-package: `{tok}` is not in `.loki/loki.json` `approved_dependencies`"
            ));
        }
    }
    findings
}

/// Checks a shell command string for slopsquatted / typosquatted package installs.
pub fn check_install_command(command: &str) -> Vec<String> {
    let Ok(tokens) = py::shlex_split(command) else {
        return Vec::new();
    };
    let Some((eco, start)) = detect_install_ecosystem(&tokens) else {
        return Vec::new();
    };
    let mut findings = Vec::new();
    let mut skip_next = false;
    for tok in &tokens[start..] {
        if skip_next {
            skip_next = false;
            continue;
        }
        if matches!(
            tok.as_str(),
            "-r" | "--requirement" | "-c" | "--constraint" | "-e" | "--editable" | "--features"
        ) {
            skip_next = true;
            continue;
        }
        if tok.starts_with('-') || matches!(tok.as_str(), "&&" | "||" | ";" | "|") {
            if matches!(tok.as_str(), "&&" | "||" | ";" | "|") {
                break;
            }
            continue;
        }
        if let Some(legit) = find_typosquat(tok, eco) {
            findings.push(format!(
                "loki/slopsquat-package: `{tok}` looks like a typosquat of `{legit}`; verify the exact package name before installing"
            ));
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catches_typosquats_and_allows_legit_packages() {
        assert_eq!(
            find_typosquat("reqeusts", Ecosystem::PyPi),
            Some("requests")
        );
        assert_eq!(
            find_typosquat("python-dateutils", Ecosystem::PyPi),
            Some("python-dateutil")
        );
        assert_eq!(find_typosquat("lodsh", Ecosystem::Npm), Some("lodash"));
        assert_eq!(
            find_typosquat("serd_json", Ecosystem::Cargo),
            Some("serde_json")
        );
        assert_eq!(find_typosquat("requests", Ecosystem::PyPi), None);
        assert_eq!(find_typosquat("axum", Ecosystem::Cargo), None);

        let hits = check_install_command("pip install reqeusts==2.31.0");
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert!(hits[0].contains("loki/slopsquat-package"));
        assert!(check_install_command("npm install lodash typescript").is_empty());

        let cfg: crate::config::Config = serde_json::from_value(serde_json::json!({
            "architecture": {
                "banned_packages": [{"package": "requests", "use": "httpx", "reason": "async only"}]
            },
            "approved_dependencies": ["httpx"]
        }))
        .unwrap();
        let banned_hits = check_install_policy("pip install requests", &cfg);
        assert!(
            banned_hits
                .iter()
                .any(|h| h.contains("loki/banned-package"))
        );
        assert!(
            banned_hits
                .iter()
                .any(|h| h.contains("install `httpx` instead"))
        );
        assert!(check_install_policy("pip install httpx", &cfg).is_empty());
    }
}
