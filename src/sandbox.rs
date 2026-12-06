//! Kernel-level OS micro-sandbox (`loki sandbox`, ~2–10 ms startup, zero Docker).
//!
//! - **Linux:** Uses `bwrap` mount namespaces with `--ro-bind` overlays on `.loki/` and `.git/hooks/`
//!   (solving Landlock's additive-only limitation) and `--unshare-net` when `--no-net` is requested
//!   or [`crate::taint`] marks the session `CONFIDENTIAL && UNTRUSTED`.
//! - **macOS:** Generates a dynamic Seatbelt (`sandbox-exec`) profile allowing writes only inside
//!   the repository while explicitly denying `.loki/` and `.git/hooks/`, plus `(deny network-outbound)`
//!   when network isolation is active.

use crate::taint;
use std::path::Path;
use std::process::Command;

/// Resolved sandbox execution specification (pure data, testable on any OS).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxSpec {
    pub backend: &'static str,
    pub program: String,
    pub args: Vec<String>,
    pub network_blocked: bool,
}

/// Builds a Linux `bwrap` command isolating writes to `repo_root` and protecting `.loki`/`.git/hooks`.
pub fn build_linux_bwrap_spec(
    repo_root: &Path,
    no_net: bool,
    cmd: &str,
    cmd_args: &[String],
) -> SandboxSpec {
    let root_s = repo_root.to_string_lossy().into_owned();
    let mut args = vec![
        "--ro-bind".into(),
        "/".into(),
        "/".into(),
        "--dev".into(),
        "/dev".into(),
        "--proc".into(),
        "/proc".into(),
        "--tmpfs".into(),
        "/tmp".into(),
        "--bind".into(),
        root_s.clone(),
        root_s.clone(),
        "--die-with-parent".into(),
    ];

    for protected in [".loki", ".git/hooks", ".git/config"] {
        let p = repo_root.join(protected);
        if p.exists() {
            let ps = p.to_string_lossy().into_owned();
            args.extend(["--ro-bind".into(), ps.clone(), ps]);
        }
    }
    if no_net {
        args.push("--unshare-net".into());
    }
    args.push("--".into());
    args.push(cmd.to_string());
    args.extend(cmd_args.iter().cloned());

    SandboxSpec {
        backend: "bwrap",
        program: "bwrap".to_string(),
        args,
        network_blocked: no_net,
    }
}

/// Builds a macOS Seatbelt (`sandbox-exec -p`) profile string.
pub fn build_macos_seatbelt_profile(repo_root: &Path, no_net: bool) -> String {
    let root_s = repo_root.to_string_lossy().replace('"', "\\\"");
    let net_rule = if no_net {
        "(deny network-outbound)\n"
    } else {
        "(allow network-outbound)\n"
    };
    format!(
        "(version 1)\n\
         (allow default)\n\
         (deny file-write*)\n\
         (allow file-write* (subpath \"{root_s}\") (subpath \"/tmp\") (subpath \"/private/tmp\"))\n\
         (deny file-write* (subpath \"{root_s}/.loki\") (subpath \"{root_s}/.git/hooks\") (literal \"{root_s}/.git/config\"))\n\
         {net_rule}"
    )
}

/// Resolves whether network should be cut (explicit `--no-net` OR any active `CONFIDENTIAL && UNTRUSTED` session).
pub fn should_block_network(state_dir: &Path, session_id: &str, force_no_net: bool) -> bool {
    if force_no_net {
        return true;
    }
    taint::check_any_active_session_sink(
        state_dir,
        session_id,
        "sandbox-net",
        taint::PrivilegeTier::Full,
    )
    .is_some()
}

/// Builds a strict read-only, network/PID/IPC-isolated Linux `bwrap` spec for witness probes.
pub fn build_linux_readonly_probe_spec(
    repo_root: &Path,
    cmd: &str,
    cmd_args: &[String],
) -> SandboxSpec {
    let root_s = repo_root.to_string_lossy();
    let static_prefix: [&str; 22] = [
        "--ro-bind",
        "/",
        "/",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--tmpfs",
        "/tmp",
        "--ro-bind",
        &root_s,
        &root_s,
        "--chdir",
        "/tmp",
        "--unshare-all",
        "--clearenv",
        "--setenv",
        "PATH",
        "/usr/local/bin:/usr/bin:/bin",
        "--die-with-parent",
        "--",
        cmd,
    ];

    let mut args: Vec<String> = static_prefix.iter().map(|s| (*s).to_string()).collect();
    args.extend(cmd_args.iter().cloned());

    SandboxSpec {
        backend: "bwrap-ro",
        program: "bwrap".to_string(),
        args,
        network_blocked: true,
    }
}

/// Builds a strict read-only, network-denied macOS Seatbelt profile for witness probes.
pub fn build_macos_readonly_probe_profile() -> String {
    "(version 1)\n\
     (allow default)\n\
     (deny file-write*)\n\
     (allow file-write* (subpath \"/tmp\") (subpath \"/private/tmp\"))\n\
     (deny network-outbound)\n"
        .to_string()
}

/// Selects a strict read-only probe sandbox (`bwrap --unshare-all --clearenv` or Seatbelt).
pub fn resolve_readonly_probe_spec(
    repo_root: &Path,
    cmd: &str,
    cmd_args: &[String],
) -> Result<SandboxSpec, String> {
    if cfg!(target_os = "linux") {
        if crate::proc::which("bwrap").is_none() {
            return Err("bwrap not found on PATH".to_string());
        }
        return Ok(build_linux_readonly_probe_spec(repo_root, cmd, cmd_args));
    }
    if cfg!(target_os = "macos") {
        let profile = build_macos_readonly_probe_profile();
        let mut args = vec!["-p".to_string(), profile, cmd.to_string()];
        args.extend(cmd_args.iter().cloned());
        return Ok(SandboxSpec {
            backend: "seatbelt-ro",
            program: "/usr/bin/sandbox-exec".to_string(),
            args,
            network_blocked: true,
        });
    }
    Err("unsupported OS for read-only probe sandbox".to_string())
}

/// Selects the host OS sandbox backend (`bwrap` on Linux, `sandbox-exec` on macOS).
pub fn resolve_sandbox_spec(
    repo_root: &Path,
    no_net: bool,
    cmd: &str,
    cmd_args: &[String],
) -> Result<SandboxSpec, String> {
    if cfg!(target_os = "linux") {
        if crate::proc::which("bwrap").is_none() {
            return Err(
                "loki sandbox: `bwrap` (bubblewrap) not found on PATH; install bubblewrap for Linux sandboxing"
                    .to_string(),
            );
        }
        return Ok(build_linux_bwrap_spec(repo_root, no_net, cmd, cmd_args));
    }
    if cfg!(target_os = "macos") {
        let profile = build_macos_seatbelt_profile(repo_root, no_net);
        let mut args = vec!["-p".to_string(), profile, cmd.to_string()];
        args.extend(cmd_args.iter().cloned());
        return Ok(SandboxSpec {
            backend: "seatbelt",
            program: "/usr/bin/sandbox-exec".to_string(),
            args,
            network_blocked: no_net,
        });
    }
    Err("loki sandbox: unsupported OS (supported: Linux bwrap, macOS Seatbelt)".to_string())
}

/// Runs `cmd cmd_args...` inside the kernel micro-sandbox and returns its exit code.
pub fn run_sandboxed(
    repo_root: &Path,
    state_dir: &Path,
    session_id: &str,
    force_no_net: bool,
    cmd: &str,
    cmd_args: &[String],
) -> Result<i32, String> {
    let no_net = should_block_network(state_dir, session_id, force_no_net);
    let spec = resolve_sandbox_spec(repo_root, no_net, cmd, cmd_args)?;
    let status = Command::new(&spec.program)
        .args(&spec.args)
        .current_dir(repo_root)
        .status()
        .map_err(|e| format!("loki sandbox ({}) failed to spawn: {e}", spec.backend))?;
    Ok(status.code().unwrap_or(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bwrap_spec_overlays_protected_dirs_and_cuts_network_when_tainted() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join(".loki")).expect("mkdir .loki");
        std::fs::create_dir_all(dir.path().join(".git/hooks")).expect("mkdir hooks");

        let state = dir.path().join("state");
        taint::record_read(&state, "s1", ".env");
        taint::record_untrusted(&state, "s1", "mcp:github");
        let block_net = should_block_network(&state, "s1", false);
        assert!(block_net);

        let spec = build_linux_bwrap_spec(dir.path(), block_net, "pytest", &["-q".into()]);
        assert_eq!(spec.backend, "bwrap");
        assert!(spec.args.iter().any(|a| a == "--unshare-net"));
        assert!(spec.args.iter().any(|a| a.ends_with("/.loki")));
        assert!(spec.args.iter().any(|a| a.ends_with("/.git/hooks")));
    }

    #[test]
    fn macos_seatbelt_denies_protected_subpaths_and_outbound_net() {
        let profile = build_macos_seatbelt_profile(Path::new("/work/repo"), true);
        assert!(profile.contains("(deny file-write* (subpath \"/work/repo/.loki\")"));
        assert!(profile.contains("(deny network-outbound)"));
    }
}
