//! Read-only onboarding & environment diagnostics (`ev doctor`).
use anyhow::{Context, Result};
use ev_contract::{ExitCode, Policy};
use ev_exec::{command_exists, self_test_sandbox, SandboxBackend};
use ev_tier0::git_util as git;
use serde::Serialize;
use std::fs;
use std::path::Path;

use super::adaptive::{probe_repo_ecosystems, RepoProbe};

/// Status of `policy.toml` discovered on the base commit or working tree.
#[derive(Debug, Serialize)]
pub struct PolicyCheck {
    /// Whether an explicit `policy.toml` file was found.
    pub exists: bool,
    /// Provenance string (`"git:<sha>:policy.toml"`, `"working_tree:policy.toml"`, or `"default-offline"`).
    pub source: String,
    /// Whether the policy parsed and validated cleanly.
    pub valid: bool,
    /// Configured `sandbox.backend` string.
    pub sandbox_backend: String,
    /// Configured `test_argv` command if pinned in `policy.toml`.
    pub test_argv: Vec<String>,
    /// Validation or I/O error message if `valid` is `false`.
    pub error: Option<String>,
}

/// Availability and fail-closed self-test status for one OS sandbox backend.
#[derive(Debug, Serialize)]
pub struct SandboxCheck {
    /// Binary or mechanism name (`"nono"`, `"srt"`, `"sandbox-exec"`).
    pub name: &'static str,
    /// Policy backend identifier (`"nono"`, `"srt"`, `"seatbelt"`).
    pub backend: &'static str,
    /// Whether the sandbox binary is installed on this host.
    pub installed: bool,
    /// Whether [`ev_exec::self_test_sandbox`] passed positive and negative probes.
    pub operational: bool,
    /// Human-readable operational status or failure detail.
    pub detail: String,
}

/// Availability status for an ecosystem or verification CLI tool.
#[derive(Debug, Serialize)]
pub struct ToolCheck {
    /// Executable name searched on `PATH`.
    pub name: &'static str,
    /// Whether the executable was found on `PATH`.
    pub installed: bool,
}

/// Full read-only environment and repository diagnostic report returned by [`inspect`].
#[derive(Debug, Serialize)]
pub struct DoctorReport {
    /// Diagnostic report schema version (`"0.1"`).
    pub schema_version: &'static str,
    /// Canonicalized repository root path.
    pub repo: String,
    /// Read-only ecosystem probe summary.
    pub probe: RepoProbe,
    /// Base-pinned or working-tree `policy.toml` status.
    pub policy: PolicyCheck,
    /// Per-backend OS sandbox self-test statuses.
    pub sandboxes: Vec<SandboxCheck>,
    /// Installed verification and language toolchain inventory.
    pub tools: Vec<ToolCheck>,
}

fn check_policy(repo: &Path) -> PolicyCheck {
    if let Ok(head) = git::resolve_commit(repo, "HEAD") {
        if let Ok(files) = git::BaseFiles::new(repo, &head, &["policy.toml"]) {
            match files.read("policy.toml") {
                Ok(Some(raw)) => match Policy::from_toml_str(&raw) {
                    Ok(p) => {
                        return PolicyCheck {
                            exists: true,
                            source: format!("git:{head}:policy.toml"),
                            valid: true,
                            sandbox_backend: p.sandbox.backend,
                            test_argv: p.test_argv,
                            error: None,
                        };
                    }
                    Err(e) => {
                        return PolicyCheck {
                            exists: true,
                            source: format!("git:{head}:policy.toml"),
                            valid: false,
                            sandbox_backend: "unknown".into(),
                            test_argv: vec![],
                            error: Some(e.to_string()),
                        };
                    }
                },
                Ok(None) => {}
                Err(e) => {
                    return PolicyCheck {
                        exists: true,
                        source: format!("git:{head}:policy.toml"),
                        valid: false,
                        sandbox_backend: "unknown".into(),
                        test_argv: vec![],
                        error: Some(e.to_string()),
                    };
                }
            }
        }
    }

    let path = repo.join("policy.toml");
    match fs::symlink_metadata(&path) {
        Ok(_) => match ev_exec::read_file_no_follow(&path, 1_048_576) {
            Ok((bytes, false)) => match std::str::from_utf8(&bytes) {
                Ok(s) => match Policy::from_toml_str(s) {
                    Ok(p) => PolicyCheck {
                        exists: true,
                        source: "working_tree:policy.toml".into(),
                        valid: true,
                        sandbox_backend: p.sandbox.backend,
                        test_argv: p.test_argv,
                        error: None,
                    },
                    Err(e) => PolicyCheck {
                        exists: true,
                        source: "working_tree:policy.toml".into(),
                        valid: false,
                        sandbox_backend: "unknown".into(),
                        test_argv: vec![],
                        error: Some(e.to_string()),
                    },
                },
                Err(e) => PolicyCheck {
                    exists: true,
                    source: "working_tree:policy.toml".into(),
                    valid: false,
                    sandbox_backend: "unknown".into(),
                    test_argv: vec![],
                    error: Some(e.to_string()),
                },
            },
            Ok((_, true)) => PolicyCheck {
                exists: true,
                source: "working_tree:policy.toml".into(),
                valid: false,
                sandbox_backend: "unknown".into(),
                test_argv: vec![],
                error: Some("policy.toml exceeds 1 MiB".into()),
            },
            Err(e) => PolicyCheck {
                exists: true,
                source: "working_tree:policy.toml".into(),
                valid: false,
                sandbox_backend: "unknown".into(),
                test_argv: vec![],
                error: Some(e.to_string()),
            },
        },
        Err(_) => {
            let def = Policy::default_offline();
            PolicyCheck {
                exists: false,
                source: "default-offline".into(),
                valid: true,
                sandbox_backend: def.sandbox.backend,
                test_argv: vec![],
                error: None,
            }
        }
    }
}

fn check_sandboxes() -> Vec<SandboxCheck> {
    let policy = Policy::default_offline();
    let mut out = Vec::new();
    for (name, backend_label, backend) in [
        ("nono", "nono", SandboxBackend::Nono),
        ("srt", "srt", SandboxBackend::Srt),
        ("sandbox-exec", "seatbelt", SandboxBackend::Seatbelt),
        (
            "container",
            "apple_container",
            SandboxBackend::AppleContainer,
        ),
        ("firecracker", "firecracker", SandboxBackend::Firecracker),
    ] {
        let installed = match backend {
            SandboxBackend::Seatbelt => {
                cfg!(target_os = "macos") && command_exists("/usr/bin/sandbox-exec")
            }
            SandboxBackend::AppleContainer => {
                cfg!(target_os = "macos") && command_exists("container")
            }
            SandboxBackend::Firecracker => {
                cfg!(target_os = "linux")
                    && Path::new("/dev/kvm").exists()
                    && command_exists("firecracker")
            }
            SandboxBackend::Nono | SandboxBackend::Srt | SandboxBackend::None => {
                command_exists(name)
            }
        };
        let (operational, detail) = if installed {
            match self_test_sandbox(backend, &policy) {
                Ok(()) => (true, "operational".into()),
                Err(e) => (false, format!("failed (exit {})", e.exit_code().as_i32())),
            }
        } else {
            (false, "not installed".into())
        };
        out.push(SandboxCheck {
            name,
            backend: backend_label,
            installed,
            operational,
            detail,
        });
    }
    out
}

fn check_tools() -> Vec<ToolCheck> {
    const TOOLS: &[&str] = &[
        "git",
        "rustc",
        "cargo",
        "cargo-deny",
        "osv-scanner",
        "gitleaks",
        "semgrep",
        "cargo-mutants",
        "difft",
        "cosign",
        "uv",
        "pytest",
        "python3",
        "node",
        "npm",
        "pnpm",
        "yarn",
        "bun",
        "go",
        "swift",
        "mvn",
        "gradle",
        "cmake",
        "ctest",
        "make",
        "rspec",
        "bundle",
        "dotnet",
        "mix",
    ];
    TOOLS
        .iter()
        .map(|&name| ToolCheck {
            name,
            installed: command_exists(name),
        })
        .collect()
}

/// Inspect `repo` ecosystems, base/working `policy.toml`, OS sandboxes, and installed tools.
pub fn inspect(repo: &Path) -> Result<DoctorReport> {
    let repo = repo.canonicalize().context("cannot open --repo")?;
    let probe = probe_repo_ecosystems(&repo)?;
    let policy = check_policy(&repo);
    let sandboxes = check_sandboxes();
    let tools = check_tools();
    Ok(DoctorReport {
        schema_version: "0.1",
        repo: repo.display().to_string(),
        probe,
        policy,
        sandboxes,
        tools,
    })
}

/// Run [`inspect`] and print either a compact JSON report or a human-readable summary.
pub fn run(repo: &Path, json: bool) -> Result<ExitCode> {
    let report = inspect(repo)?;
    if json {
        println!("{}", serde_json::to_string(&report)?);
        return Ok(ExitCode::Pass);
    }

    println!("evidence-kit doctor @ {}", report.repo);
    println!("  Source:      {}", report.probe.source);
    println!(
        "  Languages:   {}",
        if report.probe.languages.is_empty() {
            "none detected".into()
        } else {
            report.probe.languages.join(", ")
        }
    );
    println!(
        "  Frameworks:  {}",
        if report.probe.frameworks.is_empty() {
            "none detected".into()
        } else {
            report.probe.frameworks.join(", ")
        }
    );
    println!(
        "  Suites:      runner={} | test_files={} | mode={}",
        report.probe.runner, report.probe.available_test_files, report.probe.mode
    );
    if let Some(sub) = &report.probe.subproject_root {
        println!("  Subproject:  {sub}");
    }
    if let Some(argv) = &report.probe.suggested_test_argv {
        let inst = match report.probe.command_installed {
            Some(true) => "installed",
            Some(false) => "missing on PATH",
            None => "unknown",
        };
        println!("  Suggested:   {} ({inst})", argv.join(" "));
    } else {
        println!("  Suggested:   none ({})", report.probe.reason);
    }
    println!(
        "  Policy:      {} (valid={}, backend={})",
        report.policy.source, report.policy.valid, report.policy.sandbox_backend
    );
    if let Some(err) = &report.policy.error {
        println!("  Policy err:  {err}");
    }
    print!("  Sandboxes:  ");
    for sb in &report.sandboxes {
        let state = if sb.operational {
            "ok"
        } else if sb.installed {
            "degraded"
        } else {
            "absent"
        };
        print!(" {}={state}", sb.backend);
    }
    println!();
    let installed: Vec<&str> = report
        .tools
        .iter()
        .filter(|t| t.installed)
        .map(|t| t.name)
        .collect();
    println!("  Tools:       {}", installed.join(", "));
    Ok(ExitCode::Pass)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn check_sandboxes_reports_standard_and_microvm_backends() {
        let checks = check_sandboxes();
        let names: Vec<_> = checks.iter().map(|c| (c.name, c.backend)).collect();
        assert_eq!(
            names,
            vec![
                ("nono", "nono"),
                ("srt", "srt"),
                ("sandbox-exec", "seatbelt"),
                ("container", "apple_container"),
                ("firecracker", "firecracker"),
            ]
        );
    }
}
