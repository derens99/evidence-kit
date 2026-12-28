//! Offline example creating a temporary Git repository, committing a base and candidate
//! revision, and running Tier 0 checks via `run_tier0_with` (plus `run_tier0` when a sandbox
//! backend is available).

use std::fs;
use std::path::Path;
use std::process::Command;

use ev_contract::{ExitCode, Policy, ResourceLimits};
use ev_exec::{resolve_backend, LeafOutput};
use ev_tier0::git_util::{git_commit_hash, new_binding};
use ev_tier0::{run_tier0, run_tier0_with};

fn git(repo: &Path, args: &[&str]) -> Result<(), Box<dyn std::error::Error>> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()?;
    if !out.status.success() {
        return Err(format!(
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let repo = dir.path();

    git(repo, &["init"])?;
    git(
        repo,
        &["config", "user.email", "example@evidence-kit.local"],
    )?;
    git(repo, &["config", "user.name", "Example"])?;

    fs::create_dir_all(repo.join("src"))?;
    fs::write(
        repo.join("src/lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
    )?;
    git(repo, &["add", "src/lib.rs"])?;
    git(repo, &["commit", "-m", "base"])?;
    let base_sha = git_commit_hash(repo, "HEAD")?;

    fs::write(
        repo.join("src/lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\npub fn mul(a: i32, b: i32) -> i32 { a * b }\n",
    )?;
    git(repo, &["add", "src/lib.rs"])?;
    git(repo, &["commit", "-m", "candidate"])?;
    let candidate_sha = git_commit_hash(repo, "HEAD")?;

    let policy = Policy::default_offline();
    let binding = new_binding(
        repo,
        &base_sha,
        &candidate_sha,
        &policy,
        "default-offline",
        None,
        "example",
    )?;

    // Pure Plan-as-Data invocation with caller-supplied leaf executor:
    let out_with = run_tier0_with(
        repo,
        &base_sha,
        &candidate_sha,
        &policy,
        binding.to_ref(),
        |plan| {
            Ok(LeafOutput {
                id: plan.id.clone(),
                exit_code: Some(0),
                ev_exit_code: ExitCode::Pass,
                stdout: Vec::new(),
                stderr: Vec::new(),
                stdout_truncated: false,
                stderr_truncated: false,
                timed_out: false,
                duration_ms: 1,
                sandbox_mode: "mock".into(),
                resource_limits: ResourceLimits::Unenforced,
            })
        },
    )?;
    assert_eq!(out_with.exit_code, ExitCode::Pass);
    println!(
        "run_tier0_with exit={} changed_paths={} checks={}",
        out_with.exit_code,
        out_with.changed_path_count,
        out_with.report.checks.len()
    );

    // Optional standalone run_tier0 when a P1 sandbox backend is installed:
    if let Ok(backend) = resolve_backend(&policy, false) {
        let host_binding = new_binding(
            repo,
            &base_sha,
            &candidate_sha,
            &policy,
            "default-offline",
            None,
            backend.as_str(),
        )?;
        let out = run_tier0(
            repo,
            &base_sha,
            &candidate_sha,
            &policy,
            host_binding.to_ref(),
            backend,
        )?;
        assert_eq!(out.exit_code, ExitCode::Pass);
        println!(
            "run_tier0 ({}) exit={} checks={}",
            backend.as_str(),
            out.exit_code,
            out.report.checks.len()
        );
    }

    Ok(())
}
