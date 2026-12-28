//! Offline library example running `ev::parse_argv`, `ev::init::init_policy`,
//! `ev::doctor::inspect`, and building `ev::verify::Options` on a temporary Git repository.

use std::fs;
use std::path::Path;
use std::process::Command;

use ev::doctor;
use ev::init::{init_policy, InitOptions};
use ev::parse_argv;
use ev::verify::Options;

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
    fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )?;
    fs::create_dir_all(repo.join("src"))?;
    fs::write(repo.join("src/lib.rs"), "pub fn ok() -> bool { true }\n")?;
    git(repo, &["add", "."])?;
    git(repo, &["commit", "-m", "initial commit"])?;

    let argv = parse_argv("cargo test --locked")?;
    assert_eq!(argv, vec!["cargo", "test", "--locked"]);

    let init = init_policy(InitOptions::new(repo))?;
    assert!(init.policy_path.is_file());

    let report = doctor::inspect(repo)?;
    assert_eq!(report.schema_version, "0.1");
    assert!(report.probe.languages.iter().any(|l| l == "Rust"));

    let verify_opts = Options::new(repo, "HEAD~1", "HEAD");
    let staged_opts = Options::for_staged(repo);
    assert!(!verify_opts.staged);
    assert!(staged_opts.staged);

    println!(
        "doctor @ {} | runner={} | languages={:?} | policy_valid={}",
        report.repo, report.probe.runner, report.probe.languages, report.policy.valid
    );
    Ok(())
}
