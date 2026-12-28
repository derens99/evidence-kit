//! Starter `policy.toml` generation with read-only ecosystem probing (`ev init`).

use std::fs;
use std::io::Write;
use std::path::PathBuf;

use anyhow::{Context, Result};
use ev_contract::Policy;

use crate::adaptive::{probe_repo_ecosystems, RepoProbe};
use crate::parse_argv;

/// Configuration for initializing a starter `policy.toml` via [`init_policy`].
#[derive(Debug, Clone)]
pub struct InitOptions {
    /// Repository root directory where `policy.toml` will be created.
    pub repo: PathBuf,
    /// Optional explicit test command (parsed without a shell via [`parse_argv`]).
    pub test_cmd: Option<String>,
}

impl InitOptions {
    /// Construct [`InitOptions`] for `repo` with automatic ecosystem probing.
    pub fn new(repo: impl Into<PathBuf>) -> Self {
        Self {
            repo: repo.into(),
            test_cmd: None,
        }
    }
}

/// Outcome returned by [`init_policy`] containing the written policy path, parsed [`Policy`],
/// and optional read-only ecosystem probe metadata.
#[derive(Debug, Clone)]
pub struct InitOutcome {
    /// Path to the newly created `policy.toml`.
    pub policy_path: PathBuf,
    /// Validated [`Policy`] written to disk.
    pub policy: Policy,
    /// Read-only [`RepoProbe`] result when `test_cmd` was not explicitly supplied.
    pub probe: Option<RepoProbe>,
    /// Discovered runner identifier (`"cargo"`, `"pytest"`, `"custom"`, etc.).
    pub runner: String,
}

/// Create a starter `policy.toml` in [`InitOptions::repo`] without overwriting an existing file.
///
/// When [`InitOptions::test_cmd`] is `None`, probes the repository read-only via
/// [`probe_repo_ecosystems`] to pre-populate `policy.test_argv` for root-level suites.
pub fn init_policy(opts: InitOptions) -> Result<InitOutcome> {
    let mut policy = Policy::default_offline();
    if cfg!(target_os = "macos") {
        policy.sandbox.backend = "seatbelt".into();
    }

    let probe = if opts.test_cmd.is_none() {
        opts.repo
            .canonicalize()
            .ok()
            .and_then(|r| probe_repo_ecosystems(&r).ok())
    } else {
        None
    };

    if let Some(cmd) = opts.test_cmd {
        policy.test_argv = parse_argv(&cmd)?;
    } else if let Some(ref p) = probe {
        if p.subproject_root.is_none() {
            if let Some(ref args) = p.suggested_test_argv {
                policy.test_argv = args.clone();
            }
        }
    }

    let policy_path = opts.repo.join("policy.toml");
    let text = toml::to_string_pretty(&policy)?;
    Policy::from_toml_str(&text)?;
    fs::File::create_new(&policy_path)
        .with_context(|| {
            format!(
                "cannot create {}. Existing policies are never overwritten",
                policy_path.display()
            )
        })?
        .write_all(text.as_bytes())?;

    let runner = probe
        .as_ref()
        .map(|p| p.runner.clone())
        .unwrap_or_else(|| "custom".into());

    Ok(InitOutcome {
        policy_path,
        policy,
        probe,
        runner,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_policy_writes_valid_policy_and_refuses_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let outcome = init_policy(InitOptions {
            repo: dir.path().to_path_buf(),
            test_cmd: Some("cargo test --locked".into()),
        })
        .expect("init_policy should succeed on empty dir");
        assert!(outcome.policy_path.is_file());
        assert_eq!(outcome.policy.test_argv, vec!["cargo", "test", "--locked"]);

        // Second invocation must fail without overwriting.
        let err = init_policy(InitOptions::new(dir.path())).unwrap_err();
        assert!(err.to_string().contains("Existing policies"));
    }
}
