//! Host verification workflow for Evidence Kit. One host runs each leaf once.
//!
//! # Examples
//!
//! ```
//! use ev::init::{init_policy, InitOptions};
//! use ev::parse_argv;
//! use ev::verify::Options;
//!
//! let argv = parse_argv("cargo test --locked").unwrap();
//! assert_eq!(argv, vec!["cargo", "test", "--locked"]);
//!
//! let dir = tempfile::tempdir().unwrap();
//! let init = init_policy(InitOptions {
//!     repo: dir.path().to_path_buf(),
//!     test_cmd: Some("cargo test --locked".into()),
//! }).unwrap();
//! assert!(init.policy_path.is_file());
//!
//! let opts = Options::new(dir.path(), "HEAD~1", "HEAD");
//! assert_eq!(opts.base.as_deref(), Some("HEAD~1"));
//! assert_eq!(opts.candidate, "HEAD");
//! ```

#![warn(missing_docs)]

pub mod adaptive;
pub mod doctor;
pub mod init;
mod output;
mod runner;
pub mod self_verify;
mod snapshot;
pub mod verify;

use anyhow::{ensure, Context, Result};
use ev_contract::{ContractError, ExitCode, InTotoStatement};
use std::path::Path;

/// Parse a shell-quoted `--test-cmd` string into an explicit `argv` vector without invoking a shell.
pub fn parse_argv(command: &str) -> Result<Vec<String>> {
    let argv = shlex::split(command).context("unmatched quote in --test-cmd")?;
    ensure!(
        argv.first().is_some_and(|v| !v.trim().is_empty()),
        "provide a program in --test-cmd"
    );
    Ok(argv)
}

/// Return a human-review warning when the diff exceeds the recommended PR size thresholds.
pub fn review_warning(stmt: &InTotoStatement, file_count: Option<usize>) -> Option<String> {
    ev_review::check_pr_slice_warning(file_count, stmt.predicate.coverage.changed_lines, 15, 400)
}

fn save(path: &Path, bytes: &[u8]) -> Result<()> {
    Ok(ev_exec::fs_safe::write_atomic(path, bytes, &[])?)
}

/// Map a host workflow error to a reserved [`ExitCode`].
pub fn error_code(error: &anyhow::Error) -> ExitCode {
    if let Some(e) = error.downcast_ref::<ev_exec::ExecError>() {
        return e.exit_code();
    }
    if matches!(
        error.downcast_ref::<ContractError>(),
        Some(ContractError::Policy(_) | ContractError::Repro(_))
    ) {
        return ExitCode::PolicyDenied;
    }
    ExitCode::InfraError
}
