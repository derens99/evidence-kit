//! Layer 1 non-nesting leaf execution primitive (`P1` adapters, env scrubber, no-follow FS,
//! bounded fd-pipe capture, and hard wall-clock timeouts).
//!
//! # Examples
//!
//! ```
//! use std::process::Command;
//! use ev_contract::Policy;
//! use ev_exec::{apply_env_allowlist, fs_safe, LeafPlan, INSIDE_SANDBOX_MARKER};
//!
//! let dir = tempfile::tempdir().unwrap();
//! let out_path = dir.path().join("plan.json");
//! let plan = LeafPlan {
//!     id: "doc-example".into(),
//!     argv: vec!["/bin/echo".into(), "ok".into()],
//!     cwd: dir.path().to_path_buf(),
//!     stdin: String::new(),
//!     read_only_paths: vec![dir.path().to_path_buf()],
//!     writable_paths: vec![],
//!     allow_network: false,
//!     env_overrides: vec![],
//!     timeout_ms: 5_000,
//!     max_output_bytes: 4_096,
//! };
//! let bytes = serde_json::to_vec(&plan).unwrap();
//! fs_safe::write_atomic(&out_path, &bytes, &[]).unwrap();
//! let (read_back, truncated) =
//!     fs_safe::read_no_follow_bounded(dir.path(), std::path::Path::new("plan.json"), 8192).unwrap();
//! assert!(!truncated);
//! assert_eq!(read_back, bytes);
//!
//! let policy = Policy::default_offline();
//! let mut cmd = Command::new(&plan.argv[0]);
//! apply_env_allowlist(&mut cmd, &policy, true);
//! assert!(cmd.get_envs().any(|(k, _)| k == INSIDE_SANDBOX_MARKER));
//! ```

#![warn(missing_docs)]

pub mod fs_safe;
pub mod offline;
pub mod runner;

pub use fs_safe::{
    ensure_dir_no_symlink_tail, read_file_no_follow, read_no_follow_bounded, write_atomic,
};
pub use offline::run_offline_leaf;
pub use runner::{
    apply_env_allowlist, build_apple_container_command, build_firecracker_command,
    build_firecracker_config, build_nono_command, build_seatbelt_profile, build_srt_command,
    build_srt_settings, check_min_apple_container_version, check_min_nono_version,
    check_min_srt_version, command_exists, detect_resource_limits, is_inside_sandbox, parse_semver,
    resolve_backend, resolve_nono_state_home, run_leaf, select_nono_state_home, self_test_sandbox,
    LeafOutput, LeafPlan, SandboxBackend, IGNORED_BYPASS_VARS, INSIDE_SANDBOX_MARKER,
    MIN_APPLE_CONTAINER_VERSION, MIN_NONO_VERSION, MIN_SRT_VERSION,
};

use ev_contract::ExitCode;

/// Errors returned by Layer 1 sandbox resolution, plan validation, safe I/O, and leaf execution.
#[derive(Debug, thiserror::Error)]
pub enum ExecError {
    /// Refused to nest a `P1` sandbox inside an active sandboxed process (exit `40`).
    #[error("nested sandbox refused: {0}")]
    NestedSandbox(String),
    /// No permitted OS sandbox binary (`nono`, `srt`, or `sandbox-exec`) was found (exit `40`).
    #[error("no sandbox backend available: {0}")]
    NoSandboxBackend(String),
    /// Execution or path access was denied by base policy or symlink/mode checks (exit `30`).
    #[error("policy denied: {0}")]
    PolicyDenied(String),
    /// Declarative [`LeafPlan`] failed structural or offline invariants (exit `40`).
    #[error("invalid plan: {0}")]
    InvalidPlan(String),
    /// Host filesystem or child process I/O failure (exit `40`).
    #[error("io error: {0}")]
    Io(String),
}

impl ExecError {
    /// Map this execution error to its reserved [`ExitCode`].
    pub fn exit_code(&self) -> ExitCode {
        match self {
            Self::NestedSandbox(_) | Self::NoSandboxBackend(_) | Self::Io(_) => {
                ExitCode::InfraError
            }
            Self::PolicyDenied(_) => ExitCode::PolicyDenied,
            Self::InvalidPlan(_) => ExitCode::InfraError,
        }
    }
}
