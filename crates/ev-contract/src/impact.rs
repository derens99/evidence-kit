//! Optional, digest-bound account of adaptive test selection and execution.
use crate::ExitCode;
use serde::{Deserialize, Serialize};

/// Trust marker for adaptive test-selection impact records (always `untrusted_data`).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Trust {
    /// Adaptive selection output is untrusted diagnostic metadata.
    #[default]
    UntrustedData,
}

/// Digest-bound adaptive test selection plan and baseline/candidate observations.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Impact {
    /// Taint classification for this adaptive selection record.
    pub trust: Trust,
    /// Detected repository languages.
    pub languages: Vec<String>,
    /// Detected test frameworks or runners.
    pub frameworks: Vec<String>,
    /// Affected packages or crates.
    pub packages: Vec<String>,
    /// Directly modified source paths.
    pub changed: Vec<String>,
    /// Downstream dependent targets or paths.
    pub downstream: Vec<String>,
    /// Modified paths that could not be mapped to a test target.
    pub unmapped: Vec<String>,
    /// Selected test scope identifiers.
    pub scope: Vec<String>,
    /// Count of available test files considered.
    pub available_files: usize,
    /// Selected test files executed.
    pub selected_files: Vec<String>,
    /// Selection mode (`"fixed"`, `"full"`, `"focused"`, or `"unavailable"`).
    pub mode: String,
    /// Human-readable reason for the chosen selection mode.
    pub reason: String,
    /// Executed command argv.
    pub command: Vec<String>,
    /// Outcome classification label.
    pub classification: String,
    /// Observation recorded on the baseline commit, if run.
    pub baseline: Option<Observation>,
    /// Observation recorded on the candidate commit, if run.
    pub candidate: Option<Observation>,
}

/// Observed test run summary on either the baseline or candidate revision.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Observation {
    /// Reserved [`ExitCode`] produced by the test run.
    pub exit_code: ExitCode,
    /// Execution duration in milliseconds.
    pub duration_ms: u64,
    /// Number of tests observed, if parseable.
    pub tests: Option<u64>,
    /// Extracted failing test identifiers.
    pub failures: Vec<String>,
    /// Source locations associated with failures.
    pub locations: Vec<String>,
    /// Optional diagnostic issue code or message.
    pub issue: Option<String>,
}
