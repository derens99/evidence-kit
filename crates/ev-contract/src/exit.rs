//! Reserved exit codes and status enums mandatory across every adapter.

use serde::{Deserialize, Serialize};
use std::fmt;

/// Reserved process exit codes (never collapse infra, flake, or harness edits into pass/fail).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "i32", into = "i32")]
#[repr(i32)]
pub enum ExitCode {
    /// All required checks passed (`0`).
    Pass = 0,
    /// Candidate failed a required verification or oracle check (`10`).
    CandidateFailed = 10,
    /// Verification was inconclusive (e.g., flaky test quarantine or timeout) (`20`).
    Inconclusive = 20,
    /// Action denied by policy, sandbox, or budget rule (`30`).
    PolicyDenied = 30,
    /// Infrastructure or harness execution failure (`40`).
    InfraError = 40,
    /// Required check declined or not run (`50`).
    Declined = 50,
    /// Verification harness, lockfile, or policy file modified (`60`).
    HarnessModified = 60,
}

impl ExitCode {
    /// Severity priority used when aggregating multiple exit codes (`6` highest, `0` lowest).
    pub fn priority(self) -> u8 {
        match self {
            Self::HarnessModified => 6,
            Self::PolicyDenied => 5,
            Self::InfraError => 4,
            Self::CandidateFailed => 3,
            Self::Inconclusive => 2,
            Self::Declined => 1,
            Self::Pass => 0,
        }
    }

    /// Return the integer exit code value.
    pub fn as_i32(self) -> i32 {
        self as i32
    }

    /// Parse a reserved integer exit code, returning `None` for unreserved values.
    pub fn from_i32(code: i32) -> Option<Self> {
        match code {
            0 => Some(Self::Pass),
            10 => Some(Self::CandidateFailed),
            20 => Some(Self::Inconclusive),
            30 => Some(Self::PolicyDenied),
            40 => Some(Self::InfraError),
            50 => Some(Self::Declined),
            60 => Some(Self::HarnessModified),
            _ => None,
        }
    }

    /// Return the canonical uppercase symbolic name for this exit code.
    pub fn name(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::CandidateFailed => "CANDIDATE_FAILED",
            Self::Inconclusive => "INCONCLUSIVE",
            Self::PolicyDenied => "POLICY_DENIED",
            Self::InfraError => "INFRA_ERROR",
            Self::Declined => "DECLINED",
            Self::HarnessModified => "HARNESS_MODIFIED",
        }
    }
}

impl From<ExitCode> for i32 {
    fn from(c: ExitCode) -> i32 {
        c.as_i32()
    }
}

impl TryFrom<i32> for ExitCode {
    type Error = String;
    fn try_from(v: i32) -> Result<Self, String> {
        Self::from_i32(v).ok_or_else(|| format!("unreserved exit code: {v}"))
    }
}

impl fmt::Display for ExitCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.name(), self.as_i32())
    }
}

/// Outcome status recorded for an individual check in an evidence envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    /// Check succeeded with exit code `0`.
    Pass,
    /// Check failed on the candidate (`10`).
    Failed,
    /// Check result was inconclusive (`20`).
    Inconclusive,
    /// Check blocked by policy (`30`).
    PolicyDenied,
    /// Check failed due to an infrastructure error (`40`).
    Error,
    /// Check was explicitly declined (`50`).
    Declined,
    /// Check was not executed (`50`).
    NotRun,
    /// Verification harness or lockfiles were modified (`60`).
    HarnessModified,
    /// Check timed out before completion (`20`).
    Timeout,
}

impl CheckStatus {
    /// Default reserved [`ExitCode`] corresponding to this check status.
    pub fn default_exit_code(self) -> ExitCode {
        match self {
            Self::Pass => ExitCode::Pass,
            Self::Failed => ExitCode::CandidateFailed,
            Self::Inconclusive | Self::Timeout => ExitCode::Inconclusive,
            Self::PolicyDenied => ExitCode::PolicyDenied,
            Self::Error => ExitCode::InfraError,
            Self::Declined | Self::NotRun => ExitCode::Declined,
            Self::HarnessModified => ExitCode::HarnessModified,
        }
    }
}

/// Assurance guarantee claimed by a check result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Assurance {
    /// Deterministic structural or cryptographic check (e.g., Tier 0 diff/secret scan).
    Deterministic,
    /// Isolated black-box verification in a separate sandboxed process.
    BlackBoxSeparateProcess,
    /// Best-effort in-process check without black-box process isolation.
    BestEffortInProcess,
    /// Mathematical proof from a formal verifier (`Kani`, `Verus`, `Lean 4`).
    FormalProof,
}

/// Aggregate fail-closed verification verdict across all required checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// Every required check passed with `ExitCode::Pass`.
    Verified,
    /// No check blocked, but at least one required check was incomplete or inconclusive.
    Incomplete,
    /// At least one required check failed, errored, or hit `HARNESS_MODIFIED`.
    Blocked,
}

/// High-level workflow lifecycle state for an evidence envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkflowState {
    /// Verification run finished without pending human escalation.
    Complete,
    /// Escalated for mandatory human review (e.g., `HARNESS_MODIFIED`).
    AwaitingHuman,
    /// Halted because a cost or time budget tripped.
    BudgetTripped,
    /// Run aborted prior to completion.
    Aborted,
}

/// Whether OS-level resource limits were enforced on the leaf execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceLimits {
    /// Resource limits (e.g., rlimits/cgroups/timeout) were enforced.
    Enforced,
    /// Resource limits were not enforced (or only partial).
    Unenforced,
}
