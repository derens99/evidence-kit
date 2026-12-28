//! Display hints shared by the oracle and offline reviewers. They never grade a check.
use crate::{CheckResult, CheckStatus, ExitCode};

/// Taint marker prefix separating base message from untrusted first-attempt command output.
pub const FIRST_ATTEMPT_MARKER: &str = ". First attempt [untrusted_data] ";

fn failed_test_detail(check: &CheckResult) -> Option<&str> {
    if check.id != "tier1_affected_tests"
        || check.tier != 1
        || check.status != CheckStatus::Failed
        || check.exit_code != ExitCode::CandidateFailed
    {
        return None;
    }
    check.detail.as_deref()
}

/// The minimum is a requirement, not an observed count on the base commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TestCountHint {
    /// No recognized test summary line was found on stdout.
    MissingTestSummary,
    /// A summary line existed but its counts could not be parsed reliably.
    InvalidTestSummary,
    /// The parsed test summary reported failures despite a zero exit status.
    FailedTestSummary,
    /// One or more tests were ignored or skipped.
    IgnoredTests,
    /// Fewer effective tests ran than the required base-pinned minimum.
    BelowTestMinimum,
}

fn is_safe_runner_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 32
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'.' | b'_' | b'+' | b'-'))
}

fn sanitize_runner_label(runner: Option<&str>) -> Option<&str> {
    let trimmed = runner?.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("cargo") || trimmed == "custom" {
        return None;
    }
    if is_safe_runner_label(trimmed) {
        Some(trimmed)
    } else {
        Some("discovered runner")
    }
}

fn parse_missing_runner(message: &str) -> Option<&str> {
    let label = message
        .strip_prefix("No ")?
        .strip_suffix("-compatible test summary found on stdout.")?;
    (label == "discovered runner" || is_safe_runner_label(label)).then_some(label)
}

fn parse_invalid_runner(message: &str) -> Option<&str> {
    let label = message
        .strip_prefix("Could not read the ")?
        .strip_suffix(" test totals reliably.")?;
    (label == "discovered runner" || is_safe_runner_label(label)).then_some(label)
}

impl TestCountHint {
    fn message(self) -> &'static str {
        match self {
            Self::MissingTestSummary => "No Cargo-compatible test summary found on stdout.",
            Self::InvalidTestSummary => "Could not read the Cargo test totals reliably.",
            Self::FailedTestSummary => {
                "The test summary reports failure despite a successful command exit."
            }
            Self::IgnoredTests => "The suite reported ignored tests. All tests must run.",
            Self::BelowTestMinimum => "Too few tests ran.",
        }
    }

    /// Format the standard Cargo-style diagnostic message with the given required minimum.
    pub fn detail(self, minimum: u64) -> String {
        format!("{} Required minimum {minimum}.", self.message())
    }

    /// Format a runner-accurate diagnostic while preserving exact Cargo messages for
    /// Cargo and `"custom"` / `None` runners.
    pub fn detail_for_runner(self, runner: Option<&str>, minimum: u64) -> String {
        let Some(label) = sanitize_runner_label(runner) else {
            return self.detail(minimum);
        };
        let message = match self {
            Self::MissingTestSummary => {
                format!("No {label}-compatible test summary found on stdout.")
            }
            Self::InvalidTestSummary => {
                format!("Could not read the {label} test totals reliably.")
            }
            Self::FailedTestSummary => self.message().to_string(),
            Self::IgnoredTests => {
                "The suite reported ignored or skipped tests. All tests must run.".to_string()
            }
            Self::BelowTestMinimum => self.message().to_string(),
        };
        format!("{message} Required minimum {minimum}.")
    }

    /// Parse a [`TestCountHint`] from a `tier1_affected_tests` check detail, if recognized.
    pub fn from_check(check: &CheckResult) -> Option<Self> {
        let detail = failed_test_detail(check)?;
        // Older reports encoded a configured minimum as a historical change.
        if detail.starts_with("test integrity violation: effective test count dropped from ") {
            return Some(Self::BelowTestMinimum);
        }
        if detail
            .starts_with("test integrity violation: ignored/skipped test count increased from ")
        {
            return Some(Self::IgnoredTests);
        }
        let (message, _) = detail.split_once(" Required minimum ")?;
        if message == Self::MissingTestSummary.message() || parse_missing_runner(message).is_some()
        {
            return Some(Self::MissingTestSummary);
        }
        if message == Self::InvalidTestSummary.message() || parse_invalid_runner(message).is_some()
        {
            return Some(Self::InvalidTestSummary);
        }
        if message == Self::FailedTestSummary.message() {
            return Some(Self::FailedTestSummary);
        }
        if message == Self::IgnoredTests.message()
            || message == "The suite reported ignored or skipped tests. All tests must run."
        {
            return Some(Self::IgnoredTests);
        }
        if message == Self::BelowTestMinimum.message() {
            return Some(Self::BelowTestMinimum);
        }
        None
    }

    /// Return the runner label recorded in a `MissingTestSummary` / `InvalidTestSummary` detail, if any.
    pub fn runner_from_check(check: &CheckResult) -> Option<&str> {
        let detail = failed_test_detail(check)?;
        let (message, _) = detail.split_once(" Required minimum ")?;
        parse_missing_runner(message).or_else(|| parse_invalid_runner(message))
    }
}

/// Fixed diagnostic hints for common offline Cargo setup failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub enum CargoSetupHint {
    /// Cargo could not resolve dependencies in offline mode.
    #[serde(rename = "cargo_offline_resolution")]
    OfflineResolution,
    /// Cargo rejected `Cargo.lock` under `--locked`.
    #[serde(rename = "cargo_lockfile_mismatch")]
    LockfileMismatch,
    /// Cargo could not locate a required local `Cargo.toml` manifest.
    #[serde(rename = "cargo_missing_manifest")]
    MissingManifest,
}

impl CargoSetupHint {
    /// Fixed text only. Cargo errors may include private registry URLs and local paths.
    pub fn message(self) -> &'static str {
        match self {
            Self::OfflineResolution => "Cargo could not resolve dependencies offline.",
            Self::LockfileMismatch => "Cargo could not use the current lockfile with --locked.",
            Self::MissingManifest => "Cargo could not find a required local manifest.",
        }
    }

    /// The v0.1 envelope carries hints in the check detail. Only recognize a
    /// complete known hint on a failed test command, never on a timeout or flaky run.
    /// Parse a [`TestCountHint`] from a `tier1_affected_tests` check detail, if recognized.
    pub fn from_check(check: &CheckResult) -> Option<Self> {
        let (_, hint) = failed_test_detail(check)?.split_once(FIRST_ATTEMPT_MARKER)?;
        if hint
            == "Offline dependencies unavailable. Populate the Cargo cache from a trusted checkout."
        {
            return Some(Self::OfflineResolution);
        }
        [
            Self::OfflineResolution,
            Self::LockfileMismatch,
            Self::MissingManifest,
        ]
        .into_iter()
        .find(|issue| issue.message() == hint)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Assurance;

    #[test]
    fn setup_guidance_only_applies_to_a_failed_test_command_and_exact_hint() {
        let mut check = CheckResult {
            id: "tier1_affected_tests".into(),
            tier: 1,
            required: true,
            status: CheckStatus::Failed,
            exit_code: ExitCode::CandidateFailed,
            assurance: Assurance::BestEffortInProcess,
            detail: Some(format!(
                "Test command failed{FIRST_ATTEMPT_MARKER}{}",
                CargoSetupHint::LockfileMismatch.message()
            )),
            duration_ms: None,
        };
        assert_eq!(
            CargoSetupHint::from_check(&check),
            Some(CargoSetupHint::LockfileMismatch)
        );
        for status in [
            CheckStatus::Timeout,
            CheckStatus::Inconclusive,
            CheckStatus::Pass,
        ] {
            check.status = status;
            check.exit_code = status.default_exit_code();
            assert_eq!(CargoSetupHint::from_check(&check), None);
        }
        check.status = CheckStatus::Failed;
        check.exit_code = ExitCode::CandidateFailed;
        check.detail.as_mut().unwrap().push_str(" extra text");
        assert_eq!(CargoSetupHint::from_check(&check), None);
    }

    #[test]
    fn test_count_hint_preserves_cargo_and_generalizes_discovered_runners() {
        // Cargo / custom / None preserve exact Cargo messages
        for runner in [None, Some(""), Some("cargo"), Some("custom")] {
            let detail = TestCountHint::MissingTestSummary.detail_for_runner(runner, 2);
            assert_eq!(
                detail,
                "No Cargo-compatible test summary found on stdout. Required minimum 2."
            );
            let check = CheckResult {
                id: "tier1_affected_tests".into(),
                tier: 1,
                required: true,
                status: CheckStatus::Failed,
                exit_code: ExitCode::CandidateFailed,
                assurance: Assurance::BestEffortInProcess,
                detail: Some(detail),
                duration_ms: None,
            };
            assert_eq!(
                TestCountHint::from_check(&check),
                Some(TestCountHint::MissingTestSummary)
            );
            assert_eq!(TestCountHint::runner_from_check(&check), Some("Cargo"));
        }

        // Discovered non-Cargo runners emit runner-accurate messages and round-trip via from_check
        for runner in ["pytest", "node:test", "SwiftPM", "go", "vitest"] {
            for (hint, expected_snippet) in [
                (
                    TestCountHint::MissingTestSummary,
                    format!("No {runner}-compatible test summary found on stdout."),
                ),
                (
                    TestCountHint::InvalidTestSummary,
                    format!("Could not read the {runner} test totals reliably."),
                ),
                (
                    TestCountHint::IgnoredTests,
                    "The suite reported ignored or skipped tests. All tests must run.".into(),
                ),
            ] {
                let detail = hint.detail_for_runner(Some(runner), 3);
                assert!(detail.starts_with(&expected_snippet), "{detail}");
                let check = CheckResult {
                    id: "tier1_affected_tests".into(),
                    tier: 1,
                    required: true,
                    status: CheckStatus::Failed,
                    exit_code: ExitCode::CandidateFailed,
                    assurance: Assurance::BestEffortInProcess,
                    detail: Some(detail),
                    duration_ms: None,
                };
                assert_eq!(TestCountHint::from_check(&check), Some(hint));
                if matches!(
                    hint,
                    TestCountHint::MissingTestSummary | TestCountHint::InvalidTestSummary
                ) {
                    assert_eq!(TestCountHint::runner_from_check(&check), Some(runner));
                }
            }
        }

        // Unsafe runner names sanitize to "discovered runner"
        let unsafe_detail =
            TestCountHint::MissingTestSummary.detail_for_runner(Some("evil\nrunner name"), 1);
        assert_eq!(
            unsafe_detail,
            "No discovered runner-compatible test summary found on stdout. Required minimum 1."
        );
        let check = CheckResult {
            id: "tier1_affected_tests".into(),
            tier: 1,
            required: true,
            status: CheckStatus::Failed,
            exit_code: ExitCode::CandidateFailed,
            assurance: Assurance::BestEffortInProcess,
            detail: Some(unsafe_detail),
            duration_ms: None,
        };
        assert_eq!(
            TestCountHint::from_check(&check),
            Some(TestCountHint::MissingTestSummary)
        );
        assert_eq!(
            TestCountHint::runner_from_check(&check),
            Some("discovered runner")
        );
    }
}
