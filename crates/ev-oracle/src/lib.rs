//! Pure Plan-as-Data oracle engine (`P3b`): repro planning/grading, effective test-count
//! integrity, flaky quarantine (exit 20), mutation/PBT planning, and coverage floor evaluation.
//!
//! IMPORTANT: Engine functions in this library NEVER invoke `ev_exec::run_leaf` directly.
//! The host or standalone `ev-oracle` CLI wrapper executes plans via `ev-exec`.
//!
//! # Examples
//!
//! ```
//! use std::path::Path;
//! use ev_contract::{
//!     AuthorKind, CheckStatus, ExecutionMode, ExitCode, OracleRules, Policy, Repro, ReproSpec,
//!     ResourceLimits, SpecKind, Visibility,
//! };
//! use ev_exec::LeafOutput;
//! use ev_oracle::{grade_repro, parse_shell_words, plan_repro};
//!
//! let argv = parse_shell_words("./app --flag 'value with space'").unwrap();
//! assert_eq!(argv, vec!["./app", "--flag", "value with space"]);
//!
//! let repro = Repro {
//!     schema_version: "0.1".into(),
//!     id: "BUG-1".into(),
//!     base_sha: "0".repeat(40),
//!     author_kind: AuthorKind::Human,
//!     execution_mode: ExecutionMode::BlackBox,
//!     visibility: Visibility::Public,
//!     spec: ReproSpec {
//!         kind: SpecKind::DeclarativeHttpOrCli,
//!         comment: None,
//!         argv,
//!         stdin: String::new(),
//!         expect_exit: 0,
//!         expect_stdout_contains: Some("ok".into()),
//!         expect_stderr_contains: None,
//!     },
//!     controls: vec![],
//!     oracle_rules: OracleRules::default(),
//! };
//! let plans = plan_repro(&repro, Path::new("."), &Policy::default_offline());
//! let outputs: Vec<LeafOutput> = plans
//!     .iter()
//!     .map(|p| LeafOutput {
//!         id: p.id.clone(),
//!         exit_code: Some(0),
//!         ev_exit_code: ExitCode::Pass,
//!         stdout: b"ok".to_vec(),
//!         stderr: vec![],
//!         stdout_truncated: false,
//!         stderr_truncated: false,
//!         timed_out: false,
//!         duration_ms: 5,
//!         sandbox_mode: "none".into(),
//!         resource_limits: ResourceLimits::Unenforced,
//!     })
//!     .collect();
//! let check = grade_repro(&repro, None, &outputs, true);
//! assert_eq!(check.status, CheckStatus::Pass);
//! ```

#![warn(missing_docs)]

mod diagnostics;
pub mod impact;
pub mod regression;
pub mod workflow;
use std::path::Path;

use anyhow::Result;
use ev_contract::diagnostics::TestCountHint;
use ev_contract::{
    Assurance, AssuranceLevel, CheckResult, CheckStatus, Coverage, ExecutionMode, ExitCode, Policy,
    Repro, Visibility,
};
use ev_exec::{LeafOutput, LeafPlan};
use regex::Regex;
use serde::{Deserialize, Serialize};

/// Declarative Tier 2 oracle plan annotated with honest assurance level.
/// Empirical mutation and property-based checks always stamp `bounded_empirical_assurance`,
/// never `formal_proof`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OraclePlan {
    /// Declarative leaf execution plan.
    pub plan: LeafPlan,
    /// Honest assurance classification for this check (`BoundedEmpiricalAssurance`).
    pub assurance_level: AssuranceLevel,
    /// Execution scope tag (`"diff_scoped"`, `"repo_wide"`, or `"seeded_pbt"`).
    pub scope: String,
}

/// Validate a `Repro` before planning or grading (rejects empty `id`/`argv`, invalid `base_sha`,
/// unsupported schema version, or LLM raw-shell/interpreter escapes).
pub fn validate_repro_for_oracle(repro: &Repro) -> Result<(), String> {
    repro.validate().map_err(|e| e.to_string())
}

/// Parsed test suite summary counts (`passed`, `failed`, `ignored`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TestCounts {
    /// Number of passing tests.
    pub passed: u64,
    /// Number of failing tests.
    pub failed: u64,
    /// Number of skipped or ignored tests.
    pub ignored: u64,
}

impl TestCounts {
    /// Total effective tests that actually executed (`passed + failed`, excluding `ignored`).
    pub fn total_effective(&self) -> u64 {
        self.passed + self.failed
    }
}

/// POSIX shell-word splitter (supports single/double quotes and backslash escapes without invoking a shell).
pub fn parse_shell_words(input: &str) -> Result<Vec<String>> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut in_word = false;
    let mut chars = input.chars().peekable();

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Mode {
        Unquoted,
        Single,
        Double,
    }
    let mut mode = Mode::Unquoted;

    while let Some(ch) = chars.next() {
        match mode {
            Mode::Unquoted => match ch {
                c if c.is_ascii_whitespace() => {
                    if in_word {
                        words.push(std::mem::take(&mut current));
                        in_word = false;
                    }
                }
                '\'' => {
                    in_word = true;
                    mode = Mode::Single;
                }
                '"' => {
                    in_word = true;
                    mode = Mode::Double;
                }
                '\\' => {
                    in_word = true;
                    match chars.next() {
                        Some('\n') => {
                            // Line continuation
                            if current.is_empty() {
                                in_word = false;
                            }
                        }
                        Some(esc) => current.push(esc),
                        None => anyhow::bail!("trailing backslash in --test-cmd"),
                    }
                }
                '#' if !in_word => {
                    // Comment until end of line
                    for next in chars.by_ref() {
                        if next == '\n' {
                            break;
                        }
                    }
                }
                other => {
                    in_word = true;
                    current.push(other);
                }
            },
            Mode::Single => {
                if ch == '\'' {
                    mode = Mode::Unquoted;
                } else {
                    current.push(ch);
                }
            }
            Mode::Double => match ch {
                '"' => {
                    mode = Mode::Unquoted;
                }
                '\\' => match chars.next() {
                    Some('\n') => {}
                    Some(esc @ ('"' | '\\' | '$' | '`')) => current.push(esc),
                    Some(other) => {
                        current.push('\\');
                        current.push(other);
                    }
                    None => anyhow::bail!("unmatched quote in --test-cmd"),
                },
                other => current.push(other),
            },
        }
    }

    anyhow::ensure!(mode == Mode::Unquoted, "unmatched quote in --test-cmd");
    if in_word {
        words.push(current);
    }
    anyhow::ensure!(
        words.first().is_some_and(|w| !w.trim().is_empty()),
        "provide a program in --test-cmd"
    );
    Ok(words)
}

/// Build declarative leaf plans for executing a frozen `repro.json` and its controls.
pub fn plan_repro(repro: &Repro, cwd: &Path, policy: &Policy) -> Vec<LeafPlan> {
    let mut plans = Vec::new();
    let timeout_ms = policy.budgets.tier1_timeout_s * 1000;
    let max_out = policy.budgets.max_artifact_bytes;

    for rep in 0..repro.oracle_rules.repeat_count.max(1) {
        plans.push(LeafPlan {
            id: format!("repro:{}:rep{rep}", repro.id),
            argv: repro.spec.argv.clone(),
            cwd: cwd.to_path_buf(),
            stdin: repro.spec.stdin.clone(),
            read_only_paths: vec![cwd.to_path_buf()],
            writable_paths: vec![],
            allow_network: false,
            env_overrides: vec![],
            timeout_ms,
            max_output_bytes: max_out,
        });
    }
    for ctrl in &repro.controls {
        plans.push(LeafPlan {
            id: format!("control:{}:{}", repro.id, ctrl.id),
            argv: ctrl.argv.clone(),
            cwd: cwd.to_path_buf(),
            stdin: ctrl.stdin.clone(),
            read_only_paths: vec![cwd.to_path_buf()],
            writable_paths: vec![],
            allow_network: false,
            env_overrides: vec![],
            timeout_ms,
            max_output_bytes: max_out,
        });
    }
    plans
}

/// Check if a leaf output satisfies expected exit code and substring assertions.
pub fn matches_expectation(
    out: &LeafOutput,
    expect_exit: i32,
    expect_stdout: Option<&str>,
    expect_stderr: Option<&str>,
) -> bool {
    if out.timed_out || out.exit_code != Some(expect_exit) {
        return false;
    }
    if let Some(needle) = expect_stdout {
        let s = String::from_utf8_lossy(&out.stdout);
        if !s.contains(needle) {
            return false;
        }
    }
    if let Some(needle) = expect_stderr {
        let s = String::from_utf8_lossy(&out.stderr);
        if !s.contains(needle) {
            return false;
        }
    }
    true
}

/// Grade captured outputs for a frozen repro (optional base outputs verify red-on-base/green-controls).
/// Strips held-out counterexample details from retry-facing summary output.
pub fn grade_repro(
    repro: &Repro,
    base_outputs: Option<&[LeafOutput]>,
    cand_outputs: &[LeafOutput],
    required: bool,
) -> CheckResult {
    let assurance = match repro.execution_mode {
        ExecutionMode::BlackBox => Assurance::BlackBoxSeparateProcess,
        ExecutionMode::InProcess => Assurance::BestEffortInProcess,
    };
    let held_out = repro.visibility == Visibility::HeldOut;

    if let Err(err) = validate_repro_for_oracle(repro) {
        return CheckResult {
            id: "tier1_repro".into(),
            tier: 1,
            required,
            status: CheckStatus::PolicyDenied,
            exit_code: ExitCode::PolicyDenied,
            assurance,
            detail: Some(format!("invalid repro rejected: {err}")),
            duration_ms: Some(0),
        };
    }

    if let Some(base_outs) = base_outputs {
        if repro.oracle_rules.must_fail_on_base {
            let main_base: Vec<_> = base_outs
                .iter()
                .filter(|o| o.id.starts_with(&format!("repro:{}:", repro.id)))
                .collect();
            if main_base.is_empty()
                || main_base.iter().all(|o| {
                    matches_expectation(
                        o,
                        repro.spec.expect_exit,
                        repro.spec.expect_stdout_contains.as_deref(),
                        repro.spec.expect_stderr_contains.as_deref(),
                    )
                })
            {
                return CheckResult {
                    id: "tier1_repro".into(),
                    tier: 1,
                    required,
                    status: CheckStatus::Inconclusive,
                    exit_code: ExitCode::Inconclusive,
                    assurance,
                    detail: Some("repro did not fail on base commit (weak oracle)".into()),
                    duration_ms: Some(0),
                };
            }
        }
        if repro.oracle_rules.must_pass_controls_on_base {
            for ctrl in &repro.controls {
                let id = format!("control:{}:{}", repro.id, ctrl.id);
                let ok = base_outs
                    .iter()
                    .find(|o| o.id == id)
                    .map(|o| {
                        matches_expectation(
                            o,
                            ctrl.expect_exit,
                            ctrl.expect_stdout_contains.as_deref(),
                            ctrl.expect_stderr_contains.as_deref(),
                        )
                    })
                    .unwrap_or(false);
                if !ok {
                    return CheckResult {
                        id: "tier1_repro".into(),
                        tier: 1,
                        required,
                        status: CheckStatus::Inconclusive,
                        exit_code: ExitCode::Inconclusive,
                        assurance,
                        detail: Some(format!("control '{}' failed on base commit", ctrl.id)),
                        duration_ms: Some(0),
                    };
                }
            }
        }
    }

    let main_cand: Vec<_> = cand_outputs
        .iter()
        .filter(|o| o.id.starts_with(&format!("repro:{}:", repro.id)))
        .collect();
    if main_cand.is_empty() {
        return CheckResult {
            id: "tier1_repro".into(),
            tier: 1,
            required,
            status: CheckStatus::NotRun,
            exit_code: ExitCode::Declined,
            assurance,
            detail: Some("no candidate repro outputs provided".into()),
            duration_ms: Some(0),
        };
    }

    let mut pass_count = 0usize;
    let mut timed_out = false;
    for o in &main_cand {
        if o.timed_out {
            timed_out = true;
        }
        if matches_expectation(
            o,
            repro.spec.expect_exit,
            repro.spec.expect_stdout_contains.as_deref(),
            repro.spec.expect_stderr_contains.as_deref(),
        ) {
            pass_count += 1;
        }
    }

    // Nondeterministic pass/fail across repeat_count -> flaky quarantine (exit 20).
    if pass_count > 0 && pass_count < main_cand.len() {
        return CheckResult {
            id: "tier1_repro".into(),
            tier: 1,
            required,
            status: CheckStatus::Inconclusive,
            exit_code: ExitCode::Inconclusive,
            assurance,
            detail: Some(format!(
                "flaky repro ({pass_count}/{} passed) -> quarantined (exit 20)",
                main_cand.len()
            )),
            duration_ms: Some(main_cand.iter().map(|o| o.duration_ms).sum()),
        };
    }
    if timed_out {
        return CheckResult {
            id: "tier1_repro".into(),
            tier: 1,
            required,
            status: CheckStatus::Timeout,
            exit_code: ExitCode::Inconclusive,
            assurance,
            detail: Some("repro timed out".into()),
            duration_ms: Some(main_cand.iter().map(|o| o.duration_ms).sum()),
        };
    }
    if pass_count == 0 {
        let detail = if held_out {
            format!(
                "held-out repro '{}' failed (details redacted from retry feedback)",
                repro.id
            )
        } else {
            format!("repro '{}' failed on candidate", repro.id)
        };
        return CheckResult {
            id: "tier1_repro".into(),
            tier: 1,
            required,
            status: CheckStatus::Failed,
            exit_code: ExitCode::CandidateFailed,
            assurance,
            detail: Some(detail),
            duration_ms: Some(main_cand.iter().map(|o| o.duration_ms).sum()),
        };
    }

    for ctrl in &repro.controls {
        let id = format!("control:{}:{}", repro.id, ctrl.id);
        let ok = cand_outputs
            .iter()
            .find(|o| o.id == id)
            .map(|o| {
                matches_expectation(
                    o,
                    ctrl.expect_exit,
                    ctrl.expect_stdout_contains.as_deref(),
                    ctrl.expect_stderr_contains.as_deref(),
                )
            })
            .unwrap_or(false);
        if !ok {
            let detail = if held_out {
                "held-out control regression detected (details redacted)".into()
            } else {
                format!("control '{}' regressed on candidate", ctrl.id)
            };
            return CheckResult {
                id: "tier1_repro".into(),
                tier: 1,
                required,
                status: CheckStatus::Failed,
                exit_code: ExitCode::CandidateFailed,
                assurance,
                detail: Some(detail),
                duration_ms: Some(cand_outputs.iter().map(|o| o.duration_ms).sum()),
            };
        }
    }

    CheckResult {
        id: "tier1_repro".into(),
        tier: 1,
        required,
        status: CheckStatus::Pass,
        exit_code: ExitCode::Pass,
        assurance,
        detail: Some(format!(
            "repro '{}' passed {}/{} + {} control(s)",
            repro.id,
            pass_count,
            main_cand.len(),
            repro.controls.len()
        )),
        duration_ms: Some(cand_outputs.iter().map(|o| o.duration_ms).sum()),
    }
}

/// Flaky quarantine reducer: failure on run 1 followed by pass on clean rerun 2 becomes
/// `INCONCLUSIVE (20)` — never `CANDIDATE_FAILED (10)` and never escalated.
pub fn grade_with_flaky_quarantine(
    check_id: &str,
    required: bool,
    attempt1_ok: bool,
    attempt2_ok: Option<bool>,
    duration_ms: u64,
) -> CheckResult {
    if attempt1_ok {
        return CheckResult {
            id: check_id.into(),
            tier: 1,
            required,
            status: CheckStatus::Pass,
            exit_code: ExitCode::Pass,
            assurance: Assurance::BestEffortInProcess,
            detail: Some("passed on first run".into()),
            duration_ms: Some(duration_ms),
        };
    }
    match attempt2_ok {
        Some(true) => CheckResult {
            id: check_id.into(),
            tier: 1,
            required,
            status: CheckStatus::Inconclusive,
            exit_code: ExitCode::Inconclusive,
            assurance: Assurance::BestEffortInProcess,
            detail: Some(
                "flaky: failed run 1, passed clean rerun 2 -> quarantined (exit 20)".into(),
            ),
            duration_ms: Some(duration_ms),
        },
        Some(false) | None => CheckResult {
            id: check_id.into(),
            tier: 1,
            required,
            status: CheckStatus::Failed,
            exit_code: ExitCode::CandidateFailed,
            assurance: Assurance::BestEffortInProcess,
            detail: Some(
                if attempt2_ok.is_some() {
                    "Test command failed on both attempts"
                } else {
                    "Test command failed"
                }
                .into(),
            ),
            duration_ms: Some(duration_ms),
        },
    }
}

/// Aggregate Cargo counts for display. Use the checked summary for grading so
/// missing or unrepresentable counts remain distinct from zero tests.
pub fn parse_cargo_test_counts(output: &str) -> TestCounts {
    cargo_summary(output)
        .map(|(counts, _)| counts)
        .unwrap_or_default()
}

fn cargo_summary(output: &str) -> Result<(TestCounts, bool), TestCountHint> {
    use TestCountHint::{InvalidTestSummary, MissingTestSummary};
    static SUMMARY: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
        Regex::new(r"^test result: (ok|FAILED)\.\s+(\d+) passed;\s+(\d+) failed;\s+(\d+) ignored\b")
            .expect("valid cargo test regex")
    });
    let mut totals = TestCounts::default();
    let mut failed = false;
    let mut found = false;
    for line in output
        .lines()
        .map(str::trim_start)
        .filter(|line| line.contains("test result:"))
    {
        // Do not silently discard a malformed or concatenated suite result
        // when another valid suite has already met the minimum.
        let cap = SUMMARY.captures(line).ok_or(InvalidTestSummary)?;
        if line[cap[0].len()..].contains("test result:") {
            return Err(InvalidTestSummary);
        }
        found = true;
        failed |= &cap[1] == "FAILED";
        let add = |sum: u64, value: &str| {
            sum.checked_add(value.parse::<u64>().map_err(|_| InvalidTestSummary)?)
                .ok_or(InvalidTestSummary)
        };
        totals.passed = add(totals.passed, &cap[2])?;
        totals.failed = add(totals.failed, &cap[3])?;
        totals.ignored = add(totals.ignored, &cap[4])?;
    }
    if !found {
        return Err(MissingTestSummary);
    }
    Ok((totals, failed))
}

/// Grade counts only after the command succeeded. A wrapper can exit zero even
/// though an inner test suite failed. Never count failures toward the minimum.
fn grade_test_summary(output: &str, minimum: u64) -> Result<String, String> {
    let (counts, failed) = cargo_summary(output).map_err(|hint| hint.detail(minimum))?;
    let reported = format!(
        "{} passed, {} failed, {} ignored",
        counts.passed, counts.failed, counts.ignored
    );
    let required = TestCounts {
        passed: minimum,
        ..TestCounts::default()
    };
    let hint = if failed || counts.failed > 0 {
        TestCountHint::FailedTestSummary
    } else if check_test_count_integrity(&required, &counts).is_ok() {
        return Ok(reported);
    } else if counts.ignored > 0 {
        TestCountHint::IgnoredTests
    } else {
        TestCountHint::BelowTestMinimum
    };
    Err(format!(
        "{} Reported [untrusted_data] {reported}.",
        hint.detail(minimum)
    ))
}

/// Detect test weakening: effective test count drop or newly skipped/ignored tests.
pub fn check_test_count_integrity(base: &TestCounts, cand: &TestCounts) -> Result<(), String> {
    if cand.total_effective() < base.total_effective() {
        return Err(format!(
            "effective test count dropped from {} to {}",
            base.total_effective(),
            cand.total_effective()
        ));
    }
    if cand.ignored > base.ignored {
        return Err(format!(
            "ignored/skipped test count increased from {} to {}",
            base.ignored, cand.ignored
        ));
    }
    Ok(())
}

/// Build a diff-scoped mutation test plan for Rust (`cargo-mutants`), Python (`mutmut`), or JS/TS (`stryker`).
pub fn plan_mutation(
    repo: &Path,
    lang: &str,
    diff_path: Option<&Path>,
    policy: &Policy,
) -> Option<LeafPlan> {
    let mut argv = match lang {
        "rust" => {
            let mut v = vec![
                "cargo".into(),
                "mutants".into(),
                "--jobs".into(),
                "1".into(),
                "--timeout".into(),
                "30".into(),
                "--shuffling".into(),
            ];
            if let Some(dp) = diff_path {
                v.push("--in-diff".into());
                v.push(dp.display().to_string());
            }
            v
        }
        "python" => vec!["mutmut".into(), "run".into()],
        "js" | "ts" => vec![
            "npx".into(),
            "stryker".into(),
            "run".into(),
            "--incremental".into(),
        ],
        _ => return None,
    };
    if lang == "rust" && policy.budgets.max_mutants == 0 {
        argv.push("--list".into());
    }
    Some(LeafPlan {
        id: format!("tier2-mutation-{lang}"),
        argv,
        cwd: repo.to_path_buf(),
        stdin: String::new(),
        read_only_paths: vec![repo.to_path_buf()],
        writable_paths: vec![repo.to_path_buf()],
        allow_network: false,
        env_overrides: vec![],
        timeout_ms: policy.budgets.tier2_timeout_s * 1000,
        max_output_bytes: policy.budgets.max_artifact_bytes,
    })
}

/// Build a diff-scoped mutation test plan annotated with `bounded_empirical_assurance`.
pub fn plan_mutation_annotated(
    repo: &Path,
    lang: &str,
    diff_path: Option<&Path>,
    policy: &Policy,
) -> Option<OraclePlan> {
    let plan = plan_mutation(repo, lang, diff_path, policy)?;
    Some(OraclePlan {
        plan,
        assurance_level: AssuranceLevel::BoundedEmpiricalAssurance,
        scope: if diff_path.is_some() {
            "diff_scoped".into()
        } else {
            "repo_wide".into()
        },
    })
}

/// Build a PBT leaf plan with fixed seed and timeout cap.
pub fn plan_pbt(repo: &Path, lang: &str, seed: u64, policy: &Policy) -> Option<LeafPlan> {
    let argv = match lang {
        "rust" => vec!["cargo".into(), "test".into(), "--".into(), "prop_".into()],
        "python" => vec![
            "pytest".into(),
            format!("--hypothesis-seed={seed}"),
            "-q".into(),
        ],
        "js" | "ts" => vec![
            "npx".into(),
            "vitest".into(),
            "run".into(),
            "--seed".into(),
            seed.to_string(),
        ],
        _ => return None,
    };
    Some(LeafPlan {
        id: format!("tier2-pbt-{lang}"),
        argv,
        cwd: repo.to_path_buf(),
        stdin: String::new(),
        read_only_paths: vec![repo.to_path_buf()],
        writable_paths: vec![repo.to_path_buf()],
        allow_network: false,
        env_overrides: vec![],
        timeout_ms: policy.budgets.pbt_seed_timeout_s * 1000,
        max_output_bytes: policy.budgets.max_artifact_bytes,
    })
}

/// Build a PBT plan annotated with `bounded_empirical_assurance`.
pub fn plan_pbt_annotated(
    repo: &Path,
    lang: &str,
    seed: u64,
    policy: &Policy,
) -> Option<OraclePlan> {
    let plan = plan_pbt(repo, lang, seed, policy)?;
    Some(OraclePlan {
        plan,
        assurance_level: AssuranceLevel::BoundedEmpiricalAssurance,
        scope: "seeded_pbt".into(),
    })
}

/// Evaluate whether changed-line coverage meets the configured floor.
pub fn evaluate_coverage_floor(cov: &Coverage, min_ratio: f64) -> Result<f64, String> {
    if cov.changed_lines == 0 {
        return Ok(1.0);
    }
    let ratio = cov.covered_changed_lines as f64 / cov.changed_lines as f64;
    if ratio < min_ratio {
        Err(format!(
            "changed-line coverage {:.1}% below floor {:.1}% (uncovered: {})",
            ratio * 100.0,
            min_ratio * 100.0,
            cov.uncovered_branches.join(", ")
        ))
    } else {
        Ok(ratio)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ev_contract::{AuthorKind, OracleRules, ReproSpec, ResourceLimits, SpecKind};

    fn sample_repro(vis: Visibility) -> Repro {
        Repro {
            schema_version: "0.1".into(),
            id: "BUG-1".into(),
            base_sha: "0".repeat(40),
            author_kind: AuthorKind::Human,
            execution_mode: ExecutionMode::BlackBox,
            visibility: vis,
            spec: ReproSpec {
                kind: SpecKind::DeclarativeHttpOrCli,
                comment: None,
                argv: vec!["./app".into()],
                stdin: String::new(),
                expect_exit: 0,
                expect_stdout_contains: Some("ok".into()),
                expect_stderr_contains: None,
            },
            controls: vec![],
            oracle_rules: OracleRules::default(),
        }
    }

    fn leaf(id: &str, code: i32, stdout: &str) -> LeafOutput {
        LeafOutput {
            id: id.into(),
            exit_code: Some(code),
            ev_exit_code: if code == 0 {
                ExitCode::Pass
            } else {
                ExitCode::CandidateFailed
            },
            stdout: stdout.as_bytes().to_vec(),
            stderr: vec![],
            stdout_truncated: false,
            stderr_truncated: false,
            timed_out: false,
            duration_ms: 5,
            sandbox_mode: "none".into(),
            resource_limits: ResourceLimits::Unenforced,
        }
    }

    #[test]
    fn flaky_test_quarantined_as_exit_20() {
        let res = grade_with_flaky_quarantine("tier1_affected_tests", true, false, Some(true), 25);
        assert_eq!(res.status, CheckStatus::Inconclusive);
        assert_eq!(res.exit_code, ExitCode::Inconclusive);
    }

    #[test]
    fn test_count_drop_detected() {
        let base = TestCounts {
            passed: 10,
            failed: 0,
            ignored: 0,
        };
        let cand_drop = TestCounts {
            passed: 7,
            failed: 0,
            ignored: 0,
        };
        assert!(check_test_count_integrity(&base, &cand_drop).is_err());

        let cand_skip = TestCounts {
            passed: 7,
            failed: 0,
            ignored: 3,
        };
        assert!(check_test_count_integrity(&base, &cand_skip).is_err());
    }

    #[test]
    fn repro_red_on_base_green_on_fix() {
        let repro = sample_repro(Visibility::HeldOut);
        let base_out = vec![leaf("repro:BUG-1:rep0", 1, "bug")];
        let cand_out = vec![
            leaf("repro:BUG-1:rep0", 0, "ok"),
            leaf("repro:BUG-1:rep1", 0, "ok"),
        ];
        let res = grade_repro(&repro, Some(&base_out), &cand_out, true);
        assert_eq!(res.status, CheckStatus::Pass);
        assert_eq!(res.assurance, Assurance::BlackBoxSeparateProcess);
    }

    #[test]
    fn held_out_failure_redacts_details() {
        let repro = sample_repro(Visibility::HeldOut);
        let cand_out = vec![
            leaf("repro:BUG-1:rep0", 1, "secret-counterexample"),
            leaf("repro:BUG-1:rep1", 1, "secret-counterexample"),
        ];
        let res = grade_repro(&repro, None, &cand_out, true);
        assert_eq!(res.status, CheckStatus::Failed);
        assert!(!res.detail.unwrap().contains("secret-counterexample"));
    }

    #[test]
    fn cargo_test_summary_parser() {
        let s = "test result: ok. 12 passed; 0 failed; 2 ignored; 0 measured; 0 filtered out";
        let c = parse_cargo_test_counts(s);
        assert_eq!(c.passed, 12);
        assert_eq!(c.failed, 0);
        assert_eq!(c.ignored, 2);
    }

    #[test]
    fn grade_all_suites_and_require_consistent_success() {
        let ok = "test result: ok. 1 passed; 0 failed; 0 ignored";
        let two = format!("{ok}\r\n{ok}");
        assert_eq!(
            grade_test_summary(&two, 2).unwrap(),
            "2 passed, 0 failed, 0 ignored"
        );
        for failure in [
            "test result: FAILED. 0 passed; 1 failed; 0 ignored",
            "test result: FAILED. 1 passed; 0 failed; 0 ignored",
            "test result: ok. 2 passed; 1 failed; 0 ignored",
        ] {
            let output = format!("{ok}\n{failure}\n{ok}");
            let detail = grade_test_summary(&output, 1).unwrap_err();
            assert!(detail.starts_with(&TestCountHint::FailedTestSummary.detail(1)));
        }
    }

    #[test]
    fn missing_malformed_and_overflowing_summaries_cannot_supply_counts() {
        assert_eq!(
            grade_test_summary("no summary", 1),
            Err(TestCountHint::MissingTestSummary.detail(1))
        );
        let ok = "test result: ok. 1 passed; 0 failed; 0 ignored";
        for other in [
            "test result: private-sample",
            "test result: ok. 1 passed; 0 failed; 18446744073709551616 ignored",
            "test result: ok. 18446744073709551615 passed; 0 failed; 0 ignored",
            "test result: ok. 0 passed; 0 failed; 0 ignored test result: FAILED. 0 passed; 1 failed; 0 ignored",
        ] {
            let output = format!("{ok}\n{other}");
            assert_eq!(grade_test_summary(&output, 1), Err(TestCountHint::InvalidTestSummary.detail(1)));
        }
    }

    #[test]
    fn invalid_or_empty_repro_is_rejected_and_flaky_repeat_is_inconclusive() {
        let mut empty_repro = sample_repro(Visibility::Public);
        empty_repro.spec.argv.clear();
        assert!(validate_repro_for_oracle(&empty_repro).is_err());
        let rejected = grade_repro(&empty_repro, None, &[], true);
        assert_eq!(rejected.status, CheckStatus::PolicyDenied);
        assert_eq!(rejected.exit_code, ExitCode::PolicyDenied);

        let mut empty_id = sample_repro(Visibility::Public);
        empty_id.id = "  ".into();
        let rejected_id = grade_repro(&empty_id, None, &[], true);
        assert_eq!(rejected_id.exit_code, ExitCode::PolicyDenied);

        let repro = sample_repro(Visibility::Public);
        let flaky_outs = vec![
            leaf("repro:BUG-1:rep0", 0, "ok"),
            leaf("repro:BUG-1:rep1", 1, "boom"),
        ];
        let flaky = grade_repro(&repro, None, &flaky_outs, true);
        assert_eq!(flaky.status, CheckStatus::Inconclusive);
        assert_eq!(flaky.exit_code, ExitCode::Inconclusive);
    }

    #[test]
    fn mutation_and_pbt_plans_stamp_bounded_empirical_assurance() {
        let policy = Policy::default_offline();
        let repo = Path::new(".");
        let diff = Path::new("changes.diff");

        for lang in ["rust", "python"] {
            let mut_plan = plan_mutation_annotated(repo, lang, Some(diff), &policy).unwrap();
            assert_eq!(
                mut_plan.assurance_level,
                AssuranceLevel::BoundedEmpiricalAssurance
            );
            assert_ne!(mut_plan.assurance_level, AssuranceLevel::FormalProof);
            assert_eq!(mut_plan.scope, "diff_scoped");
            let json = serde_json::to_value(&mut_plan).unwrap();
            assert_eq!(json["assurance_level"], "bounded_empirical_assurance");

            let pbt_plan = plan_pbt_annotated(repo, lang, 42, &policy).unwrap();
            assert_eq!(
                pbt_plan.assurance_level,
                AssuranceLevel::BoundedEmpiricalAssurance
            );
            assert_ne!(pbt_plan.assurance_level, AssuranceLevel::FormalProof);
            let pbt_json = serde_json::to_value(&pbt_plan).unwrap();
            assert_eq!(pbt_json["assurance_level"], "bounded_empirical_assurance");
        }
    }

    #[test]
    fn parse_shell_words_handles_quotes_and_escapes() {
        assert_eq!(
            parse_shell_words(r#"/usr/bin/cmp expected 'actual value' "two \"words\"""#).unwrap(),
            vec!["/usr/bin/cmp", "expected", "actual value", r#"two "words""#]
        );
        assert_eq!(
            parse_shell_words(r"python3 -c import\ sys").unwrap(),
            vec!["python3", "-c", "import sys"]
        );
        assert_eq!(parse_shell_words("echo ''").unwrap(), vec!["echo", ""]);
        assert_eq!(parse_shell_words("echo \\\n").unwrap(), vec!["echo"]);
        assert_eq!(
            parse_shell_words("echo \\\n foo").unwrap(),
            vec!["echo", "foo"]
        );
        assert!(parse_shell_words("echo 'unclosed").is_err());
        assert!(parse_shell_words("echo \"unclosed").is_err());
        assert!(parse_shell_words("echo \\").is_err());
        assert!(parse_shell_words("   ").is_err());
    }
}
