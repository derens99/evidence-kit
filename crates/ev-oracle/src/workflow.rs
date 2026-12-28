//! Plan checks and grade outputs. Only the caller may launch a leaf.
use crate::{
    grade_repro, grade_test_summary, grade_with_flaky_quarantine, plan_mutation_annotated,
    plan_repro, validate_repro_for_oracle,
};
use anyhow::Result;
use ev_contract::{
    Assurance, Binding, CheckResult, CheckStatus, Coverage, ExitCode, Policy, Repro, SubReport,
};
use ev_exec::{LeafOutput, LeafPlan};
use std::path::Path;

/// Inputs required to evaluate Tier 1/2 oracle checks via [`evaluate`].
pub struct OracleInput<'a> {
    /// Detached candidate checkout directory.
    pub repo: &'a Path,
    /// Optional detached base checkout directory for red-on-base repro checks.
    pub base_dir: Option<&'a Path>,
    /// Base-pinned verification [`Policy`].
    pub policy: &'a Policy,
    /// Cryptographic run [`Binding`] echoed into the emitted [`SubReport`].
    pub binding: &'a Binding,
    /// Optional base-pinned [`Repro`] specification.
    pub repro: Option<&'a Repro>,
    /// Count of added/changed lines recorded in the [`SubReport`] coverage summary.
    pub changed_lines: u64,
    /// Optional test runner argv (base-pinned `test_argv`, CLI `--test-cmd`, or Cargo default).
    pub test_argv: Option<Vec<String>>,
    /// Optional minimum required effective test count.
    pub expected_min_tests: Option<u64>,
    /// Optional language hint for Tier 2 mutation tool selection (`"rust"`, `"python"`, `"js"`, `"ts"`).
    pub lang: Option<&'a str>,
}

/// Evaluate Tier 1/2 oracle checks using default Cargo summary semantics via caller-supplied `execute`.
pub fn evaluate(
    input: OracleInput<'_>,
    execute: impl FnMut(&LeafPlan) -> Result<LeafOutput>,
) -> Result<SubReport> {
    evaluate_with_runner_and_cwd(input, None, None, execute)
}

/// Evaluate Tier 1/2 checks for a specific discovered runner (`"pytest"`, `"go"`, `"cargo"`, etc.).
/// Passing `None`, `Some("custom")`, or `Some("cargo")` preserves Cargo summary semantics.
pub fn evaluate_for_runner(
    input: OracleInput<'_>,
    runner: Option<&str>,
    execute: impl FnMut(&LeafPlan) -> Result<LeafOutput>,
) -> Result<SubReport> {
    evaluate_with_runner_and_cwd(input, runner, None, execute)
}

/// Evaluate Tier 1/2 checks with an optional discovered runner and repo-relative subproject `cwd`.
pub fn evaluate_with_runner_and_cwd(
    input: OracleInput<'_>,
    runner: Option<&str>,
    subproject_root: Option<&str>,
    mut execute: impl FnMut(&LeafPlan) -> Result<LeafOutput>,
) -> Result<SubReport> {
    let OracleInput {
        repo,
        base_dir,
        policy,
        binding,
        repro,
        changed_lines,
        test_argv,
        expected_min_tests,
        lang,
    } = input;
    let mut checks = Vec::new();
    let mut unknowns = Vec::new();
    let mut total_ms = 0u64;

    // 1. Frozen repro execution if provided (with optional detached base worktree check).
    if let Some(repro) = repro {
        if let Err(err) = validate_repro_for_oracle(repro) {
            anyhow::bail!("invalid repro.json rejected by ev-oracle: {err}");
        }
        let base_outputs = if let Some(base) = base_dir {
            let mut captured = Vec::new();
            for plan in plan_repro(repro, base, policy) {
                let output = execute(&plan)?;
                total_ms += output.duration_ms;
                captured.push(output);
            }
            Some(captured)
        } else {
            None
        };

        let plans = plan_repro(repro, repo, policy);
        let mut outputs = Vec::new();
        for p in &plans {
            let o = execute(p)?;
            total_ms += o.duration_ms;
            outputs.push(o);
        }
        checks.push(grade_repro(
            repro,
            base_outputs.as_deref(),
            &outputs,
            policy.is_required("tier1_repro"),
        ));
    } else if policy.is_required("tier1_repro") {
        checks.push(CheckResult {
            id: "tier1_repro".into(),
            tier: 1,
            required: true,
            status: CheckStatus::NotRun,
            exit_code: ExitCode::Declined,
            assurance: Assurance::BlackBoxSeparateProcess,
            detail: Some("no base-pinned repro.json found".into()),
            duration_ms: Some(0),
        });
    }

    // 2. Affected test execution with flaky quarantine + effective test-count check.
    if let Some(argv) = test_argv {
        let cargo_test =
            matches!(argv.as_slice(), [bin, sub, ..] if bin == "cargo" && sub == "test");
        let discovered_non_cargo = runner
            .filter(|r| !r.trim().is_empty() && !r.eq_ignore_ascii_case("cargo") && *r != "custom");
        // Both hosts require at least one test for Cargo, even with an explicit zero.
        let expected_min_tests = if discovered_non_cargo.is_some() {
            expected_min_tests
        } else {
            expected_min_tests.max(cargo_test.then_some(1))
        };
        let cwd = match subproject_root.filter(|s| !s.is_empty()) {
            Some(sub) => {
                anyhow::ensure!(
                    Path::new(sub)
                        .components()
                        .all(|c| matches!(c, std::path::Component::Normal(_))),
                    "subproject_root must be a normal relative path"
                );
                repo.join(sub)
            }
            None => repo.to_path_buf(),
        };
        let plan = LeafPlan {
            id: "tier1-affected-tests".into(),
            argv,
            cwd,
            stdin: String::new(),
            read_only_paths: vec![repo.to_path_buf()],
            writable_paths: vec![repo.to_path_buf()],
            allow_network: false,
            env_overrides: vec![],
            timeout_ms: policy.budgets.tier1_timeout_s * 1000,
            max_output_bytes: policy.budgets.max_artifact_bytes,
        };
        let o1 = execute(&plan)?;
        total_ms += o1.duration_ms;
        let ok1 = !o1.timed_out && o1.exit_code == Some(0);
        let mut retry_timeout = false;
        let mut retry_output: Option<ev_exec::LeafOutput> = None;
        let mut check = if ok1 || o1.timed_out || policy.budgets.max_retries == 0 {
            grade_with_flaky_quarantine(
                "tier1_affected_tests",
                policy.is_required("tier1_affected_tests"),
                ok1,
                None,
                o1.duration_ms,
            )
        } else {
            let o2 = execute(&plan)?;
            total_ms += o2.duration_ms;
            retry_timeout = o2.timed_out;
            let ok2 = !o2.timed_out && o2.exit_code == Some(0);
            let dur = o1.duration_ms + o2.duration_ms;
            retry_output = Some(o2);
            grade_with_flaky_quarantine(
                "tier1_affected_tests",
                policy.is_required("tier1_affected_tests"),
                false,
                Some(ok2),
                dur,
            )
        };

        if !ok1 && policy.budgets.max_retries == 0 {
            check.detail = Some("test failed, retries disabled by policy".into());
        }
        if check.status == CheckStatus::Failed && !o1.timed_out && !retry_timeout {
            let mut combined = format!(
                "{}\n{}",
                String::from_utf8_lossy(&o1.stdout),
                String::from_utf8_lossy(&o1.stderr)
            );
            if let Some(ref o2) = retry_output {
                combined.push('\n');
                combined.push_str(&String::from_utf8_lossy(&o2.stdout));
                combined.push('\n');
                combined.push_str(&String::from_utf8_lossy(&o2.stderr));
            }
            if combined.contains("sandbox-exec: sandbox_apply: Operation not permitted")
                || combined.contains("sandbox_apply: Operation not permitted")
            {
                check.status = CheckStatus::Error;
                check.exit_code = ExitCode::InfraError;
                check.detail = Some(
                    "nested sandbox denied execution (sandbox-exec: Operation not permitted); disable inner sandboxing (e.g. swift test --disable-sandbox) or inspect sandbox policy"
                        .into(),
                );
            } else if combined.contains("fatal: not a git repository")
                || (combined.contains("rev-parse")
                    && combined.contains("git")
                    && combined.contains("exit status 128"))
            {
                check.status = CheckStatus::Inconclusive;
                check.exit_code = ExitCode::Inconclusive;
                check.detail = Some(
                    "test suite invoked git inside an isolated non-git snapshot (missing .git metadata); use a git-free test entrypoint or inspect snapshot requirements"
                        .into(),
                );
            }
        }
        let truncated = if discovered_non_cargo.is_some() {
            o1.stdout_truncated || o1.stderr_truncated
        } else {
            o1.stdout_truncated
        };
        if o1.timed_out || retry_timeout {
            check.status = CheckStatus::Timeout;
            check.exit_code = ExitCode::Inconclusive;
            check.detail = Some("test command timed out".into());
        } else if truncated && expected_min_tests.is_some() {
            check.status = CheckStatus::Inconclusive;
            check.exit_code = ExitCode::Inconclusive;
            check.detail = Some("test summary exceeded the output cap".into());
        } else if let (CheckStatus::Pass, Some(min_tests)) = (check.status, expected_min_tests) {
            let summary_res = if let Some(runner_name) = discovered_non_cargo {
                let combined = format!(
                    "{}\n{}",
                    String::from_utf8_lossy(&o1.stdout),
                    String::from_utf8_lossy(&o1.stderr)
                );
                crate::regression::grade_runner_summary(runner_name, &combined, min_tests)
            } else {
                let text = String::from_utf8_lossy(&o1.stdout);
                grade_test_summary(&text, min_tests)
            };
            check.detail = Some(match summary_res {
                Ok(summary) => summary,
                Err(reason) => {
                    check.status = CheckStatus::Failed;
                    check.exit_code = ExitCode::CandidateFailed;
                    reason
                }
            });
        }
        // Attach the first attempt's hints only after the independent verdict.
        if !ok1 && cargo_test {
            if let Some(hint) = crate::diagnostics::cargo_failure(&o1.stdout, &o1.stderr) {
                let detail = check.detail.get_or_insert_with(String::new);
                detail.push_str(ev_contract::diagnostics::FIRST_ATTEMPT_MARKER);
                detail.push_str(&hint);
            }
        }
        checks.push(check);
    } else if policy.is_required("tier1_affected_tests") {
        unknowns.push("tier1_affected_tests not executed (no --test-cmd supplied)".into());
        checks.push(CheckResult {
            id: "tier1_affected_tests".into(),
            tier: 1,
            required: policy.is_required("tier1_affected_tests"),
            status: CheckStatus::NotRun,
            exit_code: ExitCode::Declined,
            assurance: Assurance::BestEffortInProcess,
            detail: Some("no --test-cmd supplied".into()),
            duration_ms: Some(0),
        });
    }

    // 3. Optional mutation tool check (reports 50 DECLINED if tool missing).
    if let Some(l) = lang {
        let tool = match l {
            "rust" => "cargo-mutants",
            "python" => "mutmut",
            "js" | "ts" => "stryker",
            _ => "",
        };
        if tool.is_empty() || !ev_exec::command_exists(tool) {
            unknowns.push(format!(
                        "{tool} not installed; tier2_mutation declined (assurance_level=bounded_empirical_assurance)"
                    ));
            checks.push(CheckResult {
                id: "tier2_mutation".into(),
                tier: 2,
                required: policy.is_required("tier2_mutation"),
                status: CheckStatus::Declined,
                exit_code: ExitCode::Declined,
                assurance: Assurance::BestEffortInProcess,
                detail: Some(format!(
                    "{tool} not installed (assurance_level=bounded_empirical_assurance)"
                )),
                duration_ms: Some(0),
            });
        } else if let Some(mp) = plan_mutation_annotated(repo, l, None, policy) {
            let mo = execute(&mp.plan)?;
            total_ms += mo.duration_ms;
            checks.push(CheckResult {
                        id: "tier2_mutation".into(),
                        tier: 2,
                        required: policy.is_required("tier2_mutation"),
                        status: if mo.timed_out {
                            CheckStatus::Inconclusive
                        } else if mo.exit_code == Some(0) {
                            CheckStatus::Pass
                        } else {
                            CheckStatus::Failed
                        },
                        exit_code: if mo.timed_out {
                            ExitCode::Inconclusive
                        } else if mo.exit_code == Some(0) {
                            ExitCode::Pass
                        } else {
                            ExitCode::CandidateFailed
                        },
                        assurance: Assurance::BestEffortInProcess,
                        detail: Some(format!(
                            "mutation run exited {:?} (scope={}, assurance_level=bounded_empirical_assurance)",
                            mo.exit_code, mp.scope
                        )),
                        duration_ms: Some(mo.duration_ms),
                    });
        }
    }

    let report = SubReport {
        schema_version: ev_contract::SCHEMA_VERSION.into(),
        producer: "ev-oracle".into(),
        binding: binding.to_ref(),
        checks,
        coverage: Some(Coverage {
            changed_lines,
            ..Coverage::default()
        }),
        unknowns,
        duration_ms: total_ms,
        tier: 1,
        sarif_path: None,
        trace_path: None,
    };

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ev_contract::{diagnostics::TestCountHint, ResourceLimits};

    fn test_binding(policy: &Policy) -> Binding {
        Binding {
            run_id: "run-001".into(),
            nonce: "0".repeat(32),
            created_at: "2026-01-01T00:00:00Z".into(),
            ttl_seconds: 3600,
            revocation_ref: None,
            base_tree_hash: "a".repeat(40),
            candidate_tree_hash: "b".repeat(40),
            submodule_pins_digest: "c".repeat(64),
            policy_digest: policy.digest().unwrap(),
            repro_digest: None,
            env_digest: None,
            toolchain_digest: "d".repeat(64),
            harness_digest: policy.harness_globs_digest().unwrap(),
            audit_digest: "e".repeat(64),
            env_diff_digest: None,
            trace_digest: None,
        }
    }

    #[test]
    fn evaluate_for_runner_grades_non_cargo_and_preserves_cargo_and_custom() {
        let policy = Policy::default_offline();
        let binding = test_binding(&policy);
        let repo_root = Path::new("/tmp/ev-oracle-unit-repo");

        // Non-cargo runner grades combined stdout+stderr (e.g. unittest on stderr)
        let rep = evaluate_with_runner_and_cwd(
            OracleInput {
                repo: repo_root,
                base_dir: None,
                policy: &policy,
                binding: &binding,
                repro: None,
                changed_lines: 0,
                test_argv: Some(vec!["python3".into(), "-m".into(), "unittest".into()]),
                expected_min_tests: Some(2),
                lang: None,
            },
            Some("unittest"),
            Some("backend"),
            |plan| {
                assert_eq!(plan.cwd, repo_root.join("backend"));
                Ok(LeafOutput {
                    id: plan.id.clone(),
                    exit_code: Some(0),
                    ev_exit_code: ExitCode::Pass,
                    stdout: vec![],
                    stderr: b"Ran 2 tests in 0.01s\n\nOK\n".to_vec(),
                    stdout_truncated: false,
                    stderr_truncated: false,
                    timed_out: false,
                    duration_ms: 5,
                    sandbox_mode: "none".into(),
                    resource_limits: ResourceLimits::Unenforced,
                })
            },
        )
        .unwrap();
        let check = &rep.checks[0];
        assert_eq!(check.exit_code, ExitCode::Pass);
        assert_eq!(
            check.detail.as_deref(),
            Some("2 passed, 0 failed, 0 ignored")
        );

        // Missing summary on pytest emits pytest-specific TestCountHint
        let miss = evaluate_for_runner(
            OracleInput {
                repo: repo_root,
                base_dir: None,
                policy: &policy,
                binding: &binding,
                repro: None,
                changed_lines: 0,
                test_argv: Some(vec!["pytest".into()]),
                expected_min_tests: Some(1),
                lang: None,
            },
            Some("pytest"),
            |plan| {
                Ok(LeafOutput {
                    id: plan.id.clone(),
                    exit_code: Some(0),
                    ev_exit_code: ExitCode::Pass,
                    stdout: b"ok\n".to_vec(),
                    stderr: vec![],
                    stdout_truncated: false,
                    stderr_truncated: false,
                    timed_out: false,
                    duration_ms: 2,
                    sandbox_mode: "none".into(),
                    resource_limits: ResourceLimits::Unenforced,
                })
            },
        )
        .unwrap();
        assert_eq!(miss.checks[0].exit_code, ExitCode::CandidateFailed);
        assert_eq!(
            TestCountHint::from_check(&miss.checks[0]),
            Some(TestCountHint::MissingTestSummary)
        );
        assert_eq!(
            TestCountHint::runner_from_check(&miss.checks[0]),
            Some("pytest")
        );

        // Custom / None runner with expected_min_tests still requires Cargo-compatible summary
        let custom = evaluate_for_runner(
            OracleInput {
                repo: repo_root,
                base_dir: None,
                policy: &policy,
                binding: &binding,
                repro: None,
                changed_lines: 0,
                test_argv: Some(vec!["/bin/echo".into(), "private-sample".into()]),
                expected_min_tests: Some(1),
                lang: None,
            },
            Some("custom"),
            |plan| {
                Ok(LeafOutput {
                    id: plan.id.clone(),
                    exit_code: Some(0),
                    ev_exit_code: ExitCode::Pass,
                    stdout: b"private-sample\n".to_vec(),
                    stderr: vec![],
                    stdout_truncated: false,
                    stderr_truncated: false,
                    timed_out: false,
                    duration_ms: 2,
                    sandbox_mode: "none".into(),
                    resource_limits: ResourceLimits::Unenforced,
                })
            },
        )
        .unwrap();
        assert_eq!(custom.checks[0].exit_code, ExitCode::CandidateFailed);
        assert!(custom.checks[0]
            .detail
            .as_deref()
            .unwrap()
            .contains("No Cargo-compatible"));
    }

    #[test]
    fn classifies_nested_sandbox_and_non_git_snapshot_failures_honestly() {
        let dir = std::env::temp_dir();
        let repo_root = dir.as_path();
        let policy = Policy::default_offline();
        let binding = ev_contract::Binding {
            run_id: "r1".into(),
            nonce: "n1".into(),
            created_at: ev_contract::now_rfc3339(),
            ttl_seconds: 600,
            revocation_ref: None,
            base_tree_hash: "a".repeat(40),
            candidate_tree_hash: "b".repeat(40),
            submodule_pins_digest: "c".repeat(64),
            policy_digest: "d".repeat(64),
            repro_digest: None,
            env_digest: None,
            toolchain_digest: "e".repeat(64),
            harness_digest: "f".repeat(64),
            audit_digest: "0".repeat(64),
            env_diff_digest: None,
            trace_digest: None,
        };

        let nested = evaluate_for_runner(
            OracleInput {
                repo: repo_root,
                base_dir: None,
                policy: &policy,
                binding: &binding,
                repro: None,
                changed_lines: 0,
                test_argv: Some(vec!["swift".into(), "test".into()]),
                expected_min_tests: None,
                lang: None,
            },
            Some("SwiftPM"),
            |plan| {
                Ok(LeafOutput {
                    id: plan.id.clone(),
                    exit_code: Some(1),
                    ev_exit_code: ExitCode::CandidateFailed,
                    stdout: vec![],
                    stderr: b"sandbox-exec: sandbox_apply: Operation not permitted\n".to_vec(),
                    stdout_truncated: false,
                    stderr_truncated: false,
                    timed_out: false,
                    duration_ms: 5,
                    sandbox_mode: "nono".into(),
                    resource_limits: ResourceLimits::Unenforced,
                })
            },
        )
        .unwrap();
        assert_eq!(nested.checks[0].status, CheckStatus::Error);
        assert_eq!(nested.checks[0].exit_code, ExitCode::InfraError);

        let nogit = evaluate_for_runner(
            OracleInput {
                repo: repo_root,
                base_dir: None,
                policy: &policy,
                binding: &binding,
                repro: None,
                changed_lines: 0,
                test_argv: Some(vec!["python3".into(), "-m".into(), "unittest".into()]),
                expected_min_tests: None,
                lang: None,
            },
            Some("unittest"),
            |plan| {
                Ok(LeafOutput {
                    id: plan.id.clone(),
                    exit_code: Some(1),
                    ev_exit_code: ExitCode::CandidateFailed,
                    stdout: vec![],
                    stderr: b"subprocess.CalledProcessError: Command '['git', 'rev-parse', '--show-toplevel']' returned non-zero exit status 128.\n".to_vec(),
                    stdout_truncated: false,
                    stderr_truncated: false,
                    timed_out: false,
                    duration_ms: 5,
                    sandbox_mode: "nono".into(),
                    resource_limits: ResourceLimits::Unenforced,
                })
            },
        )
        .unwrap();
        assert_eq!(nogit.checks[0].status, CheckStatus::Inconclusive);
        assert_eq!(nogit.checks[0].exit_code, ExitCode::Inconclusive);
    }
}
