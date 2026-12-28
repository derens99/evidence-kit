//! Offline Plan-as-Data example demonstrating `plan_repro`, `grade_repro`,
//! `grade_with_flaky_quarantine`, and `parse_shell_words` without launching a sandbox.

use std::path::Path;

use ev_contract::{
    AuthorKind, CheckStatus, ExecutionMode, ExitCode, OracleRules, Policy, Repro, ReproControl,
    ReproSpec, ResourceLimits, SpecKind, Visibility,
};
use ev_exec::LeafOutput;
use ev_oracle::{grade_repro, grade_with_flaky_quarantine, parse_shell_words, plan_repro};

fn simulated_output(id: &str, exit_code: i32, stdout: &[u8]) -> LeafOutput {
    LeafOutput {
        id: id.to_owned(),
        exit_code: Some(exit_code),
        ev_exit_code: if exit_code == 0 {
            ExitCode::Pass
        } else {
            ExitCode::CandidateFailed
        },
        stdout: stdout.to_vec(),
        stderr: Vec::new(),
        stdout_truncated: false,
        stderr_truncated: false,
        timed_out: false,
        duration_ms: 4,
        sandbox_mode: "simulated".into(),
        resource_limits: ResourceLimits::Unenforced,
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let policy = Policy::default_offline();
    let argv = parse_shell_words("./app price --coupon 'SAVE10'")?;

    let repro = Repro {
        schema_version: "0.1".into(),
        id: "BUG-142".into(),
        base_sha: "0".repeat(40),
        author_kind: AuthorKind::Human,
        execution_mode: ExecutionMode::BlackBox,
        visibility: Visibility::HeldOut,
        spec: ReproSpec {
            kind: SpecKind::DeclarativeHttpOrCli,
            comment: Some("Apply SAVE10 discount without underflow".into()),
            argv,
            stdin: String::new(),
            expect_exit: 0,
            expect_stdout_contains: Some("total=90.00".into()),
            expect_stderr_contains: None,
        },
        controls: vec![ReproControl {
            id: "no-coupon".into(),
            argv: vec!["./app".into(), "price".into()],
            stdin: String::new(),
            expect_exit: 0,
            expect_stdout_contains: Some("total=100.00".into()),
            expect_stderr_contains: None,
        }],
        oracle_rules: OracleRules::default(),
    };

    let plans = plan_repro(&repro, Path::new("."), &policy);
    // Simulate red-on-base (with passing control) and green-on-candidate:
    let base_outputs: Vec<LeafOutput> = plans
        .iter()
        .map(|p| {
            if p.id.starts_with("control:") {
                simulated_output(&p.id, 0, b"total=100.00")
            } else {
                simulated_output(&p.id, 1, b"total=100.00")
            }
        })
        .collect();
    let cand_outputs: Vec<LeafOutput> = plans
        .iter()
        .map(|p| {
            if p.id.starts_with("control:") {
                simulated_output(&p.id, 0, b"total=100.00")
            } else {
                simulated_output(&p.id, 0, b"total=90.00")
            }
        })
        .collect();

    let repro_grade = grade_repro(&repro, Some(&base_outputs), &cand_outputs, true);
    assert_eq!(repro_grade.status, CheckStatus::Pass);
    assert_eq!(repro_grade.exit_code, ExitCode::Pass);

    let flaky = grade_with_flaky_quarantine("tier1_affected_tests", true, false, Some(true), 18);
    assert_eq!(flaky.status, CheckStatus::Inconclusive);
    assert_eq!(flaky.exit_code, ExitCode::Inconclusive);

    println!(
        "repro_grade={} flaky_quarantine={}",
        repro_grade.exit_code, flaky.exit_code
    );
    Ok(())
}
