//! Offline example demonstrating `Policy::from_toml_str`, `Repro::from_json_str`,
//! and building + strictly verifying an `InTotoStatement` Merkle evidence envelope.

use ev_contract::{
    parse_json_strict_no_dup_keys, Assurance, Binding, CheckResult, CheckStatus, Coverage,
    ExitCode, InTotoStatement, Policy, Repro, ResourceLimits, Roi, Verdict, WallClockMs,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let policy =
        Policy::from_toml_str(include_str!("../../../schemas/fixtures/valid-policy.toml"))?;
    let repro = Repro::from_json_str(include_str!("../../../schemas/fixtures/valid-repro.json"))?;

    let base_tree = "1".repeat(40);
    let candidate_tree = "2".repeat(40);

    let binding = Binding {
        run_id: "01JEXAMPLE001".into(),
        nonce: "b".repeat(64),
        created_at: "2026-12-27T04:00:00Z".into(),
        ttl_seconds: 604_800,
        revocation_ref: None,
        base_tree_hash: base_tree.clone(),
        candidate_tree_hash: candidate_tree.clone(),
        submodule_pins_digest: "0".repeat(64),
        policy_digest: policy.digest()?,
        repro_digest: Some(repro.digest()?),
        env_digest: None,
        toolchain_digest: "4".repeat(64),
        harness_digest: policy.harness_globs_digest()?,
        audit_digest: "6".repeat(64),
        env_diff_digest: None,
        trace_digest: None,
    };

    let checks = vec![
        CheckResult {
            id: "tier0_harness_diff".into(),
            tier: 0,
            required: true,
            status: CheckStatus::Pass,
            exit_code: ExitCode::Pass,
            assurance: Assurance::Deterministic,
            detail: None,
            duration_ms: Some(12),
        },
        CheckResult {
            id: "tier1_affected_tests".into(),
            tier: 1,
            required: true,
            status: CheckStatus::Pass,
            exit_code: ExitCode::Pass,
            assurance: Assurance::BlackBoxSeparateProcess,
            detail: None,
            duration_ms: Some(140),
        },
    ];

    let stmt = InTotoStatement::build(
        &candidate_tree,
        binding,
        policy.sandbox.backend.clone(),
        ResourceLimits::Enforced,
        checks,
        Coverage {
            changed_lines: 12,
            covered_changed_lines: 12,
            uncovered_branches: vec![],
            mutants_killed: None,
            mutants_survived: None,
            mutants_equivalent_or_inconclusive: None,
        },
        vec![],
        Roi {
            wall_clock_ms: WallClockMs {
                tier0: 12,
                tier1: 140,
                tier2: 0,
            },
            billed_usd: None,
            human_review_minutes: None,
        },
        None,
        None,
        None,
    )?;

    let encoded = serde_json::to_string_pretty(&stmt)?;
    let parsed_val = parse_json_strict_no_dup_keys(&encoded)?;
    let roundtrip: InTotoStatement = serde_json::from_value(parsed_val)?;
    roundtrip.verify_at(
        "2026-12-27T05:00:00Z",
        Some(&base_tree),
        Some(&candidate_tree),
    )?;

    assert_eq!(
        roundtrip.predicate.execution.aggregate_verdict,
        Verdict::Verified
    );
    println!(
        "Verified envelope run_id={} verdict={:?} predicate_digest={}",
        roundtrip.predicate.binding.run_id,
        roundtrip.predicate.execution.aggregate_verdict,
        roundtrip
            .predicate
            .predicate_digest
            .as_deref()
            .unwrap_or("<missing>")
    );
    Ok(())
}
