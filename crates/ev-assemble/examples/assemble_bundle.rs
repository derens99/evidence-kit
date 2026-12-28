//! Offline example assembling a `SubReport` into a Merkle-bound `InTotoStatement`
//! and verifying both the serialized envelope and `result_code`.

use ev_assemble::{assemble, result_code, ALL_REQUIRED_CHECK_IDS};
use ev_contract::{
    now_rfc3339, Binding, CheckResult, CheckStatus, ExitCode, InTotoStatement, Policy,
    ResourceLimits, SarifLog, SubReport, Verdict, SCHEMA_VERSION,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut policy = Policy::default_offline();
    policy.required_checks.tier1_affected_tests = false;

    let base_tree = "1".repeat(40);
    let candidate_tree = "2".repeat(40);
    let binding = Binding {
        run_id: "01JASSEMBLE01".into(),
        nonce: "b".repeat(64),
        created_at: now_rfc3339(),
        ttl_seconds: 3600,
        revocation_ref: None,
        base_tree_hash: base_tree.clone(),
        candidate_tree_hash: candidate_tree.clone(),
        submodule_pins_digest: "0".repeat(64),
        policy_digest: policy.digest()?,
        repro_digest: None,
        env_digest: None,
        toolchain_digest: "4".repeat(64),
        harness_digest: policy.harness_globs_digest()?,
        audit_digest: "6".repeat(64),
        env_diff_digest: None,
        trace_digest: None,
    };

    let checks = ALL_REQUIRED_CHECK_IDS
        .iter()
        .filter(|(id, _, _)| policy.is_required(id))
        .map(|&(id, tier, assurance)| CheckResult {
            id: id.into(),
            tier,
            required: true,
            status: CheckStatus::Pass,
            exit_code: ExitCode::Pass,
            assurance,
            detail: None,
            duration_ms: Some(5),
        })
        .collect();

    let subreport = SubReport {
        schema_version: SCHEMA_VERSION.into(),
        producer: "ev-tier0".into(),
        binding: binding.to_ref(),
        checks,
        coverage: None,
        unknowns: vec![],
        duration_ms: 5,
        tier: 0,
        sarif_path: None,
        trace_path: None,
    };

    let (stmt, _) = assemble(
        binding,
        &policy,
        "seatbelt".into(),
        ResourceLimits::Enforced,
        vec![subreport],
        SarifLog::empty(),
        vec![],
    )?;

    let bytes = serde_json::to_vec_pretty(&stmt)?;
    let verified = InTotoStatement::verify_bytes(
        &bytes,
        policy.budgets.max_artifact_bytes,
        Some(&base_tree),
        Some(&candidate_tree),
    )?;
    assert_eq!(
        verified.predicate.execution.aggregate_verdict,
        Verdict::Verified
    );
    assert_eq!(result_code(&verified), ExitCode::Pass);
    println!(
        "Assembled & verified evidence.json ({} bytes) verdict={:?} exit={}",
        bytes.len(),
        verified.predicate.execution.aggregate_verdict,
        result_code(&verified)
    );
    Ok(())
}
