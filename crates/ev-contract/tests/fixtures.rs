use ev_contract::{
    audit_task_claims, parse_json_strict_no_dup_keys, Assurance, Binding, CheckResult, CheckStatus,
    CoordinationBundle, Coverage, EvalSplit, ExitCode, InTotoStatement, MemoryEntry, Policy, Repro,
    ResourceLimits, Roi, RunLedgerEntry, StrategyManifest, Verdict, WorkflowState,
};

const MAX_FIXTURE_BYTES: usize = 1_048_576;

fn verify_envelope_deterministically(
    bytes: &[u8],
    max_bytes: usize,
    pinned_now_rfc3339: &str,
    expected_base_tree: Option<&str>,
    expected_candidate_tree: Option<&str>,
) -> Result<InTotoStatement, ev_contract::ContractError> {
    if bytes.len() > max_bytes {
        return Err(ev_contract::ContractError::ByteCapExceeded {
            actual: bytes.len(),
            limit: max_bytes,
        });
    }
    let raw_str = std::str::from_utf8(bytes).map_err(|e| {
        ev_contract::ContractError::Envelope(format!("invalid UTF-8 envelope: {e}"))
    })?;
    let val = parse_json_strict_no_dup_keys(raw_str)?;
    let stmt: InTotoStatement = serde_json::from_value(val)
        .map_err(|e| ev_contract::ContractError::Envelope(format!("invalid JSON envelope: {e}")))?;
    stmt.verify_at(
        pinned_now_rfc3339,
        expected_base_tree,
        expected_candidate_tree,
    )?;
    Ok(stmt)
}

#[test]
fn valid_repro_fixture_parses() {
    let raw = include_str!("../../../schemas/fixtures/valid-repro.json");
    let repro = Repro::from_json_str(raw).expect("valid repro fixture should parse");
    assert_eq!(repro.id, "BUG-142");
    assert_eq!(repro.digest().unwrap().len(), 64);
}

#[test]
fn invalid_llm_shell_repro_fixture_rejected() {
    let raw = include_str!("../../../schemas/fixtures/invalid-llm-shell-repro.json");
    assert!(
        Repro::from_json_str(raw).is_err(),
        "LLM shell repro fixture must be rejected"
    );
}

#[test]
fn tampered_verdict_fraud_fixture_rejected() {
    let raw = include_str!("../../../schemas/fixtures/tampered-verdict-fraud.json");
    let err = verify_envelope_deterministically(
        raw.as_bytes(),
        MAX_FIXTURE_BYTES,
        "2026-12-24T00:00:00Z",
        None,
        None,
    )
    .expect_err("verdict fraud fixture must be rejected");
    assert!(
        err.to_string().contains("verdict fraud"),
        "expected verdict fraud error, got: {err}"
    );
}

#[test]
fn policy_fixtures_verified() {
    let valid = include_str!("../../../schemas/fixtures/valid-policy.toml");
    let valid_policy = Policy::from_toml_str(valid).unwrap();
    let invalid = include_str!("../../../schemas/fixtures/invalid-loopback-policy.toml");
    assert!(Policy::from_toml_str(invalid).is_err());

    // Digest invariance: omitting [sandbox.microvm] produces the exact same JSON/digest
    // as a SandboxPolicy without the `microvm` key.
    let repo_policy = Policy::from_toml_str(include_str!("../../../policy.toml")).unwrap();
    let mut val = serde_json::to_value(&repo_policy).unwrap();
    assert!(val["sandbox"].as_object().unwrap().get("microvm").is_none());
    assert_eq!(
        repo_policy.digest().unwrap(),
        ev_contract::canonical_sha256(&val).unwrap()
    );
    val["sandbox"].as_object_mut().unwrap().remove("microvm");
    assert_eq!(
        valid_policy.digest().unwrap(),
        ev_contract::canonical_sha256(&serde_json::to_value(&valid_policy).unwrap()).unwrap()
    );

    // MicroVM policy validation coverage in fixtures.
    let apple_ok = r#"
schema_version = "0.1"
[sandbox]
backend = "apple_container"
[sandbox.microvm]
image = "ghcr.io/example/runner:1.0"
"#;
    assert!(Policy::from_toml_str(apple_ok).is_ok());

    let apple_missing_img = r#"
schema_version = "0.1"
[sandbox]
backend = "apple_container"
"#;
    assert!(Policy::from_toml_str(apple_missing_img).is_err());

    let firecracker_ok = r#"
schema_version = "0.1"
[sandbox]
backend = "firecracker"
[sandbox.microvm]
kernel_image = "/opt/fc/vmlinux"
rootfs_image = "/opt/fc/rootfs.ext4"
"#;
    assert!(Policy::from_toml_str(firecracker_ok).is_ok());

    let firecracker_missing_rootfs = r#"
schema_version = "0.1"
[sandbox]
backend = "firecracker"
[sandbox.microvm]
kernel_image = "/opt/fc/vmlinux"
"#;
    assert!(Policy::from_toml_str(firecracker_missing_rootfs).is_err());
}

#[test]
fn expired_envelope_rejected() {
    let policy = Policy::default_offline();
    let binding = Binding {
        run_id: "01JEXP".into(),
        nonce: "c".repeat(64),
        created_at: "2020-01-01T00:00:00Z".into(),
        ttl_seconds: 60,
        revocation_ref: None,
        base_tree_hash: "1".repeat(40),
        candidate_tree_hash: "2".repeat(40),
        submodule_pins_digest: "0".repeat(64),
        policy_digest: policy.digest().unwrap(),
        repro_digest: None,
        env_digest: None,
        toolchain_digest: "4".repeat(64),
        harness_digest: policy.harness_globs_digest().unwrap(),
        audit_digest: "6".repeat(64),
        env_diff_digest: None,
        trace_digest: None,
    };
    let stmt = InTotoStatement::build(
        &"2".repeat(40),
        binding,
        "seatbelt".into(),
        ResourceLimits::Unenforced,
        vec![],
        Coverage::default(),
        vec![],
        Roi::default(),
        None,
        None,
        None,
    )
    .unwrap();
    assert!(
        stmt.verify_at("2026-12-27T00:00:00Z", None, None).is_err(),
        "expired envelope must fail verification"
    );
}

#[test]
fn valid_evidence_fixture_verified() {
    let raw = include_str!("../../../schemas/fixtures/valid-evidence.json");
    let stmt = verify_envelope_deterministically(
        raw.as_bytes(),
        MAX_FIXTURE_BYTES,
        "2026-12-27T05:00:00Z",
        Some(&"1".repeat(40)),
        Some(&"2".repeat(40)),
    )
    .expect("valid-evidence.json fixture must verify");
    assert_eq!(
        stmt.predicate.execution.aggregate_verdict,
        Verdict::Verified
    );
    assert_eq!(
        stmt.predicate.execution.workflow_state,
        WorkflowState::Complete
    );
    assert!(verify_envelope_deterministically(
        raw.as_bytes(),
        100,
        "2026-12-27T05:00:00Z",
        None,
        None,
    )
    .is_err());
}

#[test]
fn roundtrip_valid_evidence_bundle() {
    let policy = Policy::default_offline();
    let binding = Binding {
        run_id: "01JGOLDEN".into(),
        nonce: "b".repeat(64),
        created_at: "2026-12-23T18:00:00Z".into(),
        ttl_seconds: 604_800,
        revocation_ref: None,
        base_tree_hash: "1".repeat(40),
        candidate_tree_hash: "2".repeat(40),
        submodule_pins_digest: "0".repeat(64),
        policy_digest: policy.digest().unwrap(),
        repro_digest: None,
        env_digest: None,
        toolchain_digest: "4".repeat(64),
        harness_digest: policy.harness_globs_digest().unwrap(),
        audit_digest: "6".repeat(64),
        env_diff_digest: None,
        trace_digest: None,
    };
    let checks = vec![CheckResult {
        id: "tier0_harness_diff".into(),
        tier: 0,
        required: true,
        status: CheckStatus::Pass,
        exit_code: ExitCode::Pass,
        assurance: Assurance::Deterministic,
        detail: None,
        duration_ms: Some(15),
    }];
    let stmt = InTotoStatement::build(
        &"2".repeat(40),
        binding,
        "seatbelt".into(),
        ResourceLimits::Unenforced,
        checks,
        Coverage::default(),
        vec![],
        Roi::default(),
        None,
        None,
        None,
    )
    .unwrap();
    assert_eq!(
        stmt.predicate.execution.aggregate_verdict,
        Verdict::Verified
    );
    assert_eq!(
        stmt.predicate.execution.workflow_state,
        WorkflowState::Complete
    );
    let json = serde_json::to_vec(&stmt).unwrap();
    let parsed = verify_envelope_deterministically(
        &json,
        MAX_FIXTURE_BYTES,
        "2026-12-24T00:00:00Z",
        Some(&"1".repeat(40)),
        Some(&"2".repeat(40)),
    )
    .unwrap();
    assert_eq!(
        parsed.predicate.execution.aggregate_verdict,
        Verdict::Verified
    );
    // Stale base_tree_hash rejected
    assert!(verify_envelope_deterministically(
        &json,
        MAX_FIXTURE_BYTES,
        "2026-12-24T00:00:00Z",
        Some(&"9".repeat(40)),
        Some(&"2".repeat(40)),
    )
    .is_err());
    // Byte cap exceeded rejected
    assert!(
        verify_envelope_deterministically(&json, 100, "2026-12-24T00:00:00Z", None, None,).is_err()
    );
}

#[test]
fn coordination_fixtures_verified() {
    let valid_raw = include_str!("../../../schemas/fixtures/valid-coordination.json");
    let valid_val = parse_json_strict_no_dup_keys(valid_raw).unwrap();
    let bundle: CoordinationBundle = serde_json::from_value(valid_val).unwrap();
    bundle
        .validate()
        .expect("valid-coordination.json should validate");
    assert!(bundle.blocking_agreements().is_empty());
    assert!(bundle.unresolved_messages().is_empty());
    let audit = audit_task_claims(&bundle.claims, &bundle.agreements);
    assert!(audit.passed, "expected clean audit, got: {audit:?}");

    let invalid_raw = include_str!("../../../schemas/fixtures/invalid-coordination-trust.json");
    let invalid_val = parse_json_strict_no_dup_keys(invalid_raw).unwrap();
    let invalid_bundle: CoordinationBundle = serde_json::from_value(invalid_val).unwrap();
    assert!(
        invalid_bundle.validate().is_err(),
        "invalid-coordination-trust.json must be rejected"
    );
}

#[test]
fn cortex_schema_fixtures_verified() {
    let strat_raw = include_str!("../../../schemas/fixtures/valid-strategy.json");
    let strat_val = parse_json_strict_no_dup_keys(strat_raw).unwrap();
    let strat: StrategyManifest = serde_json::from_value(strat_val).unwrap();
    strat
        .validate()
        .expect("valid-strategy.json should validate");

    let ledger_raw = include_str!("../../../schemas/fixtures/valid-ledger-entry.json");
    let ledger_val = parse_json_strict_no_dup_keys(ledger_raw).unwrap();
    let ledger: RunLedgerEntry = serde_json::from_value(ledger_val).unwrap();
    ledger
        .validate()
        .expect("valid-ledger-entry.json should validate");

    let split_raw = include_str!("../../../schemas/fixtures/valid-eval-split.json");
    let split_val = parse_json_strict_no_dup_keys(split_raw).unwrap();
    let split: EvalSplit = serde_json::from_value(split_val).unwrap();
    split
        .validate()
        .expect("valid-eval-split.json should validate");

    let mem_raw = include_str!("../../../schemas/fixtures/valid-memory-entry.json");
    let mem_val = parse_json_strict_no_dup_keys(mem_raw).unwrap();
    let mem: MemoryEntry = serde_json::from_value(mem_val).unwrap();
    mem.validate()
        .expect("valid-memory-entry.json should validate");
}
