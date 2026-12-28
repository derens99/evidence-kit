#![deny(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use ev_assemble::{assemble, load_subreports_from_dir, verdict_exit_code, ALL_REQUIRED_CHECK_IDS};
use ev_contract::{
    now_rfc3339, Assurance, Binding, CheckResult, CheckStatus, ExitCode, Policy, ResourceLimits,
    SarifLog, SubReport, Verdict, WorkflowState, SCHEMA_VERSION,
};

fn sample_binding() -> Binding {
    Binding {
        run_id: "01UNITTEST".into(),
        nonce: "a".repeat(64),
        created_at: now_rfc3339(),
        ttl_seconds: 3600,
        revocation_ref: None,
        base_tree_hash: "1".repeat(40),
        candidate_tree_hash: "2".repeat(40),
        submodule_pins_digest: "0".repeat(64),
        policy_digest: "3".repeat(64),
        repro_digest: None,
        env_digest: None,
        toolchain_digest: "4".repeat(64),
        harness_digest: "5".repeat(64),
        audit_digest: "6".repeat(64),
        env_diff_digest: None,
        trace_digest: None,
    }
}

fn check(
    id: &str,
    tier: u8,
    required: bool,
    status: CheckStatus,
    exit_code: ExitCode,
    assurance: Assurance,
) -> CheckResult {
    CheckResult {
        id: id.into(),
        tier,
        required,
        status,
        exit_code,
        assurance,
        detail: None,
        duration_ms: Some(10),
    }
}

fn subreport(producer: &str, tier: u8, binding: &Binding, checks: Vec<CheckResult>) -> SubReport {
    SubReport {
        schema_version: SCHEMA_VERSION.into(),
        producer: producer.into(),
        binding: binding.to_ref(),
        checks,
        coverage: None,
        unknowns: Vec::new(),
        duration_ms: 10,
        tier,
        sarif_path: None,
        trace_path: None,
    }
}

fn all_policy_required_passing(binding: &Binding, policy: &Policy) -> SubReport {
    let checks = ALL_REQUIRED_CHECK_IDS
        .iter()
        .filter(|(id, _, _)| policy.is_required(id))
        .map(|&(id, tier, assurance)| {
            check(id, tier, true, CheckStatus::Pass, ExitCode::Pass, assurance)
        })
        .collect();
    subreport("all-passing", 0, binding, checks)
}

fn unique_temp_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "ev-assemble-unit-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn assemble_all_required_passing_is_verified() {
    let binding = sample_binding();
    let policy = Policy::default_offline();
    let sr = all_policy_required_passing(&binding, &policy);

    let (stmt, _sarif) = assemble(
        binding,
        &policy,
        "nono".into(),
        ResourceLimits::Enforced,
        vec![sr],
        SarifLog::empty(),
        Vec::new(),
    )
    .expect("assemble should succeed");

    assert_eq!(
        stmt.predicate.execution.aggregate_verdict,
        Verdict::Verified
    );
    assert_eq!(
        stmt.predicate.execution.workflow_state,
        WorkflowState::Complete
    );
    assert_eq!(
        verdict_exit_code(stmt.predicate.execution.aggregate_verdict),
        ExitCode::Pass
    );
    assert!(stmt.verify(None, None).is_ok());
}

#[test]
fn assemble_rejects_mismatched_nonce() {
    let binding = sample_binding();
    let policy = Policy::default_offline();
    let mut sr = all_policy_required_passing(&binding, &policy);
    sr.binding.nonce = "b".repeat(64);

    let err = assemble(
        binding,
        &policy,
        "nono".into(),
        ResourceLimits::Enforced,
        vec![sr],
        SarifLog::empty(),
        Vec::new(),
    )
    .expect_err("mismatched nonce must be rejected");

    let msg = err.to_string();
    assert!(
        msg.contains("nonce"),
        "expected nonce mismatch error, got: {msg}"
    );
}

#[test]
fn assemble_rejects_mismatched_candidate_tree_hash() {
    let binding = sample_binding();
    let policy = Policy::default_offline();
    let mut sr = all_policy_required_passing(&binding, &policy);
    sr.binding.candidate_tree_hash = "f".repeat(40);

    let err = assemble(
        binding,
        &policy,
        "nono".into(),
        ResourceLimits::Enforced,
        vec![sr],
        SarifLog::empty(),
        Vec::new(),
    )
    .expect_err("mismatched candidate_tree_hash must be rejected");

    let msg = err.to_string();
    assert!(
        msg.contains("candidate_tree_hash"),
        "expected candidate_tree_hash mismatch error, got: {msg}"
    );
}

#[test]
fn assemble_reenforces_base_policy_required_flag() {
    let binding = sample_binding();
    let policy = Policy::default_offline();
    assert!(policy.is_required("tier1_affected_tests"));

    let mut sr = all_policy_required_passing(&binding, &policy);
    for c in &mut sr.checks {
        if c.id == "tier1_affected_tests" {
            // Attempt to downgrade a base-pinned required check to optional and fail it.
            c.required = false;
            c.status = CheckStatus::Failed;
            c.exit_code = ExitCode::CandidateFailed;
        }
    }

    let (stmt, _) = assemble(
        binding,
        &policy,
        "nono".into(),
        ResourceLimits::Enforced,
        vec![sr],
        SarifLog::empty(),
        Vec::new(),
    )
    .expect("assemble should succeed");

    let affected = stmt
        .predicate
        .required_checks
        .iter()
        .find(|c| c.id == "tier1_affected_tests")
        .expect("tier1_affected_tests must be present");
    assert!(
        affected.required,
        "base-pinned policy must keep tier1_affected_tests required"
    );
    assert_eq!(stmt.predicate.execution.aggregate_verdict, Verdict::Blocked);
}

#[test]
fn assemble_fills_missing_required_checks_as_not_run() {
    let binding = sample_binding();
    let policy = Policy::default_offline();
    assert!(policy.is_required("tier1_affected_tests"));

    // Provide only tier0_harness_diff; all other policy-required checks are missing.
    let sr = subreport(
        "partial-tier0",
        0,
        &binding,
        vec![check(
            "tier0_harness_diff",
            0,
            true,
            CheckStatus::Pass,
            ExitCode::Pass,
            Assurance::Deterministic,
        )],
    );

    let (stmt, _) = assemble(
        binding,
        &policy,
        "nono".into(),
        ResourceLimits::Enforced,
        vec![sr],
        SarifLog::empty(),
        Vec::new(),
    )
    .expect("assemble should succeed");

    let affected = stmt
        .predicate
        .required_checks
        .iter()
        .find(|c| c.id == "tier1_affected_tests")
        .expect("missing required check must be synthesized");
    assert!(affected.required);
    assert_eq!(affected.status, CheckStatus::NotRun);
    assert_eq!(affected.exit_code, ExitCode::Declined);
    assert_eq!(
        stmt.predicate.execution.aggregate_verdict,
        Verdict::Incomplete
    );
    assert_eq!(
        verdict_exit_code(stmt.predicate.execution.aggregate_verdict),
        ExitCode::Inconclusive
    );
    assert!(stmt
        .predicate
        .unknowns
        .iter()
        .any(|u| u.contains("tier1_affected_tests") && u.contains("not_run")));
}

#[test]
fn assemble_propagates_harness_modified_as_blocked_awaiting_human() {
    let binding = sample_binding();
    let policy = Policy::default_offline();
    let mut sr = all_policy_required_passing(&binding, &policy);
    for c in &mut sr.checks {
        if c.id == "tier0_harness_diff" {
            c.status = CheckStatus::HarnessModified;
            c.exit_code = ExitCode::HarnessModified;
            c.detail = Some("Cargo.toml modified".into());
        }
    }

    let (stmt, _) = assemble(
        binding,
        &policy,
        "nono".into(),
        ResourceLimits::Enforced,
        vec![sr],
        SarifLog::empty(),
        Vec::new(),
    )
    .expect("assemble should succeed");

    assert_eq!(stmt.predicate.execution.aggregate_verdict, Verdict::Blocked);
    assert_eq!(
        stmt.predicate.execution.workflow_state,
        WorkflowState::AwaitingHuman
    );
    assert_eq!(
        verdict_exit_code(stmt.predicate.execution.aggregate_verdict),
        ExitCode::CandidateFailed
    );
}

#[test]
fn load_subreports_from_dir_loads_matching_and_ignores_others() {
    let dir = unique_temp_dir("load-matching");
    let binding = sample_binding();
    let sr = subreport(
        "tier0",
        0,
        &binding,
        vec![check(
            "tier0_harness_diff",
            0,
            true,
            CheckStatus::Pass,
            ExitCode::Pass,
            Assurance::Deterministic,
        )],
    );
    let report_json = serde_json::to_vec(&sr).expect("serialize sub-report");
    fs::write(dir.join("tier0-report.json"), report_json).expect("write tier0-report.json");

    // Non-matching files (even containing invalid JSON) must be ignored.
    fs::write(dir.join("osv-check.json"), b"{not valid subreport").expect("write osv-check.json");
    fs::write(dir.join("binding.json"), b"{not valid subreport").expect("write binding.json");

    let (reports, sarif) = load_subreports_from_dir(&dir, 64 * 1024).expect("load should succeed");
    let _ = fs::remove_dir_all(&dir);

    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].producer, "tier0");
    assert_eq!(reports[0].checks.len(), 1);
    assert!(sarif.runs.is_empty());
}

#[test]
fn load_subreports_from_dir_rejects_oversized_subreport() {
    let dir = unique_temp_dir("oversized");
    let binding = sample_binding();
    let mut sr = subreport(
        "huge-tier0",
        0,
        &binding,
        vec![check(
            "tier0_harness_diff",
            0,
            true,
            CheckStatus::Pass,
            ExitCode::Pass,
            Assurance::Deterministic,
        )],
    );
    sr.unknowns.push("x".repeat(2048));
    let report_json = serde_json::to_vec(&sr).expect("serialize oversized sub-report");
    assert!(report_json.len() > 1024);

    fs::write(dir.join("huge-report.json"), report_json).expect("write huge-report.json");

    let err = load_subreports_from_dir(&dir, 1024).expect_err("oversized sub-report must fail");
    let _ = fs::remove_dir_all(&dir);

    let msg = err.to_string();
    assert!(
        msg.contains("max_artifact_bytes"),
        "expected max_artifact_bytes error, got: {msg}"
    );
}

#[test]
fn duplicate_check_ids_are_rejected_even_when_both_pass() {
    let binding = sample_binding();
    let policy = Policy::default_offline();
    let report = all_policy_required_passing(&binding, &policy);
    let error = assemble(
        binding,
        &policy,
        "nono".into(),
        ResourceLimits::Enforced,
        vec![report.clone(), report],
        SarifLog::empty(),
        vec![],
    )
    .unwrap_err();
    assert!(error.to_string().contains("duplicate check"));
}

#[test]
fn required_outcomes_retain_their_machine_readable_codes() {
    for status in [
        CheckStatus::Pass,
        CheckStatus::Failed,
        CheckStatus::Timeout,
        CheckStatus::PolicyDenied,
        CheckStatus::Error,
        CheckStatus::NotRun,
        CheckStatus::HarnessModified,
    ] {
        let binding = sample_binding();
        let policy = Policy::default_offline();
        let mut report = all_policy_required_passing(&binding, &policy);
        report.checks[0].status = status;
        report.checks[0].exit_code = status.default_exit_code();
        let (statement, _) = assemble(
            binding,
            &policy,
            "nono".into(),
            ResourceLimits::Enforced,
            vec![report],
            SarifLog::empty(),
            vec![],
        )
        .unwrap();
        assert_eq!(
            ev_assemble::result_code(&statement),
            status.default_exit_code()
        );
    }
}

#[test]
fn standalone_verification_requires_the_bound_sarif_json() {
    let dir = unique_temp_dir("bound-sarif");
    let evidence = dir.join("evidence.json");
    let report = dir.join(ev_contract::sarif::BUNDLE_SARIF);
    fs::create_dir(dir.join("artifacts")).unwrap();
    let binding = sample_binding();
    let policy = Policy::default_offline();
    let sr = all_policy_required_passing(&binding, &policy);
    let (mut stmt, log) = assemble(
        binding,
        &policy,
        "seatbelt".into(),
        ResourceLimits::Unenforced,
        vec![sr],
        SarifLog::with_run("example", "1", vec![]),
        vec![],
    )
    .unwrap();
    fs::write(&evidence, serde_json::to_vec(&stmt).unwrap()).unwrap();
    let verify = || {
        std::process::Command::new(env!("CARGO_BIN_EXE_ev-assemble"))
            .arg("--verify")
            .arg(&evidence)
            .output()
            .unwrap()
            .status
            .code()
    };
    assert_eq!(verify(), Some(40));
    let mut json = serde_json::to_value(log).unwrap();
    fs::write(&report, serde_json::to_vec_pretty(&json).unwrap()).unwrap();
    assert_eq!(verify(), Some(0));
    json["extra"] = true.into();
    fs::write(&report, serde_json::to_vec(&json).unwrap()).unwrap();
    assert_eq!(verify(), Some(40));
    stmt.predicate.findings_sarif_digest = None;
    stmt.predicate.predicate_digest = Some(stmt.recompute_predicate_digest().unwrap());
    assert!(stmt.verify(None, None).is_err());
    stmt.predicate.findings_sarif_ref = None;
    stmt.predicate.findings_sarif_digest = Some("a".repeat(64));
    stmt.predicate.predicate_digest = Some(stmt.recompute_predicate_digest().unwrap());
    assert!(stmt.verify(None, None).is_err());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn referenced_stage_findings_cannot_disappear_during_assembly() {
    let dir = unique_temp_dir("stage-sarif");
    let mut sr = all_policy_required_passing(&sample_binding(), &Policy::default_offline());
    sr.sarif_path = Some(ev_contract::sarif::BUNDLE_SARIF.into());
    fs::write(
        dir.join("tier0-report.json"),
        serde_json::to_vec(&sr).unwrap(),
    )
    .unwrap();
    fs::create_dir(dir.join("artifacts")).unwrap();
    assert!(load_subreports_from_dir(&dir, 4096).is_err());
    let report = dir.join(ev_contract::sarif::BUNDLE_SARIF);
    fs::write(&report, [b' '; 4097]).unwrap();
    assert!(load_subreports_from_dir(&dir, 4096).is_err());
    fs::write(
        &report,
        br#"{"$schema":"x","version":"2.1.0","runs":[],"runs":[]}"#,
    )
    .unwrap();
    assert!(load_subreports_from_dir(&dir, 4096).is_err());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn verify_bundle_file_and_assemble_from_dir_roundtrip() {
    use ev_assemble::{assemble_from_dir, verify_bundle_file, AssembleOptions};
    use std::process::Command;

    let repo_dir = unique_temp_dir("assemble-repo");
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(&repo_dir)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?} failed");
    };
    git(&["init"]);
    git(&["config", "user.email", "test@example.com"]);
    git(&["config", "user.name", "Test User"]);
    fs::write(
        repo_dir.join("policy.toml"),
        "schema_version = \"0.1\"\n[sandbox]\nbackend = \"none\"\nallow_unsafe_no_sandbox = true\n[required_checks]\ntier1_affected_tests = false\n",
    )
    .unwrap();
    git(&["add", "policy.toml"]);
    git(&["commit", "-m", "base"]);
    let base_sha = String::from_utf8(
        Command::new("git")
            .arg("-C")
            .arg(&repo_dir)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_string();

    fs::create_dir_all(repo_dir.join("src")).unwrap();
    fs::write(repo_dir.join("src/lib.rs"), "pub fn ok() -> u8 { 1 }\n").unwrap();
    git(&["add", "src/lib.rs"]);
    git(&["commit", "-m", "cand"]);
    let cand_sha = String::from_utf8(
        Command::new("git")
            .arg("-C")
            .arg(&repo_dir)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_string();

    let reports_dir = unique_temp_dir("assemble-reports");
    let out_file = reports_dir.join("evidence.json");
    let tier0_out = ev_tier0::run_tier0_to_dir(ev_tier0::Tier0RunOptions {
        repo: repo_dir.clone(),
        base: base_sha.clone(),
        candidate: cand_sha.clone(),
        out_dir: reports_dir.clone(),
        owner_policy: None,
        owner_repro: None,
        binding_file: None,
        unsafe_no_sandbox: true,
    })
    .unwrap_or_else(|_| {
        // Fallback if sandbox is not installed on CI: assemble without tier0_to_dir
        panic!("expected run_tier0_to_dir to succeed or use fallback")
    });
    assert_eq!(tier0_out.exit_code, ExitCode::Pass);

    let stmt = assemble_from_dir(AssembleOptions {
        repo: repo_dir.clone(),
        base: base_sha,
        candidate: cand_sha,
        owner_policy: None,
        owner_repro: None,
        reports_dir: reports_dir.clone(),
        out: out_file.clone(),
        sandbox_mode: None,
    })
    .expect("assemble_from_dir should succeed");
    assert_eq!(
        stmt.predicate.execution.aggregate_verdict,
        Verdict::Verified
    );

    let verified = verify_bundle_file(
        &out_file,
        Some(&stmt.predicate.binding.base_tree_hash),
        Some(&stmt.predicate.binding.candidate_tree_hash),
        1_048_576,
    )
    .expect("verify_bundle_file should succeed");
    assert_eq!(
        verified.predicate.execution.aggregate_verdict,
        Verdict::Verified
    );

    let _ = fs::remove_dir_all(&repo_dir);
    let _ = fs::remove_dir_all(&reports_dir);
}

#[test]
fn verify_bundle_file_rejects_directory_and_assemble_handles_bare_relative_out() {
    use ev_assemble::{assemble_from_dir, verify_bundle_file, AssembleOptions};
    use std::process::Command;

    if std::env::var_os("EV_ASSEMBLE_BARE_REL_CHILD").is_none() {
        let dir = unique_temp_dir("verify-dir-reject");
        let err = verify_bundle_file(&dir, None, None, 1_048_576)
            .expect_err("verify_bundle_file must reject a directory");
        assert!(
            matches!(
                err.downcast_ref::<ev_exec::ExecError>(),
                Some(ev_exec::ExecError::PolicyDenied(_))
            ),
            "expected PolicyDenied for directory, got: {err:#}"
        );
        let _ = fs::remove_dir_all(&dir);

        let cwd = unique_temp_dir("bare-rel-cwd");
        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "verify_bundle_file_rejects_directory_and_assemble_handles_bare_relative_out",
            ])
            .current_dir(&cwd)
            .env("EV_ASSEMBLE_BARE_REL_CHILD", "1")
            .status()
            .unwrap();
        assert!(status.success());
        assert!(cwd.join("evidence.json").is_file());
        let _ = fs::remove_dir_all(&cwd);
        return;
    }

    let repo_dir = unique_temp_dir("bare-rel-repo");
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(&repo_dir)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?} failed");
    };
    git(&["init"]);
    git(&["config", "user.email", "test@example.com"]);
    git(&["config", "user.name", "Test User"]);
    fs::write(
        repo_dir.join("policy.toml"),
        "schema_version = \"0.1\"\n[sandbox]\nbackend = \"none\"\nallow_unsafe_no_sandbox = true\n[required_checks]\ntier1_affected_tests = false\n",
    )
    .unwrap();
    git(&["add", "policy.toml"]);
    git(&["commit", "-m", "base"]);
    let base_sha = String::from_utf8(
        Command::new("git")
            .arg("-C")
            .arg(&repo_dir)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_string();

    fs::create_dir_all(repo_dir.join("src")).unwrap();
    fs::write(repo_dir.join("src/lib.rs"), "pub fn ok() -> u8 { 1 }\n").unwrap();
    git(&["add", "src/lib.rs"]);
    git(&["commit", "-m", "cand"]);
    let cand_sha = String::from_utf8(
        Command::new("git")
            .arg("-C")
            .arg(&repo_dir)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap()
    .trim()
    .to_string();

    let reports_dir = unique_temp_dir("bare-rel-reports");
    ev_tier0::run_tier0_to_dir(ev_tier0::Tier0RunOptions {
        repo: repo_dir.clone(),
        base: base_sha.clone(),
        candidate: cand_sha.clone(),
        out_dir: reports_dir.clone(),
        owner_policy: None,
        owner_repro: None,
        binding_file: None,
        unsafe_no_sandbox: true,
    })
    .unwrap();

    let stmt = assemble_from_dir(AssembleOptions {
        repo: repo_dir.clone(),
        base: base_sha,
        candidate: cand_sha,
        owner_policy: None,
        owner_repro: None,
        reports_dir: reports_dir.clone(),
        out: PathBuf::from("evidence.json"),
        sandbox_mode: None,
    })
    .expect("assemble_from_dir with bare relative out path should succeed");
    assert_eq!(
        stmt.predicate.execution.aggregate_verdict,
        Verdict::Verified
    );
    verify_bundle_file(
        std::path::Path::new("evidence.json"),
        Some(&stmt.predicate.binding.base_tree_hash),
        Some(&stmt.predicate.binding.candidate_tree_hash),
        1_048_576,
    )
    .expect("verify_bundle_file on bare relative path should succeed");

    let _ = fs::remove_dir_all(&repo_dir);
    let _ = fs::remove_dir_all(&reports_dir);
}
