//! Cross-crate library integration and contract-hardening adversarial tests (M10).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use ev::init::{init_policy, InitOptions};
use ev::verify::{run_quiet, Options};
use ev_assemble::{assemble_from_dir, result_code, verify_bundle_file, AssembleOptions};
use ev_contract::{
    now_rfc3339, AssuranceLevel, AuthorKind, Binding, CheckResult, CheckStatus, EvalSplit,
    EvalSplitKind, ExecutionMode, ExitCode, InTotoStatement, ModelSpec, OracleRules, Policy, Repro,
    ReproControl, ReproSpec, ResourceLimits, RunLedgerEntry, SpecKind, StrategyManifest,
    TokenBreakdown, TrustDomain, TrustLevel, Verdict, Visibility, CORTEX_SCHEMA_VERSION,
};
use ev_exec::LeafOutput;
use ev_oracle::{grade_repro, grade_with_flaky_quarantine, parse_shell_words, plan_repro};
use ev_tier0::git_util::git_tree_hash;
use ev_tier0::{run_tier0_to_dir, Tier0RunOptions};

fn git(repo: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .expect("git exec");
    assert!(
        out.status.success(),
        "git {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn init_git_repo_with_policy(policy_toml: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    git(dir.path(), &["init", "-b", "main"]);
    git(dir.path(), &["config", "user.email", "m10@example.com"]);
    git(dir.path(), &["config", "user.name", "M10 Tester"]);
    fs::write(
        dir.path().join("src_lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
    )
    .unwrap();
    fs::write(dir.path().join("policy.toml"), policy_toml).unwrap();
    git(dir.path(), &["add", "."]);
    git(dir.path(), &["commit", "-m", "base"]);
    dir
}

fn commit_all(repo: &Path, msg: &str) {
    git(repo, &["add", "."]);
    git(repo, &["commit", "-m", msg]);
}

fn find_workspace_bin(name: &str) -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(target_dir) = exe.parent().and_then(|p| p.parent()) {
            let candidate = target_dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    let fallback = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/debug")
        .join(name);
    fallback.is_file().then_some(fallback)
}

fn sample_model_spec(model_id: &str) -> ModelSpec {
    ModelSpec {
        provider: "anthropic".into(),
        model_id: model_id.into(),
        snapshot_date: "2026-12-01".into(),
        effort: "medium".into(),
        rate_card_sha256: "a".repeat(64),
        cache_discount_ratio: 0.25,
    }
}

fn sample_ledger_entry(run_id: &str, model_id: &str, exit_code: u8) -> RunLedgerEntry {
    RunLedgerEntry {
        schema_version: CORTEX_SCHEMA_VERSION.into(),
        run_id: run_id.into(),
        parent_run_id: None,
        job: "verify".into(),
        recorded_at: "2026-12-27T04:00:00Z".into(),
        model_spec: sample_model_spec(model_id),
        token_breakdown: TokenBreakdown {
            uncached_in: 1_000,
            cached_in: 500,
            out: 250,
        },
        cost_usd: 0.05,
        rate_card_verified: true,
        wall_s: 1.5,
        human_review_minutes: 0.5,
        exit_code,
        trust: TrustLevel::VerifiedEmpiricalOutput,
        trust_domain: TrustDomain::Eval,
        assurance_level: AssuranceLevel::BoundedEmpiricalAssurance,
        strategy_sha256: "b".repeat(64),
        eval_split_id: "val-01".into(),
        budget_ref: "budget-1".into(),
        approval_ref: None,
        facets: BTreeMap::new(),
    }
}

#[test]
fn contract_validate_tightening_enforces_reserved_codes_costs_controls_and_scopes() {
    // 1. RunLedgerEntry::validate(): accepts all 7 reserved exit codes; rejects non-reserved, bad version, empty IDs, negative/NaN/Inf costs.
    for code in [0u8, 10, 20, 30, 40, 50, 60] {
        let valid = sample_ledger_entry("run-ok", "claude-sonnet-4-5", code);
        assert!(valid.validate().is_ok(), "reserved code {code} must pass");
    }
    for bad_code in [1u8, 2, 15, 42, 99, 255] {
        let bad = sample_ledger_entry("run-bad-code", "claude-sonnet-4-5", bad_code);
        assert!(
            bad.validate().is_err(),
            "non-reserved exit_code {bad_code} must fail"
        );
    }

    let mut bad_ver = sample_ledger_entry("run-ver", "claude-sonnet-4-5", 0);
    bad_ver.schema_version = "0.1".into();
    assert!(bad_ver.validate().is_err());

    for mutator in [
        (|e: &mut RunLedgerEntry| e.run_id = "  ".into()) as fn(&mut RunLedgerEntry),
        |e| e.job = String::new(),
        |e| e.recorded_at = String::new(),
        |e| e.strategy_sha256 = " ".into(),
        |e| e.eval_split_id = String::new(),
        |e| e.budget_ref = String::new(),
        |e| e.cost_usd = -0.001,
        |e| e.cost_usd = f64::NAN,
        |e| e.cost_usd = f64::INFINITY,
        |e| e.wall_s = -1.0,
        |e| e.wall_s = f64::NEG_INFINITY,
        |e| e.human_review_minutes = -0.1,
        |e| e.human_review_minutes = f64::NAN,
    ] {
        let mut entry = sample_ledger_entry("run-x", "m1", 0);
        mutator(&mut entry);
        assert!(entry.validate().is_err());
    }

    // 2. StrategyManifest::validate() and EvalSplit::validate().
    let strat = StrategyManifest {
        schema_version: CORTEX_SCHEMA_VERSION.into(),
        strategy_id: "strat-m10".into(),
        parent_sha256: None,
        created_at: "2026-12-27T04:00:00Z".into(),
        model_spec: sample_model_spec("m1"),
        verifier_tier: "tier1".into(),
        knobs: BTreeMap::new(),
        prompt_sha256: "c".repeat(64),
        routing_policy: "static".into(),
    };
    assert!(strat.validate().is_ok());

    for mutator in [
        (|s: &mut StrategyManifest| s.schema_version = "0.1".into()) as fn(&mut StrategyManifest),
        |s| s.strategy_id = "  ".into(),
        |s| s.created_at = String::new(),
        |s| s.verifier_tier = String::new(),
        |s| s.prompt_sha256 = String::new(),
        |s| s.routing_policy = " ".into(),
        |s| s.model_spec.cache_discount_ratio = -0.05,
        |s| s.model_spec.cache_discount_ratio = f64::NAN,
    ] {
        let mut bad = strat.clone();
        mutator(&mut bad);
        assert!(bad.validate().is_err());
    }

    let split = EvalSplit {
        split_id: "val-m10".into(),
        kind: EvalSplitKind::Val,
        corpus_sha256: "d".repeat(64),
        access_budget: 3,
        access_count: 0,
        retired_at: None,
        contamination_risk: "low".into(),
        repos: vec!["repo-a".into()],
    };
    assert!(split.validate().is_ok());
    for mutator in [
        (|sp: &mut EvalSplit| sp.split_id = " ".into()) as fn(&mut EvalSplit),
        |sp| sp.corpus_sha256 = String::new(),
        |sp| sp.contamination_risk = String::new(),
    ] {
        let mut bad = split.clone();
        mutator(&mut bad);
        assert!(bad.validate().is_err());
    }

    // 3. Repro::validate(): rejects empty control id/argv on Human and Ci authors, rejects bad mutation_scope, accepts SHA-256 base_sha.
    for author in [AuthorKind::Human, AuthorKind::Ci] {
        let valid_repro = Repro {
            schema_version: "0.1".into(),
            id: "BUG-M10".into(),
            base_sha: "e".repeat(64), // SHA-256 commit ID
            author_kind: author,
            execution_mode: ExecutionMode::BlackBox,
            visibility: Visibility::Public,
            spec: ReproSpec {
                kind: SpecKind::DeclarativeHttpOrCli,
                comment: None,
                argv: vec!["./app".into(), "--check".into()],
                stdin: String::new(),
                expect_exit: 0,
                expect_stdout_contains: None,
                expect_stderr_contains: None,
            },
            controls: vec![ReproControl {
                id: "ctrl-1".into(),
                argv: vec!["./app".into(), "--ok".into()],
                stdin: String::new(),
                expect_exit: 0,
                expect_stdout_contains: None,
                expect_stderr_contains: None,
            }],
            oracle_rules: OracleRules::default(),
        };
        assert!(valid_repro.validate().is_ok());

        let mut empty_ctrl_id = valid_repro.clone();
        empty_ctrl_id.controls[0].id = "   ".into();
        assert!(
            empty_ctrl_id.validate().is_err(),
            "{author:?} empty control id must fail"
        );

        let mut empty_ctrl_argv = valid_repro.clone();
        empty_ctrl_argv.controls[0].argv.clear();
        assert!(
            empty_ctrl_argv.validate().is_err(),
            "{author:?} empty control argv must fail"
        );

        let mut empty_spec_argv = valid_repro.clone();
        empty_spec_argv.spec.argv.clear();
        assert!(
            empty_spec_argv.validate().is_err(),
            "{author:?} empty spec argv must fail"
        );

        for bad_scope in ["everything", "partial", ""] {
            let mut bad = valid_repro.clone();
            bad.oracle_rules.mutation_scope = bad_scope.into();
            assert!(bad.validate().is_err(), "bad scope '{bad_scope}' must fail");
        }
        for ok_scope in ["diff_only", "full", "none"] {
            let mut ok = valid_repro.clone();
            ok.oracle_rules.mutation_scope = ok_scope.into();
            assert!(ok.validate().is_ok(), "scope '{ok_scope}' must pass");
        }
    }
}

#[test]
fn ev_init_policy_and_verify_options_constructors() {
    // 1. Auto-probe a Rust workspace and write a valid policy.toml.
    let rust_dir = tempfile::tempdir().unwrap();
    fs::create_dir_all(rust_dir.path().join("src")).unwrap();
    fs::write(
        rust_dir.path().join("Cargo.toml"),
        "[package]\nname = \"probe-demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(
        rust_dir.path().join("Cargo.lock"),
        "# lockfile\nversion = 3\n",
    )
    .unwrap();
    fs::write(
        rust_dir.path().join("src/lib.rs"),
        "pub fn ok() -> bool { true }\n#[test]\nfn it_works() { assert!(ok()); }\n",
    )
    .unwrap();
    let outcome = init_policy(InitOptions::new(rust_dir.path())).unwrap();
    assert_eq!(outcome.runner, "cargo");
    assert_eq!(outcome.policy.test_argv, vec!["cargo", "test", "--locked"]);
    let raw = fs::read_to_string(&outcome.policy_path).unwrap();
    let reparsed = Policy::from_toml_str(&raw).unwrap();
    assert_eq!(reparsed.test_argv, vec!["cargo", "test", "--locked"]);

    // 2. Refuse overwrite without altering existing policy.toml.
    let sentinel = "schema_version = \"0.1\"\n# keep-existing\n";
    fs::write(&outcome.policy_path, sentinel).unwrap();
    let err = init_policy(InitOptions {
        repo: rust_dir.path().to_path_buf(),
        test_cmd: Some("pytest -q".into()),
    })
    .unwrap_err();
    assert!(err.to_string().contains("Existing policies"));
    assert_eq!(fs::read_to_string(&outcome.policy_path).unwrap(), sentinel);

    // 3. Refuse symlinked policy.toml without clobbering external file.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let sym_dir = tempfile::tempdir().unwrap();
        let victim = rust_dir.path().join("victim.toml");
        fs::write(&victim, "victim-intact").unwrap();
        symlink(&victim, sym_dir.path().join("policy.toml")).unwrap();
        assert!(init_policy(InitOptions::new(sym_dir.path())).is_err());
        assert_eq!(fs::read_to_string(&victim).unwrap(), "victim-intact");
    }

    // 4. Options::new / Options::for_staged ergonomics + offline run_quiet.
    let repo = init_git_repo_with_policy(
        "schema_version = \"0.1\"\n[sandbox]\nbackend = \"none\"\nallow_unsafe_no_sandbox = true\n[required_checks]\ntier0_harness_diff = true\ntier0_secret_diff = true\ntier0_lockfile_diff = true\ntier1_affected_tests = false\n",
    );
    fs::write(
        repo.path().join("src_lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a.saturating_add(b) }\n",
    )
    .unwrap();
    commit_all(repo.path(), "candidate");

    let out_committed = tempfile::tempdir().unwrap();
    let mut opts = Options::new(repo.path(), "HEAD~1", "HEAD");
    assert_eq!(opts.base.as_deref(), Some("HEAD~1"));
    assert_eq!(opts.candidate, "HEAD");
    assert!(!opts.staged);
    opts.out_dir = out_committed.path().to_path_buf();
    opts.unsafe_no_sandbox = true;
    let res = run_quiet(opts).unwrap();
    assert_eq!(res.exit_code, ExitCode::Pass);
    assert_eq!(
        res.statement.unwrap().predicate.execution.aggregate_verdict,
        Verdict::Verified
    );

    // Stage an additional change and verify with Options::for_staged.
    fs::write(
        repo.path().join("src_lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a.wrapping_add(b) }\n",
    )
    .unwrap();
    git(repo.path(), &["add", "src_lib.rs"]);
    let out_staged = tempfile::tempdir().unwrap();
    let mut staged_opts = Options::for_staged(repo.path());
    assert!(staged_opts.staged);
    assert!(staged_opts.base.is_none());
    staged_opts.out_dir = out_staged.path().to_path_buf();
    staged_opts.unsafe_no_sandbox = true;
    let staged_res = run_quiet(staged_opts).unwrap();
    assert_eq!(staged_res.exit_code, ExitCode::Pass);
}

#[test]
fn tier0_to_dir_assemble_from_dir_and_verify_bundle_file() {
    let policy_toml = "schema_version = \"0.1\"\n[sandbox]\nbackend = \"none\"\nallow_unsafe_no_sandbox = true\n[required_checks]\ntier0_harness_diff = true\ntier0_secret_diff = true\ntier0_lockfile_diff = true\ntier1_affected_tests = false\n";
    let repo = init_git_repo_with_policy(policy_toml);
    fs::write(
        repo.path().join("src_lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a.saturating_add(b) }\n",
    )
    .unwrap();
    commit_all(repo.path(), "clean edit");

    let base_tree = git_tree_hash(repo.path(), "HEAD~1").unwrap();
    let cand_tree = git_tree_hash(repo.path(), "HEAD").unwrap();
    let work = tempfile::tempdir().unwrap();
    let reports_dir = work.path().join("reports");
    let evidence_out = work.path().join("bundle/evidence.json");

    let t0 = run_tier0_to_dir(Tier0RunOptions {
        repo: repo.path().to_path_buf(),
        base: "HEAD~1".into(),
        candidate: "HEAD".into(),
        out_dir: reports_dir.clone(),
        owner_policy: None,
        owner_repro: None,
        binding_file: None,
        unsafe_no_sandbox: true,
    })
    .unwrap();
    assert_eq!(t0.exit_code, ExitCode::Pass);
    assert!(reports_dir.join("binding.json").is_file());
    assert!(reports_dir.join("tier0-report.json").is_file());

    let assembled = assemble_from_dir(AssembleOptions {
        repo: repo.path().to_path_buf(),
        base: "HEAD~1".into(),
        candidate: "HEAD".into(),
        owner_policy: None,
        owner_repro: None,
        reports_dir,
        out: evidence_out.clone(),
        sandbox_mode: None,
    })
    .unwrap();
    assert_eq!(
        assembled.predicate.execution.aggregate_verdict,
        Verdict::Verified
    );
    assert_eq!(result_code(&assembled), ExitCode::Pass);

    // Verified bundle passes verify_bundle_file with exact tree hashes.
    let verified =
        verify_bundle_file(&evidence_out, Some(&base_tree), Some(&cand_tree), 1_048_576).unwrap();
    assert_eq!(
        verified.predicate.binding.run_id,
        assembled.predicate.binding.run_id
    );

    // Wrong tree hash fails closed.
    assert!(verify_bundle_file(
        &evidence_out,
        Some(&"0".repeat(40)),
        Some(&cand_tree),
        1_048_576,
    )
    .is_err());

    // Tampered evidence.json (mutated check status without matching predicate_digest) fails closed.
    let mut tampered: serde_json::Value =
        serde_json::from_slice(&fs::read(&evidence_out).unwrap()).unwrap();
    tampered["predicate"]["required_checks"][0]["status"] = serde_json::json!("failed");
    let tampered_path = work.path().join("bundle/tampered.json");
    fs::write(&tampered_path, serde_json::to_vec(&tampered).unwrap()).unwrap();
    assert!(verify_bundle_file(
        &tampered_path,
        Some(&base_tree),
        Some(&cand_tree),
        1_048_576
    )
    .is_err());

    // Expired bundle fails closed.
    let expired_binding = Binding {
        run_id: "run-expired".into(),
        nonce: "a".repeat(64),
        created_at: "2020-01-01T00:00:00Z".into(),
        ttl_seconds: 60,
        revocation_ref: None,
        base_tree_hash: base_tree.clone(),
        candidate_tree_hash: cand_tree.clone(),
        submodule_pins_digest: "0".repeat(64),
        policy_digest: "3".repeat(64),
        repro_digest: None,
        env_digest: None,
        toolchain_digest: "4".repeat(64),
        harness_digest: "5".repeat(64),
        audit_digest: "6".repeat(64),
        env_diff_digest: None,
        trace_digest: None,
    };
    let expired_stmt = InTotoStatement::build(
        &cand_tree,
        expired_binding,
        "none".into(),
        ResourceLimits::Unenforced,
        vec![CheckResult {
            id: "tier0_harness_diff".into(),
            tier: 0,
            required: true,
            status: CheckStatus::Pass,
            exit_code: ExitCode::Pass,
            assurance: ev_contract::Assurance::Deterministic,
            detail: None,
            duration_ms: Some(1),
        }],
        Default::default(),
        vec![],
        Default::default(),
        None,
        None,
        None,
    )
    .unwrap();
    let expired_path = work.path().join("bundle/expired.json");
    fs::write(&expired_path, serde_json::to_vec(&expired_stmt).unwrap()).unwrap();
    assert!(
        verify_bundle_file(&expired_path, Some(&base_tree), Some(&cand_tree), 1_048_576).is_err()
    );

    // Symlinked evidence.json fails closed (O_NOFOLLOW).
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let sym_path = work.path().join("bundle/sym-evidence.json");
        symlink(&evidence_out, &sym_path).unwrap();
        assert!(
            verify_bundle_file(&sym_path, Some(&base_tree), Some(&cand_tree), 1_048_576).is_err()
        );
    }
}

#[test]
fn oracle_plan_as_data_flow_and_flaky_quarantine() {
    let argv = parse_shell_words("./bin --msg 'hello world' --flag=\"a b\"").unwrap();
    assert_eq!(argv, vec!["./bin", "--msg", "hello world", "--flag=a b"]);
    assert!(parse_shell_words("./bin 'unterminated").is_err());
    assert!(parse_shell_words("./bin trailing\\").is_err());

    let repro = Repro {
        schema_version: "0.1".into(),
        id: "BUG-ORACLE".into(),
        base_sha: "1".repeat(40),
        author_kind: AuthorKind::Llm,
        execution_mode: ExecutionMode::BlackBox,
        visibility: Visibility::HeldOut,
        spec: ReproSpec {
            kind: SpecKind::DeclarativeHttpOrCli,
            comment: None,
            argv,
            stdin: String::new(),
            expect_exit: 0,
            expect_stdout_contains: Some("ok".into()),
            expect_stderr_contains: None,
        },
        controls: vec![ReproControl {
            id: "ctrl-main".into(),
            argv: vec!["./bin".into(), "--health".into()],
            stdin: String::new(),
            expect_exit: 0,
            expect_stdout_contains: Some("healthy".into()),
            expect_stderr_contains: None,
        }],
        oracle_rules: OracleRules::default(),
    };
    let plans = plan_repro(&repro, Path::new("."), &Policy::default_offline());
    assert_eq!(plans.len(), 3); // 2 repeat_count main plans + 1 control plan

    let make_out = |id: &str, code: i32, stdout: &[u8]| LeafOutput {
        id: id.into(),
        exit_code: Some(code),
        ev_exit_code: if code == 0 {
            ExitCode::Pass
        } else {
            ExitCode::CandidateFailed
        },
        stdout: stdout.to_vec(),
        stderr: vec![],
        stdout_truncated: false,
        stderr_truncated: false,
        timed_out: false,
        duration_ms: 4,
        sandbox_mode: "none".into(),
        resource_limits: ResourceLimits::Unenforced,
    };

    // Base outputs: repro fails (must_fail_on_base = true) and control passes.
    let base_outputs: Vec<LeafOutput> = plans
        .iter()
        .map(|p| {
            if p.id.starts_with("control:") {
                make_out(&p.id, 0, b"healthy")
            } else {
                make_out(&p.id, 1, b"bug")
            }
        })
        .collect();

    // Candidate outputs: all repro repeats pass and control passes -> Pass.
    let cand_pass_outputs: Vec<LeafOutput> = plans
        .iter()
        .map(|p| {
            if p.id.starts_with("control:") {
                make_out(&p.id, 0, b"healthy")
            } else {
                make_out(&p.id, 0, b"ok")
            }
        })
        .collect();

    let ok = grade_repro(&repro, Some(&base_outputs), &cand_pass_outputs, true);
    assert_eq!(ok.status, CheckStatus::Pass);
    assert_eq!(ok.exit_code, ExitCode::Pass);

    // Nondeterministic pass/fail across repeat_count -> Inconclusive (20).
    let mut cand_flaky_outputs = cand_pass_outputs.clone();
    cand_flaky_outputs[1] = make_out(&plans[1].id, 1, b"flaky-fail");
    let flaky_repro = grade_repro(&repro, Some(&base_outputs), &cand_flaky_outputs, true);
    assert_eq!(flaky_repro.status, CheckStatus::Inconclusive);
    assert_eq!(flaky_repro.exit_code, ExitCode::Inconclusive);

    // Also test grade_with_flaky_quarantine directly (fail run 1 + pass rerun 2 -> Inconclusive).
    let quarantined =
        grade_with_flaky_quarantine("tier1_affected_tests", true, false, Some(true), 12);
    assert_eq!(quarantined.status, CheckStatus::Inconclusive);
    assert_eq!(quarantined.exit_code, ExitCode::Inconclusive);
}

#[test]
fn review_warning_and_recover_path_count() {
    // Build a 17-file diff repo without "N paths checked" in detail so ev-review uses recover_path_count.
    let repo = tempfile::tempdir().unwrap();
    git(repo.path(), &["init", "-b", "main"]);
    git(repo.path(), &["config", "user.email", "rev@example.com"]);
    git(repo.path(), &["config", "user.name", "Rev"]);
    fs::write(repo.path().join("README.md"), "base\n").unwrap();
    git(repo.path(), &["add", "."]);
    git(repo.path(), &["commit", "-m", "base"]);
    for i in 0..16 {
        fs::write(repo.path().join(format!("f_{i:02}.txt")), "x\n").unwrap();
    }
    commit_all(repo.path(), "many files");

    let base_tree = git_tree_hash(repo.path(), "HEAD~1").unwrap();
    let cand_tree = git_tree_hash(repo.path(), "HEAD").unwrap();
    let binding = Binding {
        run_id: "run-rev".into(),
        nonce: "a".repeat(64),
        created_at: now_rfc3339(),
        ttl_seconds: 604_800,
        revocation_ref: None,
        base_tree_hash: base_tree,
        candidate_tree_hash: cand_tree.clone(),
        submodule_pins_digest: "0".repeat(64),
        policy_digest: "3".repeat(64),
        repro_digest: None,
        env_digest: None,
        toolchain_digest: "4".repeat(64),
        harness_digest: "5".repeat(64),
        audit_digest: "6".repeat(64),
        env_diff_digest: None,
        trace_digest: None,
    };
    let stmt = InTotoStatement::build(
        &cand_tree,
        binding,
        "none".into(),
        ResourceLimits::Unenforced,
        vec![CheckResult {
            id: "tier0_harness_diff".into(),
            tier: 0,
            required: true,
            status: CheckStatus::Pass,
            exit_code: ExitCode::Pass,
            assurance: ev_contract::Assurance::Deterministic,
            detail: Some("0 harness edits".into()),
            duration_ms: Some(1),
        }],
        Default::default(),
        vec![],
        Default::default(),
        None,
        None,
        None,
    )
    .unwrap();

    // Verify ev::review_warning emits PR-slice warning when file_count > 15.
    let warn = ev::review_warning(&stmt, Some(16)).expect("warning expected");
    assert!(warn.contains("16 paths"));

    // Verify ev-review CLI recovers the 16-path count from --repo via recover_path_count.
    if let Some(ev_review_bin) = find_workspace_bin("ev-review") {
        let tmp = tempfile::tempdir().unwrap();
        let ev_path = tmp.path().join("evidence.json");
        fs::write(&ev_path, serde_json::to_vec_pretty(&stmt).unwrap()).unwrap();
        let out = Command::new(ev_review_bin)
            .args([
                "render",
                ev_path.to_str().unwrap(),
                "--repo",
                repo.path().to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(out.status.success());
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("Diff touches 16 paths"),
            "expected recover_path_count warning in ev-review output, got: {stdout}"
        );
    }
}
