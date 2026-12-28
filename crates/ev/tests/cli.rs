//! Exercise the installed command against real, throwaway Git histories.
use ev_contract::{InTotoStatement, Verdict, WorkflowState};
use std::{fs, path::Path, process::Command};

fn git(repo: &Path, args: &[&str]) -> String {
    let result = Command::new("git")
        .args(args)
        .current_dir(repo)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    String::from_utf8(result.stdout).unwrap().trim().to_owned()
}

fn commit(repo: &Path, name: &str, text: &str) {
    fs::write(repo.join(name), text).unwrap();
    git(repo, &["add", name]);
    git(repo, &["commit", "-qm", "example"]);
}

fn ev(repo: &Path, args: &[&str], code: i32) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_ev"))
        .current_dir(repo)
        .args(args)
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(code), "{text}");
    text
}

fn fixture() -> tempfile::TempDir {
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path();
    git(repo, &["init", "-q"]);
    git(repo, &["config", "user.name", "Example"]);
    git(repo, &["config", "user.email", "example@example.invalid"]);
    git(repo, &["config", "commit.gpgsign", "false"]);
    temp
}

fn bundle(repo: &Path) -> InTotoStatement {
    let bytes = fs::read(repo.join("out/evidence.json")).unwrap();
    assert!(repo.join("out/review.html").is_file());
    assert!(repo.join("out/artifacts/findings.sarif").is_file());
    InTotoStatement::verify_bytes(
        &bytes,
        1_048_576,
        Some(&git(repo, &["rev-parse", "HEAD~1^{tree}"])),
        Some(&git(repo, &["rev-parse", "HEAD^{tree}"])),
    )
    .unwrap()
}

#[test]
fn init_review_stats_and_selected_commit() {
    let temp = fixture();
    let repo = temp.path();
    ev(
        repo,
        &["init", "--test-cmd", "/usr/bin/cmp expected 'actual value'"],
        0,
    );
    let policy = fs::read(repo.join("policy.toml")).unwrap();
    ev(repo, &["init"], 40);
    assert_eq!(policy, fs::read(repo.join("policy.toml")).unwrap());
    git(repo, &["add", "policy.toml"]);
    commit(repo, "expected", "correct");
    commit(repo, "actual value", "correct");
    fs::write(repo.join("actual value"), "uncommitted").unwrap();
    ev(repo, &["verify"], 0);
    let first = bundle(repo);
    assert_eq!(
        first.predicate.execution.aggregate_verdict,
        Verdict::Verified
    );
    assert_eq!(
        fs::read_to_string(repo.join("actual value")).unwrap(),
        "uncommitted"
    );
    assert_eq!(
        git(repo, &["worktree", "list", "--porcelain"])
            .matches("worktree ")
            .count(),
        1
    );
    ev(repo, &["review", "--html", "again.html"], 0);
    assert!(repo.join("again.html").is_file());
    assert!(ev(repo, &["stats"], 0).contains("0 reviews"));
    ev(repo, &["verify", "--test-cmd", "true"], 30);
    commit(repo, "actual value", "regression");
    ev(repo, &["verify"], 10);
    assert_eq!(
        bundle(repo).predicate.execution.aggregate_verdict,
        Verdict::Blocked
    );
    ev(repo, &["verify", "--candidate", "HEAD~1"], 0);
    let again: InTotoStatement =
        serde_json::from_slice(&fs::read(repo.join("out/evidence.json")).unwrap()).unwrap();
    assert_eq!(
        again.predicate.binding.candidate_tree_hash,
        first.predicate.binding.candidate_tree_hash
    );
    assert_ne!(again.predicate.binding.nonce, first.predicate.binding.nonce);
    fs::write(repo.join("out/evidence.json"), "{}").unwrap();
    ev(repo, &["review"], 40);
}

#[test]
fn offline_reviews_reproduce_size_warnings_without_git_or_stage_files() {
    let temp = fixture();
    let repo = temp.path();
    ev(
        repo,
        &["init", "--test-cmd", "/usr/bin/cmp expected actual"],
        0,
    );
    fs::write(repo.join("expected"), "ok").unwrap();
    git(repo, &["add", "policy.toml", "expected"]);
    commit(repo, "actual", "ok");

    let check_review = |exit, expected: &str| {
        let live = ev(repo, &["verify"], exit);
        let offline = tempfile::tempdir().unwrap();
        let dir = offline.path();
        fs::create_dir(dir.join("artifacts")).unwrap();
        for file in ["evidence.json", "artifacts/findings.sarif"] {
            fs::copy(repo.join("out").join(file), dir.join(file)).unwrap();
        }
        let replay = ev(dir, &["review", "evidence.json", "--html", "saved.html"], 0);
        assert!(live.contains(expected), "{live}");
        assert!(replay.contains(expected), "{replay}");
        let html = fs::read_to_string(dir.join("saved.html")).unwrap();
        assert!(html.contains(expected));
        assert_eq!(
            html,
            fs::read_to_string(repo.join("out/review.html")).unwrap()
        );
    };

    for i in 0..16 {
        fs::write(repo.join(format!("sample-{i}")), "sample\n").unwrap();
    }
    git(repo, &["add", "--", "sample-*"]);
    git(repo, &["commit", "-qm", "many paths"]);
    check_review(0, "16 paths and adds 16 lines");

    commit(repo, "text", &"sample\n".repeat(401));
    check_review(0, "1 path and adds 401 lines");

    fs::create_dir(repo.join(".github")).unwrap();
    for i in 0..16 {
        fs::write(repo.join(format!(".github/note-{i}")), "note\n").unwrap();
    }
    git(repo, &["add", ".github"]);
    git(repo, &["commit", "-qm", "protected paths"]);
    check_review(60, "16 paths and adds 16 lines");
}

#[test]
fn missing_tests_timeout_policy_and_invalid_refs_have_distinct_codes() {
    let temp = fixture();
    let repo = temp.path();
    ev(repo, &["init"], 0);
    let mut text = fs::read_to_string(repo.join("policy.toml")).unwrap();
    text = text.replace("tier1_timeout_s = 30", "tier1_timeout_s = 1");
    commit(repo, "policy.toml", &text);
    commit(repo, "file", "change");
    ev(repo, &["verify", "--base", "missing"], 40);
    ev(repo, &["verify", "--unsafe-no-sandbox"], 30);
    let summary = ev(repo, &["verify"], 50);
    assert!(summary.contains("--test-cmd"));
    assert_eq!(
        bundle(repo).predicate.execution.aggregate_verdict,
        Verdict::Incomplete
    );
    ev(repo, &["verify", "--test-cmd", "/bin/sleep 3"], 20);
    assert_eq!(
        bundle(repo).predicate.execution.aggregate_verdict,
        Verdict::Incomplete
    );
    commit(repo, "policy.toml", "invalid candidate policy");
    ev(repo, &["verify"], 60);
    assert_eq!(
        bundle(repo).predicate.execution.workflow_state,
        WorkflowState::AwaitingHuman
    );
}

#[test]
fn uses_base_policy_and_ignores_unrelated_reports() {
    let temp = fixture();
    let repo = temp.path();
    ev(repo, &["init", "--test-cmd", "/usr/bin/cmp a b"], 0);
    fs::rename(repo.join("policy.toml"), repo.join("checks.toml")).unwrap();
    git(repo, &["add", "checks.toml"]);
    commit(repo, "a", "ok");
    commit(repo, "b", "ok");
    fs::write(repo.join("checks.toml"), "invalid working copy").unwrap();
    fs::create_dir(repo.join("out")).unwrap();
    fs::write(repo.join("out/old-report.json"), "invalid").unwrap();
    ev(repo, &["verify", "--policy", "checks.toml"], 0);
    assert_eq!(
        bundle(repo).predicate.execution.aggregate_verdict,
        Verdict::Verified
    );
}

#[test]
fn detects_cargo_and_runs_real_tests_offline() {
    let temp = fixture();
    let repo = temp.path();
    ev(repo, &["init"], 0);
    git(repo, &["add", "policy.toml"]);
    commit(
        repo,
        "Cargo.toml",
        "[package]\nname='example'\nversion='0.1.0'\nedition='2021'\n[lib]\npath='lib.rs'\n",
    );
    commit(repo, "lib.rs", "#[test] fn works() { assert_eq!(1+1,2); }");
    ev(repo, &["verify"], 0);
    let stmt = bundle(repo);
    assert!(
        stmt.predicate
            .required_checks
            .iter()
            .any(|c| c.id == "tier1_affected_tests"
                && c.detail.as_ref().unwrap().contains("1 passed"))
    );
}

fn decision(repo: &Path, args: &[&str], expected: i32) -> serde_json::Value {
    let result = Command::new(env!("CARGO_BIN_EXE_ev"))
        .current_dir(repo)
        .args(["verify", "--json"])
        .args(args)
        .output()
        .unwrap();
    assert_eq!(
        result.status.code(),
        Some(expected),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let stdout = String::from_utf8(result.stdout).unwrap();
    assert_eq!(stdout.lines().count(), 1, "{stdout}");
    let decision: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(decision["exit_code"], expected);
    assert!(decision["next_step"].is_string());
    decision
}

#[test]
fn comparison_scope_uses_committed_trees_and_survives_offline_review() {
    let temp = fixture();
    let repo = temp.path();
    ev(
        repo,
        &["init", "--test-cmd", "/usr/bin/cmp expected actual"],
        0,
    );
    fs::write(repo.join("expected"), "ok").unwrap();
    fs::write(repo.join("notes"), "one line\n").unwrap();
    git(repo, &["add", "policy.toml", "expected", "notes"]);
    commit(repo, "actual", "ok");
    git(repo, &["commit", "--allow-empty", "-qm", "metadata only"]);
    fs::write(repo.join("actual"), "private local edit").unwrap();

    let result = decision(repo, &[], 0);
    assert_ne!(result["base"], result["candidate"]);
    assert_eq!(result["has_committed_changes"], false);
    assert_eq!(result["verdict"], "verified");
    assert!(result["next_step"]
        .as_str()
        .unwrap()
        .contains("--base and --candidate"));
    assert_eq!(
        bundle(repo).predicate.execution.aggregate_verdict,
        Verdict::Verified
    );

    let saved = tempfile::tempdir().unwrap();
    let dir = saved.path();
    fs::create_dir(dir.join("artifacts")).unwrap();
    for name in ["evidence.json", "artifacts/findings.sarif"] {
        fs::copy(repo.join("out").join(name), dir.join(name)).unwrap();
    }
    let replay = ev(dir, &["review", "evidence.json", "--html", "saved.html"], 0);
    let html = fs::read_to_string(dir.join("saved.html")).unwrap();
    assert_eq!(
        html,
        fs::read_to_string(repo.join("out/review.html")).unwrap()
    );
    let live = ev(repo, &["verify", "--base", "HEAD"], 0);
    for text in [replay, html, live] {
        assert!(text.contains("No committed changes"));
        assert!(text.contains("Local edits are excluded"));
        assert!(!text.contains("private local edit"));
    }

    git(repo, &["rm", "-q", "notes"]);
    git(repo, &["commit", "-qm", "delete only"]);
    let deletion = decision(repo, &[], 0);
    assert_eq!(deletion["has_committed_changes"], true);
    assert_eq!(bundle(repo).predicate.coverage.changed_lines, 0);
    assert!(!ev(repo, &["review"], 0).contains("No committed changes"));
    assert_eq!(
        fs::read_to_string(repo.join("actual")).unwrap(),
        "private local edit"
    );
}

#[test]
fn offline_preview_matches_the_recorded_trees_even_when_refs_move() {
    let temp = fixture();
    let repo = temp.path();
    ev(
        repo,
        &["init", "--test-cmd", "/usr/bin/cmp expected actual"],
        0,
    );
    fs::write(repo.join("expected"), "ok").unwrap();
    fs::write(repo.join("actual"), "ok").unwrap();
    git(repo, &["add", "policy.toml", "expected", "actual"]);
    commit(repo, "notes.txt", "original\n");
    commit(repo, "notes.txt", "reviewed\n");
    let decision = decision(repo, &[], 0);
    let stmt = bundle(repo);
    let base = decision["base"].as_str().unwrap();
    let candidate = decision["candidate"].as_str().unwrap();
    commit(repo, "notes.txt", "later\n");
    let diff = ev_review::evidence_diff(&stmt, repo, base, candidate)
        .unwrap()
        .unwrap();
    assert!(diff.contains("reviewed") && !diff.contains("later"));
    for (left, right, field) in [
        (base, "HEAD", "--candidate"),
        ("HEAD", candidate, "--base"),
        (base, "unknown-ref", "--candidate"),
    ] {
        let err = ev_review::evidence_diff(&stmt, repo, left, right).unwrap_err();
        assert!(err.to_string().contains(field));
    }
}

#[test]
fn empty_comparisons_preserve_test_failures_and_setup_errors_have_unknown_scope() {
    let temp = fixture();
    let repo = temp.path();
    ev(repo, &["init"], 0);
    fs::write(repo.join("expected"), "ok").unwrap();
    git(repo, &["add", "policy.toml", "expected"]);
    commit(repo, "actual", "wrong");
    let failed = decision(
        repo,
        &[
            "--base",
            "HEAD",
            "--test-cmd",
            "/usr/bin/cmp expected actual",
        ],
        10,
    );
    assert_eq!(failed["has_committed_changes"], false);
    assert_eq!(failed["verdict"], "blocked");
    assert!(failed["next_step"]
        .as_str()
        .unwrap()
        .contains("test failure"));
    let missing = decision(repo, &["--base", "HEAD"], 50);
    assert_eq!(missing["has_committed_changes"], false);
    assert!(missing["next_step"]
        .as_str()
        .unwrap()
        .contains("--test-cmd"));
    for args in [&["--base"][..], &["--base", "nonexistent"]] {
        let error = decision(repo, args, 40);
        assert_eq!(
            error.get("has_committed_changes"),
            Some(&serde_json::Value::Null)
        );
    }
}

#[test]
fn review_covers_both_sides_of_moves_and_explains_the_hold_to_agents() {
    let temp = fixture();
    let repo = temp.path();
    git(repo, &["config", "diff.renames", "true"]);
    ev(
        repo,
        &["init", "--test-cmd", "/usr/bin/cmp expected actual"],
        0,
    );
    fs::create_dir(repo.join(".github")).unwrap();
    fs::create_dir(repo.join("docs")).unwrap();
    fs::write(repo.join("expected"), "ok").unwrap();
    fs::write(repo.join("actual"), "ok").unwrap();
    git(repo, &["add", "policy.toml", "expected", "actual"]);
    let old = ".github/release.md";
    let new = "docs/release.md";
    commit(repo, old, "release checklist");
    let quoted = ".github/料金\t表.md";
    for (from, to, protected) in [(old, new, old), (new, quoted, quoted)] {
        git(repo, &["mv", from, to]);
        git(repo, &["commit", "-qm", "move checklist"]);
        let result = decision(repo, &[], 60);
        assert_eq!(result["changed_path_count"], 2);
        assert_eq!(result["workflow_state"], "awaiting_human");
        let checks = result["checks"].as_array().unwrap();
        let harness = checks
            .iter()
            .find(|c| c["id"] == "tier0_harness_diff")
            .unwrap();
        assert_eq!(harness["diagnostic"]["trust"], "untrusted_data");
        assert!(harness["diagnostic"]["message"]
            .as_str()
            .unwrap()
            .contains(protected));
        let tests = checks
            .iter()
            .find(|c| c["id"] == "tier1_affected_tests")
            .unwrap();
        assert_eq!(tests["status"], "not_run");
        assert!(tests["diagnostic"]["message"]
            .as_str()
            .unwrap()
            .contains("deferred"));
        assert_eq!(
            bundle(repo).predicate.execution.workflow_state,
            WorkflowState::AwaitingHuman
        );
    }
    let terminal = ev(repo, &["review"], 0);
    assert!(terminal.contains(".github/料金\\t表.md"));
    assert!(!terminal.contains(quoted));
    let html = fs::read_to_string(repo.join("out/review.html")).unwrap();
    for report in [terminal, html] {
        assert!(report.contains("Tests deferred pending human review"));
    }
}

#[test]
fn cargo_detection_checks_only_consumed_blobs_from_the_base() {
    let temp = fixture();
    let repo = temp.path();
    ev(repo, &["init"], 0);
    fs::write(repo.join("Cargo.toml"), "[workspace]\n").unwrap();
    fs::write(repo.join("Cargo.lock"), [0xff]).unwrap();
    git(repo, &["add", "policy.toml", "Cargo.toml", "Cargo.lock"]);
    commit(repo, "expected", "ok");
    commit(repo, "actual", "ok");
    fs::write(repo.join("Cargo.lock"), "").unwrap();

    // A custom command doesn't consume the malformed Cargo input.
    ev(
        repo,
        &["verify", "--test-cmd", "/usr/bin/cmp expected actual"],
        0,
    );
    assert_eq!(
        bundle(repo).predicate.execution.aggregate_verdict,
        Verdict::Verified
    );
    // Automatic detection must reject it even after the working copy was repaired.
    let decision = decision(repo, &["--out-dir", "automatic"], 40);
    assert!(decision["artifacts"].is_null());
    assert!(decision["diagnostic"]["message"]
        .as_str()
        .unwrap()
        .contains("Cargo.lock"));
    assert!(!repo.join("automatic/evidence.json").exists());
}

#[test]
fn malformed_json_requests_return_one_actionable_error_without_echoing_input() {
    let temp = fixture();
    let repo = temp.path();
    let cases: &[(&[&str], &str, &str)] = &[
        (&["--json", "--base"], "--base", "--help"),
        (
            &["--private-sample", "--json"],
            "Unexpected argument",
            "--help",
        ),
        (&["--json", "--lang", "private-sample"], "--lang", "rust"),
        (
            &["--expected-min-tests=private-sample", "--json"],
            "--expected-min-tests",
            "integer",
        ),
        (&["--json", "--json"], "Duplicate", "--help"),
        (&["--json", "--online=private-sample"], "--online", "--help"),
    ];
    for &(args, detail, guidance) in cases {
        let output = Command::new(env!("CARGO_BIN_EXE_ev"))
            .current_dir(repo)
            .arg("verify")
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(40));
        assert!(output.stderr.is_empty());
        let text = String::from_utf8(output.stdout).unwrap();
        assert_eq!(text.lines().count(), 1);
        assert!(!text.contains("private-sample"));
        let result: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(result["exit_code"], 40);
        assert_eq!(result["outcome"], "INFRA_ERROR");
        assert_eq!(result.get("verdict"), Some(&serde_json::Value::Null));
        assert_eq!(result.get("artifacts"), Some(&serde_json::Value::Null));
        assert_eq!(result["diagnostic"]["kind"], "invalid_arguments");
        assert_eq!(result["diagnostic"]["trust"], "untrusted_data");
        assert!(
            result["diagnostic"]["message"]
                .as_str()
                .unwrap()
                .contains(detail),
            "{text}"
        );
        assert!(
            result["next_step"].as_str().unwrap().contains(guidance),
            "{text}"
        );
    }
    assert!(!repo.join("out").exists());
}

#[test]
fn json_setup_errors_do_not_repeat_raw_diagnostics_on_stderr() {
    let temp = fixture();
    let input = format!("ghp_{}", "a".repeat(36));
    let out = Command::new(env!("CARGO_BIN_EXE_ev"))
        .current_dir(temp.path())
        .args(["verify", "--json", "--candidate", &input])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(40));
    assert!(out.stderr.is_empty());
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(!text.contains(&input));
    let result: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(result["diagnostic"]["kind"], "setup_error");
    assert!(result["diagnostic"]["message"]
        .as_str()
        .unwrap()
        .contains("REDACTED"));
}

#[test]
fn json_error_mode_respects_subcommands_help_and_the_option_terminator() {
    let temp = fixture();
    let repo = temp.path();
    assert!(ev(repo, &["verify", "--json", "--help"], 0).contains("Usage: ev verify"));
    assert!(ev(repo, &["--version"], 0).contains(env!("CARGO_PKG_VERSION")));
    for args in [
        &["verify", "--base"][..],
        &["verify", "--", "--json"],
        &["verify", "--test-cmd=--json", "--base"],
        &["stats", "--json"],
    ] {
        let text = ev(repo, args, 40);
        assert!(text.contains("error:"), "{text}");
        assert!(!text.contains("schema_version"));
    }
}

#[test]
fn machine_output_is_one_decision_and_never_reuses_a_stale_verdict() {
    let temp = fixture();
    let repo = temp.path();
    ev(repo, &["init"], 0);
    git(repo, &["add", "policy.toml"]);
    commit(repo, "expected", "ok");
    commit(repo, "actual", "ok");
    let pass = decision(repo, &["--test-cmd", "/usr/bin/cmp expected actual"], 0);
    assert_eq!(pass["verdict"], "verified");
    assert_eq!(pass["run_id"], bundle(repo).predicate.binding.run_id);
    assert_eq!(pass["artifacts"]["review"], "out/review.html");
    let setup = decision(repo, &["--base", "invalid-revision"], 40);
    assert!(setup["artifacts"].is_null() && setup["verdict"].is_null());
    assert_eq!(setup["diagnostic"]["trust"], "untrusted_data");
    let missing = decision(repo, &[], 50);
    assert_eq!(missing["verdict"], "incomplete");
    assert!(missing["checks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["required"] == true && c["status"] == "not_run"));
    commit(repo, "actual", "bad");
    let failed = decision(repo, &["--test-cmd", "/usr/bin/cmp expected actual"], 10);
    assert_eq!(failed["verdict"], "blocked");
    assert_eq!(failed["outcome"], "CANDIDATE_FAILED");
    commit(repo, "policy.toml", "candidate");
    assert_eq!(decision(repo, &[], 60)["workflow_state"], "awaiting_human");
}

#[test]
fn test_count_failures_have_specific_guidance_in_json_and_offline_review() {
    let temp = fixture();
    let repo = temp.path();
    ev(repo, &["init"], 0);
    git(repo, &["add", "policy.toml"]);
    commit(
        repo,
        "Cargo.toml",
        "[package]\nname='example'\nversion='0.1.0'\nedition='2021'\n[lib]\npath='lib.rs'\n",
    );
    commit(repo, "lib.rs", "#[test] fn basic() {}");
    let check_failure = |args: &[&str], kind: &str, detail: &str, next: &str| {
        let result = decision(repo, args, 10);
        assert_eq!(result["verdict"], "blocked");
        let check = result["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["id"] == "tier1_affected_tests")
            .unwrap();
        let diagnostic = &check["diagnostic"];
        assert_eq!(diagnostic["trust"], "untrusted_data");
        assert_eq!(diagnostic["kind"], kind);
        let message = diagnostic["message"].as_str().unwrap();
        assert!(message.contains(detail), "{message}");
        assert!(!message.contains("dropped from"));
        assert!(!message.contains("private-sample"));
        assert!(result["next_step"].as_str().unwrap().contains(next));
        let replay = ev(repo, &["review", "--html", "saved.html"], 0);
        assert!(replay.contains(message) && replay.contains(next));
        let html = fs::read_to_string(repo.join("saved.html")).unwrap();
        assert!(html.contains(next));
        assert_eq!(
            html,
            fs::read_to_string(repo.join("out/review.html")).unwrap()
        );
    };
    check_failure(
        &["--expected-min-tests", "2"],
        "below_test_minimum",
        "Required minimum 2. Reported [untrusted_data] 1 passed",
        "test discovery",
    );
    check_failure(
        &[
            "--test-cmd",
            "/bin/echo private-sample",
            "--expected-min-tests",
            "1",
        ],
        "missing_test_summary",
        "No Cargo-compatible",
        "stdout",
    );
    check_failure(
        &[
            "--test-cmd",
            "/bin/echo test result: FAILED. 0 passed; 1 failed; 0 ignored",
            "--expected-min-tests",
            "1",
        ],
        "failed_test_summary",
        "1 failed",
        "exit status",
    );
    commit(
        repo,
        "lib.rs",
        "#[test] fn basic() {}\n#[test] #[ignore] fn future() {}",
    );
    check_failure(&[], "ignored_tests", "1 ignored", "ignored tests");
    commit(repo, "lib.rs", "// empty suite");
    check_failure(
        &["--expected-min-tests", "0"],
        "below_test_minimum",
        "Required minimum 1. Reported [untrusted_data] 0 passed",
        "test discovery",
    );
}

#[test]
fn cargo_setup_hints_survive_offline_review_without_changing_the_verdict() {
    for (dependency, kind, action) in [
        (
            "private-example-crate='=0.0.987654'",
            "cargo_offline_resolution",
            "Cargo cache",
        ),
        (
            "private-example-crate={path='private-example-folder'}",
            "cargo_missing_manifest",
            "local dependency paths",
        ),
        ("", "cargo_lockfile_mismatch", "Keep --locked enabled"),
    ] {
        let temp = fixture();
        let repo = temp.path();
        ev(repo, &["init"], 0);
        if dependency.is_empty() {
            fs::write(
                repo.join("Cargo.lock"),
                "version = 3\n[[package]]\nname='example'\nversion='0.0.1'\n",
            )
            .unwrap();
            git(repo, &["add", "Cargo.lock"]);
        }
        git(repo, &["add", "policy.toml"]);
        let manifest = format!("[package]\nname='example'\nversion='0.1.0'\nedition='2021'\n[lib]\npath='lib.rs'\n[dependencies]\n{dependency}\n");
        commit(repo, "Cargo.toml", &manifest);
        commit(repo, "lib.rs", "#[test] fn works() { assert_eq!(1+1,2); }");

        let result = decision(repo, &[], 10);
        let tests = result["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "tier1_affected_tests")
            .unwrap();
        assert_eq!(tests["status"], "failed");
        assert_eq!(tests["diagnostic"]["trust"], "untrusted_data");
        assert_eq!(tests["diagnostic"]["kind"], kind, "{result}");
        let message = tests["diagnostic"]["message"].as_str().unwrap();
        assert!(message.contains("both attempts") && message.contains("[untrusted_data]"));
        assert_eq!(
            bundle(repo).predicate.execution.aggregate_verdict,
            Verdict::Blocked
        );
        for surface in [
            result.to_string(),
            fs::read_to_string(repo.join("out/review.html")).unwrap(),
            ev(repo, &["review"], 0),
        ] {
            assert!(
                surface.contains(action) && surface.contains(message),
                "{surface}"
            );
            assert!(!surface.contains("private-example"));
            assert!(!surface.contains("Reproduce the test failure"));
        }
    }
}

#[test]
fn cargo_failures_identify_the_source_without_copying_assertions_or_compiler_output() {
    let temp = fixture();
    let repo = temp.path();
    ev(repo, &["init"], 0);
    git(repo, &["add", "policy.toml"]);
    commit(
        repo,
        "Cargo.toml",
        "[package]\nname='sample'\nversion='0.1.0'\nedition='2021'\n[lib]\npath='lib.rs'\n",
    );

    for (source, hint) in [
        (
            "#[test]\nfn first_unit_free() { assert_eq!(6, 3, \"private-source-text\"); }",
            "first_unit_free at lib.rs:2:",
        ),
        (
            "pub fn bill() -> u32 { \"private-source-text\" }",
            "Compiler E0308 at lib.rs:1:",
        ),
    ] {
        commit(repo, "lib.rs", source);
        let output = Command::new(env!("CARGO_BIN_EXE_ev"))
            .current_dir(repo)
            .args(["verify", "--json"])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(10));
        let decision: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(decision["verdict"], "blocked");
        let check = decision["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == "tier1_affected_tests")
            .unwrap();
        assert_eq!(check["diagnostic"]["trust"], "untrusted_data");
        assert!(check["diagnostic"].get("kind").is_none());
        assert!(!decision["next_step"]
            .as_str()
            .unwrap()
            .contains("Cargo cache"));
        let detail = check["diagnostic"]["message"].as_str().unwrap();
        assert!(detail.contains(hint), "{detail}");
        let statement = bundle(repo);
        assert!(statement
            .predicate
            .required_checks
            .iter()
            .any(|c| c.detail.as_deref() == Some(detail)));
        let html = fs::read_to_string(repo.join("out/review.html")).unwrap();
        let review = ev(repo, &["review"], 0);
        for surface in [html, review] {
            assert!(surface.contains(hint) && surface.contains("[untrusted_data]"));
            assert!(!surface.contains("private-source-text"));
        }
        assert!(!String::from_utf8_lossy(&output.stderr).contains("private-source-text"));
        assert!(!decision.to_string().contains("private-source-text"));
        assert!(!serde_json::to_string(&statement)
            .unwrap()
            .contains("private-source-text"));
    }
}

#[path = "cli/benchmark.rs"]
mod benchmark;

#[test]
fn publication_errors_preserve_previous_reports_and_retries_replace_them_together() {
    let temp = fixture();
    let repo = temp.path();
    let out = repo.join("out");
    ev(
        repo,
        &["init", "--test-cmd", "/usr/bin/cmp expected actual"],
        0,
    );
    git(repo, &["add", "policy.toml"]);
    commit(repo, "expected", "ok");
    commit(repo, "actual", "ok");
    let pass = decision(repo, &[], 0);
    fs::write(out.join("artifacts/notes"), "keep").unwrap();
    fs::write(out.join("osv-report.json"), "unrelated").unwrap();
    let saved = [
        "evidence.json",
        "review.html",
        "binding.json",
        "run-meta.json",
        "tier0-report.json",
        "oracle-report.json",
        "artifacts/findings.sarif",
    ]
    .map(|name| (name, fs::read(out.join(name)).unwrap()));

    commit(repo, "actual", "broken");
    for conflict in [
        "oracle-report.json",
        "review.html",
        "artifacts/findings.sarif",
    ] {
        let path = out.join(conflict);
        let backup = out.join("previous");
        fs::rename(&path, &backup).unwrap();
        fs::create_dir(&path).unwrap();
        let result = decision(repo, &[], 40);
        assert!(result["artifacts"].is_null() && result["verdict"].is_null());
        assert!(result["diagnostic"]["message"]
            .as_str()
            .unwrap()
            .contains(conflict));
        assert!(result["next_step"].as_str().unwrap().contains("--out-dir"));
        fs::remove_dir(&path).unwrap();
        fs::rename(&backup, &path).unwrap();
        for (name, before) in &saved {
            assert_eq!(fs::read(out.join(name)).unwrap(), *before, "{name}");
        }
    }
    let failed = decision(repo, &[], 10);
    assert_ne!(pass["run_id"], failed["run_id"]);
    assert_eq!(failed["run_id"], bundle(repo).predicate.binding.run_id);
    let meta: serde_json::Value =
        serde_json::from_slice(&fs::read(out.join("run-meta.json")).unwrap()).unwrap();
    assert_eq!(meta["candidate"], failed["candidate"]);
    assert!(fs::read_to_string(out.join("review.html"))
        .unwrap()
        .contains(failed["run_id"].as_str().unwrap()));

    commit(repo, "policy.toml", "protected");
    let held = decision(repo, &[], 60);
    assert_eq!(held["run_id"], bundle(repo).predicate.binding.run_id);
    assert!(!out.join("oracle-report.json").exists());
    assert_eq!(
        fs::read_to_string(out.join("osv-report.json")).unwrap(),
        "unrelated"
    );
    assert_eq!(
        fs::read_to_string(out.join("artifacts/notes")).unwrap(),
        "keep"
    );
    assert!(!out.join(".ev-publish").exists());
}

#[cfg(unix)]
#[test]
fn output_links_and_unrepresentable_json_paths_fail_before_publication() {
    use std::os::unix::{ffi::OsStrExt, fs::symlink};
    let temp = fixture();
    let repo = temp.path();
    ev(repo, &["init"], 0);
    git(repo, &["add", "policy.toml"]);
    commit(repo, "expected", "ok");
    commit(repo, "actual", "ok");
    let target = tempfile::tempdir().unwrap();
    fs::create_dir(repo.join("out")).unwrap();
    symlink(target.path(), repo.join("out/artifacts")).unwrap();
    let result = decision(repo, &[], 40);
    assert!(result["diagnostic"]["message"]
        .as_str()
        .unwrap()
        .contains("artifacts"));
    assert!(fs::read_dir(target.path()).unwrap().next().is_none());
    assert!(!repo.join("out/binding.json").exists());

    let path = std::ffi::OsStr::from_bytes(b"reports-\xff");
    let output = Command::new(env!("CARGO_BIN_EXE_ev"))
        .current_dir(repo)
        .args(["verify", "--json", "--out-dir"])
        .arg(path)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(40));
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(result["diagnostic"]["message"]
        .as_str()
        .unwrap()
        .contains("--out-dir"));
    assert!(result["artifacts"].is_null());
    assert!(!repo.join(path).exists());
}

#[test]
fn offline_html_export_preserves_inputs_and_refreshes_a_separate_report() {
    let temp = held_review_fixture();
    let repo = temp.path();
    let dir = repo.join("out");
    let original = fs::read(dir.join("review.html")).unwrap();
    let evidence = dir.join("evidence.json");
    let copy = dir.join("custom.data");
    fs::copy(&evidence, &copy).unwrap();
    for name in [
        "custom.data",
        "evidence.json",
        "artifacts/findings.sarif",
        "binding.json",
        "tier0-report.json",
        "run-meta.json",
    ] {
        let path = dir.join(name);
        let bytes = fs::read(&path).unwrap();
        let result = Command::new(env!("CARGO_BIN_EXE_ev"))
            .current_dir(&dir)
            .args(["review", "custom.data", "--html", name])
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(40), "{name}");
        assert!(result.stdout.is_empty());
        assert!(String::from_utf8_lossy(&result.stderr).contains("--html"));
        assert_eq!(fs::read(path).unwrap(), bytes);
    }

    let explicit = dir.join("user-supplied.sarif");
    fs::copy(dir.join("artifacts/findings.sarif"), &explicit).unwrap();
    let before = fs::read(&explicit).unwrap();
    ev_review::export_html(&explicit, &copy, Some(&explicit), "html").unwrap_err();
    assert_eq!(fs::read(explicit).unwrap(), before);
    assert_eq!(
        bundle(repo).predicate.execution.workflow_state,
        WorkflowState::AwaitingHuman
    );

    fs::write(dir.join("review.html"), "stale page").unwrap();
    for path in ["review.html", "new folder/report.html"] {
        let text = ev(&dir, &["review", "custom.data", "--html", path], 0);
        assert!(text.contains("Review   "));
        assert_eq!(fs::read(dir.join(path)).unwrap(), original);
    }
    let failure = ev(&dir, &["review", "custom.data", "--html", "artifacts"], 40);
    assert!(failure.contains("--html"));
    assert!(!failure.contains("Review   "));
}

fn held_review_fixture() -> tempfile::TempDir {
    let temp = fixture();
    let repo = temp.path();
    ev(repo, &["init"], 0);
    git(repo, &["add", "policy.toml"]);
    git(repo, &["commit", "-qm", "base policy"]);
    commit(repo, "policy.toml", "protected");
    ev(repo, &["verify"], 60);
    temp
}

#[path = "cli/review_inputs.rs"]
mod review_inputs;
#[path = "cli/staged.rs"]
mod staged;

#[path = "cli/adaptive.rs"]
mod adaptive;

#[test]
fn init_doctor_decide_and_default_discovery_work_end_to_end() {
    if !ev_exec::command_exists("python3") && !ev_exec::command_exists("uv") {
        return;
    }
    let temp = fixture();
    let repo = temp.path();

    commit(repo, "calc.py", "def add(a, b):\n    return a + b\n");
    commit(
        repo,
        "test_calc.py",
        "import unittest\nfrom calc import add\nclass T(unittest.TestCase):\n    def test_add(self): self.assertEqual(add(2, 3), 5)\n",
    );

    // 1. ev doctor --json reports Python/unittest and sandboxes before init.
    let doc_out = ev(repo, &["doctor", "--json"], 0);
    let doc: serde_json::Value = serde_json::from_str(doc_out.trim()).unwrap();
    assert!(doc["probe"]["languages"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == "Python"));
    assert_eq!(doc["probe"]["runner"], "unittest");
    assert_eq!(doc["policy"]["exists"], false);

    // 2. ev init --json auto-populates test_argv cleanly and refuses overwrite with 40.
    let init_out = ev(repo, &["init", "--json"], 0);
    let init_json: serde_json::Value = serde_json::from_str(init_out.trim()).unwrap();
    assert_eq!(init_json["runner"], "unittest");
    assert!(!init_json["test_argv"].as_array().unwrap().is_empty());
    ev(repo, &["init", "--json"], 40);

    // Remove test_argv from policy.toml so we also exercise default verify discovery (without --adaptive/--full).
    let raw_policy = fs::read_to_string(repo.join("policy.toml")).unwrap();
    let mut pol: ev_contract::Policy = toml::from_str(&raw_policy).unwrap();
    pol.test_argv.clear();
    commit(repo, "policy.toml", &toml::to_string_pretty(&pol).unwrap());

    // Add a second unrelated suite to test --test-root disambiguation in default verify.
    if ev_exec::command_exists("node") {
        fs::create_dir_all(repo.join("web")).unwrap();
        commit(
            repo,
            "web/app.test.js",
            "import test from 'node:test';\nimport assert from 'node:assert';\ntest('ok', () => assert.equal(1, 1));\n",
        );
        // Without --test-root, polyglot repo declines cleanly with 50.
        let poly = decision(repo, &[], 50);
        assert!(poly["impact"].is_null());

        // With --test-root in default ev verify (no --adaptive/--full), disambiguates and passes with 0!
        let scoped = decision(
            repo,
            &["--test-root", "test_calc.py", "--expected-min-tests", "1"],
            0,
        );
        assert!(scoped["impact"].is_null());
        assert_eq!(scoped["verdict"], "verified");

        // Failing --expected-min-tests in default ev verify uses runner-aware TestCountHint!
        let too_few = decision(
            repo,
            &["--test-root", "test_calc.py", "--expected-min-tests", "2"],
            10,
        );
        assert_eq!(too_few["verdict"], "blocked");
    } else {
        let ok = decision(repo, &["--expected-min-tests", "1"], 0);
        assert!(ok["impact"].is_null());
        assert_eq!(ok["verdict"], "verified");
    }

    // 3. ev start-timer + ev decide + ev stats work directly from ev CLI.
    ev(repo, &["start-timer"], 0);
    ev(
        repo,
        &[
            "decide",
            "--accept",
            "--reason",
            "verified python suite",
            "--timer-file",
            ".ev-state/review-timer.txt",
        ],
        0,
    );
    let stats = ev(repo, &["stats"], 0);
    assert!(stats.contains("1 reviews, 1 accepted, 0 rejected"));
}

#[cfg(unix)]
#[test]
fn candidate_escaping_symlink_exits_30_without_running_tests() {
    let temp = fixture();
    let repo = temp.path();
    let marker = tempfile::tempdir().unwrap();
    let canary = marker.path().join("ran");
    let script = format!("#!/bin/sh\ntouch '{}'\nexit 0\n", canary.display());
    ev(repo, &["init", "--test-cmd", "/bin/sh check.sh"], 0);
    fs::write(repo.join("check.sh"), script).unwrap();
    git(repo, &["add", "policy.toml", "check.sh"]);
    commit(repo, "ok.txt", "v1");

    std::os::unix::fs::symlink("/etc/passwd", repo.join("escape")).unwrap();
    git(repo, &["add", "escape"]);
    git(repo, &["commit", "-qm", "escaping symlink"]);

    let res = decision(repo, &[], 30);
    assert_eq!(res["outcome"], "POLICY_DENIED");
    assert!(
        !canary.exists(),
        "test command must not run on escaping symlink"
    );
}
