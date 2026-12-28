//! Check the standalone host against real commits and a dirty working copy.
use ev_contract::{csprng_nonce_hex, CheckStatus, SubReport};
use ev_tier0::git_util::{git_stdout, git_tree_hash};
use std::{fs, path::PathBuf, process::Command};

struct Fixture(PathBuf);

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("ev-oracle-{}", csprng_nonce_hex().unwrap()));
        fs::create_dir(&path).unwrap();
        let repo = Self(path);
        repo.git(&["init", "-q"]);
        repo.git(&["config", "user.name", "Example"]);
        repo.git(&["config", "user.email", "example@example.invalid"]);
        repo.git(&["config", "commit.gpgsign", "false"]);
        let backend = if cfg!(target_os = "macos") {
            "seatbelt"
        } else {
            "nono"
        };
        repo.write(
            "policy.toml",
            &format!("schema_version = '0.1'\n[sandbox]\nbackend = '{backend}'\n"),
        );
        repo.write("expected", "correct");
        repo.write("actual", "wrong");
        repo.commit();
        repo
    }

    fn git(&self, args: &[&str]) -> String {
        git_stdout(&self.0, args).unwrap()
    }

    fn write(&self, name: &str, text: &str) {
        fs::write(self.0.join(name), text).unwrap();
    }

    fn commit(&self) {
        self.git(&["add", "."]);
        self.git(&["commit", "-qm", "fixture"]);
    }

    fn run(&self, candidate: &str, test: &str, exit: i32) -> SubReport {
        self.run_args(candidate, &["--test-cmd", test], exit)
    }

    fn run_args(&self, candidate: &str, args: &[&str], exit: i32) -> SubReport {
        let before = self.git(&["worktree", "list", "--porcelain"]);
        let result = Command::new(env!("CARGO_BIN_EXE_ev-oracle"))
            .current_dir(&self.0)
            .args([
                "run",
                "--base",
                "HEAD~1",
                "--candidate",
                candidate,
                "--check-base",
            ])
            .args(args)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(exit), "{result:?}");
        assert_eq!(self.git(&["worktree", "list", "--porcelain"]), before);
        let report: SubReport =
            serde_json::from_slice(&fs::read(self.0.join("out/oracle-report.json")).unwrap())
                .unwrap();
        assert_eq!(
            report.binding.base_tree_hash,
            git_tree_hash(&self.0, "HEAD~1").unwrap()
        );
        assert_eq!(
            report.binding.candidate_tree_hash,
            git_tree_hash(&self.0, candidate).unwrap()
        );
        report
    }
}

#[test]
fn standalone_grades_requested_commit_even_when_working_copy_disagrees() {
    let repo = Fixture::new();
    repo.write("actual", "correct");
    repo.commit();
    let compare = "/usr/bin/cmp expected actual";
    let broken = repo.run("HEAD~1", compare, 10);
    assert_eq!(broken.checks[0].status, CheckStatus::Failed);

    repo.write("actual", "local edit");
    repo.write("policy.toml", "invalid working copy");
    let good = repo.run("HEAD", compare, 0);
    assert_eq!(good.checks[0].status, CheckStatus::Pass);
    assert_eq!(
        fs::read_to_string(repo.0.join("actual")).unwrap(),
        "local edit"
    );
    assert_ne!(broken.binding.nonce, good.binding.nonce);
}

#[test]
fn standalone_retry_cannot_reuse_state_or_leave_writes_in_callers_tree() {
    let repo = Fixture::new();
    repo.write(
        "retry.sh",
        "if [ -f marker ]; then exit 0; fi\necho created > marker\nexit 1\n",
    );
    repo.commit();
    let result = repo.run("HEAD", "/bin/sh retry.sh", 10);
    assert_eq!(result.checks[0].status, CheckStatus::Failed);
    assert!(result.checks[0]
        .detail
        .as_deref()
        .unwrap()
        .contains("both attempts"));
    assert!(!repo.0.join("marker").exists());
}

#[test]
fn standalone_reproducer_compares_the_two_commits_with_separate_checkouts() {
    let repo = Fixture::new();
    let repro = serde_json::json!({
        "schema_version":"0.1", "id":"compare", "base_sha":repo.git(&["rev-parse","HEAD"]).trim(),
        "author_kind":"human", "execution_mode":"black_box", "visibility":"public",
        "spec":{"kind":"declarative_http_or_cli","argv":["/usr/bin/cmp","expected","actual"],"expect_exit":0}
    });
    repo.write("repro.json", &repro.to_string());
    repo.commit();
    repo.write("actual", "correct");
    repo.commit();
    repo.write("actual", "wrong");
    repo.write("repro.json", "invalid local copy");
    let result = repo.run("HEAD", "/usr/bin/cmp expected actual", 0);
    let check = result
        .checks
        .iter()
        .find(|c| c.id == "tier1_repro")
        .unwrap();
    assert_eq!(check.status, CheckStatus::Pass);
}

#[test]
fn later_writable_leaf_uses_original_commit_even_after_head_moves() {
    use ev_exec::{resolve_backend, run_leaf, LeafPlan};
    use ev_tier0::git_util::{load_base_pinned_policy, Checkout};

    let repo = Fixture::new();
    let (policy, _) = load_base_pinned_policy(&repo.0, "HEAD", None).unwrap();
    let backend = resolve_backend(&policy, false).unwrap();
    let checkout = Checkout::new(&repo.0, "HEAD").unwrap();
    let mut execute = checkout.isolate_writes(|plan| Ok(run_leaf(plan, &policy, backend)?));
    let mut plan = LeafPlan {
        id: "write".into(),
        argv: vec!["/bin/cp".into(), "expected".into(), "actual".into()],
        cwd: checkout.path.clone(),
        stdin: String::new(),
        read_only_paths: vec![checkout.path.clone()],
        writable_paths: vec![checkout.path.clone()],
        allow_network: false,
        env_overrides: vec![],
        timeout_ms: 5000,
        max_output_bytes: 1024,
    };
    assert_eq!(execute(&plan).unwrap().exit_code, Some(0));
    assert_eq!(
        fs::read_to_string(checkout.path.join("actual")).unwrap(),
        "correct"
    );

    // Neither the first leaf's edits nor the new HEAD belong in the next run.
    repo.write("actual", "later");
    repo.commit();
    plan.id = "read".into();
    plan.argv = vec!["/bin/cat".into(), "actual".into()];
    let output = execute(&plan).unwrap();
    assert_eq!(output.exit_code, Some(0));
    assert_eq!(output.stdout, b"wrong");
    assert_eq!(fs::read_to_string(repo.0.join("actual")).unwrap(), "later");
}

#[test]
fn base_command_preserves_arguments_and_refuses_a_cli_override() {
    let repo = Fixture::new();
    let policy = fs::read_to_string(repo.0.join("policy.toml")).unwrap();
    repo.write(
        "policy.toml",
        &format!("test_argv = ['/usr/bin/cmp', 'expected', 'actual value']\n{policy}"),
    );
    repo.commit();
    repo.write("actual value", "correct");
    repo.write("policy.toml", &policy);
    repo.commit();

    let result = Command::new(env!("CARGO_BIN_EXE_ev-oracle"))
        .current_dir(&repo.0)
        .args([
            "run",
            "--base",
            "HEAD~1",
            "--test-cmd",
            "/usr/bin/cmp expected actual",
        ])
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(30));
    assert!(String::from_utf8_lossy(&result.stderr).contains("test_argv"));
    assert!(!repo.0.join("out/oracle-report.json").exists());

    let report = repo.run_args("HEAD", &[], 0);
    assert_eq!(report.checks[0].status, CheckStatus::Pass);
}

#[test]
fn automatic_and_explicit_cargo_use_private_offline_directories() {
    let repo = Fixture::new();
    repo.write(
        "Cargo.toml",
        "[package]\nname='sample'\nversion='0.1.0'\nedition='2021'\n[lib]\npath='lib.rs'\n",
    );
    repo.commit();
    repo.write(
        "lib.rs",
        r#"
        #[test]
        fn offline() {
            use std::{env::var, path::PathBuf};
            let root = PathBuf::from(var("TMPDIR").unwrap());
            assert_eq!(var("CARGO_NET_OFFLINE").unwrap(), "true");
            assert_eq!(PathBuf::from(var("CARGO_HOME").unwrap()), root.join("cargo"));
            assert_eq!(PathBuf::from(var("CARGO_TARGET_DIR").unwrap()), root.join("target"));
        }
    "#,
    );
    repo.commit();
    for args in [&[][..], &["--test-cmd", "cargo test"]] {
        let report = repo.run_args("HEAD", args, 0);
        assert_eq!(
            report.checks[0].detail.as_deref(),
            Some("1 passed, 0 failed, 0 ignored")
        );
    }
    assert!(!repo.0.join("Cargo.lock").exists());
    assert!(!repo.0.join("target").exists());
}

#[test]
fn automatic_cargo_requires_the_committed_base_lockfile() {
    let repo = Fixture::new();
    repo.write(
        "Cargo.toml",
        "[package]\nname='sample'\nversion='0.1.0'\nedition='2021'\n[lib]\npath='lib.rs'\n",
    );
    repo.write("lib.rs", "#[test] fn sample() {}");
    repo.write(
        "Cargo.lock",
        "version = 3\n[[package]]\nname='sample'\nversion='0.1.0'\n",
    );
    repo.commit();
    repo.git(&["rm", "-q", "Cargo.lock"]);
    repo.commit();
    let report = repo.run_args("HEAD", &[], 10);
    assert_eq!(
        ev_contract::diagnostics::CargoSetupHint::from_check(&report.checks[0]),
        Some(ev_contract::diagnostics::CargoSetupHint::LockfileMismatch)
    );
}
