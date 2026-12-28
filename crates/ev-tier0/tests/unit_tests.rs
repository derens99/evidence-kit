use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;

use ev_contract::{
    diff_submodule_pins, BindingRef, CheckStatus, ExitCode, Policy, SubmodulePinChange,
};
use ev_exec::SandboxBackend;
use ev_tier0::git_util::{
    git_changed_files, git_commit_hash, git_diff_unified, git_tree_hash, load_base_pinned_policy,
    parse_added_lines, submodule_pins_digest, BaseFiles,
};
use ev_tier0::{run_tier0, tag_non_code_surfaces};
use tempfile::TempDir;

fn git(repo: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn init_temp_repo() -> TempDir {
    let dir = tempfile::tempdir().expect("create tempdir");
    let repo = dir.path();
    git(repo, &["init"]);
    git(repo, &["config", "user.email", "test@example.com"]);
    git(repo, &["config", "user.name", "Test User"]);
    dir
}

fn commit_file(repo: &Path, rel_path: &str, content: &str, msg: &str) -> String {
    let full = repo.join(rel_path);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(&full, content).expect("write file");
    git(repo, &["add", rel_path]);
    git(repo, &["commit", "-m", msg]);
    git_commit_hash(repo, "HEAD").expect("resolve HEAD commit")
}

#[test]
fn tag_non_code_surfaces_classifies_high_impact_and_ignores_rust() {
    let files = vec![
        "db/schema.sql".to_string(),
        "db/migrations/001_init.txt".to_string(),
        "infra/main.tf".to_string(),
        "infra/prod.tfvars".to_string(),
        "deploy/terraform/network.hcl".to_string(),
        ".github/workflows/ci.yml".to_string(),
        "config/settings.YAML".to_string(),
        "prompts/system_prompt.txt".to_string(),
        "AGENTS.md".to_string(),
        "sub/CLAUDE.md".to_string(),
        "crates/ev-tier0/src/lib.rs".to_string(),
        "src/main.rs".to_string(),
        "README.md".to_string(),
    ];

    let tags = tag_non_code_surfaces(&files);

    assert_eq!(
        tags,
        vec![
            "sql:db/schema.sql",
            "sql:db/migrations/001_init.txt",
            "iac:infra/main.tf",
            "iac:infra/prod.tfvars",
            "iac:deploy/terraform/network.hcl",
            "yaml:.github/workflows/ci.yml",
            "yaml:config/settings.YAML",
            "prompt:prompts/system_prompt.txt",
            "prompt:AGENTS.md",
            "prompt:sub/CLAUDE.md",
        ]
    );
    assert!(tags
        .iter()
        .all(|t| !t.contains(".rs") && !t.contains("README.md")));
}

#[test]
fn parse_added_lines_handles_multiple_hunks_transitions_and_deleted_files() {
    let diff = "\
diff --git a/src/alpha.rs b/src/alpha.rs
index 1111111..2222222 100644
--- a/src/alpha.rs
+++ b/src/alpha.rs
@@ -1,0 +2,2 @@
+let x = 1;
+let y = 2;
@@ -10,1 +12,1 @@
-let old = 0;
+let new_val = 42;
diff --git a/src/removed.rs b/src/removed.rs
deleted file mode 100644
index 3333333..0000000
--- a/src/removed.rs
+++ /dev/null
@@ -1,2 +0,0 @@
-fn dead_code() {}
-fn more_dead() {}
diff --git a/src/beta.rs b/src/beta.rs
new file mode 100644
index 0000000..4444444
--- /dev/null
+++ b/src/beta.rs
@@ -0,0 +1,2 @@
+pub fn beta() {}
+// trailing comment
";

    let added = parse_added_lines(diff);
    assert_eq!(added.len(), 5);

    assert_eq!(added[0].file, "src/alpha.rs");
    assert_eq!(added[0].line, 2);
    assert_eq!(added[0].content, "let x = 1;");

    assert_eq!(added[1].file, "src/alpha.rs");
    assert_eq!(added[1].line, 3);
    assert_eq!(added[1].content, "let y = 2;");

    assert_eq!(added[2].file, "src/alpha.rs");
    assert_eq!(added[2].line, 12);
    assert_eq!(added[2].content, "let new_val = 42;");

    assert_eq!(added[3].file, "src/beta.rs");
    assert_eq!(added[3].line, 1);
    assert_eq!(added[3].content, "pub fn beta() {}");

    assert_eq!(added[4].file, "src/beta.rs");
    assert_eq!(added[4].line, 2);
    assert_eq!(added[4].content, "// trailing comment");
}

#[test]
fn git_paths_and_added_lines_are_literal_across_diff_settings() {
    let dir = init_temp_repo();
    let repo = dir.path();
    let base = commit_file(repo, "readme", "base", "setup");
    let names = [
        " leading and trailing ",
        "docs/料金 表.sql",
        "docs/tab\tand\nnewline.md",
        "notes/\"quoted\".txt",
    ];
    for name in names {
        commit_file(repo, name, "++total;\nnext\n", "add example");
    }
    git(repo, &["config", "diff.noprefix", "true"]);
    for quoting in ["true", "false"] {
        git(repo, &["config", "core.quotePath", quoting]);
        let paths = git_changed_files(repo, &base, "HEAD").unwrap();
        let added = parse_added_lines(&git_diff_unified(repo, &base, "HEAD").unwrap());
        assert_eq!(paths.len(), names.len());
        assert_eq!(added.len(), 2 * names.len());
        for name in names {
            assert!(paths.iter().any(|path| path == name));
            let lines: Vec<_> = added
                .iter()
                .filter(|l| l.file == name)
                .map(|l| (l.line, l.content.as_str()))
                .collect();
            assert_eq!(lines, [(1, "++total;"), (2, "next")], "{name:?}");
        }
    }
}

#[test]
fn load_base_pinned_policy_ignores_weakened_candidate_policy() {
    let dir = init_temp_repo();
    let repo = dir.path();

    let strict_policy = r#"
schema_version = "0.1"
profile = "strict-base"

[budgets]
tier0_timeout_s = 17

[required_checks]
tier0_harness_diff = true
tier0_secret_diff = true
tier0_lockfile_diff = true
tier2_mutation = true

[harness]
use_default_globs = true
extra_globs = ["custom_harness/**"]
"#;
    let base_sha = commit_file(repo, "policy.toml", strict_policy, "base strict policy");

    let weakened_policy = r#"
schema_version = "0.1"
profile = "weakened-candidate"

[budgets]
tier0_timeout_s = 999

[required_checks]
tier0_harness_diff = false
tier0_secret_diff = false
tier0_lockfile_diff = false
tier2_mutation = false

[harness]
use_default_globs = false
extra_globs = []
"#;
    let _candidate_sha = commit_file(
        repo,
        "policy.toml",
        weakened_policy,
        "weakened candidate policy",
    );

    let (loaded, source) =
        load_base_pinned_policy(repo, &base_sha, None).expect("load base policy");
    assert_eq!(source, format!("git:{base_sha}:policy.toml"));
    assert_eq!(loaded.profile, "strict-base");
    assert_eq!(loaded.budgets.tier0_timeout_s, 17);
    assert!(loaded.required_checks.tier0_harness_diff);
    assert!(loaded.required_checks.tier0_secret_diff);
    assert!(loaded.required_checks.tier0_lockfile_diff);
    assert!(loaded.required_checks.tier2_mutation);
    assert!(loaded.harness.use_default_globs);
    assert_eq!(loaded.harness.extra_globs, vec!["custom_harness/**"]);
}

#[test]
fn base_files_pin_one_revision_and_distinguish_literal_paths_from_missing_inputs() {
    let dir = init_temp_repo();
    let repo = dir.path();
    let name = "rules/rates [v1]\tβ.toml";
    commit_file(repo, name, "base rates", "custom rules");
    let sha = commit_file(
        repo,
        "policy.toml",
        "schema_version = '0.1'\nprofile = 'base'",
        "base",
    );
    let inputs = BaseFiles::new(
        repo,
        "HEAD",
        &[name, "policy.toml", "repro.json", "rules/*"],
    )
    .unwrap();
    commit_file(repo, "policy.toml", "invalid", "candidate");
    commit_file(repo, "repro.json", "invalid", "later repro");
    fs::write(repo.join(name), "working copy").unwrap();

    let (policy, source) = inputs.policy().unwrap();
    assert_eq!(policy.profile, "base");
    assert_eq!(source, format!("git:{sha}:policy.toml"));
    let tree = git_tree_hash(repo, &sha).unwrap();
    assert!(load_base_pinned_policy(repo, &tree, None).is_err());
    assert!(inputs.repro().unwrap().is_none());
    assert_eq!(inputs.read(name).unwrap().as_deref(), Some("base rates"));
    assert!(inputs.read("rules/*").unwrap().is_none());
    assert!(inputs.read("unrequested").is_err());
    assert!(BaseFiles::new(repo, "missing", &["policy.toml"]).is_err());
    let later = BaseFiles::new(repo, "HEAD", &["policy.toml", "repro.json"]).unwrap();
    assert!(later.policy().is_err());
    assert!(later.repro().is_err());
}

#[test]
fn base_file_limits_are_checked_for_each_requested_blob_before_use() {
    let dir = init_temp_repo();
    let repo = dir.path();
    let cap = 1_048_576;
    commit_file(repo, "folder/file", "ok", "directory");
    fs::write(repo.join("Cargo.toml"), [0xff]).unwrap();
    fs::write(repo.join("Cargo.lock"), vec![b'x'; cap + 1]).unwrap();
    git(repo, &["add", "Cargo.toml", "Cargo.lock"]);
    let sha = commit_file(repo, "limit", &"x".repeat(cap), "input limits");
    let inputs =
        BaseFiles::new(repo, &sha, &["folder", "Cargo.toml", "Cargo.lock", "limit"]).unwrap();
    assert_eq!(inputs.read("limit").unwrap().unwrap().len(), cap);
    assert!(inputs.read("folder").is_err());
    assert!(inputs.read("Cargo.toml").is_err());
    assert!(inputs
        .read("Cargo.lock")
        .unwrap_err()
        .to_string()
        .contains("exceeds 1 MiB"));
}

#[test]
fn submodule_pins_diff_and_digest_are_deterministic() {
    let mut base_pins = BTreeMap::new();
    base_pins.insert(
        "vendor/a".to_string(),
        "1111111111111111111111111111111111111111".to_string(),
    );
    base_pins.insert(
        "vendor/b".to_string(),
        "2222222222222222222222222222222222222222".to_string(),
    );
    base_pins.insert(
        "vendor/same".to_string(),
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
    );

    let mut cand_pins = BTreeMap::new();
    cand_pins.insert(
        "vendor/same".to_string(),
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
    );
    cand_pins.insert(
        "vendor/a".to_string(),
        "3333333333333333333333333333333333333333".to_string(),
    );
    cand_pins.insert(
        "vendor/c".to_string(),
        "4444444444444444444444444444444444444444".to_string(),
    );

    let changes = diff_submodule_pins(&base_pins, &cand_pins);
    assert_eq!(
        changes,
        vec![
            SubmodulePinChange {
                path: "vendor/a".to_string(),
                base_sha: Some("1111111111111111111111111111111111111111".to_string()),
                candidate_sha: Some("3333333333333333333333333333333333333333".to_string()),
            },
            SubmodulePinChange {
                path: "vendor/b".to_string(),
                base_sha: Some("2222222222222222222222222222222222222222".to_string()),
                candidate_sha: None,
            },
            SubmodulePinChange {
                path: "vendor/c".to_string(),
                base_sha: None,
                candidate_sha: Some("4444444444444444444444444444444444444444".to_string()),
            },
        ]
    );

    // Reversed insertion order must yield the exact same canonical digest.
    let mut reordered = BTreeMap::new();
    reordered.insert(
        "vendor/same".to_string(),
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
    );
    reordered.insert(
        "vendor/b".to_string(),
        "2222222222222222222222222222222222222222".to_string(),
    );
    reordered.insert(
        "vendor/a".to_string(),
        "1111111111111111111111111111111111111111".to_string(),
    );

    let d1 = submodule_pins_digest(&base_pins).expect("digest 1");
    let d2 = submodule_pins_digest(&reordered).expect("digest 2");
    let d_cand = submodule_pins_digest(&cand_pins).expect("digest cand");

    assert_eq!(d1.len(), 64);
    assert_eq!(d1, d2);
    assert_ne!(d1, d_cand);
}

#[test]
fn run_tier0_passes_on_clean_non_harness_rust_edit() {
    let dir = init_temp_repo();
    let repo = dir.path();

    let base_sha = commit_file(
        repo,
        "src/lib.rs",
        "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n",
        "initial commit",
    );
    let candidate_sha = commit_file(
        repo,
        "src/lib.rs",
        "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n\npub fn sub(a: i32, b: i32) -> i32 {\n    a - b\n}\n",
        "add sub function",
    );

    let policy = Policy::default_offline();
    let binding = BindingRef {
        run_id: "run-test-tier0".to_string(),
        nonce: "00112233445566778899aabbccddeeff".to_string(),
        base_tree_hash: git_tree_hash(repo, &base_sha).expect("base tree hash"),
        candidate_tree_hash: git_tree_hash(repo, &candidate_sha).expect("candidate tree hash"),
        policy_digest: policy.digest().expect("policy digest"),
        repro_digest: None,
        harness_digest: policy.harness_globs_digest().expect("harness digest"),
        submodule_pins_digest: None,
        env_digest: None,
        toolchain_digest: None,
        audit_digest: None,
        env_diff_digest: None,
        trace_digest: None,
    };

    let out = run_tier0(
        repo,
        &base_sha,
        &candidate_sha,
        &policy,
        binding.clone(),
        SandboxBackend::None,
    )
    .expect("run_tier0");

    assert_eq!(out.exit_code, ExitCode::Pass);
    assert!(out.non_code_surfaces.is_empty());
    assert_eq!(out.report.producer, "ev-tier0");
    assert_eq!(out.report.tier, 0);
    assert_eq!(out.report.binding, binding);

    for check_id in [
        "tier0_harness_diff",
        "tier0_secret_diff",
        "tier0_lockfile_diff",
    ] {
        let check = out
            .report
            .checks
            .iter()
            .find(|c| c.id == check_id)
            .unwrap_or_else(|| panic!("missing check {check_id}"));
        assert_eq!(check.status, CheckStatus::Pass, "{check_id} status");
        assert_eq!(check.exit_code, ExitCode::Pass, "{check_id} exit_code");
        assert!(check.required, "{check_id} should be required");
    }
}

#[test]
fn standalone_checks_the_committed_path_after_a_rename_and_local_edits() {
    let dir = init_temp_repo();
    let repo = dir.path();
    let backend = if cfg!(target_os = "macos") {
        "seatbelt"
    } else {
        "nono"
    };
    commit_file(
        repo,
        "policy.toml",
        &format!("schema_version = '0.1'\n[sandbox]\nbackend = '{backend}'\n"),
        "policy",
    );
    let base = commit_file(
        repo,
        ".semgrep.yml",
        "rules:\n  - id: naming\n    pattern: old_total(...)\n    message: Use total\n    languages: [rust]\n    severity: INFO\n",
        "local style check",
    );
    let candidate = commit_file(
        repo,
        "total.rs",
        "pub fn total() -> u32 { 1 }\n",
        "add file",
    );
    git(repo, &["mv", "total.rs", "sum.rs"]);
    git(repo, &["commit", "-m", "rename"]);
    fs::write(repo.join("sum.rs"), "local edit").unwrap();
    fs::write(repo.join("policy.toml"), "invalid local policy").unwrap();
    let original = git(repo, &["worktree", "list", "--porcelain"]);
    let out = tempfile::tempdir().unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_ev-tier0"))
        .current_dir(repo)
        .args([
            "run",
            "--base",
            "HEAD~2",
            "--candidate",
            "HEAD~1",
            "--out-dir",
        ])
        .arg(out.path())
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(0), "{result:?}");
    assert_eq!(git(repo, &["worktree", "list", "--porcelain"]), original);
    assert_eq!(
        fs::read_to_string(repo.join("sum.rs")).unwrap(),
        "local edit"
    );
    assert!(!repo.join("total.rs").exists());
    let meta: serde_json::Value =
        serde_json::from_slice(&fs::read(out.path().join("run-meta.json")).unwrap()).unwrap();
    assert_eq!(meta["base"], base);
    assert_eq!(meta["candidate"], candidate);
    assert_eq!(meta["policy_source"], format!("git:{base}:policy.toml"));
    let report: ev_contract::SubReport =
        serde_json::from_slice(&fs::read(out.path().join("tier0-report.json")).unwrap()).unwrap();
    assert_eq!(
        report.binding.base_tree_hash,
        git_tree_hash(repo, &base).unwrap()
    );
    assert_eq!(
        report.binding.candidate_tree_hash,
        git_tree_hash(repo, &candidate).unwrap()
    );
    let check = report
        .checks
        .iter()
        .find(|c| c.id == "tier0_sast_semgrep")
        .unwrap();
    if ev_exec::command_exists("semgrep") {
        assert_eq!(check.status, CheckStatus::Pass, "{check:?}");
    } else {
        assert_eq!(check.status, CheckStatus::NotRun);
    }
}

#[test]
fn standalone_rejects_a_tree_in_place_of_a_commit_before_writing_reports() {
    let dir = init_temp_repo();
    let repo = dir.path();
    commit_file(repo, "notes", "base", "first");
    commit_file(repo, "notes", "candidate", "second");
    let tree = git_tree_hash(repo, "HEAD").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_ev-tier0"))
        .current_dir(repo)
        .args(["run", "--base", "HEAD~1", "--candidate", &tree])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(40), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("committed Git revision"));
    assert!(!repo.join("out").exists());
}

#[test]
fn standalone_library_rejects_a_moved_candidate_before_executing_checks() {
    let dir = init_temp_repo();
    let repo = dir.path();
    let base = commit_file(repo, "notes", "base", "first");
    commit_file(repo, "notes", "candidate", "second");
    let policy = Policy::default_offline();
    let backend = ev_exec::resolve_backend(&policy, false).unwrap();
    let binding = ev_tier0::git_util::new_binding(
        repo,
        &base,
        "HEAD",
        &policy,
        "default-offline",
        None,
        backend.as_str(),
    )
    .unwrap();
    commit_file(repo, "notes", "later", "third");
    let err = run_tier0(repo, &base, "HEAD", &policy, binding.to_ref(), backend)
        .err()
        .expect("moved HEAD should fail");
    assert!(err.to_string().contains("bound Git trees"));
}

#[test]
fn binding_preserves_tree_order_and_rejects_partial_git_results() {
    let dir = init_temp_repo();
    let repo = dir.path();
    let first = commit_file(repo, "a", "one", "first");
    let last = commit_file(repo, "a", "two", "last");
    let bind = |a: &str, b: &str| {
        ev_tier0::git_util::new_binding(
            repo,
            a,
            b,
            &Policy::default_offline(),
            "test",
            None,
            "seatbelt",
        )
    };
    let pair = bind(&last, &first).unwrap();
    assert_eq!(pair.base_tree_hash, git_tree_hash(repo, &last).unwrap());
    assert_eq!(
        pair.candidate_tree_hash,
        git_tree_hash(repo, &first).unwrap()
    );
    let same = bind(&first, &first).unwrap();
    assert_eq!(same.base_tree_hash, same.candidate_tree_hash);
    assert_ne!(same.nonce, pair.nonce);
    assert!(bind("missing", &last).is_err());
    assert!(bind(&last, "missing").is_err());
    assert!(ev_tier0::git_util::git_submodule_pins(repo, "missing").is_err());
}

#[test]
fn base_tree_helpers_read_exclusively_from_base_commit() {
    use ev_tier0::git_util::{list_base_tree_paths, read_base_tree_files};

    let dir = init_temp_repo();
    let repo = dir.path();
    commit_file(repo, "pkg/go.mod", "module example.com/app\n", "base mod");
    let base = commit_file(repo, "pkg/calc_test.go", "package calc\n", "base test");
    commit_file(repo, "pkg/go.mod", "module tampered\n", "candidate mod");
    commit_file(repo, "pkg/new_test.go", "package calc\n", "candidate test");
    fs::write(repo.join("pkg/go.mod"), "working copy").unwrap();

    let paths = list_base_tree_paths(repo, &base).unwrap();
    assert_eq!(paths, vec!["pkg/calc_test.go", "pkg/go.mod"]);

    let (files, incomplete) = read_base_tree_files(
        repo,
        &base,
        |p| p.ends_with(".mod"),
        100,
        1024 * 1024,
        1024 * 1024,
    )
    .unwrap();
    assert!(!incomplete);
    assert_eq!(files.len(), 1);
    assert_eq!(files["pkg/go.mod"], "module example.com/app\n");

    let base_files = BaseFiles::new(repo, &base, &["pkg/go.mod"]).unwrap();
    assert_eq!(base_files.rev(), base);
    assert_eq!(base_files.list_tree_paths().unwrap(), paths);
    let (all, incomplete2) = base_files
        .read_filtered(|_| true, 100, 1024 * 1024, 1024 * 1024)
        .unwrap();
    assert!(!incomplete2);
    assert_eq!(all.len(), 2);
}

#[test]
fn check_tree_no_escaping_symlinks_refuses_escapes_and_allows_in_repo_links() {
    use ev_tier0::git_util::{check_tree_no_escaping_symlinks, Checkout};
    use std::io::Write;
    use std::process::Stdio;

    fn commit_symlink(repo: &Path, path: &str, target: &str) -> String {
        let mut child = Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(["hash-object", "-w", "--stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(target.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        let oid = String::from_utf8(out.stdout).unwrap().trim().to_owned();
        git(
            repo,
            &[
                "update-index",
                "--add",
                "--cacheinfo",
                &format!("120000,{oid},{path}"),
            ],
        );
        git(repo, &["commit", "-m", &format!("symlink {path}")]);
        git_commit_hash(repo, "HEAD").unwrap()
    }

    let dir = init_temp_repo();
    let repo = dir.path();
    commit_file(repo, "README.md", "hello", "init");

    // 1. Valid in-repo relative symlink is allowed
    let good = commit_symlink(repo, "docs/readme-link.md", "../README.md");
    check_tree_no_escaping_symlinks(repo, &good).unwrap();
    let checkout = Checkout::new(repo, &good).unwrap();
    assert!(checkout.path.join("README.md").is_file());
    drop(checkout);

    // 2. Absolute symlink (/etc/passwd) is refused with PolicyDenied
    let abs_bad = commit_symlink(repo, "leak.txt", "/etc/passwd");
    for res in [
        check_tree_no_escaping_symlinks(repo, &abs_bad),
        Checkout::new(repo, &abs_bad).map(|_| ()),
    ] {
        let err = res.unwrap_err();
        let exec_err = err.downcast_ref::<ev_exec::ExecError>().unwrap();
        assert!(matches!(exec_err, ev_exec::ExecError::PolicyDenied(_)));
    }
    git(repo, &["rm", "--cached", "leak.txt"]);
    git(repo, &["commit", "-m", "remove leak"]);

    // 3. Relative ../outside escape is refused with PolicyDenied
    let rel_bad = commit_symlink(repo, "sub/escape.txt", "../../outside");
    let err = Checkout::new(repo, &rel_bad).err().unwrap();
    assert!(matches!(
        err.downcast_ref::<ev_exec::ExecError>(),
        Some(ev_exec::ExecError::PolicyDenied(_))
    ));
    git(repo, &["rm", "--cached", "sub/escape.txt"]);
    git(repo, &["commit", "-m", "remove escape"]);

    // 4. Chained symlink escape (a/hop -> ../pivot -> ../outside) is refused
    commit_symlink(repo, "pivot", "../outside");
    let chain_bad = commit_symlink(repo, "a/hop", "../pivot");
    let err = check_tree_no_escaping_symlinks(repo, &chain_bad).unwrap_err();
    assert!(matches!(
        err.downcast_ref::<ev_exec::ExecError>(),
        Some(ev_exec::ExecError::PolicyDenied(_))
    ));
    git(repo, &["rm", "--cached", "pivot", "a/hop"]);
    git(repo, &["commit", "-m", "remove chain"]);

    // 5. Symlink cycle is refused
    commit_symlink(repo, "loop1", "loop2");
    let cycle_bad = commit_symlink(repo, "loop2", "loop1");
    let err = check_tree_no_escaping_symlinks(repo, &cycle_bad).unwrap_err();
    assert!(matches!(
        err.downcast_ref::<ev_exec::ExecError>(),
        Some(ev_exec::ExecError::PolicyDenied(_))
    ));
}

#[test]
fn run_tier0_to_dir_writes_binding_meta_report_and_sarif() {
    use ev_tier0::{run_tier0_to_dir, Tier0RunOptions};

    let dir = init_temp_repo();
    let repo = dir.path();
    let base = commit_file(
        repo,
        "policy.toml",
        "schema_version = \"0.1\"\n[sandbox]\nbackend = \"none\"\nallow_unsafe_no_sandbox = true\n",
        "base policy",
    );
    let candidate = commit_file(repo, "src/lib.rs", "pub fn ok() -> u8 { 1 }\n", "cand");

    let out_dir = tempfile::tempdir().unwrap();
    let out = run_tier0_to_dir(Tier0RunOptions {
        repo: repo.to_path_buf(),
        base: base.clone(),
        candidate: candidate.clone(),
        out_dir: out_dir.path().to_path_buf(),
        owner_policy: None,
        owner_repro: None,
        binding_file: None,
        unsafe_no_sandbox: true,
    })
    .expect("run_tier0_to_dir should succeed");

    assert_eq!(out.exit_code, ExitCode::Pass);
    assert!(out_dir.path().join("binding.json").is_file());
    assert!(out_dir.path().join("run-meta.json").is_file());
    assert!(out_dir.path().join("tier0-report.json").is_file());
    assert!(out_dir.path().join("artifacts/findings.sarif").is_file());
}

#[cfg(unix)]
#[test]
fn run_tier0_to_dir_refuses_symlinked_out_dir() {
    use ev_tier0::{run_tier0_to_dir, Tier0RunOptions};

    let dir = init_temp_repo();
    let repo = dir.path();
    let base = commit_file(
        repo,
        "policy.toml",
        "schema_version = \"0.1\"\n[sandbox]\nbackend = \"none\"\nallow_unsafe_no_sandbox = true\n",
        "base policy",
    );
    let candidate = commit_file(repo, "src/lib.rs", "pub fn ok() -> u8 { 1 }\n", "cand");

    let scratch = tempfile::tempdir().unwrap();
    let real_target = scratch.path().join("real");
    fs::create_dir_all(&real_target).unwrap();
    let link_out = scratch.path().join("symlink-out");
    std::os::unix::fs::symlink(&real_target, &link_out).unwrap();

    let err = run_tier0_to_dir(Tier0RunOptions {
        repo: repo.to_path_buf(),
        base,
        candidate,
        out_dir: link_out,
        owner_policy: None,
        owner_repro: None,
        binding_file: None,
        unsafe_no_sandbox: true,
    })
    .err()
    .expect("symlinked out_dir must be refused");
    assert!(
        matches!(
            err.downcast_ref::<ev_exec::ExecError>(),
            Some(ev_exec::ExecError::PolicyDenied(_))
        ),
        "expected PolicyDenied, got: {err:#}"
    );
}

#[test]
fn fetch_advisories_to_file_accepts_bare_relative_filename() {
    use ev_tier0::{fetch_advisories_to_file, FetchAdvisoriesOptions};

    if std::env::var_os("EV_TIER0_BARE_REL_CHILD").is_none() {
        let cwd = tempfile::tempdir().unwrap();
        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "fetch_advisories_to_file_accepts_bare_relative_filename",
            ])
            .current_dir(cwd.path())
            .env("EV_TIER0_BARE_REL_CHILD", "1")
            .status()
            .unwrap();
        assert!(status.success());
        assert!(cwd.path().join("osv-check.json").is_file());
        return;
    }

    let dir = init_temp_repo();
    let repo = dir.path();
    let base = commit_file(
        repo,
        "policy.toml",
        "schema_version = \"0.1\"\n[sandbox]\nbackend = \"none\"\nallow_unsafe_no_sandbox = true\n",
        "base policy",
    );
    let check = fetch_advisories_to_file(FetchAdvisoriesOptions {
        repo: repo.to_path_buf(),
        base,
        out: std::path::PathBuf::from("osv-check.json"),
        owner_policy: None,
        binding_file: None,
        unsafe_no_sandbox: true,
    })
    .expect("bare relative out path should succeed");
    assert_eq!(check.id, "tier2_live_registry");
    assert!(Path::new("osv-check.json").is_file());
}
