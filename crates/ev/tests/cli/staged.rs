use super::{commit, decision, ev, fixture, git};
use ev_contract::InTotoStatement;
use std::{fs, path::Path};

fn setup() -> tempfile::TempDir {
    let temp = fixture();
    let repo = temp.path();
    ev(
        repo,
        &["init", "--test-cmd", "/usr/bin/cmp expected actual"],
        0,
    );
    fs::write(repo.join("expected"), "A").unwrap();
    fs::write(repo.join(".gitignore"), "out/\nignored\n").unwrap();
    git(repo, &["add", "policy.toml", "expected", ".gitignore"]);
    commit(repo, "actual", "A");
    temp
}

fn stage(repo: &Path, path: &str, text: &str) {
    fs::write(repo.join(path), text).unwrap();
    git(repo, &["add", path]);
}

fn verify_bundle(repo: &Path, dir: &str, tree: &str) -> InTotoStatement {
    let bytes = fs::read(repo.join(dir).join("evidence.json")).unwrap();
    InTotoStatement::verify_bytes(
        &bytes,
        1_048_576,
        Some(&git(repo, &["rev-parse", "HEAD^{tree}"])),
        Some(tree),
    )
    .unwrap()
}

#[test]
fn staged_uses_index_not_unstaged_repair_and_replays_original_tree() {
    let dir = setup();
    let repo = dir.path();
    stage(repo, "expected", "B");
    stage(repo, "actual", "C");
    fs::write(repo.join("actual"), "B").unwrap();
    fs::write(repo.join("ignored"), "private").unwrap();
    fs::write(repo.join("private-name"), "private").unwrap();
    let tree = git(repo, &["write-tree"]);
    let index = fs::read(repo.join(".git/index")).unwrap();
    let refs = git(repo, &["show-ref"]);
    let worktrees = git(repo, &["worktree", "list", "--porcelain"]);
    let result = decision(repo, &["--staged", "--out-dir", "out/broken"], 10);
    assert_eq!(result["source"], "staged");
    assert_eq!(result["excluded_path_count"], 2);
    assert_eq!(result["candidate_tree"], tree);
    assert_eq!(
        result["base_tree"],
        git(repo, &["rev-parse", "HEAD^{tree}"])
    );
    assert!(result["candidate"].is_null());
    assert!(result["has_committed_changes"].is_null());
    assert!(!result.to_string().contains("private-name"));
    assert_eq!(index, fs::read(repo.join(".git/index")).unwrap());
    assert_eq!(git(repo, &["worktree", "list", "--porcelain"]), worktrees);
    assert_eq!(git(repo, &["show-ref"]), refs);
    assert_eq!(fs::read_to_string(repo.join("actual")).unwrap(), "B");
    let mut stmt = verify_bundle(repo, "out/broken", &tree);
    assert_eq!(
        stmt.predicate.execution.aggregate_verdict,
        ev_contract::Verdict::Blocked
    );
    stmt.predicate.comparison = None;
    assert!(stmt.verify(None, None).is_err());
    git(repo, &["add", "actual"]);
    let fixed = git(repo, &["write-tree"]);
    assert_ne!(fixed, tree);
    fs::write(repo.join("actual"), "broken again").unwrap();
    let text = ev(repo, &["verify", "--staged", "--out-dir", "out/fixed"], 0);
    assert!(text.contains(&fixed) && text.contains("staged"));
    assert!(!text.contains("private-name"));
    verify_bundle(repo, "out/fixed", &fixed);
    let replay = ev(
        repo,
        &[
            "review",
            "out/broken/evidence.json",
            "--html",
            "replay.html",
        ],
        0,
    );
    let html = fs::read_to_string(repo.join("replay.html")).unwrap();
    assert_eq!(
        html,
        fs::read_to_string(repo.join("out/broken/review.html")).unwrap()
    );
    for view in [replay, html] {
        assert!(view.contains(&tree) && view.contains("staged") && !view.contains(&fixed));
        assert!(!view.contains("private-name"));
    }
}

#[test]
fn committed_notice_counts_distinct_paths_before_publication() {
    let dir = setup();
    let repo = dir.path();
    git(repo, &["commit", "--allow-empty", "-qm", "same tree"]);
    // Retain normal ignore rules but make the output directory visible to Git.
    fs::write(repo.join(".gitignore"), "ignored\n").unwrap();
    stage(repo, "expected", "B");
    fs::write(repo.join("expected"), "C").unwrap();
    fs::write(repo.join("ignored"), "secret").unwrap();
    fs::write(repo.join("local-private\nname"), "private").unwrap();
    let index = fs::read(repo.join(".git/index")).unwrap();
    let res = decision(repo, &[], 0);
    assert_eq!(res["source"], "committed");
    assert_eq!(res["excluded_path_count"], 3);
    assert!(res["exclusion_notice"]
        .as_str()
        .unwrap()
        .contains("--staged"));
    assert_eq!(index, fs::read(repo.join(".git/index")).unwrap());
    for view in [
        ev(repo, &["review"], 0),
        fs::read_to_string(repo.join("out/review.html")).unwrap(),
    ] {
        assert!(view.contains("3 paths") && view.contains("ev verify --staged"));
        assert!(view.contains(res["base_tree"].as_str().unwrap()));
        assert!(!view.contains("local-private"));
    }
}

#[test]
fn staged_empty_conflicted_and_invalid_options_never_reuse_reports() {
    use std::process::Command;
    let dir = setup();
    let repo = dir.path();
    stage(repo, "extra", "new");
    decision(repo, &["--staged"], 0);
    let old = fs::read(repo.join("out/evidence.json")).unwrap();
    git(repo, &["restore", "--staged", "extra"]);
    for (args, expected) in [
        (&["--staged"][..], 50),
        (&["--base", "HEAD", "--staged"], 40),
        (&["--staged", "--candidate", "HEAD"], 40),
    ] {
        let result = decision(repo, args, expected);
        if expected == 50 {
            assert_eq!(result["source"], "staged");
            assert_eq!(result["excluded_path_count"], 1);
            assert_eq!(result["candidate_tree"], result["base_tree"]);
        }
        assert!(result["artifacts"].is_null() && result["verdict"].is_null());
    }
    git(repo, &["branch", "other"]);
    commit(repo, "actual", "one");
    let first = git(repo, &["rev-parse", "HEAD"]);
    git(repo, &["checkout", "-q", "other"]);
    commit(repo, "actual", "two");
    let conflict = Command::new("git")
        .current_dir(repo)
        .args(["merge", "--no-commit", &first])
        .output()
        .unwrap();
    assert_eq!(conflict.status.code(), Some(1));
    let index = fs::read(repo.join(".git/index")).unwrap();
    let result = decision(repo, &["--staged"], 40);
    assert!(result["artifacts"].is_null() && result["verdict"].is_null());
    assert!(result["diagnostic"]["message"]
        .as_str()
        .unwrap()
        .contains("unmerged"));
    assert_eq!(fs::read(repo.join(".git/index")).unwrap(), index);
    assert_eq!(fs::read(repo.join("out/evidence.json")).unwrap(), old);
}

#[test]
fn staged_policy_edit_uses_head_and_defers_execution() {
    let dir = setup();
    let repo = dir.path();
    stage(repo, "policy.toml", "invalid candidate configuration");
    fs::write(repo.join("policy.toml"), "unrelated").unwrap();
    let tree = git(repo, &["write-tree"]);
    let result = decision(repo, &["--staged"], 60);
    assert_eq!(result["workflow_state"], "awaiting_human");
    assert_eq!(result["excluded_path_count"], 1);
    let stmt = verify_bundle(repo, "out", &tree);
    assert!(stmt
        .predicate
        .required_checks
        .iter()
        .any(|c| c.id == "tier1_affected_tests" && c.status == ev_contract::CheckStatus::NotRun));
    assert!(!repo.join("out/oracle-report.json").exists());
    decision(repo, &["--staged", "--test-cmd", "/usr/bin/true"], 30);
}

#[cfg(unix)]
#[test]
fn staged_moves_adds_and_deletes_preserve_git_state_and_skip_hooks() {
    use std::os::unix::fs::PermissionsExt;
    let dir = setup();
    let repo = dir.path();
    fs::write(repo.join("remove"), "gone").unwrap();
    git(repo, &["add", "remove"]);
    commit(repo, "original", "same");
    git(repo, &["mv", "original", "renamed file"]);
    git(repo, &["rm", "-q", "remove"]);
    stage(repo, "added", "new");
    let hooks = repo.join(".git/ev-test-hooks");
    fs::create_dir(&hooks).unwrap();
    for hook in [
        "post-checkout",
        "post-index-change",
        "reference-transaction",
        "pre-commit",
    ] {
        let path = hooks.join(hook);
        fs::write(
            &path,
            format!("#!/bin/sh\ntouch '{}/hook-fired'\n", repo.display()),
        )
        .unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    git(repo, &["config", "core.hooksPath", hooks.to_str().unwrap()]);
    let index = fs::read(repo.join(".git/index")).unwrap();
    let objects = git(repo, &["count-objects", "-v"]);
    let result = decision(repo, &["--staged"], 0);
    assert_eq!(result["changed_path_count"], 4);
    assert_eq!(result["excluded_path_count"], 0);
    assert!(result["exclusion_notice"].is_null());
    assert_eq!(fs::read(repo.join(".git/index")).unwrap(), index);
    assert_eq!(git(repo, &["count-objects", "-v"]), objects);
    assert!(!repo.join("hook-fired").exists());
    assert_eq!(result["candidate_tree"], git(repo, &["write-tree"]));
}

#[cfg(unix)]
#[test]
fn staged_retries_use_the_same_tree_when_the_caller_restages() {
    use std::{
        process::{Command, Stdio},
        thread,
        time::{Duration, Instant},
    };
    let temp = fixture();
    let repo = temp.path();
    let scratch = tempfile::tempdir().unwrap();
    ev(repo, &["init", "--test-cmd", "/bin/sh check.sh"], 0);
    fs::write(
        repo.join("check.sh"),
        r#"set -eu
echo ready > waiting.tmp
mv waiting.tmp waiting
while [ ! -f resume ]; do sleep 0.03; done
cmp expected actual
"#,
    )
    .unwrap();
    fs::write(repo.join("expected"), "A").unwrap();
    git(repo, &["add", "policy.toml", "check.sh", "expected"]);
    commit(repo, "actual", "A");
    stage(repo, "actual", "B");
    let original = git(repo, &["write-tree"]);
    let mut child = Command::new(env!("CARGO_BIN_EXE_ev"))
        .current_dir(repo)
        .env("TMPDIR", scratch.path())
        .args(["verify", "--staged", "--json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(45);
    let mut attempts = Vec::new();
    let mut seen = std::collections::HashSet::new();
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("timed out waiting for isolated attempts {attempts:?}");
        }
        if attempts.len() < 2 {
            if let Ok(entries) = fs::read_dir(scratch.path()) {
                for dir in entries.flatten() {
                    let dir_path = dir.path();
                    if seen.contains(&dir_path) {
                        continue;
                    }
                    let root = dir_path.join("checkout");
                    if !root.join("waiting").exists() || root.join("resume").exists() {
                        continue;
                    }
                    seen.insert(dir_path);
                    if attempts.is_empty() {
                        stage(repo, "actual", "A");
                    }
                    attempts.push(fs::read_to_string(root.join("actual")).unwrap());
                    fs::write(root.join("resume"), "").unwrap();
                }
            }
        }
        thread::sleep(Duration::from_millis(15));
    }
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(10), "{output:?}");
    assert_eq!(attempts, ["B", "B"]);
    assert_ne!(original, git(repo, &["write-tree"]));
    verify_bundle(repo, "out", &original);
    assert_eq!(fs::read_dir(scratch.path()).unwrap().count(), 0);
}

#[test]
fn staged_honors_an_alternate_index_without_writing_either_index() {
    let dir = setup();
    let repo = dir.path();
    let index = repo.join(".git/index");
    let alternate = repo.join(".git/alternate-index");
    stage(repo, "actual", "B");
    let tree = git(repo, &["write-tree"]);
    fs::copy(&index, &alternate).unwrap();
    git(repo, &["restore", "--staged", "actual"]);
    let original = fs::read(&index).unwrap();
    let other = fs::read(&alternate).unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_ev"))
        .current_dir(repo)
        .env("GIT_INDEX_FILE", &alternate)
        .args(["verify", "--staged", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(10), "{out:?}");
    assert_eq!(original, fs::read(index).unwrap());
    assert_eq!(other, fs::read(alternate).unwrap());
    verify_bundle(repo, "out", &tree);
}

#[test]
fn staged_works_in_linked_checkouts_and_cleans_up_on_setup_failure() {
    let dir = setup();
    let repo = dir.path();
    let other = tempfile::tempdir().unwrap();
    let linked = other.path().join("linked tree");
    git(
        repo,
        &[
            "worktree",
            "add",
            "--detach",
            linked.to_str().unwrap(),
            "HEAD",
        ],
    );
    let worktrees = git(repo, &["worktree", "list", "--porcelain"]);
    stage(&linked, "new name", "new");
    let tree = git(&linked, &["write-tree"]);
    let result = decision(&linked, &["--staged"], 0);
    assert_eq!(result["candidate_tree"], tree);
    let scratch = tempfile::tempdir().unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_ev"))
        .current_dir(&linked)
        .env("TMPDIR", scratch.path())
        .args(["verify", "--staged", "--policy", "missing.toml", "--json"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(40));
    assert_eq!(fs::read_dir(scratch.path()).unwrap().count(), 0);
    assert_eq!(worktrees, git(repo, &["worktree", "list", "--porcelain"]));
    assert_eq!(tree, git(&linked, &["write-tree"]));
    assert!(git(repo, &["status", "--porcelain"]).is_empty());
}
