use super::*;

#[test]
fn fixed_commands_run_on_both_trees_and_stay_bound() {
    let temp = fixture();
    let repo = temp.path();
    ev(repo, &["init", "--test-cmd", "/usr/bin/cmp a b"], 0);
    git(repo, &["add", "policy.toml"]);
    commit(repo, "a", "same");
    commit(repo, "b", "same");
    commit(repo, "a", "different");
    let r = decision(repo, &["--adaptive"], 10);
    assert_eq!(r["impact"]["classification"], "regression");
    assert_eq!(r["impact"]["baseline"]["exit_code"], 0);
    assert_eq!(r["impact"]["candidate"]["exit_code"], 10);
    assert_eq!(r["impact"]["mode"], "fixed");
    assert_eq!(r["impact"]["trust"], "untrusted_data");
    assert!(fs::read_to_string(repo.join("out/review.html"))
        .unwrap()
        .contains("regression"));
    let mut stmt = bundle(repo);
    stmt.predicate.impact.as_mut().unwrap().classification = "passed".into();
    assert!(InTotoStatement::verify_bytes(
        &serde_json::to_vec(&stmt).unwrap(),
        1_048_576,
        None,
        None
    )
    .is_err());
    decision(repo, &["--adaptive", "--test-cmd", "true"], 30);
    commit(repo, "b", "different");
    let r = decision(repo, &["--full"], 0);
    assert_eq!(r["impact"]["classification"], "recovered");
    commit(repo, "policy.toml", "invalid");
    let r = decision(repo, &["--adaptive"], 60);
    assert_eq!(r["impact"]["classification"], "deferred");
    assert!(r["impact"]["baseline"].is_null());
}

#[test]
fn unknown_project_declines_and_keeps_the_required_check() {
    let temp = fixture();
    let repo = temp.path();
    commit(repo, "a", "one");
    commit(repo, "<b>", "two");
    let r = decision(repo, &["--adaptive"], 50);
    assert_eq!(r["impact"]["mode"], "unavailable");
    assert!(r["checks"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["id"] == "tier1_affected_tests"
            && c["required"] == true
            && c["exit_code"] == 50));
    assert!(fs::read_to_string(repo.join("out/review.html"))
        .unwrap()
        .contains("&lt;b&gt;"));
    decision(repo, &["--adaptive", "--full"], 40);
}

#[test]
fn staged_comparison_keeps_identical_failures_inconclusive() {
    let temp = fixture();
    let repo = temp.path();
    commit(
        repo,
        "check.sh",
        "echo 'FAIL: example (suite.C.example)' >&2\nexit 1\n",
    );
    fs::write(repo.join("change"), "staged").unwrap();
    git(repo, &["add", "change"]);
    let tree = git(repo, &["write-tree"]);
    let r = decision(
        repo,
        &["--adaptive", "--staged", "--test-cmd", "/bin/sh check.sh"],
        20,
    );
    assert_eq!(r["impact"]["classification"], "pre_existing");
    assert_eq!(
        r["impact"]["candidate"]["failures"][0],
        "example (suite.C.example)"
    );
    assert_eq!(tree, git(repo, &["write-tree"]));
    assert!(ev(repo, &["review"], 0).contains("pre existing"));
}

#[test]
fn discovered_python_checks_rerun_the_exact_selection() {
    if !ev_exec::command_exists("uv") {
        return;
    }
    let tmp = fixture();
    let repo = tmp.path();
    commit(repo, "calc.py", "def sum_pair(a,b):\n    return a+b\n");
    commit(repo,"test_calc.py","import unittest\nfrom calc import sum_pair\nclass Pair(unittest.TestCase):\n    def test_add(self): self.assertEqual(sum_pair(2,3),5)\n");
    commit(repo,"test_extra.py","import unittest\nclass Extra(unittest.TestCase):\n    def test_ok(self): self.assertTrue(True)\n");
    commit(repo, "calc.py", "def sum_pair(a,b):\n    return a-b\n");
    let result = decision(repo, &["--adaptive"], 10);
    let r = &result["impact"];
    assert_eq!(r["mode"], "focused");
    assert_eq!(r["baseline"]["tests"], 1);
    assert_eq!(r["candidate"]["tests"], 1);
    assert_eq!(r["candidate"]["locations"][0], "test_calc.py:4");
    assert_eq!(r["classification"], "regression");
    let full = decision(repo, &["--full"], 10);
    assert_eq!(full["impact"]["candidate"]["tests"], 2);
    commit(repo, "calc.py", "def sum_pair(a,b):\n    return a+b\n");
    let r = decision(repo, &["--adaptive", "--test-root", "test_calc.py"], 0);
    assert_eq!(r["impact"]["classification"], "recovered");
    commit(repo, "test_extra.py", "import unittest\n");
    let r = decision(repo, &["--adaptive"], 20);
    assert_eq!(r["impact"]["classification"], "fewer_tests");
}
