//! Black-box acceptance tests for universal ecosystem discovery, onboarding,
//! adaptive/polyglot scoping, and exact reserved exit-code contracts (`R2`).
use ev_assemble::result_code;
use ev_contract::{CheckStatus, ExitCode, InTotoStatement, Verdict, WorkflowState};
use ev_exec::command_exists;
use serde_json::Value;
use std::{fs, path::Path, process::Command};

fn git(repo: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(repo)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

fn fixture() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let repo = dir.path();
    git(repo, &["init", "-q", "-b", "main"]);
    git(repo, &["config", "user.name", "Tester"]);
    git(repo, &["config", "user.email", "tester@example.invalid"]);
    git(repo, &["config", "commit.gpgsign", "false"]);
    dir
}

fn commit_files(repo: &Path, files: &[(&str, &str)], msg: &str) {
    for (rel, content) in files {
        let path = repo.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
        git(repo, &["add", rel]);
    }
    git(repo, &["commit", "-qm", msg]);
}

fn run_ev(repo: &Path, args: &[&str], expected_code: i32) -> (String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_ev"))
        .current_dir(repo)
        .args(args)
        .output()
        .expect("run ev");
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert_eq!(
        out.status.code(),
        Some(expected_code),
        "args={args:?}\nstdout={stdout}\nstderr={stderr}"
    );
    (stdout, stderr)
}

fn run_ev_json(repo: &Path, args: &[&str], expected_code: i32) -> Value {
    let (stdout, stderr) = run_ev(repo, args, expected_code);
    serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("invalid JSON stdout ({e}):\nstdout={stdout}\nstderr={stderr}"))
}

fn verify_evidence_bundle(repo: &Path, base_rev: &str, cand_rev: &str) -> InTotoStatement {
    let ev_path = repo.join("out/evidence.json");
    assert!(ev_path.is_file(), "missing out/evidence.json");
    assert!(
        repo.join("out/review.html").is_file(),
        "missing out/review.html"
    );
    assert!(
        repo.join("out/artifacts/findings.sarif").is_file(),
        "missing out/artifacts/findings.sarif"
    );
    let bytes = fs::read(&ev_path).unwrap();
    let base_tree = git(repo, &["rev-parse", &format!("{base_rev}^{{tree}}")]);
    let cand_tree = git(repo, &["rev-parse", &format!("{cand_rev}^{{tree}}")]);
    InTotoStatement::verify_bytes(&bytes, 1_048_576, Some(&base_tree), Some(&cand_tree)).unwrap()
}

fn assert_contains_str(arr: &Value, expected: &str) {
    let items = arr
        .as_array()
        .unwrap_or_else(|| panic!("expected JSON array, got {arr}"));
    assert!(
        items.iter().any(|v| v.as_str() == Some(expected)),
        "expected {expected:?} in {items:?}"
    );
}

#[test]
fn python_pytest_onboarding_doctor_verify_fail_and_review() {
    if !command_exists("pytest") && !command_exists("uv") && !command_exists("python3") {
        return;
    }
    let dir = fixture();
    let repo = dir.path();

    commit_files(
        repo,
        &[
            (
                "pyproject.toml",
                "[project]\nname = \"calc\"\nversion = \"0.1.0\"\n[tool.pytest.ini_options]\naddopts = \"-q\"\n",
            ),
            ("calc.py", "def add(a, b):\n    return a + b\n"),
            (
                "test_calc.py",
                "import pytest\nfrom calc import add\n\ndef test_add():\n    assert add(2, 3) == 5\n",
            ),
        ],
        "base pytest repo",
    );

    // Check if pytest is actually importable/available on this host before running live tests.
    let doctor = run_ev_json(repo, &["doctor", "--json"], 0);
    assert_eq!(doctor["probe"]["runner"], "pytest");
    assert_contains_str(&doctor["probe"]["languages"], "Python");
    assert_contains_str(&doctor["probe"]["frameworks"], "pytest");
    if doctor["probe"]["command_installed"].as_bool() != Some(true) {
        return;
    }

    let init = run_ev_json(repo, &["init", "--json"], 0);
    assert_eq!(init["runner"], "pytest");
    assert_contains_str(&init["detected_languages"], "Python");
    assert_contains_str(&init["detected_frameworks"], "pytest");
    assert!(!init["test_argv"].as_array().unwrap().is_empty());
    git(repo, &["add", "policy.toml"]);
    git(repo, &["commit", "-qm", "commit policy"]);

    // Verify pytest is actually runnable on this host (e.g. not a broken Homebrew shim).
    let pytest_ok = Command::new("pytest")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
        || Command::new("python3")
            .args(["-m", "pytest", "--version"])
            .output()
            .is_ok_and(|o| o.status.success());
    if !pytest_ok {
        return;
    }

    // Passing candidate change.
    commit_files(
        repo,
        &[(
            "calc.py",
            "def add(a, b):\n    \"\"\"Add two values.\"\"\"\n    return a + b\n",
        )],
        "passing change",
    );
    let pass = run_ev_json(repo, &["verify", "--json"], 0);
    assert_eq!(pass["verdict"], "verified");
    assert_eq!(pass["workflow_state"], "complete");
    let stmt = verify_evidence_bundle(repo, "HEAD~1", "HEAD");
    assert_eq!(
        stmt.predicate.execution.aggregate_verdict,
        Verdict::Verified
    );
    assert_eq!(result_code(&stmt), ExitCode::Pass);
    assert!(stmt.predicate.required_checks.iter().any(|c| {
        c.id == "tier1_affected_tests"
            && c.status == CheckStatus::Pass
            && c.exit_code == ExitCode::Pass
    }));
    let (review_out, _) = run_ev(repo, &["review"], 0);
    assert!(
        review_out.contains("VERIFIED")
            || review_out.contains("verified")
            || review_out.contains("GREEN"),
        "{review_out}"
    );

    // Failing candidate change -> exit 10, Verdict::Blocked.
    commit_files(
        repo,
        &[("calc.py", "def add(a, b):\n    return a - b\n")],
        "regression",
    );
    let fail = run_ev_json(repo, &["verify", "--json"], 10);
    assert_eq!(fail["verdict"], "blocked");
    let fail_stmt = verify_evidence_bundle(repo, "HEAD~1", "HEAD");
    assert_eq!(
        fail_stmt.predicate.execution.aggregate_verdict,
        Verdict::Blocked
    );
    assert_eq!(result_code(&fail_stmt), ExitCode::CandidateFailed);
}

#[test]
fn python_unittest_auto_discovers_without_pinned_test_argv() {
    if !command_exists("uv") && !command_exists("python3") {
        return;
    }
    let dir = fixture();
    let repo = dir.path();
    commit_files(
        repo,
        &[
            ("math_ops.py", "def mul(a, b):\n    return a * b\n"),
            (
                "test_math.py",
                "import unittest\nfrom math_ops import mul\n\nclass MathTest(unittest.TestCase):\n    def test_mul(self):\n        self.assertEqual(mul(3, 4), 12)\n",
            ),
        ],
        "base unittest",
    );

    let doctor = run_ev_json(repo, &["doctor", "--json"], 0);
    assert_eq!(doctor["probe"]["runner"], "unittest");

    commit_files(
        repo,
        &[("math_ops.py", "def mul(a, b):\n    return b * a\n")],
        "valid refactor",
    );
    let res = run_ev_json(repo, &["verify", "--json"], 0);
    assert_eq!(res["verdict"], "verified");
    let stmt = verify_evidence_bundle(repo, "HEAD~1", "HEAD");
    assert_eq!(
        stmt.predicate.execution.aggregate_verdict,
        Verdict::Verified
    );
}

#[test]
fn node_test_and_npm_script_ecosystems_verify_and_fail_cleanly() {
    if !command_exists("node") {
        return;
    }

    // 1. node:test
    {
        let dir = fixture();
        let repo = dir.path();
        commit_files(
            repo,
            &[
                ("calc.mjs", "export function inc(x) { return x + 1; }\n"),
                (
                    "calc.test.mjs",
                    "import test from 'node:test';\nimport assert from 'node:assert/strict';\nimport { inc } from './calc.mjs';\ntest('inc', () => assert.equal(inc(1), 2));\n",
                ),
            ],
            "base node:test",
        );

        let doctor = run_ev_json(repo, &["doctor", "--json"], 0);
        assert_eq!(doctor["probe"]["runner"], "node:test");
        assert_contains_str(&doctor["probe"]["languages"], "JavaScript");

        let init = run_ev_json(repo, &["init", "--json"], 0);
        assert_eq!(init["runner"], "node:test");
        git(repo, &["add", "policy.toml"]);
        git(repo, &["commit", "-qm", "policy"]);

        commit_files(
            repo,
            &[("calc.mjs", "export function inc(x) { return x + 2 - 1; }\n")],
            "pass edit",
        );
        let pass = run_ev_json(repo, &["verify", "--json"], 0);
        assert_eq!(pass["verdict"], "verified");
        verify_evidence_bundle(repo, "HEAD~1", "HEAD");
        run_ev(repo, &["review"], 0);

        commit_files(
            repo,
            &[("calc.mjs", "export function inc(x) { return x; }\n")],
            "fail edit",
        );
        let fail = run_ev_json(repo, &["verify", "--json"], 10);
        assert_eq!(fail["verdict"], "blocked");
    }

    // 2. package.json scripts.test fallback (npm)
    if command_exists("npm") {
        let dir = fixture();
        let repo = dir.path();
        commit_files(
            repo,
            &[
                (
                    "package.json",
                    "{\"name\":\"pkg-fallback\",\"version\":\"1.0.0\",\"scripts\":{\"test\":\"node check.js\"}}\n",
                ),
                ("lib.js", "exports.ok = () => true;\n"),
                (
                    "check.js",
                    "const assert = require('node:assert');\nconst { ok } = require('./lib');\nassert.strictEqual(ok(), true);\n",
                ),
            ],
            "base npm script",
        );
        let doctor = run_ev_json(repo, &["doctor", "--json"], 0);
        assert_eq!(doctor["probe"]["runner"], "npm");

        let init = run_ev_json(repo, &["init", "--json"], 0);
        assert_eq!(init["runner"], "npm");
        git(repo, &["add", "policy.toml"]);
        git(repo, &["commit", "-qm", "policy"]);

        commit_files(repo, &[("lib.js", "exports.ok = () => 1 === 1;\n")], "pass");
        let pass = run_ev_json(repo, &["verify", "--json"], 0);
        assert_eq!(pass["verdict"], "verified");

        commit_files(repo, &[("lib.js", "exports.ok = () => false;\n")], "fail");
        let fail = run_ev_json(repo, &["verify", "--json"], 10);
        assert_eq!(fail["verdict"], "blocked");
    }
}

#[test]
fn bun_cmake_ctest_and_make_ecosystems_work_end_to_end() {
    if command_exists("bun") {
        let dir = fixture();
        let repo = dir.path();
        commit_files(
            repo,
            &[
                ("bunfig.toml", ""),
                ("math.ts", "export const dbl = (n: number) => n * 2;\n"),
                (
                    "math.test.ts",
                    "import { expect, test } from \"bun:test\";\nimport { dbl } from \"./math\";\ntest(\"dbl\", () => expect(dbl(4)).toBe(8));\n",
                ),
            ],
            "base bun",
        );
        let doctor = run_ev_json(repo, &["doctor", "--json"], 0);
        assert_eq!(doctor["probe"]["runner"], "bun");

        commit_files(
            repo,
            &[("math.ts", "export const dbl = (n: number) => n + n;\n")],
            "pass bun",
        );
        let pass = run_ev_json(repo, &["verify", "--json"], 0);
        assert_eq!(pass["verdict"], "verified");

        commit_files(
            repo,
            &[("math.ts", "export const dbl = (n: number) => n;\n")],
            "fail bun",
        );
        let fail = run_ev_json(repo, &["verify", "--json"], 10);
        assert_eq!(fail["verdict"], "blocked");
    }

    if command_exists("make") {
        let dir = fixture();
        let repo = dir.path();
        commit_files(
            repo,
            &[
                ("Makefile", "test:\n\t@grep -q 'OK' val.txt\n"),
                ("val.txt", "OK\n"),
                ("src.c", "int f(void) { return 1; }\n"),
            ],
            "base make",
        );
        let doctor = run_ev_json(repo, &["doctor", "--json"], 0);
        assert_eq!(doctor["probe"]["runner"], "make");

        commit_files(
            repo,
            &[("src.c", "int f(void) { return 2; }\n")],
            "pass make",
        );
        let pass = run_ev_json(repo, &["verify", "--json"], 0);
        assert_eq!(pass["verdict"], "verified");

        commit_files(repo, &[("val.txt", "NO\n")], "fail make");
        let fail = run_ev_json(repo, &["verify", "--json"], 10);
        assert_eq!(fail["verdict"], "blocked");
    }

    if command_exists("cmake") && command_exists("ctest") {
        let dir = fixture();
        let repo = dir.path();
        commit_files(
            repo,
            &[
                (
                    "CMakeLists.txt",
                    "cmake_minimum_required(VERSION 3.16)\nproject(ex NONE)\nenable_testing()\nadd_test(NAME eq COMMAND ${CMAKE_COMMAND} -E compare_files ${CMAKE_CURRENT_SOURCE_DIR}/a.txt ${CMAKE_CURRENT_SOURCE_DIR}/b.txt)\n",
                ),
                ("a.txt", "same\n"),
                ("b.txt", "same\n"),
                ("note.c", "int v = 1;\n"),
            ],
            "base cmake",
        );
        let doctor = run_ev_json(repo, &["doctor", "--json"], 0);
        assert_eq!(doctor["probe"]["runner"], "ctest");
        assert_contains_str(&doctor["probe"]["frameworks"], "CMake/CTest");

        commit_files(repo, &[("note.c", "int v = 2;\n")], "pass cmake");
        let pass = run_ev_json(repo, &["verify", "--json"], 0);
        assert_eq!(pass["verdict"], "verified");

        commit_files(repo, &[("b.txt", "diff\n")], "fail cmake");
        let fail = run_ev_json(repo, &["verify", "--json"], 10);
        assert_eq!(fail["verdict"], "blocked");
    }

    if command_exists("dotnet") {
        let dir = fixture();
        let repo = dir.path();
        commit_files(
            repo,
            &[
                (
                    "App.Tests.csproj",
                    "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><IsTestProject>true</IsTestProject></PropertyGroup></Project>\n",
                ),
                ("UnitTests.cs", "public class UnitTests { }\n"),
            ],
            "base dotnet",
        );
        let doctor = run_ev_json(repo, &["doctor", "--json"], 0);
        assert_eq!(doctor["probe"]["runner"], "dotnet");
        assert_contains_str(&doctor["probe"]["frameworks"], ".NET");
        assert_eq!(doctor["probe"]["command_installed"], true);
    }
}

#[test]
fn custom_cmd_fallback_unmapped_widening_and_polyglot_test_root() {
    // 1. Custom command fallback & onboarding
    {
        let dir = fixture();
        let repo = dir.path();
        commit_files(
            repo,
            &[
                ("expected.txt", "hello\n"),
                ("actual.txt", "hello\n"),
                ("check.sh", "#!/bin/sh\ncmp expected.txt actual.txt\n"),
            ],
            "base custom",
        );
        let doctor = run_ev_json(repo, &["doctor", "--json"], 0);
        assert_eq!(doctor["probe"]["runner"], "custom");
        assert!(doctor["probe"]["suggested_test_argv"].is_null());

        commit_files(repo, &[("README.md", "docs\n")], "edit docs");
        // Without --test-cmd -> exit 50 DECLINED.
        let declined = run_ev_json(repo, &["verify", "--json"], 50);
        assert_eq!(declined["verdict"], "incomplete");
        // With --test-cmd -> exit 0 PASS.
        let passed = run_ev_json(
            repo,
            &["verify", "--json", "--test-cmd", "/bin/sh check.sh"],
            0,
        );
        assert_eq!(passed["verdict"], "verified");

        // Onboard with `ev init --test-cmd` -> pins test_argv in policy.toml.
        let init = run_ev_json(
            repo,
            &["init", "--test-cmd", "/bin/sh check.sh", "--json"],
            0,
        );
        assert_eq!(
            init["test_argv"],
            serde_json::json!(["/bin/sh", "check.sh"])
        );
    }

    // 2. Unmapped path widening + Polyglot --test-root disambiguation
    if command_exists("node") && (command_exists("uv") || command_exists("python3")) {
        // Unmapped path in a valid suite widens to full + uncertain=true.
        let dir = fixture();
        let repo = dir.path();
        commit_files(
            repo,
            &[
                (
                    "a.test.mjs",
                    "import test from 'node:test'; import assert from 'node:assert/strict'; test('a', () => assert.ok(true));\n",
                ),
                (
                    "b.test.mjs",
                    "import test from 'node:test'; import assert from 'node:assert/strict'; test('b', () => assert.ok(true));\n",
                ),
                ("README.md", "initial\n"),
            ],
            "base node suite",
        );
        commit_files(repo, &[("README.md", "updated\n")], "unmapped doc edit");
        let wide = run_ev_json(repo, &["verify", "--adaptive", "--json"], 0);
        assert_eq!(wide["verdict"], "verified");
        assert_eq!(wide["impact"]["mode"], "full");
        assert_contains_str(&wide["impact"]["unmapped"], "README.md");
        assert_contains_str(&wide["impact"]["selected_files"], "a.test.mjs");
        assert_contains_str(&wide["impact"]["selected_files"], "b.test.mjs");

        // Polyglot monorepo: Python unittest under py/ + node:test under js/.
        let mono = fixture();
        let mrepo = mono.path();
        commit_files(
            mrepo,
            &[
                ("py/__init__.py", ""),
                ("py/calc.py", "def f(): return 1\n"),
                (
                    "py/test_calc.py",
                    "import unittest\nfrom py.calc import f\nclass T(unittest.TestCase):\n    def test_f(self): self.assertEqual(f(), 1)\n",
                ),
                ("js/calc.mjs", "export const g = () => 2;\n"),
                (
                    "js/calc.test.mjs",
                    "import test from 'node:test'; import assert from 'node:assert/strict'; import { g } from './calc.mjs'; test('g', () => assert.equal(g(), 2));\n",
                ),
            ],
            "base polyglot",
        );
        commit_files(
            mrepo,
            &[("py/calc.py", "def f(): return 2 - 1\n")],
            "edit py",
        );

        // Ambiguous without --test-root -> exit 50.
        let ambig = run_ev_json(mrepo, &["verify", "--json"], 50);
        assert_eq!(ambig["verdict"], "incomplete");

        // Disambiguated with --test-root py -> exit 0.
        let py_ok = run_ev_json(mrepo, &["verify", "--json", "--test-root", "py"], 0);
        assert_eq!(py_ok["verdict"], "verified");

        // Disambiguated with --test-root js -> exit 0.
        let js_ok = run_ev_json(mrepo, &["verify", "--json", "--test-root", "js"], 0);
        assert_eq!(js_ok["verdict"], "verified");
    }
}

#[test]
fn exit_code_matrix_and_protected_universal_harness_edits() {
    let dir = fixture();
    let repo = dir.path();

    // Base: valid policy with pinned test_argv + passing check.sh.
    run_ev(repo, &["init", "--test-cmd", "/bin/sh check.sh"], 0);
    commit_files(
        repo,
        &[
            (
                "policy.toml",
                &fs::read_to_string(repo.join("policy.toml")).unwrap(),
            ),
            ("expected", "ok\n"),
            ("actual", "ok\n"),
            ("check.sh", "#!/bin/sh\ncmp expected actual\n"),
        ],
        "base",
    );

    // 0: PASS
    commit_files(repo, &[("src.txt", "v1\n")], "clean change");
    let p = run_ev_json(repo, &["verify", "--json"], 0);
    assert_eq!(p["verdict"], "verified");
    assert_eq!(p["workflow_state"], "complete");
    let stmt = verify_evidence_bundle(repo, "HEAD~1", "HEAD");
    assert_eq!(result_code(&stmt), ExitCode::Pass);

    // 30: POLICY_DENIED (--test-cmd override when policy.test_argv is pinned)
    let _ = run_ev_json(
        repo,
        &["verify", "--json", "--test-cmd", "/usr/bin/true"],
        30,
    );

    // 40: INFRA_ERROR (invalid git rev)
    let inf = run_ev_json(repo, &["verify", "--json", "--base", "does-not-exist"], 40);
    assert!(inf["verdict"].is_null());

    // 10: CANDIDATE_FAILED
    commit_files(repo, &[("actual", "bad\n")], "candidate failure");
    let fail = run_ev_json(repo, &["verify", "--json"], 10);
    assert_eq!(fail["verdict"], "blocked");
    let fail_stmt = verify_evidence_bundle(repo, "HEAD~1", "HEAD");
    assert_eq!(result_code(&fail_stmt), ExitCode::CandidateFailed);

    // 20: INCONCLUSIVE (paired pre-existing failure under --adaptive)
    commit_files(repo, &[("src.txt", "v2\n")], "pre-existing failure");
    let inc = run_ev_json(repo, &["verify", "--adaptive", "--json"], 20);
    assert_eq!(inc["verdict"], "incomplete");
    let inc_stmt = verify_evidence_bundle(repo, "HEAD~1", "HEAD");
    assert_eq!(result_code(&inc_stmt), ExitCode::Inconclusive);

    // 60: HARNESS_MODIFIED across newly broadened universal harness globs + policy.toml
    for protected in ["pom.xml", "CMakeLists.txt", "Gemfile", "policy.toml"] {
        commit_files(
            repo,
            &[(protected, "tampered\n")],
            &format!("modify {protected}"),
        );
        let h = run_ev_json(repo, &["verify", "--json"], 60);
        assert_eq!(h["verdict"], "blocked", "protected={protected}");
        assert_eq!(
            h["workflow_state"], "awaiting_human",
            "protected={protected}"
        );
        let h_stmt = verify_evidence_bundle(repo, "HEAD~1", "HEAD");
        assert_eq!(
            h_stmt.predicate.execution.workflow_state,
            WorkflowState::AwaitingHuman
        );
        assert_eq!(result_code(&h_stmt), ExitCode::HarnessModified);
        assert!(h_stmt
            .predicate
            .unknowns
            .iter()
            .any(|u| u.contains("deferred")));
        // Reset HEAD back to pre-tamper commit so next protected file tests cleanly against valid base.
        git(repo, &["reset", "--hard", "HEAD~1"]);
    }
}

#[test]
fn python_unittest_subproject_without_init_py_under_test_root() {
    if !command_exists("uv") && !command_exists("python3") {
        return;
    }
    let dir = fixture();
    let repo = dir.path();

    commit_files(
        repo,
        &[
            ("py_svc/app.py", "def greet():\n    return 'hi'\n"),
            (
                "py_svc/test_app.py",
                "import unittest\nfrom app import greet\n\nclass AppTest(unittest.TestCase):\n    def test_greet(self):\n        self.assertEqual(greet(), 'hi')\n",
            ),
            ("js_svc/util.mjs", "export const ok = () => true;\n"),
            (
                "js_svc/app.test.mjs",
                "import test from 'node:test';\nimport assert from 'node:assert/strict';\nimport { ok } from './util.mjs';\ntest('ok', () => assert.equal(ok(), true));\n",
            ),
        ],
        "base polyglot without __init__.py",
    );
    assert!(!repo.join("py_svc/__init__.py").exists());

    commit_files(
        repo,
        &[("py_svc/app.py", "def greet():\n    return 'h' + 'i'\n")],
        "candidate edit in py_svc",
    );

    let res = run_ev_json(
        repo,
        &[
            "verify",
            "--repo",
            repo.to_str().unwrap(),
            "--base",
            "HEAD~1",
            "--candidate",
            "HEAD",
            "--test-root",
            "py_svc",
            "--json",
        ],
        0,
    );
    assert_eq!(res["verdict"], "verified");
    let stmt = verify_evidence_bundle(repo, "HEAD~1", "HEAD");
    assert_eq!(
        stmt.predicate.execution.aggregate_verdict,
        Verdict::Verified
    );
    assert_eq!(result_code(&stmt), ExitCode::Pass);
}

#[test]
fn doctor_from_external_cwd_detects_repo_local_wrapper() {
    let dir = fixture();
    let repo = dir.path();
    let external_cwd = tempfile::tempdir().unwrap();

    fs::create_dir_all(repo.join("svc/src/test/java")).unwrap();
    let mvnw_path = repo.join("svc/mvnw");
    fs::write(&mvnw_path, "#!/bin/sh\necho Maven wrapper\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&mvnw_path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    git(repo, &["add", "svc/mvnw"]);
    commit_files(
        repo,
        &[
            ("svc/pom.xml", "<project><modelVersion>4.0.0</modelVersion><groupId>ex</groupId><artifactId>svc</artifactId><version>1.0</version></project>\n"),
            ("svc/src/test/java/AppTest.java", "public class AppTest {}\n"),
        ],
        "base maven subproject with wrapper",
    );

    let out = Command::new(env!("CARGO_BIN_EXE_ev"))
        .current_dir(external_cwd.path())
        .args(["doctor", "--repo", repo.to_str().unwrap(), "--json"])
        .output()
        .expect("run ev doctor");
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout={stdout}\nstderr={stderr}"
    );

    let report: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["probe"]["runner"], "maven");
    assert_eq!(report["probe"]["subproject_root"], "svc");
    assert_eq!(report["probe"]["command_installed"], true);
    assert_eq!(
        report["probe"]["suggested_test_argv"],
        serde_json::json!(["./mvnw", "test", "-o"])
    );
}
