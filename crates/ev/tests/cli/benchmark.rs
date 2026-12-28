//! Repeatable host benchmark. Time only the real CLI, then independently
//! validate the new evidence against the fixture's two Git trees.
use super::{commit, ev, fixture, git};
use ev_contract::{CheckStatus, InTotoStatement, Policy, Verdict, WorkflowState};
use serde::Serialize;
use std::{
    collections::HashSet,
    env, fs,
    path::{Path, PathBuf},
    process::Command,
    time::Instant,
};

fn history(repo: &Path) {
    ev(repo, &["init"], 0);
    let mut policy =
        Policy::from_toml_str(&fs::read_to_string(repo.join("policy.toml")).unwrap()).unwrap();
    let mut short = policy.clone();
    short.budgets.tier1_timeout_s = 1;
    commit(repo, "policy.toml", &toml::to_string(&short).unwrap());
    commit(repo, "rates.txt", "First unit free\n");

    policy.test_argv = vec!["cargo".into(), "test".into(), "--workspace".into()];
    fs::write(repo.join("policy.toml"), toml::to_string(&policy).unwrap()).unwrap();
    fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname='billing'\nversion='0.1.0'\nedition='2021'\n[lib]\npath='lib.rs'\n",
    )
    .unwrap();
    git(repo, &["add", "Cargo.toml", "policy.toml"]);
    let code = "pub fn cost(n: u32) -> u32 { n.saturating_sub(1) * 3 }\n#[test]\nfn first_unit_free() { assert_eq!(cost(1), 0); }\n";
    commit(repo, "lib.rs", code);
    commit(repo, "lib.rs", &code.replace("* 3", "* 4"));
    commit(
        repo,
        "lib.rs",
        &code.replace("n.saturating_sub(1) * 3", "n * 4"),
    );
}

struct Case {
    name: &'static str,
    revision: &'static str,
    options: &'static [&'static str],
    exit: i32,
    evidence: Option<(Verdict, WorkflowState, CheckStatus)>,
}

const CASES: &[Case] = &[
    Case {
        name: "price_change",
        revision: "HEAD~1",
        options: &[],
        exit: 0,
        evidence: Some((
            Verdict::Verified,
            WorkflowState::Complete,
            CheckStatus::Pass,
        )),
    },
    Case {
        name: "regression",
        revision: "HEAD",
        options: &[],
        exit: 10,
        evidence: Some((
            Verdict::Blocked,
            WorkflowState::Complete,
            CheckStatus::Failed,
        )),
    },
    Case {
        name: "timeout",
        revision: "HEAD~3",
        options: &["--test-cmd", "/bin/sleep 3"],
        exit: 20,
        evidence: Some((
            Verdict::Incomplete,
            WorkflowState::Complete,
            CheckStatus::Timeout,
        )),
    },
    Case {
        name: "pinned_command",
        revision: "HEAD~1",
        options: &["--test-cmd", "cargo check"],
        exit: 30,
        evidence: None,
    },
    Case {
        name: "missing_base",
        revision: "HEAD~1",
        options: &["--base", "missing-revision"],
        exit: 40,
        evidence: None,
    },
    Case {
        name: "no_tests",
        revision: "HEAD~3",
        options: &[],
        exit: 50,
        evidence: Some((
            Verdict::Incomplete,
            WorkflowState::Complete,
            CheckStatus::NotRun,
        )),
    },
    Case {
        name: "protected_edit",
        revision: "HEAD~2",
        options: &[],
        exit: 60,
        evidence: Some((
            Verdict::Blocked,
            WorkflowState::AwaitingHuman,
            CheckStatus::NotRun,
        )),
    },
];

#[derive(Serialize)]
struct Sample {
    version: &'static str,
    case: &'static str,
    round: usize,
    exit: i32,
    wall_ms: u128,
    tier0_ms: Option<u64>,
    tests_ms: Option<u64>,
    failure_located: Option<bool>,
}

fn measure(
    repo: &Path,
    out: &Path,
    (version, binary): (&'static str, &Path),
    case: &Case,
    round: usize,
    nonces: &mut HashSet<String>,
) -> Sample {
    let dir = out.join(format!("{version}-{round}-{}", case.name));
    let start = Instant::now();
    let result = Command::new(binary)
        .current_dir(repo)
        .args(["verify", "--candidate", case.revision])
        .args(case.options)
        .arg("--out-dir")
        .arg(&dir)
        .output()
        .unwrap();
    let mut sample = Sample {
        version,
        case: case.name,
        round,
        wall_ms: start.elapsed().as_millis(),
        exit: result.status.code().expect("ev terminated by signal"),
        tier0_ms: None,
        tests_ms: None,
        failure_located: None,
    };
    assert_eq!(
        sample.exit, case.exit,
        "{version} {} round {round}",
        case.name
    );
    let evidence = dir.join("evidence.json");
    let review = dir.join("review.html");
    let Some((verdict, state, status)) = case.evidence else {
        assert!(!evidence.exists() && !review.exists());
        return sample;
    };

    let tree = |suffix| {
        git(
            repo,
            &["rev-parse", &format!("{}{suffix}^{{tree}}", case.revision)],
        )
    };
    let p = InTotoStatement::verify_bytes(
        &fs::read(evidence).unwrap(),
        1_048_576,
        Some(&tree("^")),
        Some(&tree("")),
    )
    .unwrap()
    .predicate;
    assert!(
        nonces.insert(p.binding.nonce),
        "reused verification evidence"
    );
    assert!(matches!(
        p.execution.sandbox_mode.as_str(),
        "seatbelt" | "nono" | "srt"
    ));
    sample.tier0_ms = Some(p.roi.wall_clock_ms.tier0);
    assert_eq!(p.execution.aggregate_verdict, verdict);
    assert_eq!(p.execution.workflow_state, state);
    let tests = p
        .required_checks
        .iter()
        .find(|c| c.required && c.id == "tier1_affected_tests")
        .unwrap();
    assert_eq!(tests.status, status);
    sample.tests_ms = tests.duration_ms;
    let html = fs::read_to_string(review).unwrap();
    if case.name == "regression" {
        let located = |s: &str| s.contains("first_unit_free") && s.contains("lib.rs:3:");
        let both = located(&html) && located(&String::from_utf8_lossy(&result.stdout));
        sample.failure_located = Some(both);
        if version == "current" {
            assert!(both, "missing test name or location in CLI or HTML");
        }
    }
    sample
}

fn print_summary(samples: &[Sample], versions: &[(&str, &Path)]) {
    println!("Median CLI wall time across fresh runs");
    println!(
        "{:<17} {:>4} {:>10} {:>10}  Failure located",
        "Case", "Exit", "Build", "Time (ms)"
    );
    for case in CASES {
        for &(version, _) in versions {
            let rows = samples
                .iter()
                .filter(|s| s.case == case.name && s.version == version);
            let located = rows
                .clone()
                .filter(|s| s.failure_located == Some(true))
                .count();
            let mut times: Vec<_> = rows.map(|s| s.wall_ms).collect();
            times.sort_unstable();
            let n = times.len();
            let median = (times[(n - 1) / 2] + times[n / 2]) as f64 / 2.0;
            let detail = if case.name == "regression" {
                format!("{located}/{n}")
            } else {
                "-".into()
            };
            println!(
                "{:<17} {:>4} {version:>10} {median:>10.1}  {detail}",
                case.name, case.exit
            );
        }
    }
}

#[test]
fn benchmark_decisions() {
    let temp = fixture();
    let repo = temp.path();
    history(repo);
    let rounds = env::var("EV_BENCH_RUNS")
        .unwrap_or_else(|_| "1".into())
        .parse::<usize>()
        .unwrap();
    assert!((1..=20).contains(&rounds));
    let out = env::var_os("EV_BENCH_OUT")
        .map(PathBuf::from)
        .unwrap_or_else(|| repo.join("results"));
    fs::create_dir(&out).expect("EV_BENCH_OUT must be a new directory");
    let out = out.canonicalize().unwrap();
    let mut versions = vec![("current", Path::new(env!("CARGO_BIN_EXE_ev")))];
    let baseline =
        env::var_os("EV_BENCH_BASELINE").map(|p| PathBuf::from(p).canonicalize().unwrap());
    if let Some(path) = &baseline {
        versions.push(("baseline", path));
    }
    let mut samples = Vec::new();
    let mut nonces = HashSet::new();
    for round in 1..=rounds {
        for case in CASES {
            for &version in &versions {
                samples.push(measure(repo, &out, version, case, round, &mut nonces));
            }
        }
        versions.reverse();
    }
    print_summary(&samples, &versions);
    fs::write(
        out.join("samples.json"),
        serde_json::to_vec_pretty(&samples).unwrap(),
    )
    .unwrap();
}
