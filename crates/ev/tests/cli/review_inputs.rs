//! Offline reviews must read the complete inputs selected for this run.
use super::{bundle, commit, ev, fixture, git, held_review_fixture};
use std::fs;

#[test]
fn offline_review_requires_the_referenced_report_before_replacing_html() {
    let temp = held_review_fixture();
    let repo = temp.path();
    let dir = repo.join("out");
    let evidence = dir.join("evidence.json");
    let report = dir.join("artifacts/findings.sarif");
    let original = fs::read(&report).unwrap();
    let saved = dir.join("review.html");
    let previous_page = fs::read(&saved).unwrap();
    let stmt = bundle(repo);
    let check_error = |expected, message: &str| {
        let text = ev(repo, &["review", "--html", "out/review.html"], expected);
        assert!(text.contains(message), "{text}");
        assert!(!text.contains("verdict="), "{text}");
        assert_eq!(fs::read(&saved).unwrap(), previous_page);
    };

    let separate = repo.join("separate.sarif");
    let missing = ev_review::read_review_sarif(&evidence, &stmt, Some(&separate)).unwrap_err();
    assert!(missing.to_string().contains("--sarif"));
    fs::rename(&report, &separate).unwrap();
    check_error(40, "Restore artifacts/findings.sarif");
    let explicit = ev_review::read_review_sarif(&evidence, &stmt, Some(&separate))
        .unwrap()
        .unwrap();
    assert_eq!(explicit.total_results(), 1);

    // A nonstandard reference cannot select a local path by itself.
    let mut custom = stmt.clone();
    custom.predicate.findings_sarif_ref = Some("../separate.sarif".into());
    let error = ev_review::read_review_sarif(&evidence, &custom, None).unwrap_err();
    assert!(error.to_string().contains("unknown SARIF reference"));

    fs::write(&report, b"{invalid").unwrap();
    check_error(40, "invalid SARIF");
    let invalid = ev_review::read_review_sarif(&evidence, &stmt, Some(&report)).unwrap_err();
    assert!(invalid.to_string().contains("invalid SARIF in --sarif"));
    let mut sarif = ev_contract::SarifLog::empty();
    fs::write(&report, serde_json::to_vec(&sarif).unwrap()).unwrap();
    check_error(40, "no SARIF runs");
    sarif.version = "wrong".into();
    fs::write(&report, serde_json::to_vec(&sarif).unwrap()).unwrap();
    check_error(40, "SARIF 2.1.0");

    #[cfg(unix)]
    {
        fs::remove_file(&report).unwrap();
        std::os::unix::fs::symlink(&separate, &report).unwrap();
        check_error(30, "symlink");
        fs::remove_file(&report).unwrap();
    }

    fs::write(&report, original).unwrap();
    assert!(ev(repo, &["review"], 0).contains("sarif=1"));
    let zero_results = ev_contract::SarifLog::with_run("example", "1", vec![]);
    fs::write(&separate, serde_json::to_vec(&zero_results).unwrap()).unwrap();
    let err = ev_review::read_review_sarif(&evidence, &stmt, Some(&separate)).unwrap_err();
    assert!(err.to_string().contains("digest mismatch"));
    fs::copy(&separate, &report).unwrap();
    check_error(40, "SARIF digest mismatch");
}

#[test]
fn offline_review_enforces_whole_file_limits_even_after_valid_json() {
    let temp = held_review_fixture();
    let repo = temp.path();
    let dir = repo.join("out");
    let evidence = dir.join("evidence.json");
    let report = dir.join("artifacts/findings.sarif");
    let stmt = bundle(repo);
    let limit = ev_review::MAX_REVIEW_BYTES;
    for (path, kind) in [(&report, "SARIF"), (&evidence, "evidence")] {
        let mut bytes = fs::read(path).unwrap();
        let original_len = bytes.len();
        bytes.resize(limit, b' ');
        fs::write(path, &bytes).unwrap();
        assert!(ev(repo, &["review"], 0).contains("sarif=1"));
        bytes.push(b' ');
        fs::write(path, &bytes).unwrap();
        let text = ev(repo, &["review"], 40);
        assert!(text.contains(&format!("{kind} exceeds 8 MiB")), "{text}");
        if path == &report {
            let error = ev_review::read_review_sarif(&evidence, &stmt, Some(path)).unwrap_err();
            assert!(error.to_string().contains("--sarif"));
        }
        fs::write(path, &bytes[..original_len]).unwrap();
    }
}

#[test]
fn offline_review_ignores_unreferenced_findings_and_rejects_unbound_overrides() {
    let temp = fixture();
    let repo = temp.path();
    ev(
        repo,
        &["init", "--test-cmd", "/usr/bin/cmp expected actual"],
        0,
    );
    git(repo, &["add", "policy.toml"]);
    commit(repo, "expected", "ok");
    commit(repo, "actual", "ok");
    ev(repo, &["verify"], 0);
    let stmt = bundle(repo);
    assert!(stmt.predicate.findings_sarif_ref.is_none());
    let dir = repo.join("out");
    let evidence = dir.join("evidence.json");
    let report = dir.join("artifacts/findings.sarif");
    let stale = ev_contract::SarifLog::with_run(
        "other",
        "1",
        vec![ev_contract::SarifResult::simple(
            "old-rule", "warning", "stale", "old.txt", None,
        )],
    );
    fs::write(&report, serde_json::to_vec(&stale).unwrap()).unwrap();
    let text = ev(repo, &["review", "--html", "again.html"], 0);
    assert!(text.contains("sarif=0"));
    assert_eq!(
        fs::read(repo.join("again.html")).unwrap(),
        fs::read(dir.join("review.html")).unwrap()
    );
    assert!(ev_review::read_review_sarif(&evidence, &stmt, None)
        .unwrap()
        .is_none());
    assert!(
        ev_review::read_review_sarif(&evidence, &stmt, Some(&report))
            .unwrap_err()
            .to_string()
            .contains("no bound SARIF")
    );
}
