//! Offline example demonstrating risk classification, path-count recovery,
//! PR-slice warnings, and terminal + HTML rendering via `ev-review`.

use std::fs;

use ev_contract::{
    Assurance, Binding, CheckResult, CheckStatus, Coverage, ExitCode, InTotoStatement,
    ResourceLimits, Roi, WallClockMs,
};
use ev_review::{
    check_pr_slice_warning, classify_risk, export_html, recover_path_count, render_html,
    render_terminal,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let binding = Binding {
        run_id: "01JREVIEW001".into(),
        nonce: "c".repeat(64),
        created_at: "2026-12-27T04:00:00Z".into(),
        ttl_seconds: 604_800,
        revocation_ref: None,
        base_tree_hash: "1".repeat(40),
        candidate_tree_hash: "2".repeat(40),
        submodule_pins_digest: "0".repeat(64),
        policy_digest: "3".repeat(64),
        repro_digest: None,
        env_digest: None,
        toolchain_digest: "4".repeat(40).chars().cycle().take(64).collect(),
        harness_digest: "5".repeat(64),
        audit_digest: "6".repeat(64),
        env_diff_digest: None,
        trace_digest: None,
    };

    let stmt = InTotoStatement::build(
        &"2".repeat(40),
        binding,
        "seatbelt".into(),
        ResourceLimits::Enforced,
        vec![
            CheckResult {
                id: "tier0_harness_diff".into(),
                tier: 0,
                required: true,
                status: CheckStatus::Pass,
                exit_code: ExitCode::Pass,
                assurance: Assurance::Deterministic,
                detail: Some("4 paths checked, 0 harness edits".into()),
                duration_ms: Some(15),
            },
            CheckResult {
                id: "tier1_affected_tests".into(),
                tier: 1,
                required: true,
                status: CheckStatus::Pass,
                exit_code: ExitCode::Pass,
                assurance: Assurance::BlackBoxSeparateProcess,
                detail: Some("18 tests passed".into()),
                duration_ms: Some(120),
            },
        ],
        Coverage {
            changed_lines: 42,
            covered_changed_lines: 40,
            uncovered_branches: vec![],
            mutants_killed: None,
            mutants_survived: None,
            mutants_equivalent_or_inconclusive: None,
        },
        vec![],
        Roi {
            wall_clock_ms: WallClockMs {
                tier0: 15,
                tier1: 120,
                tier2: 0,
            },
            billed_usd: None,
            human_review_minutes: None,
        },
        None,
        None,
        None,
    )?;

    let tier = classify_risk(&stmt, None);
    let path_count = recover_path_count(&stmt, None);
    let warning =
        check_pr_slice_warning(path_count, stmt.predicate.coverage.changed_lines, 15, 400);
    let terminal = render_terminal(&stmt, None, warning.as_deref());
    let html = render_html(&stmt, None, None, warning.as_deref());

    let dir = std::env::temp_dir().join(format!(
        "ev-review-example-{}",
        ev_contract::csprng_nonce_hex()?
    ));
    fs::create_dir_all(&dir)?;
    let evidence_path = dir.join("evidence.json");
    let html_path = dir.join("review.html");
    fs::write(&evidence_path, serde_json::to_vec_pretty(&stmt)?)?;
    export_html(&html_path, &evidence_path, None, &html)?;

    println!("Risk tier: {}", tier.label());
    print!("{terminal}");
    println!(
        "Exported offline HTML review ({} bytes) to {}",
        fs::metadata(&html_path)?.len(),
        html_path.display()
    );

    fs::remove_dir_all(&dir)?;
    Ok(())
}
