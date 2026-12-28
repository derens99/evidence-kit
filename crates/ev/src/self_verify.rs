//! End-to-end self-audit + self-verification orchestrator (`ev self-verify`).
use anyhow::{Context, Result};
use clap::Args;
use ev_contract::{ExitCode, InTotoStatement, Verdict};
use std::path::PathBuf;

use super::verify;

/// CLI and library options for `ev self-verify`.
#[derive(Args)]
pub struct Options {
    /// Print one JSON summary on stdout.
    #[arg(long)]
    pub json: bool,
    /// Git repository to self-audit and verify.
    #[arg(long, default_value = ".")]
    pub repo: PathBuf,
    /// Trusted revision. Defaults to the candidate's first parent.
    #[arg(long)]
    pub base: Option<String>,
    /// Committed revision to verify.
    #[arg(long, default_value = "HEAD")]
    pub candidate: String,
    /// Verify the staged tree against HEAD.
    #[arg(long, conflicts_with_all = ["base", "candidate"])]
    pub staged: bool,
    /// Report directory, relative to the current directory.
    #[arg(long, default_value = "out")]
    pub out_dir: PathBuf,
    /// State directory for history.jsonl and backlog.json.
    #[arg(long, default_value = ".ev-state")]
    pub state_dir: PathBuf,
    /// Policy file within the base commit. Defaults to policy.toml.
    #[arg(long)]
    pub policy: Option<String>,
    /// Run offline supply-chain checks (`cargo deny --offline`, skip online OSV lookup).
    #[arg(long)]
    pub offline: bool,
    /// Only permitted when the trusted policy explicitly allows it.
    #[arg(long)]
    pub unsafe_no_sandbox: bool,
}

/// Execute `ev-loop` self-audit, `ev verify`, independent bundle validation, and state persistence.
pub fn run(options: Options) -> Result<ExitCode> {
    let repo = options.repo.canonicalize().context("cannot open --repo")?;

    // 1. Run ev-loop self-audit and evaluate P0 blockers before verification.
    let history = ev_loop::load_history(&options.state_dir.join("history.jsonl"))?;
    let prev_model_id = history.last().and_then(|s| s.model_id.as_deref());
    let mut snap = ev_loop::inspect_repo_with_config(
        &repo,
        ev_loop::InspectConfig {
            prev_model_id,
            offline: options.offline,
            ..Default::default()
        },
    );
    let audit_code = ev_loop::evaluate_self_audit(&repo, &snap, options.offline);

    // 2. Run ev verify on the repository.
    let verify_opts = verify::Options {
        json: false,
        repo: repo.clone(),
        base: options.base.clone(),
        candidate: options.candidate.clone(),
        staged: options.staged,
        out_dir: options.out_dir.clone(),
        policy: options.policy.clone(),
        test_cmd: None,
        timeout_s: None,
        scope: verify::Scope::default(),
        expected_min_tests: None,
        lang: None,
        online: false,
        unsafe_no_sandbox: options.unsafe_no_sandbox,
    };

    let (verify_code, base_tree, candidate_tree, verify_error) =
        match verify::run_quiet(verify_opts) {
            Ok(outcome) => (
                outcome.exit_code,
                outcome.base_tree,
                outcome.candidate_tree,
                None,
            ),
            Err(err) => (
                super::error_code(&err),
                None,
                None,
                Some(ev_contract::redact::redact_text(&format!("{err:#}"))),
            ),
        };

    // 3. Revalidate out/evidence.json and companion SARIF independently.
    let ev_path = options.out_dir.join("evidence.json");
    let mut bundle_verified = false;
    let mut bundle_verdict: Option<Verdict> = None;
    let mut bundle_risk: Option<&'static str> = None;
    let mut bundle_error: Option<String> = None;

    if ev_path.is_file() {
        match ev_review::read_evidence_bytes(&ev_path).and_then(|bytes| {
            let stmt = InTotoStatement::verify_bytes(
                &bytes,
                ev_review::MAX_REVIEW_BYTES,
                base_tree.as_deref(),
                candidate_tree.as_deref(),
            )?;
            let sarif = ev_review::read_review_sarif(&ev_path, &stmt, None)?;
            Ok((stmt, sarif))
        }) {
            Ok((stmt, sarif)) => {
                bundle_verified = true;
                bundle_verdict = Some(stmt.predicate.execution.aggregate_verdict);
                bundle_risk = Some(ev_review::classify_risk(&stmt, sarif.as_ref()).label());
            }
            Err(err) => {
                bundle_error = Some(ev_contract::redact::redact_text(&format!("{err:#}")));
            }
        }
    }

    // 4. Refresh out_bundle_status when --out-dir is <repo>/out, then persist one snapshot.
    let abs_out = if options.out_dir.is_absolute() {
        options.out_dir.clone()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(&options.out_dir))
            .unwrap_or_else(|_| options.out_dir.clone())
    };
    if let (Ok(out_canon), Ok(repo_out_canon)) =
        (abs_out.canonicalize(), repo.join("out").canonicalize())
    {
        if out_canon == repo_out_canon {
            snap.out_bundle_status = ev_loop::check_out_bundle_status(&repo);
            match snap.out_bundle_status.as_deref() {
                Some("fresh" | "verified") | None => {
                    snap.backlog.retain(|b| b.id != "verify/out-bundle-stale");
                }
                Some(status) => {
                    if let Some(item) = snap
                        .backlog
                        .iter_mut()
                        .find(|b| b.id == "verify/out-bundle-stale")
                    {
                        item.evidence = format!("out/evidence.json status is `{status}`");
                    } else {
                        snap.backlog.push(ev_loop::BacklogItem {
                            id: "verify/out-bundle-stale".into(),
                            priority: "P1".into(),
                            category: "verification".into(),
                            title: "Refresh out/evidence.json verification bundle".into(),
                            evidence: format!("out/evidence.json status is `{status}`"),
                            suggested_action: "Run `ev self-verify` or `ev verify` to produce a verified bundle matching HEAD.".into(),
                            requires_human_approval: false,
                            trust: "trusted_host_tool".into(),
                        });
                    }
                }
            }
        }
    }
    let delta = ev_loop::compute_delta(history.last(), &snap);
    ev_loop::persist_snapshot(&options.state_dir, &snap)?;

    let mut codes = vec![audit_code, verify_code];
    if verify_code == ExitCode::Pass
        && (!bundle_verified || bundle_verdict != Some(Verdict::Verified))
    {
        codes.push(ExitCode::InfraError);
    }
    if bundle_error.is_some() && verify_code == ExitCode::Pass {
        codes.push(ExitCode::CandidateFailed);
    }

    let final_code = codes
        .into_iter()
        .max_by_key(|c| c.priority())
        .unwrap_or(ExitCode::Pass);

    let p0_blockers: Vec<_> = snap
        .backlog
        .iter()
        .filter(|b| b.priority == "P0")
        .map(|b| b.id.clone())
        .collect();

    if options.json {
        println!(
            "{}",
            serde_json::json!({
                "schema_version": "0.1",
                "exit_code": final_code,
                "outcome": final_code.name(),
                "audit_exit_code": audit_code,
                "verify_exit_code": verify_code,
                "bundle_verified": bundle_verified,
                "verdict": bundle_verdict,
                "risk": bundle_risk,
                "offline": options.offline,
                "cargo_deny_ok": snap.cargo_deny_ok,
                "osv_vuln_count": snap.osv_vuln_count,
                "fmt_ok": snap.fmt_ok,
                "wildcard_path_deps": snap.wildcard_path_deps,
                "p0_blockers": p0_blockers,
                "verify_error": verify_error,
                "bundle_error": bundle_error,
                "artifacts": if bundle_verified {
                    serde_json::json!({
                        "evidence": options.out_dir.join("evidence.json"),
                        "review": options.out_dir.join("review.html"),
                        "sarif": options.out_dir.join("artifacts/findings.sarif"),
                        "history": options.state_dir.join("history.jsonl"),
                        "backlog": options.state_dir.join("backlog.json"),
                    })
                } else {
                    serde_json::json!({
                        "history": options.state_dir.join("history.jsonl"),
                        "backlog": options.state_dir.join("backlog.json"),
                    })
                }
            })
        );
    } else {
        print!("{}", ev_loop::render_report(&snap, &delta));
        println!(
            "Self-verify: audit={} ({}) | verify={} ({}) | bundle_verified={} | verdict={:?} | risk={}",
            audit_code,
            audit_code.name(),
            verify_code,
            verify_code.name(),
            bundle_verified,
            bundle_verdict,
            bundle_risk.unwrap_or("n/a")
        );
        if let Some(err) = &verify_error {
            println!("Verify error: {err}");
        }
        if let Some(err) = &bundle_error {
            println!("Bundle error: {err}");
        }
        println!("Result   {final_code}");
    }

    Ok(final_code)
}
