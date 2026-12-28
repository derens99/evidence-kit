//! Evidence Reviewer (`P5`): risk-tiered progressive disclosure (terminal + self-contained
//! offline HTML), `difftastic` wrapper with unified `git diff` fallback, PR-slicing warning,
//! and append-only human decision log with paired `human_review_minutes`.
//!
//! # Examples
//!
//! ```
//! use std::fs;
//! use ev_contract::{
//!     Assurance, Binding, CheckResult, CheckStatus, Coverage, ExitCode,
//!     InTotoStatement, ResourceLimits, Roi,
//! };
//! use ev_review::{
//!     check_pr_slice_warning, classify_risk, export_html, recover_path_count,
//!     render_html, render_terminal, RiskTier,
//! };
//!
//! let binding = Binding {
//!     run_id: "doc-review-1".into(),
//!     nonce: "a".repeat(64),
//!     created_at: "2026-12-27T04:00:00Z".into(),
//!     ttl_seconds: 604_800,
//!     revocation_ref: None,
//!     base_tree_hash: "1".repeat(40),
//!     candidate_tree_hash: "2".repeat(40),
//!     submodule_pins_digest: "0".repeat(64),
//!     policy_digest: "3".repeat(64),
//!     repro_digest: None,
//!     env_digest: None,
//!     toolchain_digest: "4".repeat(64),
//!     harness_digest: "5".repeat(64),
//!     audit_digest: "6".repeat(64),
//!     env_diff_digest: None,
//!     trace_digest: None,
//! };
//! let stmt = InTotoStatement::build(
//!     &"2".repeat(40),
//!     binding,
//!     "seatbelt".into(),
//!     ResourceLimits::Enforced,
//!     vec![CheckResult {
//!         id: "tier0_harness_diff".into(),
//!         tier: 0,
//!         required: true,
//!         status: CheckStatus::Pass,
//!         exit_code: ExitCode::Pass,
//!         assurance: Assurance::Deterministic,
//!         detail: Some("3 paths checked, 0 harness edits".into()),
//!         duration_ms: Some(12),
//!     }],
//!     Coverage::default(),
//!     vec![],
//!     Roi::default(),
//!     None,
//!     None,
//!     None,
//! ).unwrap();
//!
//! assert_eq!(classify_risk(&stmt, None), RiskTier::Green);
//! let count = recover_path_count(&stmt, None);
//! assert_eq!(count, Some(3));
//! let warn = check_pr_slice_warning(count, stmt.predicate.coverage.changed_lines, 15, 400);
//! assert!(warn.is_none());
//!
//! let terminal = render_terminal(&stmt, None, warn.as_deref());
//! assert!(terminal.starts_with("[GREEN]"));
//!
//! let dir = std::env::temp_dir().join(format!(
//!     "ev-review-doc-{}",
//!     ev_contract::csprng_nonce_hex().unwrap()
//! ));
//! fs::create_dir_all(&dir).unwrap();
//! let evidence = dir.join("evidence.json");
//! let html_path = dir.join("review.html");
//! fs::write(&evidence, serde_json::to_vec(&stmt).unwrap()).unwrap();
//! let html = render_html(&stmt, None, None, warn.as_deref());
//! export_html(&html_path, &evidence, None, &html).unwrap();
//! assert!(fs::read_to_string(&html_path).unwrap().contains("Evidence Review"));
//! let _ = fs::remove_dir_all(&dir);
//! ```

#![warn(missing_docs)]

mod inputs;
pub use inputs::{read_evidence_bytes, read_review_sarif, MAX_REVIEW_BYTES};

use std::borrow::Cow;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::process::Command;

use anyhow::{bail, Context, Result};
use ev_contract::{
    diagnostics::{CargoSetupHint, TestCountHint},
    envelope::parse_rfc3339_unix,
    now_rfc3339, Assurance, AssuranceLevel, CheckResult, CheckStatus, InTotoStatement, SarifLog,
    Verdict, WorkflowState,
};

/// Unified default decision log path matching `ev-loop`.
pub const DEFAULT_DECISIONS_LOG: &str = "./.ev-state/decisions.jsonl";

/// Default path for the optional review session-start timestamp helper.
pub const DEFAULT_TIMER_FILE: &str = "./.ev-state/review-timer.txt";

/// Map a check's `Assurance` tag to an honest `AssuranceLevel` per AGENTS.md Invariant #5.
/// Only `Assurance::FormalProof` maps to `AssuranceLevel::FormalProof`.
pub fn assurance_level_for_check(check: &CheckResult) -> AssuranceLevel {
    match check.assurance {
        Assurance::FormalProof => AssuranceLevel::FormalProof,
        Assurance::BestEffortInProcess => AssuranceLevel::BestEffortInProcess,
        Assurance::Deterministic | Assurance::BlackBoxSeparateProcess => {
            AssuranceLevel::BoundedEmpiricalAssurance
        }
    }
}

/// Return the canonical lowercase string label for an [`AssuranceLevel`].
pub fn assurance_level_label(level: AssuranceLevel) -> &'static str {
    match level {
        AssuranceLevel::FormalProof => "formal_proof",
        AssuranceLevel::BoundedEmpiricalAssurance => "bounded_empirical_assurance",
        AssuranceLevel::BestEffortInProcess => "best_effort_in_process",
        AssuranceLevel::Unverified => "unverified",
    }
}

/// Overall honest assurance label for an evidence statement.
/// Mixed or empirical-only bundles never report `formal_proof`.
pub fn statement_assurance_level(stmt: &InTotoStatement) -> AssuranceLevel {
    let required: Vec<&CheckResult> = stmt
        .predicate
        .required_checks
        .iter()
        .filter(|c| c.required)
        .collect();
    let checks: Vec<&CheckResult> = if required.is_empty() {
        stmt.predicate.required_checks.iter().collect()
    } else {
        required
    };
    if checks.is_empty() || stmt.predicate.execution.aggregate_verdict != Verdict::Verified {
        return AssuranceLevel::Unverified;
    }
    if checks.iter().all(|c| c.assurance == Assurance::FormalProof) {
        return AssuranceLevel::FormalProof;
    }
    if checks
        .iter()
        .any(|c| c.assurance == Assurance::BestEffortInProcess)
    {
        return AssuranceLevel::BestEffortInProcess;
    }
    AssuranceLevel::BoundedEmpiricalAssurance
}

/// Format subject digests (`git_tree`, `sha1`, `sha256`, plus any extra keys) post-#20.
pub fn format_subject_digests(stmt: &InTotoStatement) -> String {
    let Some(subject) = stmt.subject.first() else {
        return "none".into();
    };
    if subject.digest.is_empty() {
        return "none".into();
    }
    let mut parts = Vec::new();
    for key in ["git_tree", "sha1", "sha256"] {
        if let Some(val) = subject.digest.get(key) {
            parts.push(format!("{key}={val}"));
        }
    }
    for (key, val) in &subject.digest {
        if !matches!(key.as_str(), "git_tree" | "sha1" | "sha256") {
            parts.push(format!("{key}={val}"));
        }
    }
    parts.join(" ")
}

/// Compute instrumented human review minutes from explicit `--minutes`, `--duration-s`,
/// or `--started-at` RFC 3339 UTC timestamp relative to `finished_at`.
/// Returns `(Option<minutes>, Option<timing_source>)`.
pub fn compute_review_minutes(
    minutes: Option<f64>,
    duration_s: Option<f64>,
    started_at: Option<&str>,
    finished_at: &str,
) -> Result<(Option<f64>, Option<String>)> {
    if let Some(m) = minutes {
        if !m.is_finite() || m < 0.0 {
            bail!("--minutes must be finite and non-negative (got {m})");
        }
        return Ok((Some(m), Some("minutes".into())));
    }
    if let Some(s) = duration_s {
        if !s.is_finite() || s < 0.0 {
            bail!("--duration-s must be finite and non-negative (got {s})");
        }
        return Ok((Some(s / 60.0), Some("duration_s".into())));
    }
    if let Some(start) = started_at {
        let start_trimmed = start.trim();
        let start_unix = parse_rfc3339_unix(start_trimmed).ok_or_else(|| {
            anyhow::anyhow!("invalid RFC 3339 UTC --started-at timestamp '{start_trimmed}' (expected YYYY-MM-DDTHH:MM:SSZ)")
        })?;
        let finish_unix = parse_rfc3339_unix(finished_at.trim()).ok_or_else(|| {
            anyhow::anyhow!("invalid RFC 3339 UTC finish timestamp '{finished_at}'")
        })?;
        if finish_unix < start_unix {
            bail!("--started-at ({start_trimmed}) is after decision timestamp ({finished_at})");
        }
        let mins = (finish_unix - start_unix) as f64 / 60.0;
        return Ok((Some(mins), Some("started_at".into())));
    }
    Ok((None, None))
}

/// Persist an RFC 3339 UTC review session-start timestamp to `path`.
pub fn write_timer_file(path: &Path, started_at: &str) -> Result<()> {
    if parse_rfc3339_unix(started_at.trim()).is_none() {
        bail!("invalid RFC 3339 UTC timestamp '{started_at}'");
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, format!("{}\n", started_at.trim()))?;
    Ok(())
}

/// Read and validate a previously recorded RFC 3339 UTC timer timestamp from `path`.
pub fn read_timer_file(path: &Path) -> Result<Option<String>> {
    if !path.exists() {
        return Ok(None);
    }
    let (bytes, _) = ev_exec::read_file_no_follow(path, 4096)?;
    let ts = String::from_utf8_lossy(&bytes).trim().to_string();
    if ts.is_empty() {
        return Ok(None);
    }
    if parse_rfc3339_unix(&ts).is_none() {
        bail!(
            "invalid RFC 3339 UTC timestamp in timer file {}: '{ts}'",
            path.display()
        );
    }
    Ok(Some(ts))
}

/// Risk classification tier used for progressive disclosure in terminal and HTML reviews.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RiskTier {
    /// All required checks passed, no SARIF findings, no unknowns, and no uncovered branches.
    Green,
    /// Incomplete verdict, non-pass optional checks, SARIF findings, uncovered branches, or unknowns.
    Amber,
    /// Blocked verdict, awaiting human approval, or harness tampering detected.
    Red,
}

impl RiskTier {
    /// Return the uppercase display label (`"GREEN"`, `"AMBER"`, or `"RED"`).
    pub fn label(self) -> &'static str {
        match self {
            Self::Green => "GREEN",
            Self::Amber => "AMBER",
            Self::Red => "RED",
        }
    }
}

/// Classify a verified [`InTotoStatement`] and optional [`SarifLog`] into a [`RiskTier`].
pub fn classify_risk(stmt: &InTotoStatement, sarif: Option<&SarifLog>) -> RiskTier {
    let p = &stmt.predicate;
    let sarif_count = sarif.map(|s| s.total_results()).unwrap_or(0);
    let has_harness = p
        .required_checks
        .iter()
        .any(|c| c.status == CheckStatus::HarnessModified);
    if p.execution.aggregate_verdict == Verdict::Blocked
        || p.execution.workflow_state == WorkflowState::AwaitingHuman
        || has_harness
    {
        return RiskTier::Red;
    }
    if p.execution.aggregate_verdict == Verdict::Incomplete
        || p.required_checks
            .iter()
            .any(|c| c.status != CheckStatus::Pass)
        || sarif_count > 0
        || !p.coverage.uncovered_branches.is_empty()
        || !p.unknowns.is_empty()
    {
        return RiskTier::Amber;
    }
    RiskTier::Green
}

/// Compare the bound file trees. Different commits can have the same tree,
/// and deletions or renames can change the tree without adding any lines.
pub fn has_committed_changes(stmt: &InTotoStatement) -> bool {
    let binding = &stmt.predicate.binding;
    binding.base_tree_hash != binding.candidate_tree_hash
}

fn is_staged(stmt: &InTotoStatement) -> bool {
    stmt.predicate
        .comparison
        .is_some_and(|c| c.source == ev_contract::CandidateSource::Staged)
}

/// Format a human-facing notice when dirty or untracked paths were excluded from comparison.
pub fn exclusion_notice(comparison: ev_contract::Comparison) -> Option<String> {
    let n = comparison.excluded_path_count;
    if n == 0 {
        return None;
    }
    let paths = if n == 1 { "path" } else { "paths" };
    let next = if comparison.source == ev_contract::CandidateSource::Staged {
        "Stage any intended edits and rerun ev verify --staged."
    } else {
        "Review local edits with git status --short and check the index with ev verify --staged."
    };
    Some(format!("Excluded changes on {n} {paths}. {next}"))
}

fn comparison_text(stmt: &InTotoStatement) -> String {
    let b = &stmt.predicate.binding;
    let source = if is_staged(stmt) {
        "staged"
    } else {
        "committed"
    };
    let mut text = format!(
        "Checked {source} changes  ·  base tree {} → candidate tree {}",
        b.base_tree_hash, b.candidate_tree_hash
    );
    if let Some(notice) = stmt.predicate.comparison.and_then(exclusion_notice) {
        text.push_str("\n  ");
        text.push_str(&notice);
    }
    if let Some(r) = &stmt.predicate.impact {
        let mut lines = vec![format!(
            "Tests  {}  ·  {}  ·  {}",
            r.mode,
            r.classification.replace('_', " "),
            r.reason
        )];
        for (label, list) in [
            ("Languages", &r.languages),
            ("Frameworks", &r.frameworks),
            ("Packages", &r.packages),
            ("Scope", &r.scope),
            ("Changed", &r.changed),
            ("Downstream", &r.downstream),
            ("No test mapping", &r.unmapped),
            ("Selected", &r.selected_files),
        ] {
            if !list.is_empty() {
                let shown = list.len().min(4);
                let mut line = format!("{label}  {}", list[..shown].join(", "));
                if list.len() > shown {
                    line.push_str(&format!(" (+{} more)", list.len() - shown));
                }
                lines.push(line);
            }
        }
        if !r.command.is_empty() {
            lines.push(format!(
                "Command  {}",
                r.command.join(" ").chars().take(360).collect::<String>()
            ));
        }
        for (label, observation) in [("Base", &r.baseline), ("Candidate", &r.candidate)] {
            if let Some(obs) = observation {
                let counts = obs
                    .tests
                    .map(|n| format!("  ·  {n} effective tests"))
                    .unwrap_or_default();
                lines.push(format!(
                    "{label}  {}  ·  {} ms{counts}",
                    obs.exit_code, obs.duration_ms
                ));
                if let Some(issue) = &obs.issue {
                    lines.push(issue.to_owned());
                }
                lines.extend(obs.failures.iter().take(3).cloned());
                if !obs.locations.is_empty() {
                    lines.push(obs.locations.join(", "));
                }
            }
        }
        for line in lines {
            text.push_str("\n  [untrusted_data] ");
            text.push_str(&terminal_text(&line));
        }
    }
    text
}

const EMPTY_COMPARISON: &str = "No committed changes. The base and candidate have identical Git trees. Local edits are excluded.";

/// Give the reviewer a concrete next step independent of the display format.
pub fn guidance(stmt: &InTotoStatement) -> Cow<'static, str> {
    let p = &stmt.predicate;
    if p.execution.workflow_state == WorkflowState::AwaitingHuman {
        return Cow::Borrowed(
            "Review the listed protected paths. Keep the change on hold for human approval.",
        );
    }
    if let Some(check) = p
        .required_checks
        .iter()
        .filter(|c| c.required && c.status != CheckStatus::Pass)
        .max_by_key(|c| c.exit_code.priority())
    {
        return match (check.id.as_str(), check.status) {
            ("tier1_affected_tests", CheckStatus::Inconclusive) if p.impact.is_some() => match p.impact.as_ref().unwrap().classification.as_str(){
                "pre_existing"=>Cow::Borrowed("The same tests failed on both trees. Fix the baseline and rerun the comparison."),
                "flaky"=>Cow::Borrowed("Reproduce the unstable result in a clean checkout before retrying."),
                "fewer_tests"=>Cow::Borrowed("Restore the missing test coverage and rerun the complete suite."),
                _=>Cow::Borrowed("Inspect both runs and their offline prerequisites before retrying."),
            },
            ("tier1_affected_tests", CheckStatus::NotRun) => {
                Cow::Borrowed("Supply --test-cmd or configure test_argv in the base policy, then rerun ev verify.")
            }
            ("tier1_affected_tests", CheckStatus::Failed) => match CargoSetupHint::from_check(check) {
                Some(CargoSetupHint::OfflineResolution) =>
                    Cow::Borrowed("Check dependency versions and the Cargo cache in a trusted checkout. If Cargo.lock is committed, run cargo fetch --locked there before retrying ev verify."),
                Some(CargoSetupHint::LockfileMismatch) =>
                    Cow::Borrowed("Compare Cargo.lock with the trusted manifests. Keep --locked enabled and review any lockfile update before retrying."),
                Some(CargoSetupHint::MissingManifest) =>
                    Cow::Borrowed("Check workspace members and local dependency paths in a clean checkout. Ensure each required Cargo.toml is committed, then rerun ev verify."),
                None => match TestCountHint::from_check(check) {
                    Some(TestCountHint::MissingTestSummary | TestCountHint::InvalidTestSummary) => {
                        match TestCountHint::runner_from_check(check) {
                            Some(runner) if !runner.eq_ignore_ascii_case("Cargo") => {
                                if runner == "discovered runner" {
                                    Cow::Borrowed("Check that the test command prints complete runner-compatible summaries to stdout/stderr, then rerun ev verify.")
                                } else {
                                    Cow::Owned(format!(
                                        "Check that the test command prints complete {runner}-compatible summaries to stdout/stderr, then rerun ev verify."
                                    ))
                                }
                            }
                            _ => Cow::Borrowed("Check that the test command prints complete Cargo-compatible summaries to stdout, then rerun ev verify."),
                        }
                    }
                    Some(TestCountHint::FailedTestSummary) =>
                        Cow::Borrowed("Fix the failing tests and ensure the test wrapper propagates their exit status."),
                    Some(TestCountHint::IgnoredTests) =>
                        Cow::Borrowed("Inspect ignored tests and restore their coverage. Run the full required suite and check the minimum."),
                    Some(TestCountHint::BelowTestMinimum) =>
                        Cow::Borrowed("Check test discovery, workspace selection and filters. Restore the required coverage and rerun ev verify."),
                    None if is_staged(stmt) => Cow::Borrowed("Fix the failure, stage the correction and rerun ev verify --staged."),
                    None => Cow::Borrowed("Reproduce the test failure on the candidate, fix it, commit and rerun ev verify."),
                },
            },
            ("tier1_repro", CheckStatus::NotRun) => Cow::Borrowed("Add a reviewed repro.json to the base commit."),
            ("tier2_live_registry", CheckStatus::NotRun) => {
                Cow::Borrowed("Install osv-scanner and run ev verify --online.")
            }
            ("tier2_mutation", CheckStatus::NotRun | CheckStatus::Declined) => {
                Cow::Borrowed("Install the mutation tool and select its language with --lang.")
            }
            (_, CheckStatus::Timeout) => {
                Cow::Borrowed("Check the test runtime and the time budget in the base policy.")
            }
            (_, CheckStatus::Inconclusive) => {
                Cow::Borrowed("Investigate inconsistent results before accepting this change.")
            }
            _ => Cow::Borrowed("Resolve the required checks below and rerun verification."),
        };
    }
    if p.execution.aggregate_verdict != Verdict::Verified {
        return Cow::Borrowed("Inspect the unresolved checks before accepting this change.");
    }
    if !has_committed_changes(stmt) {
        return Cow::Borrowed("If you expected a patch, check --base and --candidate. To check local edits, stage them and run ev verify --staged.");
    }
    if p.required_checks
        .iter()
        .any(|c| c.status != CheckStatus::Pass)
        || !p.unknowns.is_empty()
    {
        Cow::Borrowed(
            "All required checks passed. Review the optional checks and limitations below.",
        )
    } else {
        Cow::Borrowed(
            "All required checks passed. Review the change against the original requirements.",
        )
    }
}

/// Explain the deferred stage without changing any recorded check or verdict.
pub fn check_detail(check: &CheckResult, state: WorkflowState) -> Option<&str> {
    if state == WorkflowState::AwaitingHuman
        && check.id == "tier1_affected_tests"
        && check.status == CheckStatus::NotRun
        && check.detail.as_deref() == Some("missing sub-report")
    {
        Some("Tests deferred pending human review of protected changes.")
    } else {
        check.detail.as_deref()
    }
}

// A Git path can contain tabs, newlines or other control characters.
// Keep the exact names in structured evidence and each terminal item on one line.
fn terminal_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control() {
            out.extend(c.escape_debug());
        } else {
            out.push(c);
        }
    }
    out
}

/// Keep the raw claims available for diagnosis without grading them or following file references.
pub fn inspect_unverified(
    bytes: &[u8],
    error: &ev_contract::ContractError,
) -> Result<(String, String)> {
    anyhow::ensure!(bytes.len() <= MAX_REVIEW_BYTES, "evidence exceeds 8 MiB");
    let claims = ev_contract::parse_json_strict_no_dup_keys(std::str::from_utf8(bytes)?)?;
    let reason = terminal_text(&error.to_string());
    let raw = serde_json::to_string_pretty(&claims)?;
    let text = format!("[UNVERIFIED] Inspection only. Verification failed. {reason}\nRaw claims (untrusted_data)\n{raw}\n[UNVERIFIED] Do not use for approval.\n");
    let page = format!(
        r#"<!doctype html><html lang="en"><meta charset="utf-8">
<title>UNVERIFIED · Evidence inspection</title>
<style>body{{font:16px/1.5 system-ui;margin:3rem auto;max-width:70rem;padding:0 1rem}}
h1{{color:#a21313}}pre{{white-space:pre-wrap;overflow-wrap:anywhere;background:#f3f4f6;padding:1rem}}</style>
<h1>UNVERIFIED · Inspection only</h1><p>Verification failed. Do not use for approval.</p>
<p>{}</p><h2>Raw claims (untrusted_data)</h2><pre>{}</pre></html>"#,
        esc(&reason),
        esc(&raw)
    );
    Ok((text, page))
}

/// Render a concise, risk-tiered terminal summary for a verified [`InTotoStatement`].
pub fn render_terminal(
    stmt: &InTotoStatement,
    sarif: Option<&SarifLog>,
    pr_slice_warning: Option<&str>,
) -> String {
    let tier = classify_risk(stmt, sarif);
    let p = &stmt.predicate;
    let overall_assurance = statement_assurance_level(stmt);
    let overall_label = assurance_level_label(overall_assurance);
    let subject_digests = format_subject_digests(stmt);
    let sarif_count = sarif.map(|s| s.total_results()).unwrap_or(0);
    let passed = p
        .required_checks
        .iter()
        .filter(|c| c.status == CheckStatus::Pass)
        .count();

    if tier == RiskTier::Green {
        let mut summary = format!(
            "[GREEN] verdict={:?} | checks={}/{} passed | assurance={} | sandbox={} | sarif=0\n  Subject: {} | Added lines: {}\n  Time: tier0={}ms tier1={}ms tier2={}ms\n",
            p.execution.aggregate_verdict,
            passed,
            p.required_checks.len(),
            overall_label,
            p.execution.sandbox_mode,
            subject_digests,
            p.coverage.changed_lines,
            p.roi.wall_clock_ms.tier0,
            p.roi.wall_clock_ms.tier1,
            p.roi.wall_clock_ms.tier2,
        );
        if p.comparison.is_some() {
            summary.push_str(&format!("  {}\n", comparison_text(stmt)));
        }
        if !has_committed_changes(stmt) {
            summary.push_str(&format!(
                "  {EMPTY_COMPARISON}\n  Next step — {}\n",
                guidance(stmt)
            ));
        }
        if let Some(warning) = pr_slice_warning {
            summary.push_str(&format!("  PR-SLICE WARNING: {warning}\n"));
        }
        return summary;
    }

    let mut out = String::new();
    out.push_str(&format!(
        "[{}] verdict={:?} state={:?} | checks={}/{} passed | assurance={} | sarif={} | sandbox={} (limits={:?})\n",
        tier.label(),
        p.execution.aggregate_verdict,
        p.execution.workflow_state,
        passed,
        p.required_checks.len(),
        overall_label,
        sarif_count,
        p.execution.sandbox_mode,
        p.execution.resource_limits
    ));
    out.push_str(&format!("  Subject: {subject_digests}\n"));
    if p.comparison.is_some() {
        out.push_str(&format!("  {}\n", comparison_text(stmt)));
    }
    if !has_committed_changes(stmt) {
        out.push_str(&format!("  {EMPTY_COMPARISON}\n"));
    }
    if overall_assurance == AssuranceLevel::BestEffortInProcess {
        out.push_str(
            "  ASSURANCE NOTE: best_effort_in_process checks present (not a formal_proof)\n",
        );
    } else if overall_assurance == AssuranceLevel::BoundedEmpiricalAssurance {
        out.push_str("  ASSURANCE NOTE: bounded_empirical_assurance only (not a formal_proof)\n");
    }
    if let Some(w) = pr_slice_warning {
        out.push_str(&format!("  PR-SLICE WARNING: {w}\n"));
    }

    out.push_str("  Risks & Non-Pass Checks:\n");
    for c in &p.required_checks {
        if c.status != CheckStatus::Pass {
            let level = assurance_level_label(assurance_level_for_check(c));
            out.push_str(&format!(
                "    - [T{} {} ({:?})] {} (exit {}): {}\n",
                c.tier,
                level,
                c.assurance,
                c.id,
                c.exit_code.as_i32(),
                terminal_text(check_detail(c, p.execution.workflow_state).unwrap_or(""))
            ));
        }
    }
    if let Some(s) = sarif {
        for run in &s.runs {
            for r in &run.results {
                let loc = r
                    .locations
                    .first()
                    .map(|l| {
                        let line = l
                            .physical_location
                            .region
                            .as_ref()
                            .map(|rg| format!(":{}", rg.start_line))
                            .unwrap_or_default();
                        format!("{}{line}", l.physical_location.artifact_location.uri)
                    })
                    .unwrap_or_else(|| "?".into());
                out.push_str(&format!(
                    "    - [SARIF {}] {} @ {} — {}\n",
                    r.level,
                    r.rule_id,
                    terminal_text(&loc),
                    terminal_text(&r.message.text)
                ));
            }
        }
    }
    if p.coverage.mutants_killed.is_some()
        || p.coverage.mutants_survived.is_some()
        || p.coverage.mutants_equivalent_or_inconclusive.is_some()
    {
        out.push_str(&format!(
            "  Mutation: killed={} survived={} equiv/inconclusive={}\n",
            p.coverage
                .mutants_killed
                .map(|v| v.to_string())
                .unwrap_or_else(|| "n/a".into()),
            p.coverage
                .mutants_survived
                .map(|v| v.to_string())
                .unwrap_or_else(|| "n/a".into()),
            p.coverage
                .mutants_equivalent_or_inconclusive
                .map(|v| v.to_string())
                .unwrap_or_else(|| "n/a".into()),
        ));
    }
    if let Some(cc) = &p.challenge_comparison {
        let rows = cc
            .get("rows")
            .and_then(|r| r.as_array())
            .map(|a| a.len())
            .unwrap_or(0);
        out.push_str(&format!("  Challenge comparison: {rows} row(s) attached\n"));
    }
    if !p.coverage.uncovered_branches.is_empty() {
        out.push_str(&format!(
            "  Uncovered changed branches: {}\n",
            p.coverage.uncovered_branches.join(", ")
        ));
    }
    if !p.unknowns.is_empty() {
        out.push_str("  Unknowns:\n");
        for u in &p.unknowns {
            out.push_str(&format!("    - {}\n", terminal_text(u)));
        }
    }
    out.push_str(&format!("  Next step — {}\n", guidance(stmt)));
    out
}

/// Render a self-contained offline HTML review report for a verified [`InTotoStatement`].
pub fn render_html(
    stmt: &InTotoStatement,
    sarif: Option<&SarifLog>,
    diff_text: Option<&str>,
    pr_slice_warning: Option<&str>,
) -> String {
    let tier = classify_risk(stmt, sarif);
    let p = &stmt.predicate;
    let color = match tier {
        RiskTier::Green => "#15803d",
        RiskTier::Amber => "#b45309",
        RiskTier::Red => "#b91c1c",
    };

    let mut rows = String::new();
    let overall_label = assurance_level_label(statement_assurance_level(stmt));
    let subject_digests = format_subject_digests(stmt);
    for c in &p.required_checks {
        let level_label = assurance_level_label(assurance_level_for_check(c));
        rows.push_str(&format!(
            "<tr><td>{}</td><td>T{}</td><td>{}</td><td>{:?}</td><td>{}</td><td><code>{}</code> ({:?})</td><td>{}</td></tr>\n",
            esc(&c.id),
            c.tier,
            if c.required { "yes" } else { "no" },
            c.status,
            c.exit_code.as_i32(),
            level_label,
            c.assurance,
            esc(check_detail(c, p.execution.workflow_state).unwrap_or("")),
        ));
    }

    let mut findings_html = String::new();
    if let Some(s) = sarif {
        for run in &s.runs {
            for r in &run.results {
                let loc = r
                    .locations
                    .first()
                    .map(|l| {
                        let line = l
                            .physical_location
                            .region
                            .as_ref()
                            .map(|rg| format!(":{}", rg.start_line))
                            .unwrap_or_default();
                        format!("{}{line}", l.physical_location.artifact_location.uri)
                    })
                    .unwrap_or_else(|| "?".into());
                findings_html.push_str(&format!(
                    "<li><strong>{}</strong> [{}] <code>{}</code>: {}</li>\n",
                    esc(&r.rule_id),
                    esc(&r.level),
                    esc(&loc),
                    esc(&r.message.text)
                ));
            }
        }
    }

    let unknowns_html: String = p
        .unknowns
        .iter()
        .map(|u| format!("<li>{}</li>\n", esc(u)))
        .collect();

    let comparison = p
        .comparison
        .map(|_| {
            format!(
                r#"<p class="meta">{}</p>"#,
                esc(&comparison_text(stmt)).replace('\n', "<br>")
            )
        })
        .unwrap_or_default();

    let scope_banner = if has_committed_changes(stmt) {
        String::new()
    } else {
        format!(r#"<div class="warn">{EMPTY_COMPARISON}</div>"#)
    };

    let slice_banner = pr_slice_warning
        .map(|w| {
            format!(
                "<div class=\"warn\"><strong>PR Slice Warning:</strong> {}</div>",
                esc(w)
            )
        })
        .unwrap_or_default();

    let diff_section = diff_text
        .map(|d| {
            format!(
                "<details><summary>Diff Preview (collapsed by default)</summary><pre>{}</pre></details>",
                esc(d)
            )
        })
        .unwrap_or_default();

    format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>evidence-kit Review — {tier_label}</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; max-width: 980px; margin: 24px auto; padding: 0 16px; color: #1f2937; }}
  .badge {{ display: inline-block; padding: 4px 10px; border-radius: 6px; color: #fff; background: {color}; font-weight: 600; }}
  .warn {{ background: #fef3c7; border-left: 4px solid #d97706; padding: 10px 12px; margin: 12px 0; }}
  table {{ width: 100%; border-collapse: collapse; margin: 12px 0; font-size: 14px; }}
  th, td {{ border: 1px solid #e5e7eb; padding: 6px 8px; text-align: left; }}
  th {{ background: #f9fafb; }}
  pre {{ background: #f3f4f6; padding: 12px; overflow-x: auto; font-size: 12px; }}
  .meta {{ color: #475569; font-size: 13px; overflow-wrap: anywhere; }}
  .action {{ background: #f1f5f9; border-left: 4px solid {color}; padding: 14px; }}
  body {{ line-height: 1.5; }}
  td {{ vertical-align: top; overflow-wrap: anywhere; }}
  .checks {{ overflow-x: auto; }}
  tbody tr:nth-child(even) {{ background: #f8fafc; }}
</style>
</head>
<body>
  <h1><span class="badge">{tier_label}</span> Evidence Review</h1>
  <p class="meta">Run: <code>{run_id}</code> | Verdict: <strong>{verdict:?}</strong> | State: <strong>{state:?}</strong> | Assurance: <code>{overall_label}</code> | Sandbox: <code>{sandbox}</code> | Limits: <code>{limits:?}</code></p>
  <p class="meta">Subject digests: <code>{subject_digests}</code></p>
  <p class="meta">Assurance note: empirical checks yield <em>bounded_empirical_assurance</em> or <em>best_effort_in_process</em>, never formal proofs unless explicitly tagged <code>formal_proof</code>.</p>
  {comparison}
  {scope_banner}
  <p class="action">{guidance}</p>
  {slice_banner}
  <h2>Checks</h2>
  <div class="checks"><table>
    <thead><tr><th>ID</th><th>Tier</th><th>Req</th><th>Status</th><th>Exit</th><th>Assurance</th><th>Detail</th></tr></thead>
    <tbody>{rows}</tbody>
  </table></div>
  <h2>Findings (SARIF)</h2>
  <ul>{findings_or_none}</ul>
  <h2>Unknowns &amp; Reduced Coverage</h2>
  <ul>{unknowns_or_none}</ul>
  <h2>Time and cost</h2>
  <p class="meta">Wall-clock: tier0={t0}ms, tier1={t1}ms, tier2={t2}ms | Billed USD: {usd} | Human review min: {hmin}</p>
  {mutation_html}
  {diff_section}
</body>
</html>
"#,
        tier_label = tier.label(),
        color = color,
        run_id = esc(&p.binding.run_id),
        verdict = p.execution.aggregate_verdict,
        state = p.execution.workflow_state,
        overall_label = overall_label,
        subject_digests = esc(&subject_digests),
        sandbox = esc(&p.execution.sandbox_mode),
        limits = p.execution.resource_limits,
        guidance = guidance(stmt),
        slice_banner = slice_banner,
        rows = rows,
        findings_or_none = if findings_html.is_empty() {
            "<li>None</li>"
        } else {
            &findings_html
        },
        unknowns_or_none = if unknowns_html.is_empty() {
            "<li>None</li>"
        } else {
            &unknowns_html
        },
        t0 = p.roi.wall_clock_ms.tier0,
        t1 = p.roi.wall_clock_ms.tier1,
        t2 = p.roi.wall_clock_ms.tier2,
        usd = p
            .roi
            .billed_usd
            .map(|v| format!("${v:.4}"))
            .unwrap_or_else(|| "n/a".into()),
        hmin = p
            .roi
            .human_review_minutes
            .map(|v| format!("{v:.1}"))
            .unwrap_or_else(|| "n/a".into()),
        mutation_html = if p.coverage.mutants_killed.is_some()
            || p.coverage.mutants_survived.is_some()
            || p.coverage.mutants_equivalent_or_inconclusive.is_some()
        {
            format!(
                "<p class=\"meta\">Mutation: killed={} | survived={} | equiv/inconclusive={}</p>",
                p.coverage
                    .mutants_killed
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "n/a".into()),
                p.coverage
                    .mutants_survived
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "n/a".into()),
                p.coverage
                    .mutants_equivalent_or_inconclusive
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "n/a".into()),
            )
        } else {
            String::new()
        },
        diff_section = diff_section,
    )
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Keep saved evidence, adjacent verification files and any separately
/// supplied SARIF file intact when refreshing an offline HTML review.
pub fn export_html(path: &Path, evidence: &Path, sarif: Option<&Path>, html: &str) -> Result<()> {
    let dir = evidence.parent().unwrap_or(Path::new("."));
    let companions = [
        "evidence.json",
        "binding.json",
        "run-meta.json",
        "tier0-report.json",
        "oracle-report.json",
        "osv-report.json",
        inputs::BUNDLE_SARIF,
    ]
    .map(|name| dir.join(name));
    let mut protected = vec![evidence];
    protected.extend(sarif);
    protected.extend(companions.iter().map(|p| p.as_path()));
    ev_exec::fs_safe::write_atomic(path, html.as_bytes(), &protected)
        .context("cannot save --html. Use a separate writable file such as review.html")
}

/// Only attach a preview of the file trees recorded in this evidence. A
/// branch may have advanced since verification or even during rendering.
pub fn evidence_diff(
    stmt: &InTotoStatement,
    repo: &Path,
    base: &str,
    candidate: &str,
) -> Result<Option<String>> {
    let binding = &stmt.predicate.binding;
    for (label, revision, expected) in [
        ("--base", base, &binding.base_tree_hash),
        ("--candidate", candidate, &binding.candidate_tree_hash),
    ] {
        let tree = Command::new("git")
            .arg("-C")
            .arg(repo)
            .args([
                "rev-parse",
                "--verify",
                "--end-of-options",
                &format!("{revision}^{{tree}}"),
            ])
            .output()?;
        if !tree.status.success() {
            bail!("Could not resolve {label} in the supplied repository.");
        }
        if !ev_contract::is_valid_git_sha(expected)
            || tree.stdout.trim_ascii() != expected.as_bytes()
        {
            bail!("{label} does not match the recorded Git tree. Use the original revisions.");
        }
    }
    if !has_committed_changes(stmt) {
        return Ok(None);
    }
    let diff = render_diff(repo, &binding.base_tree_hash, &binding.candidate_tree_hash)
        .ok_or_else(|| anyhow::anyhow!("Could not compare the recorded Git trees."))?;
    Ok(Some(diff))
}

/// Produce a diff using `difftastic` if available, falling back to unified `git diff`.
pub fn render_diff(repo: &Path, base: &str, candidate: &str) -> Option<String> {
    if ev_exec::command_exists("difft") {
        let out = Command::new("git")
            .arg("-C")
            .arg(repo)
            .env("GIT_EXTERNAL_DIFF", "difft --color=never")
            .args(["diff", "--no-relative", base, candidate, "--"])
            .output()
            .ok()?;
        if out.status.success() {
            return Some(String::from_utf8_lossy(&out.stdout).to_string());
        }
    }
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["diff", "--no-relative", "--no-color", base, candidate, "--"])
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).to_string())
}

/// v0.1 stores the reviewed path count in the bound Tier 0 check detail.
/// Recognize only the producer's formats, including older "files checked"
/// bundles. This display hint has no role in grading or approval.
pub fn recorded_path_count(stmt: &InTotoStatement) -> Option<usize> {
    let mut checks = stmt
        .predicate
        .required_checks
        .iter()
        .filter(|c| c.id == "tier0_harness_diff");
    let check = checks.next()?;
    if checks.next().is_some()
        || check.tier != 0
        || check.status.default_exit_code() != check.exit_code
    {
        return None;
    }
    let (number, rest) = check.detail.as_deref()?.split_once(' ')?;
    let count = number.parse::<usize>().ok()?;
    if number != count.to_string() {
        return None;
    }
    let unit = if count == 1 {
        "path checked, "
    } else {
        "paths checked, "
    };
    let valid = match check.status {
        CheckStatus::Pass => {
            rest == "files checked, 0 harness edits"
                || rest.strip_prefix(unit) == Some("0 harness edits")
        }
        CheckStatus::HarnessModified => {
            count > 0
                && !rest
                    .strip_prefix(unit)?
                    .strip_prefix("modified: ")?
                    .is_empty()
        }
        _ => false,
    };
    valid.then_some(count)
}

/// Recover the changed path count for PR-slicing warnings from a verified
/// [`InTotoStatement`], preferring [`recorded_path_count`] and falling back to
/// `git diff --name-only -z` between `base_tree_hash` and `candidate_tree_hash`
/// in `repo` when older bundles omit the count.
pub fn recover_path_count(stmt: &InTotoStatement, repo: Option<&Path>) -> Option<usize> {
    recorded_path_count(stmt).or_else(|| {
        let binding = &stmt.predicate.binding;
        let base = &binding.base_tree_hash;
        let candidate = &binding.candidate_tree_hash;
        if !ev_contract::is_valid_git_sha(base) || !ev_contract::is_valid_git_sha(candidate) {
            return None;
        }
        let files = Command::new("git")
            .arg("-C")
            .arg(repo?)
            .args([
                "diff",
                "--no-relative",
                "--no-renames",
                "--name-only",
                "-z",
                base,
                candidate,
                "--",
            ])
            .output()
            .ok()?;
        files
            .status
            .success()
            .then(|| files.stdout.iter().filter(|&&b| b == 0).count())
    })
}

/// Return a PR-slicing recommendation when changed path count or added lines exceed thresholds.
pub fn check_pr_slice_warning(
    changed_files: impl Into<Option<usize>>,
    changed_lines: u64,
    max_files: usize,
    max_lines: u64,
) -> Option<String> {
    let paths = changed_files.into();
    if paths.is_none_or(|n| n <= max_files) && changed_lines <= max_lines {
        return None;
    }
    let paths_unit = |n| if n == 1 { "path" } else { "paths" };
    let lines_unit = |n| if n == 1 { "line" } else { "lines" };
    let lines = lines_unit(changed_lines);
    let size = match paths {
        Some(n) => format!(
            "Diff touches {n} {} and adds {changed_lines} {lines}.",
            paths_unit(n)
        ),
        None => format!("Diff adds {changed_lines} {lines}. Path count unavailable."),
    };
    Some(format!(
        "{size} Consider splitting changes above {max_files} {} or {max_lines} added {}.",
        paths_unit(max_files),
        lines_unit(max_lines)
    ))
}

pub use ev_contract::reviews::{DecisionRecord, DecisionStats};

/// Validate and append a [`DecisionRecord`] as a JSONL line in `log_path`.
pub fn append_decision(log_path: &Path, record: &DecisionRecord) -> Result<()> {
    record.validate()?;
    if let Some(parent) = log_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)?;
    writeln!(f, "{}", serde_json::to_string(record)?)?;
    Ok(())
}

/// Construct a [`DecisionRecord`] stamped at the current UTC time.
pub fn new_decision_record(
    stmt: &InTotoStatement,
    accept: bool,
    reason: String,
    minutes: Option<f64>,
) -> DecisionRecord {
    new_decision_record_with_timing(
        stmt,
        accept,
        reason,
        minutes,
        minutes.map(|_| "minutes".to_string()),
        now_rfc3339(),
    )
}

/// Construct a [`DecisionRecord`] with an explicit timing source and timestamp.
pub fn new_decision_record_with_timing(
    stmt: &InTotoStatement,
    accept: bool,
    reason: String,
    minutes: Option<f64>,
    timing_source: Option<String>,
    timestamp: String,
) -> DecisionRecord {
    DecisionRecord {
        timestamp,
        evidence_run_id: stmt.predicate.binding.run_id.clone(),
        candidate_tree_hash: stmt.predicate.binding.candidate_tree_hash.clone(),
        decision: if accept { "accept" } else { "reject" }.into(),
        reason,
        human_review_minutes: minutes,
        pr: None,
        baseline_minutes: None,
        timing_source,
    }
}

/// Options for recording a verified human accept/reject decision via [`record_decision`].
pub struct DecideOptions<'a> {
    /// Path to the verified `evidence.json` bundle.
    pub evidence: &'a Path,
    /// `true` to record `"accept"`, `false` to record `"reject"`.
    pub accept: bool,
    /// Human rationale recorded alongside the decision.
    pub reason: String,
    /// Optional pull request number within this repository.
    pub pr: Option<u64>,
    /// Optional measured review time without Evidence Kit for the same PR.
    pub baseline_minutes: Option<f64>,
    /// Explicit human review duration in minutes.
    pub minutes: Option<f64>,
    /// Explicit human review duration in seconds (converted to minutes).
    pub duration_s: Option<f64>,
    /// Explicit RFC 3339 UTC review start timestamp.
    pub started_at: Option<String>,
    /// Optional path to a timer file created by `ev-review start-timer`.
    pub timer_file: Option<&'a Path>,
    /// Path to the append-only `decisions.jsonl` log file.
    pub log: &'a Path,
}

/// Verify an evidence bundle + companion SARIF and append a human decision record.
pub fn record_decision(opts: DecideOptions<'_>) -> Result<DecisionRecord> {
    let bytes = read_evidence_bytes(opts.evidence)?;
    let stmt = InTotoStatement::verify_bytes(&bytes, MAX_REVIEW_BYTES, None, None)?;
    read_review_sarif(opts.evidence, &stmt, None)?;
    let finished_at = now_rfc3339();
    let (effective_started, from_timer) = if let Some(tf) = opts.timer_file {
        let ts = read_timer_file(tf)?
            .ok_or_else(|| anyhow::anyhow!("timer file {} missing or empty", tf.display()))?;
        (Some(ts), true)
    } else {
        (opts.started_at, false)
    };
    let (review_minutes, mut timing_source) = compute_review_minutes(
        opts.minutes,
        opts.duration_s,
        effective_started.as_deref(),
        &finished_at,
    )?;
    if from_timer && timing_source.is_some() {
        timing_source = Some("timer_file".into());
    }
    let mut rec = new_decision_record_with_timing(
        &stmt,
        opts.accept,
        opts.reason,
        review_minutes,
        timing_source,
        finished_at,
    );
    rec.pr = opts.pr;
    rec.baseline_minutes = opts.baseline_minutes;
    append_decision(opts.log, &rec)?;
    Ok(rec)
}

/// Parse and summarize accept/reject counts and mean review minutes from `log_path`.
pub fn summarize_decisions(log_path: &Path) -> Result<DecisionStats> {
    if !log_path.try_exists()? {
        return Ok(DecisionStats::default());
    }
    let (bytes, truncated) = ev_exec::read_file_no_follow(log_path, 4 * 1_048_576)?;
    anyhow::ensure!(!truncated, "decision log exceeds 4 MiB");
    Ok(DecisionStats::parse(std::str::from_utf8(&bytes)?)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ev_contract::{Assurance, Binding, CheckResult, Coverage, ExitCode, ResourceLimits, Roi};

    fn make_stmt(status: CheckStatus, code: ExitCode) -> InTotoStatement {
        let binding = Binding {
            run_id: "r1".into(),
            nonce: "a".repeat(64),
            created_at: "2026-12-23T18:00:00Z".into(),
            ttl_seconds: 604_800,
            revocation_ref: None,
            base_tree_hash: "1".repeat(40),
            candidate_tree_hash: "2".repeat(40),
            submodule_pins_digest: "0".repeat(64),
            policy_digest: "3".repeat(64),
            repro_digest: None,
            env_digest: None,
            toolchain_digest: "4".repeat(64),
            harness_digest: "5".repeat(64),
            audit_digest: "6".repeat(64),
            env_diff_digest: None,
            trace_digest: None,
        };
        InTotoStatement::build(
            &"2".repeat(40),
            binding,
            "seatbelt".into(),
            ResourceLimits::Unenforced,
            vec![CheckResult {
                id: "tier0_harness_diff".into(),
                tier: 0,
                required: true,
                status,
                exit_code: code,
                assurance: Assurance::Deterministic,
                detail: Some("<script>alert(1)</script>".into()),
                duration_ms: Some(10),
            }],
            Coverage::default(),
            vec![],
            Roi::default(),
            None,
            None,
            None,
        )
        .unwrap()
    }

    #[test]
    fn green_summary_is_three_lines() {
        let stmt = make_stmt(CheckStatus::Pass, ExitCode::Pass);
        let term = render_terminal(&stmt, None, None);
        assert!(term.starts_with("[GREEN]"));
        assert_eq!(term.lines().count(), 3);
    }

    #[test]
    fn identical_trees_are_visible_even_in_a_compact_green_review() {
        let mut stmt = make_stmt(CheckStatus::Pass, ExitCode::Pass);
        assert_eq!(stmt.predicate.coverage.changed_lines, 0);
        assert!(has_committed_changes(&stmt));
        assert!(!render_terminal(&stmt, None, None).contains(EMPTY_COMPARISON));

        let binding = &mut stmt.predicate.binding;
        binding
            .base_tree_hash
            .clone_from(&binding.candidate_tree_hash);
        let text = render_terminal(&stmt, None, None);
        assert!(text.starts_with("[GREEN]"));
        assert!(text.contains(EMPTY_COMPARISON));
        assert!(text.contains("--base and --candidate"));
        assert!(render_html(&stmt, None, None, None).contains(EMPTY_COMPARISON));
    }

    #[test]
    fn comparison_notice_never_replaces_a_human_hold() {
        let mut stmt = make_stmt(CheckStatus::HarnessModified, ExitCode::HarnessModified);
        let binding = &mut stmt.predicate.binding;
        binding
            .base_tree_hash
            .clone_from(&binding.candidate_tree_hash);
        let text = render_terminal(&stmt, None, None);
        assert!(text.starts_with("[RED]"));
        assert!(text.contains(EMPTY_COMPARISON));
        assert!(guidance(&stmt).contains("human approval"));
    }

    #[test]
    fn recorded_counts_require_a_recognized_tier_zero_summary() {
        let mut stmt = make_stmt(CheckStatus::Pass, ExitCode::Pass);
        for (detail, expected) in [
            ("1 path checked, 0 harness edits", Some(1)),
            ("20 files checked, 0 harness edits", Some(20)),
            ("0 paths checked, 0 harness edits", Some(0)),
            ("+16 paths checked, 0 harness edits", None),
            ("16 paths checked, modified: file", None),
            ("unknown", None),
        ] {
            stmt.predicate.required_checks[0].detail = Some(detail.into());
            assert_eq!(recorded_path_count(&stmt), expected);
        }
        let mut held = make_stmt(CheckStatus::HarnessModified, ExitCode::HarnessModified);
        for (detail, expected) in [
            ("17 paths checked, modified: policy.toml", Some(17)),
            ("modified: 17 paths checked, modified: policy.toml", None),
            ("modified: policy.toml", None),
        ] {
            held.predicate.required_checks[0].detail = Some(detail.into());
            assert_eq!(recorded_path_count(&held), expected);
        }
        let mut unrelated = stmt.predicate.required_checks[0].clone();
        unrelated.detail = Some("20 paths checked, 0 harness edits".into());
        unrelated.id = "tier1_affected_tests".into();
        stmt.predicate.required_checks.push(unrelated);
        assert_eq!(recorded_path_count(&stmt), None);
    }

    #[test]
    fn size_warnings_respect_thresholds_and_distinguish_unknown_from_zero() {
        assert!(check_pr_slice_warning(15, 400, 15, 400).is_none());
        assert!(check_pr_slice_warning(None, 400, 15, 400).is_none());
        let warning = check_pr_slice_warning(None, 401, 15, 400).unwrap();
        assert!(warning.contains("401 lines. Path count unavailable."));
        assert!(!warning.contains("0 paths"));
        let singular = check_pr_slice_warning(2, 0, 1, 1).unwrap();
        assert!(singular.contains("above 1 path or 1 added line."));
        let warning = check_pr_slice_warning(16, 1, 15, 400).unwrap();
        let stmt = make_stmt(CheckStatus::Pass, ExitCode::Pass);
        let terminal = render_terminal(&stmt, None, Some(&warning));
        assert!(terminal.contains("16 paths and adds 1 line."));
        assert!(terminal.contains("Time: tier0="));
        assert!(!terminal.contains("Risks & Non-Pass Checks"));
    }

    #[test]
    fn html_escapes_untrusted_detail() {
        let stmt = make_stmt(CheckStatus::HarnessModified, ExitCode::HarnessModified);
        let html = render_html(&stmt, None, Some("<b>xss</b>"), None);
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!html.contains("<b>xss</b>"));
        assert!(html.contains("bounded_empirical_assurance"));
        assert!(html.contains("git_tree="));
        assert!(html.contains("sha1="));
    }

    #[test]
    fn default_decisions_log_matches_ev_loop() {
        assert_eq!(DEFAULT_DECISIONS_LOG, "./.ev-state/decisions.jsonl");
    }

    #[test]
    fn started_at_computes_human_review_minutes() {
        let (mins, src) = compute_review_minutes(
            None,
            None,
            Some("2026-12-23T18:00:00Z"),
            "2026-12-23T18:07:30Z",
        )
        .unwrap();
        assert_eq!(src.as_deref(), Some("started_at"));
        assert!((mins.unwrap() - 7.5).abs() < 1e-9);

        let (dm, dsrc) =
            compute_review_minutes(None, Some(90.0), None, "2026-12-23T18:07:30Z").unwrap();
        assert_eq!(dsrc.as_deref(), Some("duration_s"));
        assert!((dm.unwrap() - 1.5).abs() < 1e-9);

        assert!(compute_review_minutes(
            None,
            None,
            Some("2026-12-23T19:00:00Z"),
            "2026-12-23T18:00:00Z"
        )
        .is_err());
        assert!(compute_review_minutes(None, Some(-1.0), None, "2026-12-23T18:00:00Z").is_err());
    }

    #[test]
    fn assurance_level_stays_honest_for_mixed_and_best_effort_checks() {
        let mut stmt = make_stmt(CheckStatus::Pass, ExitCode::Pass);
        assert_eq!(
            statement_assurance_level(&stmt),
            AssuranceLevel::BoundedEmpiricalAssurance
        );
        let term = render_terminal(&stmt, None, None);
        assert!(term.contains("bounded_empirical_assurance"));
        assert!(term.contains("git_tree="));
        assert!(term.contains("sha1="));

        stmt.predicate.required_checks.push(CheckResult {
            id: "tier1_tests".into(),
            tier: 1,
            required: true,
            status: CheckStatus::Pass,
            exit_code: ExitCode::Pass,
            assurance: Assurance::BestEffortInProcess,
            detail: None,
            duration_ms: Some(10),
        });
        assert_eq!(
            statement_assurance_level(&stmt),
            AssuranceLevel::BestEffortInProcess
        );
        stmt.predicate.required_checks.push(CheckResult {
            id: "tier3_kani".into(),
            tier: 3,
            required: true,
            status: CheckStatus::Pass,
            exit_code: ExitCode::Pass,
            assurance: Assurance::FormalProof,
            detail: None,
            duration_ms: Some(100),
        });
        // Mixed bundle must NOT report FormalProof.
        assert_ne!(
            statement_assurance_level(&stmt),
            AssuranceLevel::FormalProof
        );
    }

    #[test]
    fn guidance_is_runner_aware_and_preserves_cargo_default() {
        let make_failed_test = |detail: String| {
            let binding = Binding {
                run_id: "r1".into(),
                nonce: "a".repeat(64),
                created_at: "2026-12-23T18:00:00Z".into(),
                ttl_seconds: 604_800,
                revocation_ref: None,
                base_tree_hash: "1".repeat(40),
                candidate_tree_hash: "2".repeat(40),
                submodule_pins_digest: "0".repeat(64),
                policy_digest: "3".repeat(64),
                repro_digest: None,
                env_digest: None,
                toolchain_digest: "4".repeat(64),
                harness_digest: "5".repeat(64),
                audit_digest: "6".repeat(64),
                env_diff_digest: None,
                trace_digest: None,
            };
            InTotoStatement::build(
                &"2".repeat(40),
                binding,
                "seatbelt".into(),
                ResourceLimits::Unenforced,
                vec![CheckResult {
                    id: "tier1_affected_tests".into(),
                    tier: 1,
                    required: true,
                    status: CheckStatus::Failed,
                    exit_code: ExitCode::CandidateFailed,
                    assurance: Assurance::BestEffortInProcess,
                    detail: Some(detail),
                    duration_ms: Some(10),
                }],
                Coverage::default(),
                vec![],
                Roi::default(),
                None,
                None,
                None,
            )
            .unwrap()
        };

        let cargo_stmt = make_failed_test(TestCountHint::MissingTestSummary.detail(2));
        assert!(guidance(&cargo_stmt).contains("Cargo-compatible summaries to stdout"));

        let pytest_stmt = make_failed_test(
            TestCountHint::MissingTestSummary.detail_for_runner(Some("pytest"), 2),
        );
        let py_guidance = guidance(&pytest_stmt);
        assert!(
            py_guidance.contains("pytest-compatible summaries"),
            "{py_guidance}"
        );

        let node_stmt = make_failed_test(
            TestCountHint::InvalidTestSummary.detail_for_runner(Some("node:test"), 1),
        );
        let node_guidance = guidance(&node_stmt);
        assert!(
            node_guidance.contains("node:test-compatible summaries"),
            "{node_guidance}"
        );

        let generic_stmt = make_failed_test(
            TestCountHint::MissingTestSummary.detail_for_runner(Some("bad\nrunner"), 1),
        );
        assert!(guidance(&generic_stmt).contains("runner-compatible summaries"));
    }

    #[test]
    fn recover_path_count_prefers_recorded_and_falls_back_to_git_trees() {
        let mut stmt = make_stmt(CheckStatus::Pass, ExitCode::Pass);
        stmt.predicate.required_checks[0].detail = Some("4 paths checked, 0 harness edits".into());
        assert_eq!(recover_path_count(&stmt, None), Some(4));

        // Remove recognized detail to test fallback behavior.
        stmt.predicate.required_checks[0].detail = Some("legacy format".into());
        assert_eq!(recover_path_count(&stmt, None), None);

        let dir = std::env::temp_dir().join(format!(
            "ev-recover-count-{}",
            ev_contract::csprng_nonce_hex().unwrap()
        ));
        fs::create_dir_all(&dir).unwrap();
        let git = |args: &[&str]| {
            Command::new("git")
                .arg("-C")
                .arg(&dir)
                .args(args)
                .output()
                .unwrap()
        };
        assert!(git(&["init"]).status.success());
        assert!(git(&["config", "user.email", "test@example.com"])
            .status
            .success());
        assert!(git(&["config", "user.name", "Test"]).status.success());
        fs::write(dir.join("a.txt"), b"one\n").unwrap();
        assert!(git(&["add", "a.txt"]).status.success());
        assert!(git(&["commit", "-m", "base"]).status.success());
        let base_tree = String::from_utf8(git(&["rev-parse", "HEAD^{tree}"]).stdout)
            .unwrap()
            .trim()
            .to_string();

        fs::write(dir.join("a.txt"), b"two\n").unwrap();
        fs::write(dir.join("b.txt"), b"new\n").unwrap();
        assert!(git(&["add", "a.txt", "b.txt"]).status.success());
        assert!(git(&["commit", "-m", "cand"]).status.success());
        let cand_tree = String::from_utf8(git(&["rev-parse", "HEAD^{tree}"]).stdout)
            .unwrap()
            .trim()
            .to_string();

        stmt.predicate.binding.base_tree_hash = base_tree;
        stmt.predicate.binding.candidate_tree_hash = cand_tree;
        assert_eq!(recover_path_count(&stmt, Some(&dir)), Some(2));

        // Invalid tree hash refuses git invocation cleanly.
        stmt.predicate.binding.candidate_tree_hash = "--help".into();
        assert_eq!(recover_path_count(&stmt, Some(&dir)), None);

        let _ = fs::remove_dir_all(&dir);
    }
}
