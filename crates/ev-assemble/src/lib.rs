//! Assemble sub-reports into a fail-closed, Merkle-bound `in-toto` `evidence.json`.
//!
//! # Examples
//!
//! ```
//! use ev_assemble::{assemble, result_code, ALL_REQUIRED_CHECK_IDS};
//! use ev_contract::{
//!     now_rfc3339, Binding, CheckResult, CheckStatus, ExitCode, Policy, ResourceLimits,
//!     SarifLog, SubReport, Verdict, SCHEMA_VERSION,
//! };
//!
//! let mut policy = Policy::default_offline();
//! policy.required_checks.tier1_affected_tests = false;
//! let binding = Binding {
//!     run_id: "01JEXAMPLE".into(),
//!     nonce: "a".repeat(64),
//!     created_at: now_rfc3339(),
//!     ttl_seconds: 3600,
//!     revocation_ref: None,
//!     base_tree_hash: "1".repeat(40),
//!     candidate_tree_hash: "2".repeat(40),
//!     submodule_pins_digest: "0".repeat(64),
//!     policy_digest: policy.digest().unwrap(),
//!     repro_digest: None,
//!     env_digest: None,
//!     toolchain_digest: "4".repeat(64),
//!     harness_digest: policy.harness_globs_digest().unwrap(),
//!     audit_digest: "6".repeat(64),
//!     env_diff_digest: None,
//!     trace_digest: None,
//! };
//! let checks = ALL_REQUIRED_CHECK_IDS
//!     .iter()
//!     .filter(|(id, _, _)| policy.is_required(id))
//!     .map(|&(id, tier, assurance)| CheckResult {
//!         id: id.into(),
//!         tier,
//!         required: true,
//!         status: CheckStatus::Pass,
//!         exit_code: ExitCode::Pass,
//!         assurance,
//!         detail: None,
//!         duration_ms: Some(1),
//!     })
//!     .collect();
//! let sr = SubReport {
//!     schema_version: SCHEMA_VERSION.into(),
//!     producer: "ev-tier0".into(),
//!     binding: binding.to_ref(),
//!     checks,
//!     coverage: None,
//!     unknowns: vec![],
//!     duration_ms: 1,
//!     tier: 0,
//!     sarif_path: None,
//!     trace_path: None,
//! };
//! let (stmt, _) = assemble(
//!     binding,
//!     &policy,
//!     "seatbelt".into(),
//!     ResourceLimits::Enforced,
//!     vec![sr],
//!     SarifLog::empty(),
//!     vec![],
//! ).unwrap();
//! assert_eq!(stmt.predicate.execution.aggregate_verdict, Verdict::Verified);
//! assert_eq!(result_code(&stmt), ExitCode::Pass);
//! ```

#![warn(missing_docs)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{bail, Result};
use ev_contract::{
    Assurance, Binding, CheckResult, CheckStatus, Coverage, ExitCode, InTotoStatement, Policy,
    ResourceLimits, Roi, SarifLog, SubReport, Verdict, WallClockMs,
};
use ev_exec::detect_resource_limits;
use ev_tier0::git_util::{
    load_base_pinned_policy, load_base_pinned_repro, new_binding, validate_binding,
};

/// Canonical list of all policy-configurable checks `(id, tier, default_assurance)`.
pub const ALL_REQUIRED_CHECK_IDS: &[(&str, u8, Assurance)] = &[
    ("tier0_harness_diff", 0, Assurance::Deterministic),
    ("tier0_secret_diff", 0, Assurance::Deterministic),
    ("tier0_lockfile_diff", 0, Assurance::Deterministic),
    ("tier1_repro", 1, Assurance::BlackBoxSeparateProcess),
    ("tier1_affected_tests", 1, Assurance::BestEffortInProcess),
    ("tier2_mutation", 2, Assurance::BestEffortInProcess),
    ("tier2_sast_codeql", 2, Assurance::Deterministic),
    ("tier2_live_registry", 2, Assurance::Deterministic),
];

/// Merge verified sub-reports into a fail-closed `InTotoStatement` and combined `SarifLog`.
pub fn assemble(
    binding: Binding,
    policy: &Policy,
    sandbox_mode: String,
    resource_limits: ResourceLimits,
    sub_reports: Vec<SubReport>,
    mut merged_sarif: SarifLog,
    extra_unknowns: Vec<String>,
) -> Result<(InTotoStatement, SarifLog)> {
    let mut by_id: BTreeMap<String, CheckResult> = BTreeMap::new();
    let mut coverage = Coverage::default();
    let mut unknowns = extra_unknowns;
    let mut wall = WallClockMs::default();

    for sr in sub_reports {
        // Reject any sub-report whose binding does not match our exact run_id, nonce, and digests!
        binding
            .verify_subreport_ref(&sr.binding)
            .map_err(|e| anyhow::anyhow!("rejected sub-report from '{}': {e}", sr.producer))?;

        match sr.tier {
            0 => wall.tier0 = wall.tier0.saturating_add(sr.duration_ms),
            1 => wall.tier1 = wall.tier1.saturating_add(sr.duration_ms),
            _ => wall.tier2 = wall.tier2.saturating_add(sr.duration_ms),
        }

        if let Some(cov) = sr.coverage {
            coverage.changed_lines = coverage.changed_lines.max(cov.changed_lines);
            coverage.covered_changed_lines = coverage
                .covered_changed_lines
                .max(cov.covered_changed_lines);
            for b in cov.uncovered_branches {
                if !coverage.uncovered_branches.contains(&b) {
                    coverage.uncovered_branches.push(b);
                }
            }
            if cov.mutants_killed.is_some() {
                coverage.mutants_killed = cov.mutants_killed;
            }
            if cov.mutants_survived.is_some() {
                coverage.mutants_survived = cov.mutants_survived;
            }
            if cov.mutants_equivalent_or_inconclusive.is_some() {
                coverage.mutants_equivalent_or_inconclusive =
                    cov.mutants_equivalent_or_inconclusive;
            }
        }

        unknowns.extend(sr.unknowns);

        for mut c in sr.checks {
            // Re-enforce base-pinned policy's `required` flag — sub-reports cannot downgrade it!
            if policy.is_required(&c.id) {
                c.required = true;
            }
            let id = c.id.clone();
            if by_id.insert(id.clone(), c).is_some() {
                bail!("duplicate check result for {id}");
            }
        }
    }

    // Fail closed: any check enabled in base-pinned policy that did not report becomes `not_run` (50).
    for &(id, tier, assurance) in ALL_REQUIRED_CHECK_IDS {
        let required = policy.is_required(id);
        if required && !by_id.contains_key(id) {
            unknowns.push(format!("{id} not_run (required by base-pinned policy)"));
            by_id.insert(
                id.to_string(),
                CheckResult {
                    id: id.to_string(),
                    tier,
                    required: true,
                    status: CheckStatus::NotRun,
                    exit_code: ExitCode::Declined,
                    assurance,
                    detail: Some("missing sub-report".into()),
                    duration_ms: None,
                },
            );
        } else if let Some(entry) = by_id.get_mut(id) {
            entry.required = required;
        }
    }

    let checks: Vec<CheckResult> = by_id.into_values().collect();
    let sarif_ref = if merged_sarif.runs.is_empty() {
        merged_sarif = SarifLog::empty();
        None
    } else {
        Some(&merged_sarif)
    };

    let candidate_tree = binding.candidate_tree_hash.clone();
    let stmt = InTotoStatement::build(
        &candidate_tree,
        binding,
        sandbox_mode,
        resource_limits,
        checks,
        coverage,
        unknowns,
        Roi {
            wall_clock_ms: wall,
            billed_usd: None,
            human_review_minutes: None,
        },
        sarif_ref,
        None,
        None,
    )?;

    Ok((stmt, merged_sarif))
}

/// Read sub-reports from `reports_dir`, enforcing no-follow open and `max_artifact_bytes`.
pub fn load_subreports_from_dir(
    reports_dir: &Path,
    max_bytes: usize,
) -> Result<(Vec<SubReport>, SarifLog)> {
    let mut reports = Vec::new();
    let mut sarif = SarifLog::empty();

    let entries = std::fs::read_dir(reports_dir)?;
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default();
        if name.ends_with("-report.json") {
            let (bytes, truncated) = ev_exec::read_file_no_follow(&path, max_bytes)?;
            if truncated {
                bail!("sub-report '{name}' exceeds max_artifact_bytes ({max_bytes})");
            }
            let sr: SubReport = serde_json::from_slice(&bytes)?;
            reports.push(sr);
        }
    }

    let rel = Path::new(ev_contract::sarif::BUNDLE_SARIF);
    if reports.iter().any(|r| r.sarif_path.is_some()) {
        anyhow::ensure!(
            reports
                .iter()
                .filter_map(|r| r.sarif_path.as_deref())
                .all(|p| p == ev_contract::sarif::BUNDLE_SARIF),
            "unexpected SARIF path"
        );
        let (bytes, truncated) = ev_exec::read_no_follow_bounded(reports_dir, rel, max_bytes)?;
        anyhow::ensure!(!truncated, "SARIF exceeds max_artifact_bytes ({max_bytes})");
        sarif = SarifLog::parse(&bytes, None)?;
    }

    Ok((reports, sarif))
}

/// Map an aggregate [`Verdict`] to its fallback reserved [`ExitCode`].
pub fn verdict_exit_code(v: Verdict) -> ExitCode {
    match v {
        Verdict::Verified => ExitCode::Pass,
        Verdict::Incomplete => ExitCode::Inconclusive,
        Verdict::Blocked => ExitCode::CandidateFailed,
    }
}

/// Preserve the highest priority required check code through assembly and verification.
pub fn result_code(stmt: &InTotoStatement) -> ExitCode {
    let checks = &stmt.predicate.required_checks;
    let code = checks
        .iter()
        .filter(|c| c.required)
        .map(|c| {
            if c.exit_code == ExitCode::Pass {
                c.status.default_exit_code()
            } else {
                c.exit_code
            }
        })
        .max_by_key(|c| c.priority())
        .unwrap_or(ExitCode::Pass);
    if code == ExitCode::Pass {
        verdict_exit_code(stmt.predicate.execution.aggregate_verdict)
    } else {
        code
    }
}

/// Options for file-backed evidence assembly via [`assemble_from_dir`].
#[derive(Debug, Clone)]
pub struct AssembleOptions {
    /// Repository root path.
    pub repo: PathBuf,
    /// Base Git revision used to load base-pinned `policy.toml` and `repro.json`.
    pub base: String,
    /// Candidate Git revision (defaults to `"HEAD"` in CLI).
    pub candidate: String,
    /// Optional owner-supplied `policy.toml` path outside the repository.
    pub owner_policy: Option<PathBuf>,
    /// Optional owner-supplied `repro.json` path outside the repository.
    pub owner_repro: Option<PathBuf>,
    /// Directory containing `*-report.json`, optional `binding.json`, `run-meta.json`, and `artifacts/findings.sarif`.
    pub reports_dir: PathBuf,
    /// Output path for the assembled `evidence.json`.
    pub out: PathBuf,
    /// Optional explicit sandbox mode override (otherwise inferred from `run-meta.json` or `"none"`).
    pub sandbox_mode: Option<String>,
}

/// Read and strictly verify the bound `artifacts/findings.sarif` inside `bundle_dir`
/// using `O_NOFOLLOW` bounded I/O and optional expected strict JCS SHA-256 `expected_digest`.
pub fn verify_sarif_file(
    bundle_dir: &Path,
    expected_digest: Option<&str>,
    max_bytes: usize,
) -> Result<SarifLog> {
    let (data, truncated) = ev_exec::read_no_follow_bounded(
        bundle_dir,
        Path::new(ev_contract::sarif::BUNDLE_SARIF),
        max_bytes,
    )?;
    anyhow::ensure!(!truncated, "SARIF exceeds max_bytes");
    Ok(SarifLog::parse(&data, expected_digest)?)
}

/// Verify an `evidence.json` bundle file (and its bound `artifacts/findings.sarif` if referenced)
/// using `O_NOFOLLOW` bounded reads, strict duplicate-key JCS checks, TTL validation, and optional
/// expected base/candidate Git tree hashes.
pub fn verify_bundle_file(
    evidence_path: &Path,
    expected_base_tree: Option<&str>,
    expected_candidate_tree: Option<&str>,
    max_bytes: usize,
) -> Result<InTotoStatement> {
    let (bytes, truncated) = ev_exec::read_file_no_follow(evidence_path, max_bytes)?;
    if truncated {
        bail!("evidence.json exceeds max_bytes ({max_bytes})");
    }
    let stmt = InTotoStatement::verify_bytes(
        &bytes,
        max_bytes,
        expected_base_tree,
        expected_candidate_tree,
    )?;
    if let Some(digest) = stmt.predicate.findings_sarif_digest.as_deref() {
        let dir = evidence_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        verify_sarif_file(dir, Some(digest), max_bytes)?;
    }
    Ok(stmt)
}

/// Load sub-reports from [`AssembleOptions::reports_dir`], assemble a fail-closed
/// [`InTotoStatement`], verify the serialized envelope against base/candidate tree hashes and
/// `max_artifact_bytes`, and atomically write `artifacts/findings.sarif` (if non-empty) and
/// [`AssembleOptions::out`].
pub fn assemble_from_dir(opts: AssembleOptions) -> Result<InTotoStatement> {
    let (policy, policy_src) =
        load_base_pinned_policy(&opts.repo, &opts.base, opts.owner_policy.as_deref())?;
    let repro = load_base_pinned_repro(&opts.repo, &opts.base, opts.owner_repro.as_deref())?;

    let sandbox_mode = if let Some(explicit) = opts.sandbox_mode {
        explicit
    } else {
        let meta_path = opts.reports_dir.join("run-meta.json");
        if meta_path.exists() {
            ev_exec::read_file_no_follow(&meta_path, 16_384)
                .ok()
                .and_then(|(b, _)| serde_json::from_slice::<serde_json::Value>(&b).ok())
                .and_then(|v| {
                    v.get("sandbox_mode")
                        .and_then(|s| s.as_str())
                        .map(String::from)
                })
                .unwrap_or_else(|| "none".into())
        } else {
            "none".into()
        }
    };

    let binding_path = opts.reports_dir.join("binding.json");
    let expected = new_binding(
        &opts.repo,
        &opts.base,
        &opts.candidate,
        &policy,
        &policy_src,
        repro.as_ref().map(|(r, _)| r),
        &sandbox_mode,
    )?;
    let expected_base_tree = expected.base_tree_hash.clone();
    let expected_candidate_tree = expected.candidate_tree_hash.clone();
    let binding = if binding_path.exists() {
        let (bytes, truncated) = ev_exec::read_file_no_follow(&binding_path, 65_536)?;
        anyhow::ensure!(!truncated, "binding exceeds byte limit");
        let binding: Binding = serde_json::from_slice(&bytes)?;
        validate_binding(&binding, &expected)?;
        binding
    } else {
        expected
    };

    let (sub_reports, sarif) =
        load_subreports_from_dir(&opts.reports_dir, policy.budgets.max_artifact_bytes)?;

    let (stmt, merged_sarif) = assemble(
        binding,
        &policy,
        sandbox_mode,
        detect_resource_limits(),
        sub_reports,
        sarif,
        vec![],
    )?;

    let bytes = serde_json::to_vec_pretty(&stmt)?;
    InTotoStatement::verify_bytes(
        &bytes,
        policy.budgets.max_artifact_bytes,
        Some(&expected_base_tree),
        Some(&expected_candidate_tree),
    )?;

    if !merged_sarif.runs.is_empty() {
        let sarif_out = opts
            .out
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .join(ev_contract::sarif::BUNDLE_SARIF);
        let data = serde_json::to_vec_pretty(&merged_sarif)?;
        anyhow::ensure!(
            data.len() <= policy.budgets.max_artifact_bytes,
            "SARIF exceeds max_artifact_bytes"
        );
        ev_exec::fs_safe::write_atomic(&sarif_out, &data, &[&opts.out])?;
    }

    ev_exec::fs_safe::write_atomic(&opts.out, &bytes, &[])?;
    Ok(stmt)
}
