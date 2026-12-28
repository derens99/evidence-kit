//! in-toto Statement v1 evidence envelope, Merkle binding verification, and fail-closed reducer.
//!
//! # Examples
//!
//! ```
//! use ev_contract::{
//!     reduce_verdict, Assurance, CheckResult, CheckStatus, ExitCode, Verdict, WorkflowState,
//! };
//!
//! let checks = vec![CheckResult {
//!     id: "tier0_harness_diff".into(),
//!     tier: 0,
//!     required: true,
//!     status: CheckStatus::NotRun,
//!     exit_code: ExitCode::Declined,
//!     assurance: Assurance::Deterministic,
//!     detail: None,
//!     duration_ms: None,
//! }];
//! assert_eq!(reduce_verdict(&checks), (Verdict::Incomplete, WorkflowState::Complete));
//! ```

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

use crate::{
    exit::{Assurance, CheckStatus, ExitCode, ResourceLimits, Verdict, WorkflowState},
    jcs::{canonical_sha256_strict, parse_json_strict_no_dup_keys},
    policy::SCHEMA_VERSION,
    sha256::{is_valid_git_sha, is_valid_sha256_hex},
    ContractError,
};

/// in-toto Statement v1 `_type` URI.
pub const IN_TOTO_STATEMENT_V1: &str = "https://in-toto.io/Statement/v1";
/// evidence-kit predicate v0.1 `predicateType` URI.
pub const EVIDENCE_PREDICATE_TYPE_V01: &str = "https://evidence-kit.local/evidence/v0.1";

/// Signed or unsigned in-toto Statement v1 wrapping an `evidence-kit` predicate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InTotoStatement {
    /// Statement schema URI (`https://in-toto.io/Statement/v1`).
    #[serde(rename = "_type")]
    pub statement_type: String,
    /// Verified target subjects (typically `git-tree://candidate`).
    pub subject: Vec<Subject>,
    /// Predicate schema URI (`https://evidence-kit.local/evidence/v0.1`).
    #[serde(rename = "predicateType")]
    pub predicate_type: String,
    /// Verification predicate containing bindings, execution state, checks, and digest.
    pub predicate: Predicate,
}

/// Subject descriptor binding a target name to cryptographic digests.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Subject {
    /// Subject URI or name (e.g., `"git-tree://candidate"`).
    pub name: String,
    /// Digest map (`git_tree`, plus `sha1` or `sha256`).
    pub digest: BTreeMap<String, String>,
}

/// Whether the candidate revision came from committed Git history or staged index changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CandidateSource {
    /// Candidate is a committed Git revision.
    Committed,
    /// Candidate represents local staged changes against `HEAD`.
    Staged,
}

/// Metadata describing the host comparison source and excluded paths.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct Comparison {
    /// Origin of the candidate tree (`committed` or `staged`).
    pub source: CandidateSource,
    /// Count of local untracked or excluded paths omitted from comparison.
    pub excluded_path_count: usize,
}

/// Evidence predicate v0.1 carrying Merkle bindings, execution verdict, checks, and metrics.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Predicate {
    /// Optional host comparison source and excluded path count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comparison: Option<Comparison>,
    /// Optional adaptive test-selection impact observation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub impact: Option<crate::impact::Impact>,
    /// Predicate schema version (`"0.1"`).
    pub schema_version: String,
    /// Minimum compatible reader version (`"0.1"`).
    pub min_reader_version: String,
    /// Merkle binding pinning base/candidate trees, policy, harness, and artifacts.
    pub binding: Binding,
    /// Execution sandbox mode, resource limits, workflow state, and aggregate verdict.
    pub execution: Execution,
    /// Individual Tier 0, Tier 1, and Tier 2 check results.
    pub required_checks: Vec<CheckResult>,
    /// Changed-line coverage and mutation testing counts.
    pub coverage: Coverage,
    /// Optional relative path to the bundled SARIF 2.1.0 findings artifact.
    #[serde(default)]
    pub findings_sarif_ref: Option<String>,
    /// Strict JCS SHA-256 digest of the bundled SARIF log when `findings_sarif_ref` is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub findings_sarif_digest: Option<String>,
    /// Optional relative path to the bundled ATIF-E agent trace.
    #[serde(default)]
    pub agent_trace_ref: Option<String>,
    /// Optional comparative challenge metadata.
    #[serde(default)]
    pub challenge_comparison: Option<Value>,
    /// Recorded verification unknowns or caveats.
    #[serde(default)]
    pub unknowns: Vec<String>,
    /// Wall-clock, billing, and human-review ROI metrics.
    pub roi: Roi,
    /// Strict JCS SHA-256 digest of the predicate (computed with this field set to `None`).
    #[serde(default)]
    pub predicate_digest: Option<String>,
}

/// Cryptographic binding pinning a verification run to base/candidate trees, policy, and TTL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Binding {
    /// Unique verification run identifier.
    pub run_id: String,
    /// 64-hex CSPRNG nonce preventing replay across runs.
    pub nonce: String,
    /// Strict UTC RFC 3339 creation timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
    pub created_at: String,
    /// Envelope time-to-live in seconds from `created_at`.
    pub ttl_seconds: u64,
    /// Optional revocation reference URI or identifier.
    #[serde(default)]
    pub revocation_ref: Option<String>,
    /// Base Git tree SHA-1 (40 hex) or SHA-256 (64 hex).
    pub base_tree_hash: String,
    /// Candidate Git tree SHA-1 (40 hex) or SHA-256 (64 hex).
    pub candidate_tree_hash: String,
    /// SHA-256 digest of pinned submodule commit SHAs.
    pub submodule_pins_digest: String,
    /// JCS SHA-256 digest of the base-pinned `policy.toml`.
    pub policy_digest: String,
    /// Optional JCS SHA-256 digest of the base-pinned `repro.json`.
    #[serde(default)]
    pub repro_digest: Option<String>,
    /// Optional SHA-256 digest of the execution environment snapshot.
    #[serde(default)]
    pub env_digest: Option<String>,
    /// SHA-256 digest of toolchain versions.
    pub toolchain_digest: String,
    /// JCS SHA-256 digest of effective `HARNESS_MODIFIED` globs.
    pub harness_digest: String,
    /// SHA-256 digest of Tier 0 audit inputs.
    pub audit_digest: String,
    /// Optional SHA-256 digest of environment diff metadata.
    #[serde(default)]
    pub env_diff_digest: Option<String>,
    /// Optional SHA-256 digest of the agent execution trace.
    #[serde(default)]
    pub trace_digest: Option<String>,
}

/// Top-level execution posture and reduced verification verdict.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Execution {
    /// Sandbox backend mode used (`"nono"`, `"srt"`, `"seatbelt"`, `"none"`, etc.).
    pub sandbox_mode: String,
    /// Whether OS resource limits were enforced.
    pub resource_limits: ResourceLimits,
    /// Lifecycle workflow state (`complete`, `awaiting_human`, `budget_tripped`, `aborted`).
    pub workflow_state: WorkflowState,
    /// Fail-closed aggregate verdict (`verified`, `incomplete`, `blocked`).
    pub aggregate_verdict: Verdict,
}

/// Outcome record for a single verification check.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckResult {
    /// Stable check identifier (e.g., `"tier0_harness_diff"`, `"tier1_affected_tests"`).
    pub id: String,
    /// Verification tier (`0`, `1`, or `2`).
    pub tier: u8,
    /// Whether a non-pass outcome prevents `Verdict::Verified`.
    pub required: bool,
    /// Check outcome status.
    pub status: CheckStatus,
    /// Reserved [`ExitCode`] emitted by the check.
    pub exit_code: ExitCode,
    /// Honest assurance classification claimed by the check.
    pub assurance: Assurance,
    /// Optional diagnostic detail string.
    #[serde(default)]
    pub detail: Option<String>,
    /// Optional execution duration in milliseconds.
    #[serde(default)]
    pub duration_ms: Option<u64>,
}

/// Changed-line coverage and mutation testing metrics.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Coverage {
    /// Total changed lines in the candidate diff.
    pub changed_lines: u64,
    /// Number of changed lines covered by executed tests.
    pub covered_changed_lines: u64,
    /// Descriptions of uncovered branches in changed code.
    #[serde(default)]
    pub uncovered_branches: Vec<String>,
    /// Number of mutants killed during mutation testing, if run.
    #[serde(default)]
    pub mutants_killed: Option<u64>,
    /// Number of mutants that survived mutation testing, if run.
    #[serde(default)]
    pub mutants_survived: Option<u64>,
    /// Number of equivalent or inconclusive mutants, if run.
    #[serde(default)]
    pub mutants_equivalent_or_inconclusive: Option<u64>,
}

/// Return-on-investment timing and cost breakdown for an evidence run.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Roi {
    /// Wall-clock durations broken down by verification tier.
    pub wall_clock_ms: WallClockMs,
    /// Optional billed LLM/compute cost in USD.
    #[serde(default)]
    pub billed_usd: Option<f64>,
    /// Optional human review time in minutes.
    #[serde(default)]
    pub human_review_minutes: Option<f64>,
}

/// Per-tier wall-clock durations in milliseconds.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WallClockMs {
    /// Tier 0 deterministic checks duration (ms).
    pub tier0: u64,
    /// Tier 1 oracle/test execution duration (ms).
    pub tier1: u64,
    /// Tier 2 mutation/PBT/SAST duration (ms).
    pub tier2: u64,
}

/// Every sub-report emitted by Tier 0 / Tier 1 / Tier 2 engines must echo these binding fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindingRef {
    /// Run identifier matching [`Binding::run_id`].
    pub run_id: String,
    /// CSPRNG nonce matching [`Binding::nonce`].
    pub nonce: String,
    /// Base tree hash matching [`Binding::base_tree_hash`].
    pub base_tree_hash: String,
    /// Candidate tree hash matching [`Binding::candidate_tree_hash`].
    pub candidate_tree_hash: String,
    /// Policy digest matching [`Binding::policy_digest`].
    pub policy_digest: String,
    /// Optional repro digest matching [`Binding::repro_digest`].
    #[serde(default)]
    pub repro_digest: Option<String>,
    /// Harness glob digest matching [`Binding::harness_digest`].
    pub harness_digest: String,
    /// Optional submodule pins digest matching [`Binding::submodule_pins_digest`].
    #[serde(default)]
    pub submodule_pins_digest: Option<String>,
    /// Optional environment digest matching [`Binding::env_digest`].
    #[serde(default)]
    pub env_digest: Option<String>,
    /// Optional toolchain digest matching [`Binding::toolchain_digest`].
    #[serde(default)]
    pub toolchain_digest: Option<String>,
    /// Optional audit digest matching [`Binding::audit_digest`].
    #[serde(default)]
    pub audit_digest: Option<String>,
    /// Optional environment diff digest matching [`Binding::env_diff_digest`].
    #[serde(default)]
    pub env_diff_digest: Option<String>,
    /// Optional agent trace digest matching [`Binding::trace_digest`].
    #[serde(default)]
    pub trace_digest: Option<String>,
}

impl Binding {
    /// Project this [`Binding`] into a [`BindingRef`] for embedding in sub-reports.
    pub fn to_ref(&self) -> BindingRef {
        BindingRef {
            run_id: self.run_id.clone(),
            nonce: self.nonce.clone(),
            base_tree_hash: self.base_tree_hash.clone(),
            candidate_tree_hash: self.candidate_tree_hash.clone(),
            policy_digest: self.policy_digest.clone(),
            repro_digest: self.repro_digest.clone(),
            harness_digest: self.harness_digest.clone(),
            submodule_pins_digest: Some(self.submodule_pins_digest.clone()),
            env_digest: self.env_digest.clone(),
            toolchain_digest: Some(self.toolchain_digest.clone()),
            audit_digest: Some(self.audit_digest.clone()),
            env_diff_digest: self.env_diff_digest.clone(),
            trace_digest: self.trace_digest.clone(),
        }
    }

    /// Verify that a sub-report's `BindingRef` matches all binding fields and digests.
    /// Fails closed when any required or present digest is missing or mismatched.
    pub fn verify_subreport_ref(&self, sub: &BindingRef) -> Result<(), ContractError> {
        let expected = self.to_ref();
        if expected.run_id != sub.run_id {
            return Err(ContractError::BindingMismatch(format!(
                "run_id mismatch: expected '{}', got '{}'",
                expected.run_id, sub.run_id
            )));
        }
        if expected.nonce != sub.nonce {
            return Err(ContractError::BindingMismatch("nonce mismatch".into()));
        }
        if expected.base_tree_hash != sub.base_tree_hash {
            return Err(ContractError::BindingMismatch(format!(
                "base_tree_hash mismatch: expected '{}', got '{}'",
                expected.base_tree_hash, sub.base_tree_hash
            )));
        }
        if expected.candidate_tree_hash != sub.candidate_tree_hash {
            return Err(ContractError::BindingMismatch(format!(
                "candidate_tree_hash mismatch: expected '{}', got '{}'",
                expected.candidate_tree_hash, sub.candidate_tree_hash
            )));
        }
        if expected.policy_digest != sub.policy_digest {
            return Err(ContractError::BindingMismatch(
                "policy_digest mismatch".into(),
            ));
        }
        if expected.repro_digest != sub.repro_digest {
            return Err(ContractError::BindingMismatch(
                "repro_digest mismatch".into(),
            ));
        }
        if expected.harness_digest != sub.harness_digest {
            return Err(ContractError::BindingMismatch(
                "harness_digest mismatch".into(),
            ));
        }
        if expected.submodule_pins_digest != sub.submodule_pins_digest {
            return Err(ContractError::BindingMismatch(
                "submodule_pins_digest mismatch".into(),
            ));
        }
        if expected.env_digest != sub.env_digest {
            return Err(ContractError::BindingMismatch("env_digest mismatch".into()));
        }
        if expected.toolchain_digest != sub.toolchain_digest {
            return Err(ContractError::BindingMismatch(
                "toolchain_digest mismatch".into(),
            ));
        }
        if expected.audit_digest != sub.audit_digest {
            return Err(ContractError::BindingMismatch(
                "audit_digest mismatch".into(),
            ));
        }
        if expected.env_diff_digest != sub.env_diff_digest {
            return Err(ContractError::BindingMismatch(
                "env_diff_digest mismatch".into(),
            ));
        }
        if expected.trace_digest != sub.trace_digest {
            return Err(ContractError::BindingMismatch(
                "trace_digest mismatch".into(),
            ));
        }
        Ok(())
    }

    /// Strict check verifying both exact field equality and valid SHA-256 hex formatting
    /// on all bound digests.
    pub fn verify_complete(&self, sub: &BindingRef) -> Result<(), ContractError> {
        self.verify_subreport_ref(sub)?;
        for (name, val) in [
            (
                "submodule_pins_digest",
                sub.submodule_pins_digest.as_deref(),
            ),
            ("toolchain_digest", sub.toolchain_digest.as_deref()),
            ("audit_digest", sub.audit_digest.as_deref()),
        ] {
            let Some(hex) = val else {
                return Err(ContractError::BindingMismatch(format!(
                    "missing required {name}"
                )));
            };
            if !is_valid_sha256_hex(hex) {
                return Err(ContractError::BindingMismatch(format!(
                    "invalid {name} (must be 64 lowercase hex characters)"
                )));
            }
        }
        for (name, val) in [
            ("policy_digest", sub.policy_digest.as_str()),
            ("harness_digest", sub.harness_digest.as_str()),
        ] {
            if !is_valid_sha256_hex(val) {
                return Err(ContractError::BindingMismatch(format!(
                    "invalid {name} (must be 64 lowercase hex characters)"
                )));
            }
        }
        for (name, val) in [
            ("repro_digest", sub.repro_digest.as_deref()),
            ("env_digest", sub.env_digest.as_deref()),
            ("env_diff_digest", sub.env_diff_digest.as_deref()),
            ("trace_digest", sub.trace_digest.as_deref()),
        ] {
            if let Some(hex) = val {
                if !is_valid_sha256_hex(hex) {
                    return Err(ContractError::BindingMismatch(format!(
                        "invalid {name} (must be 64 lowercase hex characters)"
                    )));
                }
            }
        }
        Ok(())
    }
}

/// Fail-closed reducer: any required check that is not `pass` prevents `verified`.
pub fn reduce_verdict(checks: &[CheckResult]) -> (Verdict, WorkflowState) {
    let mut has_blocked = false;
    let mut has_harness = false;
    let mut has_incomplete = false;

    for c in checks {
        if !c.required {
            continue;
        }
        match c.status {
            CheckStatus::Pass if c.exit_code == ExitCode::Pass => {}
            CheckStatus::HarnessModified => {
                has_blocked = true;
                has_harness = true;
            }
            CheckStatus::Failed | CheckStatus::PolicyDenied | CheckStatus::Error => {
                has_blocked = true;
            }
            CheckStatus::Inconclusive
            | CheckStatus::Declined
            | CheckStatus::NotRun
            | CheckStatus::Timeout => {
                has_incomplete = true;
            }
            CheckStatus::Pass => {
                // Inconsistent status=pass with non-zero exit code -> fail closed.
                has_blocked = true;
            }
        }
    }

    if has_harness {
        (Verdict::Blocked, WorkflowState::AwaitingHuman)
    } else if has_blocked {
        (Verdict::Blocked, WorkflowState::Complete)
    } else if has_incomplete {
        (Verdict::Incomplete, WorkflowState::Complete)
    } else {
        (Verdict::Verified, WorkflowState::Complete)
    }
}

impl InTotoStatement {
    /// Build a new [`InTotoStatement`], computing the fail-closed aggregate verdict and binding
    /// `predicate.predicate_digest` via strict RFC 8785 JCS.
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        candidate_tree_hash: &str,
        binding: Binding,
        sandbox_mode: String,
        resource_limits: ResourceLimits,
        required_checks: Vec<CheckResult>,
        coverage: Coverage,
        unknowns: Vec<String>,
        roi: Roi,
        findings: Option<&crate::SarifLog>,
        agent_trace_ref: Option<String>,
        challenge_comparison: Option<Value>,
    ) -> Result<Self, ContractError> {
        if !is_valid_git_sha(candidate_tree_hash) {
            return Err(ContractError::Envelope(format!(
                "invalid candidate_tree_hash '{candidate_tree_hash}' (must be 40 or 64 lowercase hex)"
            )));
        }
        if candidate_tree_hash != binding.candidate_tree_hash {
            return Err(ContractError::BindingMismatch(format!(
                "candidate_tree_hash argument '{}' does not match binding.candidate_tree_hash '{}'",
                candidate_tree_hash, binding.candidate_tree_hash
            )));
        }
        let (aggregate_verdict, workflow_state) = reduce_verdict(&required_checks);
        let mut digest_map = BTreeMap::new();
        // Always record the Git tree hash under `git_tree`. Only emit `sha256` for 64-hex
        // digests (Git SHA-256 repos); emit `sha1` for 40-hex Git SHA-1 tree hashes so a
        // SHA-1 digest is never mislabeled as `sha256`.
        digest_map.insert("git_tree".into(), candidate_tree_hash.into());
        if is_valid_sha256_hex(candidate_tree_hash) {
            digest_map.insert("sha256".into(), candidate_tree_hash.into());
        } else {
            digest_map.insert("sha1".into(), candidate_tree_hash.into());
        }

        let mut predicate = Predicate {
            comparison: None,
            impact: None,
            schema_version: SCHEMA_VERSION.into(),
            min_reader_version: SCHEMA_VERSION.into(),
            binding,
            execution: Execution {
                sandbox_mode,
                resource_limits,
                workflow_state,
                aggregate_verdict,
            },
            required_checks,
            coverage,
            findings_sarif_ref: findings.map(|_| crate::sarif::BUNDLE_SARIF.to_owned()),
            findings_sarif_digest: findings.map(crate::SarifLog::digest).transpose()?,
            agent_trace_ref,
            challenge_comparison,
            unknowns,
            roi,
            predicate_digest: None,
        };
        let pred_val = serde_json::to_value(&predicate)
            .map_err(|e| ContractError::Envelope(format!("serialize predicate: {e}")))?;
        predicate.predicate_digest = Some(canonical_sha256_strict(&pred_val)?);

        Ok(Self {
            statement_type: IN_TOTO_STATEMENT_V1.into(),
            subject: vec![Subject {
                name: "git-tree://candidate".into(),
                digest: digest_map,
            }],
            predicate_type: EVIDENCE_PREDICATE_TYPE_V01.into(),
            predicate,
        })
    }

    /// Include the plan and both observations in the same canonical digest.
    pub fn with_impact(mut self, impact: crate::impact::Impact) -> Result<Self, ContractError> {
        self.predicate.impact = Some(impact);
        self.predicate.predicate_digest = Some(self.recompute_predicate_digest()?);
        Ok(self)
    }

    /// Bind the host's source and local exclusion count alongside the two tree IDs.
    pub fn with_comparison(mut self, comparison: Comparison) -> Result<Self, ContractError> {
        self.predicate.comparison = Some(comparison);
        self.predicate.predicate_digest = Some(self.recompute_predicate_digest()?);
        Ok(self)
    }

    /// Strict verification of an evidence envelope: schema, byte cap, binding, JCS digest,
    /// fail-closed verdict consistency, and optional expected `base_tree_hash` / `candidate_tree_hash`.
    pub fn verify_bytes(
        bytes: &[u8],
        max_bytes: usize,
        expected_base_tree: Option<&str>,
        expected_candidate_tree: Option<&str>,
    ) -> Result<Self, ContractError> {
        if bytes.len() > max_bytes {
            return Err(ContractError::ByteCapExceeded {
                actual: bytes.len(),
                limit: max_bytes,
            });
        }
        let raw_str = std::str::from_utf8(bytes)
            .map_err(|e| ContractError::Envelope(format!("invalid UTF-8 envelope: {e}")))?;
        let val = parse_json_strict_no_dup_keys(raw_str)
            .map_err(|e| ContractError::Envelope(format!("strict JSON envelope rejected: {e}")))?;
        let stmt: Self = serde_json::from_value(val)
            .map_err(|e| ContractError::Envelope(format!("invalid JSON envelope: {e}")))?;
        stmt.verify(expected_base_tree, expected_candidate_tree)?;
        Ok(stmt)
    }

    /// Verify the statement against the current system wall-clock time.
    pub fn verify(
        &self,
        expected_base_tree: Option<&str>,
        expected_candidate_tree: Option<&str>,
    ) -> Result<(), ContractError> {
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| ContractError::Envelope(format!("system clock before UNIX_EPOCH: {e}")))?
            .as_secs();
        self.verify_at_unix(now_unix, expected_base_tree, expected_candidate_tree)
    }

    /// Verify envelope against an explicit RFC 3339 UTC timestamp string (fails closed if invalid).
    pub fn verify_at(
        &self,
        now_rfc3339: &str,
        expected_base_tree: Option<&str>,
        expected_candidate_tree: Option<&str>,
    ) -> Result<(), ContractError> {
        let now_unix = parse_rfc3339_unix(now_rfc3339).ok_or_else(|| {
            ContractError::Envelope(format!(
                "invalid RFC 3339 current timestamp '{now_rfc3339}'"
            ))
        })?;
        self.verify_at_unix(now_unix, expected_base_tree, expected_candidate_tree)
    }

    fn verify_at_unix(
        &self,
        now_unix: u64,
        expected_base_tree: Option<&str>,
        expected_candidate_tree: Option<&str>,
    ) -> Result<(), ContractError> {
        if self.statement_type != IN_TOTO_STATEMENT_V1 {
            return Err(ContractError::Envelope(format!(
                "invalid _type '{}'",
                self.statement_type
            )));
        }
        if self.predicate_type != EVIDENCE_PREDICATE_TYPE_V01 {
            return Err(ContractError::Envelope(format!(
                "unsupported predicateType '{}'",
                self.predicate_type
            )));
        }
        if self.predicate.schema_version != SCHEMA_VERSION {
            return Err(ContractError::Envelope(format!(
                "unsupported schema_version '{}'",
                self.predicate.schema_version
            )));
        }
        let b = &self.predicate.binding;
        if !is_valid_sha256_hex(&b.nonce) {
            return Err(ContractError::Envelope("invalid binding.nonce".into()));
        }
        if !is_valid_git_sha(&b.base_tree_hash) {
            return Err(ContractError::Envelope(
                "invalid binding.base_tree_hash".into(),
            ));
        }
        if !is_valid_git_sha(&b.candidate_tree_hash) {
            return Err(ContractError::Envelope(
                "invalid binding.candidate_tree_hash".into(),
            ));
        }
        if self
            .predicate
            .comparison
            .is_some_and(|c| c.source == CandidateSource::Staged)
            && b.base_tree_hash == b.candidate_tree_hash
        {
            return Err(ContractError::Envelope("empty staged comparison".into()));
        }
        if b.ttl_seconds == 0 {
            return Err(ContractError::Envelope(
                "binding.ttl_seconds must be > 0".into(),
            ));
        }
        match (&self.predicate.findings_sarif_ref, &self.predicate.findings_sarif_digest) {
            (None, None) => {}
            (Some(path), Some(digest))
                if path == crate::sarif::BUNDLE_SARIF && is_valid_sha256_hex(digest) => {}
            _ => return Err(ContractError::Envelope(
                "SARIF reference requires a matching digest. Regenerate older evidence or inspect it with --allow-unverified".into(),
            )),
        }

        // Fail closed if `created_at` cannot be parsed as strict RFC 3339 UTC.
        let created_unix = parse_rfc3339_unix(&b.created_at).ok_or_else(|| {
            ContractError::Envelope(format!(
                "invalid RFC 3339 binding.created_at '{}'",
                b.created_at
            ))
        })?;
        if created_unix.saturating_add(b.ttl_seconds) < now_unix {
            return Err(ContractError::Envelope(format!(
                "evidence envelope expired (created_at={}, ttl_seconds={})",
                b.created_at, b.ttl_seconds
            )));
        }
        if let Some(exp_base) = expected_base_tree {
            if b.base_tree_hash != exp_base {
                return Err(ContractError::BindingMismatch(format!(
                    "stale base_tree_hash: expected '{exp_base}', got '{}'",
                    b.base_tree_hash
                )));
            }
        }
        if let Some(exp_cand) = expected_candidate_tree {
            if b.candidate_tree_hash != exp_cand {
                return Err(ContractError::BindingMismatch(format!(
                    "candidate_tree_hash mismatch: expected '{exp_cand}', got '{}'",
                    b.candidate_tree_hash
                )));
            }
        }
        if let Some(subject) = self.subject.first() {
            if subject.digest.is_empty() {
                return Err(ContractError::Envelope(
                    "subject.digest must not be empty".into(),
                ));
            }
            let mut matched_candidate = false;
            if let Some(gt) = subject.digest.get("git_tree") {
                if !is_valid_git_sha(gt) {
                    return Err(ContractError::Envelope(
                        "subject.digest.git_tree must be 40 or 64 lowercase hex characters".into(),
                    ));
                }
                if gt != &b.candidate_tree_hash {
                    return Err(ContractError::BindingMismatch(
                        "subject.digest.git_tree does not match binding.candidate_tree_hash".into(),
                    ));
                }
                matched_candidate = true;
            }
            if let Some(sha1) = subject.digest.get("sha1") {
                if sha1.len() != 40 || !is_valid_git_sha(sha1) {
                    return Err(ContractError::Envelope(
                        "subject.digest.sha1 must be 40 lowercase hex characters".into(),
                    ));
                }
                if sha1 != &b.candidate_tree_hash {
                    return Err(ContractError::BindingMismatch(
                        "subject.digest.sha1 does not match binding.candidate_tree_hash".into(),
                    ));
                }
                matched_candidate = true;
            }
            if let Some(sub_sha) = subject.digest.get("sha256") {
                if !is_valid_sha256_hex(sub_sha) {
                    return Err(ContractError::Envelope(
                        "subject.digest.sha256 must be 64 lowercase hex characters".into(),
                    ));
                }
                if sub_sha != &b.candidate_tree_hash {
                    return Err(ContractError::BindingMismatch(
                        "subject.digest.sha256 does not match binding.candidate_tree_hash".into(),
                    ));
                }
                matched_candidate = true;
            }
            if !matched_candidate {
                return Err(ContractError::BindingMismatch(
                    "subject.digest must bind binding.candidate_tree_hash via git_tree, sha1, or sha256"
                        .into(),
                ));
            }
        } else {
            return Err(ContractError::Envelope("missing subject entry".into()));
        }

        // Fail closed if `predicate_digest` is missing, malformed, or mismatched.
        let claimed =
            self.predicate.predicate_digest.as_deref().ok_or_else(|| {
                ContractError::Envelope("missing predicate.predicate_digest".into())
            })?;
        if !is_valid_sha256_hex(claimed) {
            return Err(ContractError::Envelope(
                "invalid predicate.predicate_digest (must be 64 lowercase hex characters)".into(),
            ));
        }
        let mut copy = self.predicate.clone();
        copy.predicate_digest = None;
        let val = serde_json::to_value(&copy)
            .map_err(|e| ContractError::Envelope(format!("serialize predicate: {e}")))?;
        let computed = canonical_sha256_strict(&val)?;
        if computed != claimed {
            return Err(ContractError::DigestMismatch {
                expected: claimed.to_string(),
                actual: computed,
            });
        }

        // Enforce fail-closed verdict rule: claimed `verified` must match reducer output.
        let (reduced_verdict, _) = reduce_verdict(&self.predicate.required_checks);
        if self.predicate.execution.aggregate_verdict == Verdict::Verified
            && reduced_verdict != Verdict::Verified
        {
            return Err(ContractError::Envelope(format!(
                "verdict fraud: claims 'verified' but reducer requires '{reduced_verdict:?}'"
            )));
        }
        Ok(())
    }

    /// Recompute the predicate digest over JCS (excluding `predicate_digest` itself).
    pub fn recompute_predicate_digest(&self) -> Result<String, ContractError> {
        let mut copy = self.predicate.clone();
        copy.predicate_digest = None;
        let val = serde_json::to_value(&copy)
            .map_err(|e| ContractError::Envelope(format!("serialize predicate: {e}")))?;
        canonical_sha256_strict(&val)
    }
}

/// Envelope for sub-reports (Tier 0, Tier 1, Tier 2) ingested by `ev-assemble`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubReport {
    /// Sub-report contract schema version (`"0.1"`).
    pub schema_version: String,
    /// Producer crate or tool identifier (e.g., `"ev-tier0"`, `"ev-oracle"`).
    pub producer: String,
    /// Echoed [`BindingRef`] tying this sub-report to the parent run.
    pub binding: BindingRef,
    /// Check results emitted by this tier/engine.
    pub checks: Vec<CheckResult>,
    /// Optional coverage counts reported by the engine.
    #[serde(default)]
    pub coverage: Option<Coverage>,
    /// Unknowns or caveats surfaced by this engine.
    #[serde(default)]
    pub unknowns: Vec<String>,
    /// Engine wall-clock execution duration in milliseconds.
    #[serde(default)]
    pub duration_ms: u64,
    /// Verification tier (`0`, `1`, or `2`).
    #[serde(default)]
    pub tier: u8,
    /// Optional path to a generated SARIF file.
    #[serde(default)]
    pub sarif_path: Option<String>,
    /// Optional path to a generated ATIF trace file.
    #[serde(default)]
    pub trace_path: Option<String>,
}

/// Simple RFC 3339 UTC timestamp string using `SystemTime` (zero chrono dep needed).
pub fn now_rfc3339() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    format_unix_rfc3339(secs)
}

/// Format a Unix epoch timestamp (seconds) as a strict UTC RFC 3339 string (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_unix_rfc3339(secs: u64) -> String {
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;
    // Howard Hinnant's civil-from-days algorithm.
    let z = days as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

/// Parse strict UTC RFC 3339 timestamps (`YYYY-MM-DDTHH:MM:SSZ`) into Unix seconds.
pub fn parse_rfc3339_unix(s: &str) -> Option<u64> {
    let bytes = s.as_bytes();
    if bytes.len() != 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || bytes[19] != b'Z'
    {
        return None;
    }
    let y: i64 = s[0..4].parse().ok()?;
    let m: u64 = s[5..7].parse().ok()?;
    let d: u64 = s[8..10].parse().ok()?;
    let hour: u64 = s[11..13].parse().ok()?;
    let min: u64 = s[14..16].parse().ok()?;
    let sec: u64 = s[17..19].parse().ok()?;
    let is_leap = (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
    let max_day = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => return None,
    };
    if d < 1 || d > max_day || hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    // Howard Hinnant's days-from-civil algorithm.
    let y_adj = y - i64::from(m <= 2);
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = (y_adj - era * 400) as u64;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe as i64 - 719_468;
    if days < 0 {
        return None;
    }
    Some((days as u64) * 86_400 + hour * 3_600 + min * 60 + sec)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_binding() -> Binding {
        Binding {
            run_id: "01TEST".into(),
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
        }
    }

    #[test]
    fn fail_closed_on_not_run_required_check() {
        let checks = vec![
            CheckResult {
                id: "tier0_harness_diff".into(),
                tier: 0,
                required: true,
                status: CheckStatus::Pass,
                exit_code: ExitCode::Pass,
                assurance: Assurance::Deterministic,
                detail: None,
                duration_ms: Some(12),
            },
            CheckResult {
                id: "tier1_affected_tests".into(),
                tier: 1,
                required: true,
                status: CheckStatus::NotRun,
                exit_code: ExitCode::Declined,
                assurance: Assurance::BestEffortInProcess,
                detail: None,
                duration_ms: None,
            },
        ];
        assert_eq!(
            reduce_verdict(&checks),
            (Verdict::Incomplete, WorkflowState::Complete)
        );
    }

    #[test]
    fn harness_modified_blocks_and_awaits_human() {
        let checks = vec![CheckResult {
            id: "tier0_harness_diff".into(),
            tier: 0,
            required: true,
            status: CheckStatus::HarnessModified,
            exit_code: ExitCode::HarnessModified,
            assurance: Assurance::Deterministic,
            detail: Some("build.rs".into()),
            duration_ms: Some(5),
        }];
        assert_eq!(
            reduce_verdict(&checks),
            (Verdict::Blocked, WorkflowState::AwaitingHuman)
        );
    }

    #[test]
    fn detects_tampered_predicate() {
        let stmt = InTotoStatement::build(
            &"2".repeat(40),
            sample_binding(),
            "nono".into(),
            ResourceLimits::Enforced,
            vec![CheckResult {
                id: "tier0_harness_diff".into(),
                tier: 0,
                required: true,
                status: CheckStatus::Pass,
                exit_code: ExitCode::Pass,
                assurance: Assurance::Deterministic,
                detail: None,
                duration_ms: Some(1),
            }],
            Coverage::default(),
            vec![],
            Roi::default(),
            None,
            None,
            None,
        )
        .unwrap();
        assert!(stmt.verify(None, None).is_ok());

        let mut tampered = stmt.clone();
        tampered.predicate.coverage.changed_lines = 999;
        assert!(matches!(
            tampered.verify(None, None),
            Err(ContractError::DigestMismatch { .. })
        ));
    }

    #[test]
    fn epoch_format() {
        assert_eq!(format_unix_rfc3339(0), "1970-01-01T00:00:00Z");
    }

    fn build_valid_statement(candidate_tree: &str) -> InTotoStatement {
        let mut b = sample_binding();
        if candidate_tree.len() == 64 {
            b.base_tree_hash = "1".repeat(64);
        }
        b.candidate_tree_hash = candidate_tree.into();
        InTotoStatement::build(
            candidate_tree,
            b,
            "nono".into(),
            ResourceLimits::Enforced,
            vec![CheckResult {
                id: "tier0_harness_diff".into(),
                tier: 0,
                required: true,
                status: CheckStatus::Pass,
                exit_code: ExitCode::Pass,
                assurance: Assurance::Deterministic,
                detail: None,
                duration_ms: Some(1),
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
    fn sha1_candidate_uses_git_tree_and_sha1_not_sha256() {
        let sha1 = "2".repeat(40);
        let stmt = build_valid_statement(&sha1);
        let digest = &stmt.subject[0].digest;
        assert_eq!(
            digest.get("git_tree").map(String::as_str),
            Some(sha1.as_str())
        );
        assert_eq!(digest.get("sha1").map(String::as_str), Some(sha1.as_str()));
        assert!(!digest.contains_key("sha256"));
        assert!(stmt.verify_at("2026-12-23T19:00:00Z", None, None).is_ok());

        // Stuffing a 40-hex hash into `sha256` must fail verification.
        let mut bad = stmt.clone();
        bad.subject[0].digest.clear();
        bad.subject[0].digest.insert("sha256".into(), sha1);
        assert!(bad.verify_at("2026-12-23T19:00:00Z", None, None).is_err());
    }

    #[test]
    fn sha256_candidate_emits_git_tree_and_sha256() {
        let sha256 = "2".repeat(64);
        let stmt = build_valid_statement(&sha256);
        let digest = &stmt.subject[0].digest;
        assert_eq!(
            digest.get("git_tree").map(String::as_str),
            Some(sha256.as_str())
        );
        assert_eq!(
            digest.get("sha256").map(String::as_str),
            Some(sha256.as_str())
        );
        assert!(!digest.contains_key("sha1"));
        assert!(stmt.verify_at("2026-12-23T19:00:00Z", None, None).is_ok());
    }

    #[test]
    fn fails_closed_on_invalid_created_at_and_now() {
        let mut stmt = build_valid_statement(&"2".repeat(40));
        assert!(stmt.verify_at("not-a-timestamp", None, None).is_err());

        stmt.predicate.binding.created_at = "2026-02-31T00:00:00Z".into();
        stmt.predicate.predicate_digest = Some(stmt.recompute_predicate_digest().unwrap());
        assert!(stmt.verify_at("2026-02-28T00:00:00Z", None, None).is_err());

        stmt.predicate.binding.created_at = "not-rfc3339".into();
        stmt.predicate.predicate_digest = Some(stmt.recompute_predicate_digest().unwrap());
        assert!(stmt.verify_at("2026-12-23T19:00:00Z", None, None).is_err());
    }

    #[test]
    fn fails_closed_on_missing_or_malformed_predicate_digest() {
        let mut stmt = build_valid_statement(&"2".repeat(40));
        stmt.predicate.predicate_digest = None;
        assert!(stmt.verify_at("2026-12-23T19:00:00Z", None, None).is_err());

        stmt.predicate.predicate_digest = Some("deadbeef".into());
        assert!(stmt.verify_at("2026-12-23T19:00:00Z", None, None).is_err());
    }

    #[test]
    fn binding_ref_verifies_all_digests() {
        let b = sample_binding();
        let valid_ref = b.to_ref();
        assert!(b.verify_subreport_ref(&valid_ref).is_ok());
        assert!(b.verify_complete(&valid_ref).is_ok());

        let mut missing_sub = valid_ref.clone();
        missing_sub.submodule_pins_digest = None;
        assert!(b.verify_subreport_ref(&missing_sub).is_err());

        let mut bad_tool = valid_ref.clone();
        bad_tool.toolchain_digest = Some("f".repeat(64));
        assert!(b.verify_subreport_ref(&bad_tool).is_err());

        let mut bad_audit = valid_ref.clone();
        bad_audit.audit_digest = Some("e".repeat(64));
        assert!(b.verify_subreport_ref(&bad_audit).is_err());

        let mut bad_env = valid_ref.clone();
        bad_env.env_digest = Some("d".repeat(64));
        assert!(b.verify_subreport_ref(&bad_env).is_err());

        let mut bad_env_diff = valid_ref.clone();
        bad_env_diff.env_diff_digest = Some("c".repeat(64));
        assert!(b.verify_subreport_ref(&bad_env_diff).is_err());

        let mut bad_trace = valid_ref;
        bad_trace.trace_digest = Some("b".repeat(64));
        assert!(b.verify_subreport_ref(&bad_trace).is_err());
    }

    #[test]
    fn verify_bytes_rejects_duplicate_keys_and_ttl_saturates() {
        let mut stmt = build_valid_statement(&"2".repeat(40));
        let json = serde_json::to_string(&stmt).unwrap();
        let dup_json = json.replacen(
            "\"predicateType\":",
            "\"predicateType\":\"evil\",\"predicateType\":",
            1,
        );
        assert!(
            InTotoStatement::verify_bytes(dup_json.as_bytes(), 1024 * 1024, None, None).is_err()
        );

        // Max IEEE-754 safe TTL passes strict JCS and saturates safely against now_unix.
        stmt.predicate.binding.ttl_seconds = crate::jcs::IEEE754_MAX_SAFE_INT as u64;
        stmt.predicate.predicate_digest = Some(stmt.recompute_predicate_digest().unwrap());
        assert!(stmt.verify_at("2026-12-23T19:00:00Z", None, None).is_ok());
    }
}
