//! Layer 0 contract for `evidence-kit`: types, RFC 8785 JCS, SHA-256, Merkle binding,
//! `policy.toml`, `repro.json`, `HARNESS_MODIFIED` globs, SARIF 2.1.0, secret redaction,
//! and fail-closed verdict reduction.
//!
//! # Examples
//!
//! ```
//! use ev_contract::{
//!     Assurance, Binding, CheckResult, CheckStatus, Coverage, ExitCode, InTotoStatement, Policy,
//!     ResourceLimits, Roi, Verdict,
//! };
//!
//! let policy = Policy::default_offline();
//! let binding = Binding {
//!     run_id: "01JDOC".into(),
//!     nonce: "a".repeat(64),
//!     created_at: "2026-12-23T18:00:00Z".into(),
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
//! let checks = vec![CheckResult {
//!     id: "tier0_harness_diff".into(),
//!     tier: 0,
//!     required: true,
//!     status: CheckStatus::Pass,
//!     exit_code: ExitCode::Pass,
//!     assurance: Assurance::Deterministic,
//!     detail: None,
//!     duration_ms: Some(5),
//! }];
//! let stmt = InTotoStatement::build(
//!     &"2".repeat(40),
//!     binding,
//!     "seatbelt".into(),
//!     ResourceLimits::Enforced,
//!     checks,
//!     Coverage::default(),
//!     vec![],
//!     Roi::default(),
//!     None,
//!     None,
//!     None,
//! ).unwrap();
//! assert_eq!(stmt.predicate.execution.aggregate_verdict, Verdict::Verified);
//! stmt.verify_at("2026-12-23T18:30:00Z", Some(&"1".repeat(40)), Some(&"2".repeat(40))).unwrap();
//! ```

#![warn(missing_docs)]

pub mod coordination;
pub mod cortex;
pub mod diagnostics;
pub mod envelope;
pub mod exit;
pub mod glob;
pub mod impact;
pub mod jcs;
pub mod policy;
pub mod redact;
pub mod repro;
pub mod reviews;
pub mod sarif;
pub mod sha256;

pub use coordination::{
    audit_task_claims, patterns_overlap, AgreementStatus, CoordinationBundle, CouplingHazard,
    InterfaceAgreement, OwnershipConflict, PeerMessageKind, PeerMessageSummary, TaskClaim,
    TaskOwnershipAudit, MAX_COORDINATION_ID_CHARS, MAX_COORDINATION_TEXT_CHARS,
};
pub use cortex::{
    check_budget, AssuranceLevel, Budget, EvalSplit, EvalSplitKind, InvalidationAction,
    InvalidationRule, InvalidationTrigger, MemoryEntry, MemoryKind, ModelSpec, RateCard,
    RunLedgerEntry, StrategyManifest, TokenBreakdown, TrustDomain, TrustLevel, UsageSnapshot,
    CORTEX_SCHEMA_VERSION,
};
pub use envelope::{
    format_unix_rfc3339, now_rfc3339, reduce_verdict, Binding, BindingRef, CandidateSource,
    CheckResult, Comparison, Coverage, Execution, InTotoStatement, Predicate, Roi, SubReport,
    Subject, WallClockMs, EVIDENCE_PREDICATE_TYPE_V01, IN_TOTO_STATEMENT_V1,
};
pub use exit::{Assurance, CheckStatus, ExitCode, ResourceLimits, Verdict, WorkflowState};
pub use glob::glob_match;
pub use jcs::{
    canonical_sha256, canonical_sha256_strict, canonicalize_strict, parse_json_strict_no_dup_keys,
    to_canonical_json, IEEE754_MAX_SAFE_INT, IEEE754_MIN_SAFE_INT,
};
pub use policy::{
    diff_submodule_pins, is_lockfile_path, ModelEgressPolicy, Policy, SubmodulePinChange,
    ALLOWED_SANDBOX_BACKENDS, DEFAULT_HARNESS_GLOBS, LOCKFILE_GLOBS, SCHEMA_VERSION,
};
pub use repro::{
    AuthorKind, ExecutionMode, OracleRules, Repro, ReproControl, ReproSpec, SpecKind, Visibility,
};
pub use sarif::{SarifLog, SarifResult};
pub use sha256::{
    csprng_nonce_hex, hex_decode, hex_encode, is_valid_git_sha, is_valid_sha256_hex, sha256_bytes,
    sha256_hex, Sha256,
};

/// Errors returned by Layer 0 contract parsing, validation, canonicalization, and verification.
#[derive(Debug, thiserror::Error)]
pub enum ContractError {
    /// Policy, coordination, or Cortex contract validation failure.
    #[error("policy error: {0}")]
    Policy(String),
    /// `repro.json` parsing or invariant validation failure.
    #[error("repro error: {0}")]
    Repro(String),
    /// RFC 8785 JCS serialization or strict duplicate-key JSON parsing failure.
    #[error("jcs error: {0}")]
    Jcs(String),
    /// Evidence envelope structure, TTL, SARIF, or verdict validation failure.
    #[error("envelope error: {0}")]
    Envelope(String),
    /// Sub-report or subject binding mismatch against the pinned Merkle binding.
    #[error("binding mismatch: {0}")]
    BindingMismatch(String),
    /// Cryptographic digest mismatch detected during verification.
    #[error("digest mismatch: expected {expected}, actual {actual}")]
    DigestMismatch {
        /// Expected hex digest.
        expected: String,
        /// Actual computed hex digest.
        actual: String,
    },
    /// Input artifact exceeded its configured byte limit.
    #[error("byte cap exceeded: {actual} > {limit}")]
    ByteCapExceeded {
        /// Actual payload size in bytes.
        actual: usize,
        /// Maximum permitted payload size in bytes.
        limit: usize,
    },
}
