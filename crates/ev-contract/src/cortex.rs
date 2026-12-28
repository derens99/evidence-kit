//! Cortex-Kernel v0.2 contract types: trust lattice, assurance levels, evaluation splits,
//! budgets, model/rate cards, invalidation rules, immutable strategy manifests, OpenLineage-shaped
//! run ledger entries, and bi-temporal memory entries.
//!
//! # Examples
//!
//! ```
//! use ev_contract::{TrustLevel, EvalSplit, EvalSplitKind};
//!
//! assert_eq!(
//!     TrustLevel::combine_taint(TrustLevel::BasePinnedTrusted, TrustLevel::UntrustedData),
//!     TrustLevel::UntrustedData
//! );
//! let mut split = EvalSplit {
//!     split_id: "val-01".into(),
//!     kind: EvalSplitKind::Val,
//!     corpus_sha256: "a".repeat(64),
//!     access_budget: 1,
//!     access_count: 0,
//!     retired_at: None,
//!     contamination_risk: "low".into(),
//!     repos: vec![],
//! };
//! assert!(split.validate().is_ok());
//! assert!(split.consume_access().is_ok());
//! ```

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

use crate::{exit::ExitCode, sha256::is_valid_sha256_hex, ContractError};

/// Schema version for Cortex-Kernel v0.2 records.
pub const CORTEX_SCHEMA_VERSION: &str = "0.2";

/// Ordered trust lattice using the shared `trust` field name across `evidence-kit`.
///
/// For taint propagation, always combine inputs with [`TrustLevel::combine_taint`] (`min`),
/// never [`TrustLevel::join`] (`max`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustLevel {
    /// Untrusted input from workers, traces, issues, coordination artifacts, or MCP servers.
    UntrustedData = 0,
    /// Output mechanically derived from untrusted inputs (still blocked from auto-promotion).
    DerivedFromUntrusted = 1,
    /// Output produced by an empirically verified sandboxed run.
    VerifiedEmpiricalOutput = 2,
    /// Artifact explicitly promoted or signed off by a human reviewer.
    HumanApproved = 3,
    /// Base-pinned trust root loaded from `base_sha` or an owner-owned path.
    BasePinnedTrusted = 4,
}

impl TrustLevel {
    /// Taint-propagating meet: combining trusted and untrusted data yields the most untrusted level.
    pub fn combine_taint(a: Self, b: Self) -> Self {
        a.min(b)
    }

    /// Lattice least upper bound (do NOT use for taint propagation; use [`Self::combine_taint`]).
    pub fn join(self, other: Self) -> Self {
        self.max(other)
    }

    /// Only explicitly human-approved or base-pinned artifacts may auto-promote into context packs.
    pub fn can_auto_promote_to_context(&self) -> bool {
        matches!(self, Self::HumanApproved | Self::BasePinnedTrusted)
    }

    /// Return the snake_case string representation matching the JSON contract.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::UntrustedData => "untrusted_data",
            Self::DerivedFromUntrusted => "derived_from_untrusted",
            Self::VerifiedEmpiricalOutput => "verified_empirical_output",
            Self::HumanApproved => "human_approved",
            Self::BasePinnedTrusted => "base_pinned_trusted",
        }
    }
}

/// Logical trust domain for run ledger entries and control-plane records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustDomain {
    /// Control-plane routing, policy, and budget decisions.
    Control,
    /// Agent execution and patch generation actions.
    Action,
    /// Evaluation split access and scoring.
    Eval,
    /// Context packs and bi-temporal memory entries.
    Knowledge,
    /// Externally attested CI verification runs.
    ExternalCiAttested,
}

/// Honest assurance classification per `AGENTS.md` Invariant #5.
/// `FormalProof` is reserved strictly for formal verifiers (`Kani`, `Verus`, `Lean 4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssuranceLevel {
    /// Bounded empirical assurance from isolated tests, repros, or mutation checks.
    BoundedEmpiricalAssurance,
    /// Best-effort in-process check without black-box OS-sandbox isolation.
    BestEffortInProcess,
    /// Mathematical proof emitted by a formal verifier (`Kani`, `Verus`, `Lean 4`).
    FormalProof,
    /// Unverified or incomplete run without passing empirical evidence.
    Unverified,
}

/// Kind of evaluation split governing access budget and contamination risk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvalSplitKind {
    /// Development split for iterative tuning.
    Dev,
    /// Validation split with bounded access budget.
    Val,
    /// Held-out canary vault split with strict anti-contamination budget.
    VaultCanary,
}

/// Registered evaluation split with immutable corpus digest and access budget.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvalSplit {
    /// Unique split identifier (must be non-empty).
    pub split_id: String,
    /// Split tier (`dev`, `val`, or `vault_canary`).
    pub kind: EvalSplitKind,
    /// SHA-256 hex digest of the evaluation corpus (must be non-empty).
    pub corpus_sha256: String,
    /// Maximum allowed evaluation accesses.
    pub access_budget: u64,
    /// Number of accesses consumed so far.
    pub access_count: u64,
    /// Optional RFC 3339 timestamp when the split was retired.
    #[serde(default)]
    pub retired_at: Option<String>,
    /// Contamination risk note or tier label (must be non-empty).
    pub contamination_risk: String,
    /// Optional list of repository identifiers included in the split.
    #[serde(default)]
    pub repos: Vec<String>,
}

impl EvalSplit {
    /// Validate required fields and schema constraints matching `schemas/eval-split.schema.json`.
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.split_id.trim().is_empty() {
            return Err(ContractError::Policy(
                "EvalSplit.split_id must not be empty".into(),
            ));
        }
        if self.corpus_sha256.trim().is_empty() {
            return Err(ContractError::Policy(
                "EvalSplit.corpus_sha256 must not be empty".into(),
            ));
        }
        if self.contamination_risk.trim().is_empty() {
            return Err(ContractError::Policy(
                "EvalSplit.contamination_risk must not be empty".into(),
            ));
        }
        if self.access_count > self.access_budget {
            return Err(ContractError::Policy(format!(
                "EvalSplit.access_count ({}) exceeds access_budget ({})",
                self.access_count, self.access_budget
            )));
        }
        Ok(())
    }

    /// Consume one evaluation access. Fails closed with `ExitCode::PolicyDenied` (30)
    /// if the split is retired or its access budget is exhausted.
    pub fn consume_access(&mut self) -> Result<(), ExitCode> {
        if self.retired_at.is_some() || self.access_count >= self.access_budget {
            return Err(ExitCode::PolicyDenied);
        }
        self.access_count += 1;
        Ok(())
    }
}

/// Multi-dimensional resource and cost budget for a Cortex run or experiment.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Budget {
    /// Maximum allowed USD spend.
    pub max_usd: f64,
    /// Maximum allowed total tokens.
    pub max_tokens: u64,
    /// Maximum allowed wall-clock seconds.
    pub max_wall_s: f64,
    /// Maximum allowed retries.
    pub max_retries: u32,
    /// Maximum allowed human review minutes.
    pub max_human_min: f64,
    /// Optional reference to an external kill switch.
    #[serde(default)]
    pub kill_switch_ref: Option<String>,
}

/// Observed resource consumption compared against a [`Budget`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct UsageSnapshot {
    /// Observed USD spend.
    pub usd: f64,
    /// Observed total token count.
    pub tokens: u64,
    /// Observed wall-clock seconds.
    pub wall_s: f64,
    /// Observed retry count.
    pub retries: u32,
    /// Observed human review minutes.
    pub human_min: f64,
}

/// Fail-closed budget checker over cost, token, wall-clock, retry, and human-review limits.
pub fn check_budget(budget: &Budget, usage: &UsageSnapshot) -> Result<(), String> {
    if !budget.max_usd.is_finite()
        || !budget.max_wall_s.is_finite()
        || !budget.max_human_min.is_finite()
        || budget.max_usd < 0.0
        || budget.max_wall_s < 0.0
        || budget.max_human_min < 0.0
    {
        return Err("invalid budget: limits must be finite and non-negative".into());
    }
    if !usage.usd.is_finite()
        || !usage.wall_s.is_finite()
        || !usage.human_min.is_finite()
        || usage.usd < 0.0
        || usage.wall_s < 0.0
        || usage.human_min < 0.0
    {
        return Err("invalid usage snapshot: values must be finite and non-negative".into());
    }

    let mut violations = Vec::new();
    if usage.usd > budget.max_usd {
        violations.push(format!("usd {:.6} > max {:.6}", usage.usd, budget.max_usd));
    }
    if usage.tokens > budget.max_tokens {
        violations.push(format!(
            "tokens {} > max {}",
            usage.tokens, budget.max_tokens
        ));
    }
    if usage.wall_s > budget.max_wall_s {
        violations.push(format!(
            "wall_s {:.3} > max {:.3}",
            usage.wall_s, budget.max_wall_s
        ));
    }
    if usage.retries > budget.max_retries {
        violations.push(format!(
            "retries {} > max {}",
            usage.retries, budget.max_retries
        ));
    }
    if usage.human_min > budget.max_human_min {
        violations.push(format!(
            "human_min {:.3} > max {:.3}",
            usage.human_min, budget.max_human_min
        ));
    }
    if violations.is_empty() {
        Ok(())
    } else {
        let suffix = budget
            .kill_switch_ref
            .as_deref()
            .map(|r| format!(" (kill_switch_ref={r})"))
            .unwrap_or_default();
        Err(format!(
            "budget exceeded: {}{suffix}",
            violations.join(", ")
        ))
    }
}

impl Budget {
    /// Validate and check `usage` against this budget.
    pub fn check(&self, usage: &UsageSnapshot) -> Result<(), String> {
        check_budget(self, usage)
    }
}

/// Pinned model identity and rate card reference.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModelSpec {
    /// Model provider identifier (e.g., `"anthropic"`, `"openai"`).
    pub provider: String,
    /// Model identifier string.
    pub model_id: String,
    /// Model snapshot date or version pin.
    pub snapshot_date: String,
    /// Configured reasoning effort tier.
    pub effort: String,
    /// SHA-256 hex digest of the referenced rate card.
    pub rate_card_sha256: String,
    /// Fraction applied to cached input token pricing.
    pub cache_discount_ratio: f64,
}

/// Per-million-token pricing table for deterministic USD cost estimation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RateCard {
    /// Unique rate card identifier.
    pub rate_card_id: String,
    /// Cost per 1M uncached input tokens (USD).
    pub uncached_in_per_m: f64,
    /// Cost per 1M cached input tokens (USD).
    pub cached_in_per_m: f64,
    /// Cost per 1M output tokens (USD).
    pub out_per_m: f64,
    /// Whether the rate card has been human-verified against provider billing.
    pub verified: bool,
    /// Optional provenance or audit note for the rate card.
    #[serde(default)]
    pub source_note: String,
}

/// Token usage counters separated by cacheability and direction.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenBreakdown {
    /// Uncached prompt/input tokens.
    pub uncached_in: u64,
    /// Cache-read input tokens.
    pub cached_in: u64,
    /// Generated output tokens.
    pub out: u64,
}

impl TokenBreakdown {
    /// Total tokens across uncached input, cached input, and output.
    pub fn total(&self) -> u64 {
        self.uncached_in
            .saturating_add(self.cached_in)
            .saturating_add(self.out)
    }

    /// Deterministically estimate USD cost from per-million-token rates.
    pub fn estimate_usd(&self, rate_card: &RateCard) -> f64 {
        let numerator = self.uncached_in as f64 * rate_card.uncached_in_per_m
            + self.cached_in as f64 * rate_card.cached_in_per_m
            + self.out as f64 * rate_card.out_per_m;
        numerator / 1_000_000.0
    }
}

/// Condition that invalidates a [`MemoryEntry`] when repository state or time changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum InvalidationTrigger {
    /// Invalidate when files matching this glob change.
    PathGlob(String),
    /// Invalidate when the pinned lockfile SHA-256 changes.
    LockfileSha(String),
    /// Invalidate when the active model identifier changes.
    ModelIdChanged(String),
    /// Invalidate after the given number of days.
    TtlDays(u64),
    /// Invalidate when contradicted by a referenced evidence bundle.
    ContradictingEvidenceRef(String),
}

/// Action taken when an [`InvalidationTrigger`] fires.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvalidationAction {
    /// Demote the entry as stale without deleting history.
    DemoteStale,
    /// Schedule re-verification before reuse.
    ReVerify,
    /// Quarantine the entry from future context packs.
    Quarantine,
}

/// Trigger-and-action invalidation rule attached to a [`MemoryEntry`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvalidationRule {
    /// Trigger condition that fires this rule.
    pub trigger: InvalidationTrigger,
    /// Remediation action when the trigger fires.
    pub action: InvalidationAction,
}

/// Immutable content-addressed strategy bundle for controlled single-knob experiments.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StrategyManifest {
    /// Cortex schema version (`"0.2"`).
    pub schema_version: String,
    /// Strategy identifier (must be non-empty).
    pub strategy_id: String,
    /// Optional SHA-256 digest of the parent strategy manifest.
    #[serde(default)]
    pub parent_sha256: Option<String>,
    /// Creation timestamp (RFC 3339 UTC).
    pub created_at: String,
    /// Pinned model specification for this strategy.
    pub model_spec: ModelSpec,
    /// Required verification tier (e.g., `"tier1"`, `"tier2"`).
    pub verifier_tier: String,
    /// Tunable strategy parameters keyed by knob name.
    #[serde(default)]
    pub knobs: BTreeMap<String, Value>,
    /// SHA-256 digest of the strategy's prompt template.
    pub prompt_sha256: String,
    /// Routing policy identifier or mode.
    pub routing_policy: String,
}

impl StrategyManifest {
    /// Validate required fields and schema constraints matching `schemas/strategy.schema.json`.
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.schema_version != CORTEX_SCHEMA_VERSION {
            return Err(ContractError::Policy(format!(
                "unsupported StrategyManifest schema_version '{}' (expected '{CORTEX_SCHEMA_VERSION}')",
                self.schema_version
            )));
        }
        if self.strategy_id.trim().is_empty() {
            return Err(ContractError::Policy(
                "StrategyManifest.strategy_id must not be empty".into(),
            ));
        }
        if let Some(ref parent) = self.parent_sha256 {
            if parent.trim().is_empty() {
                return Err(ContractError::Policy(
                    "StrategyManifest.parent_sha256 must not be empty when present".into(),
                ));
            }
        }
        if self.created_at.trim().is_empty() {
            return Err(ContractError::Policy(
                "StrategyManifest.created_at must not be empty".into(),
            ));
        }
        if self.verifier_tier.trim().is_empty() {
            return Err(ContractError::Policy(
                "StrategyManifest.verifier_tier must not be empty".into(),
            ));
        }
        if self.prompt_sha256.trim().is_empty() {
            return Err(ContractError::Policy(
                "StrategyManifest.prompt_sha256 must not be empty".into(),
            ));
        }
        if self.routing_policy.trim().is_empty() {
            return Err(ContractError::Policy(
                "StrategyManifest.routing_policy must not be empty".into(),
            ));
        }
        if !self.model_spec.cache_discount_ratio.is_finite()
            || self.model_spec.cache_discount_ratio < 0.0
        {
            return Err(ContractError::Policy(
                "StrategyManifest.model_spec.cache_discount_ratio must be finite and non-negative"
                    .into(),
            ));
        }
        Ok(())
    }

    /// Return a sorted list of knob keys whose values differ (including added/removed keys)
    /// relative to `other`.
    pub fn changed_knobs_vs(&self, other: &StrategyManifest) -> Vec<String> {
        let all_keys: BTreeSet<&String> = self.knobs.keys().chain(other.knobs.keys()).collect();
        all_keys
            .into_iter()
            .filter(|k| self.knobs.get(*k) != other.knobs.get(*k))
            .cloned()
            .collect()
    }
}

/// OpenLineage-shaped immutable ledger entry binding cost, trust, assurance, and split metadata.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunLedgerEntry {
    /// Cortex schema version (`"0.2"`).
    pub schema_version: String,
    /// Unique run identifier (must be non-empty).
    pub run_id: String,
    /// Optional parent run identifier for hierarchical runs.
    #[serde(default)]
    pub parent_run_id: Option<String>,
    /// Logical job or pipeline stage name (must be non-empty).
    pub job: String,
    /// Recording timestamp in RFC 3339 UTC (must be non-empty).
    pub recorded_at: String,
    /// Model specification used during the run.
    pub model_spec: ModelSpec,
    /// Token usage breakdown for the run.
    pub token_breakdown: TokenBreakdown,
    /// Total USD cost incurred (must be finite and non-negative).
    pub cost_usd: f64,
    /// Whether the rate card used to estimate cost was verified.
    pub rate_card_verified: bool,
    /// Wall-clock duration in seconds (must be finite and non-negative).
    pub wall_s: f64,
    /// Human review time spent in minutes (must be finite and non-negative).
    pub human_review_minutes: f64,
    /// Reserved [`ExitCode`] numeric value (`0, 10, 20, 30, 40, 50, 60`).
    pub exit_code: u8,
    /// Trust classification of the run output.
    pub trust: TrustLevel,
    /// Trust domain governing this record.
    pub trust_domain: TrustDomain,
    /// Honest assurance classification achieved by the run.
    pub assurance_level: AssuranceLevel,
    /// SHA-256 digest of the active strategy manifest (must be non-empty).
    pub strategy_sha256: String,
    /// Evaluation split identifier accessed by this run (must be non-empty).
    pub eval_split_id: String,
    /// Budget identifier or reference governing this run (must be non-empty).
    pub budget_ref: String,
    /// Optional human approval reference.
    #[serde(default)]
    pub approval_ref: Option<String>,
    /// Optional structured OpenLineage facets.
    #[serde(default)]
    pub facets: BTreeMap<String, Value>,
}

impl RunLedgerEntry {
    /// Validate required fields, reserved exit code, and finite non-negative metrics
    /// matching `schemas/ledger-entry.schema.json`.
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.schema_version != CORTEX_SCHEMA_VERSION {
            return Err(ContractError::Policy(format!(
                "unsupported RunLedgerEntry schema_version '{}' (expected '{CORTEX_SCHEMA_VERSION}')",
                self.schema_version
            )));
        }
        for (field, val) in [
            ("run_id", self.run_id.as_str()),
            ("job", self.job.as_str()),
            ("recorded_at", self.recorded_at.as_str()),
            ("strategy_sha256", self.strategy_sha256.as_str()),
            ("eval_split_id", self.eval_split_id.as_str()),
            ("budget_ref", self.budget_ref.as_str()),
        ] {
            if val.trim().is_empty() {
                return Err(ContractError::Policy(format!(
                    "RunLedgerEntry.{field} must not be empty"
                )));
            }
        }
        if ExitCode::from_i32(i32::from(self.exit_code)).is_none() {
            return Err(ContractError::Policy(format!(
                "RunLedgerEntry.exit_code {} is not a reserved ExitCode",
                self.exit_code
            )));
        }
        for (field, val) in [
            ("cost_usd", self.cost_usd),
            ("wall_s", self.wall_s),
            ("human_review_minutes", self.human_review_minutes),
        ] {
            if !val.is_finite() || val < 0.0 {
                return Err(ContractError::Policy(format!(
                    "RunLedgerEntry.{field} must be finite and non-negative"
                )));
            }
        }
        if !self.model_spec.cache_discount_ratio.is_finite()
            || self.model_spec.cache_discount_ratio < 0.0
        {
            return Err(ContractError::Policy(
                "RunLedgerEntry.model_spec.cache_discount_ratio must be finite and non-negative"
                    .into(),
            ));
        }
        Ok(())
    }
}

/// Category of a bi-temporal [`MemoryEntry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryKind {
    /// Observed factual claim about a repository or run.
    Fact,
    /// Safety or operational guardrail constraint.
    Guardrail,
    /// Repeatable workflow or remediation procedure.
    Procedure,
    /// Explicit human or repository preference.
    Preference,
}

/// Bi-temporal memory entry with explicit trust level, invalidation rules, and causal-claim gate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemoryEntry {
    /// Category of the memory entry.
    pub kind: MemoryKind,
    /// Start of validity window (RFC 3339 UTC).
    pub valid_from: String,
    /// Optional end of validity window (RFC 3339 UTC).
    #[serde(default)]
    pub valid_to: Option<String>,
    /// Timestamp when the entry was ingested (RFC 3339 UTC).
    pub ingested_at: String,
    /// Optional identifier of a superseding memory entry.
    #[serde(default)]
    pub superseded_by: Option<String>,
    /// Trust classification; only `HumanApproved` or `BasePinnedTrusted` auto-promote.
    pub trust: TrustLevel,
    /// Optional model specification that generated or surfaced the entry.
    #[serde(default)]
    pub model_spec: Option<ModelSpec>,
    /// Repository scope identifier.
    pub repo_scope: String,
    /// Granularity of scope (e.g., `"repo"`, `"workspace"`, `"crate"`).
    pub scope_level: String,
    /// Whether this entry asserts a causal claim (requires `interventional_trial_ref`).
    #[serde(default)]
    pub causal_claim: bool,
    /// Reference to the interventional trial backing a causal claim.
    #[serde(default)]
    pub interventional_trial_ref: Option<String>,
    /// Optional reference to supporting evidence bundle.
    #[serde(default)]
    pub evidence_ref: Option<String>,
    /// Rules specifying when this entry should be demoted, re-verified, or quarantined.
    #[serde(default)]
    pub invalidation_rules: Vec<InvalidationRule>,
    /// Optional expiration timestamp (RFC 3339 UTC).
    #[serde(default)]
    pub ttl_at: Option<String>,
    /// Human-readable memory content.
    pub content: String,
    /// Optional SHA-256 hex digest anchoring the source artifact.
    #[serde(default)]
    pub anchor_sha256: Option<String>,
}

impl MemoryEntry {
    /// Validate entry invariants. Rejects `causal_claim == true` without a non-empty
    /// `interventional_trial_ref`, empty required metadata/content, or malformed `anchor_sha256`.
    pub fn validate(&self) -> Result<(), String> {
        if self.causal_claim {
            let has_trial_ref = self
                .interventional_trial_ref
                .as_deref()
                .map(str::trim)
                .is_some_and(|s| !s.is_empty());
            if !has_trial_ref {
                return Err(
                    "causal_claim=true requires a non-empty interventional_trial_ref".into(),
                );
            }
        }
        if self.valid_from.trim().is_empty() {
            return Err("valid_from must not be empty".into());
        }
        if self.ingested_at.trim().is_empty() {
            return Err("ingested_at must not be empty".into());
        }
        if self.content.trim().is_empty() {
            return Err("content must not be empty".into());
        }
        if let Some(ref anchor) = self.anchor_sha256 {
            if !is_valid_sha256_hex(anchor) {
                return Err("anchor_sha256 must be 64 lowercase hex characters".into());
            }
        }
        Ok(())
    }

    /// Return `true` only if this entry's trust level permits automatic context promotion.
    pub fn can_auto_promote_to_context(&self) -> bool {
        self.trust.can_auto_promote_to_context()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn sample_model_spec() -> ModelSpec {
        ModelSpec {
            provider: "anthropic".into(),
            model_id: "claude-sonnet-4-5".into(),
            snapshot_date: "2026-12-01".into(),
            effort: "high".into(),
            rate_card_sha256: "a".repeat(64),
            cache_discount_ratio: 0.1,
        }
    }

    #[test]
    fn trust_lattice_order_taint_and_promotion() {
        assert!(TrustLevel::UntrustedData < TrustLevel::DerivedFromUntrusted);
        assert!(TrustLevel::DerivedFromUntrusted < TrustLevel::VerifiedEmpiricalOutput);
        assert!(TrustLevel::VerifiedEmpiricalOutput < TrustLevel::HumanApproved);
        assert!(TrustLevel::HumanApproved < TrustLevel::BasePinnedTrusted);

        assert_eq!(
            TrustLevel::combine_taint(TrustLevel::BasePinnedTrusted, TrustLevel::UntrustedData),
            TrustLevel::UntrustedData
        );
        assert_eq!(
            TrustLevel::combine_taint(
                TrustLevel::HumanApproved,
                TrustLevel::VerifiedEmpiricalOutput
            ),
            TrustLevel::VerifiedEmpiricalOutput
        );
        assert_eq!(
            TrustLevel::UntrustedData.join(TrustLevel::HumanApproved),
            TrustLevel::HumanApproved
        );

        assert!(!TrustLevel::UntrustedData.can_auto_promote_to_context());
        assert!(!TrustLevel::DerivedFromUntrusted.can_auto_promote_to_context());
        assert!(!TrustLevel::VerifiedEmpiricalOutput.can_auto_promote_to_context());
        assert!(TrustLevel::HumanApproved.can_auto_promote_to_context());
        assert!(TrustLevel::BasePinnedTrusted.can_auto_promote_to_context());
        assert_eq!(TrustLevel::UntrustedData.as_str(), "untrusted_data");
    }

    #[test]
    fn eval_split_enforces_budget_and_retirement() {
        let mut split = EvalSplit {
            split_id: "val-001".into(),
            kind: EvalSplitKind::Val,
            corpus_sha256: "b".repeat(64),
            access_budget: 2,
            access_count: 0,
            retired_at: None,
            contamination_risk: "low".into(),
            repos: vec!["repo-a".into(), "repo-b".into()],
        };
        assert!(split.consume_access().is_ok());
        assert!(split.consume_access().is_ok());
        assert_eq!(split.consume_access(), Err(ExitCode::PolicyDenied));
        assert_eq!(split.access_count, 2);

        let mut retired = EvalSplit {
            retired_at: Some("2026-12-23T00:00:00Z".into()),
            access_budget: 10,
            access_count: 0,
            ..split
        };
        assert_eq!(retired.consume_access(), Err(ExitCode::PolicyDenied));
        assert_eq!(retired.access_count, 0);
    }

    #[test]
    fn budget_check_enforces_every_dimension_and_finite_values() {
        let budget = Budget {
            max_usd: 10.0,
            max_tokens: 100_000,
            max_wall_s: 300.0,
            max_retries: 2,
            max_human_min: 15.0,
            kill_switch_ref: Some("ks-1".into()),
        };
        let ok = UsageSnapshot {
            usd: 10.0,
            tokens: 100_000,
            wall_s: 300.0,
            retries: 2,
            human_min: 15.0,
        };
        assert!(check_budget(&budget, &ok).is_ok());

        let over = UsageSnapshot {
            usd: 10.01,
            tokens: 100_001,
            wall_s: 301.0,
            retries: 3,
            human_min: 15.5,
        };
        let err = check_budget(&budget, &over).unwrap_err();
        for needle in ["usd", "tokens", "wall_s", "retries", "human_min", "ks-1"] {
            assert!(err.contains(needle), "missing '{needle}' in '{err}'");
        }

        let nan_usage = UsageSnapshot {
            usd: f64::NAN,
            ..ok
        };
        assert!(budget.check(&nan_usage).is_err());
    }

    #[test]
    fn token_breakdown_estimates_usd_deterministically() {
        let card = RateCard {
            rate_card_id: "rc-2026-12".into(),
            uncached_in_per_m: 3.0,
            cached_in_per_m: 0.3,
            out_per_m: 15.0,
            verified: false,
            source_note: "draft estimate".into(),
        };
        let tokens = TokenBreakdown {
            uncached_in: 500_000,
            cached_in: 1_000_000,
            out: 200_000,
        };
        // 1.5 + 0.3 + 3.0 = 4.8
        let usd = tokens.estimate_usd(&card);
        assert!((usd - 4.8).abs() < 1e-12, "got {usd}");
        assert_eq!(tokens.total(), 1_700_000);
    }

    #[test]
    fn strategy_manifest_changed_knobs_vs() {
        let mut knobs_a = BTreeMap::new();
        knobs_a.insert("max_turns".into(), json!(8));
        knobs_a.insert("temperature".into(), json!(0.0));
        knobs_a.insert("removed".into(), json!(true));

        let mut knobs_b = BTreeMap::new();
        knobs_b.insert("max_turns".into(), json!(12));
        knobs_b.insert("temperature".into(), json!(0.0));
        knobs_b.insert("added".into(), json!("x"));

        let a = StrategyManifest {
            schema_version: CORTEX_SCHEMA_VERSION.into(),
            strategy_id: "s-a".into(),
            parent_sha256: None,
            created_at: "2026-12-23T18:00:00Z".into(),
            model_spec: sample_model_spec(),
            verifier_tier: "tier1".into(),
            knobs: knobs_a,
            prompt_sha256: "c".repeat(64),
            routing_policy: "static".into(),
        };
        let b = StrategyManifest {
            strategy_id: "s-b".into(),
            parent_sha256: Some("d".repeat(64)),
            knobs: knobs_b,
            ..a.clone()
        };
        assert_eq!(
            a.changed_knobs_vs(&b),
            vec!["added", "max_turns", "removed"]
        );
    }

    #[test]
    fn memory_entry_rejects_causal_claim_without_trial_ref() {
        let mut entry = MemoryEntry {
            kind: MemoryKind::Fact,
            valid_from: "2026-12-23T00:00:00Z".into(),
            valid_to: None,
            ingested_at: "2026-12-23T00:00:01Z".into(),
            superseded_by: None,
            trust: TrustLevel::VerifiedEmpiricalOutput,
            model_spec: Some(sample_model_spec()),
            repo_scope: "evidence-kit".into(),
            scope_level: "repo".into(),
            causal_claim: true,
            interventional_trial_ref: None,
            evidence_ref: Some("ev-123".into()),
            invalidation_rules: vec![InvalidationRule {
                trigger: InvalidationTrigger::TtlDays(30),
                action: InvalidationAction::ReVerify,
            }],
            ttl_at: None,
            content: "Enabling caching cuts p95 latency by 30%.".into(),
            anchor_sha256: Some("e".repeat(64)),
        };
        assert!(entry.validate().is_err());

        entry.interventional_trial_ref = Some("   ".into());
        assert!(entry.validate().is_err());

        entry.interventional_trial_ref = Some("trial-042".into());
        assert!(entry.validate().is_ok());

        entry.anchor_sha256 = Some("not-sha256".into());
        assert!(entry.validate().is_err());
    }

    #[test]
    fn cortex_types_serde_snake_case_roundtrip() {
        let entry = RunLedgerEntry {
            schema_version: CORTEX_SCHEMA_VERSION.into(),
            run_id: "run-1".into(),
            parent_run_id: None,
            job: "eval-val".into(),
            recorded_at: "2026-12-23T18:00:00Z".into(),
            model_spec: sample_model_spec(),
            token_breakdown: TokenBreakdown {
                uncached_in: 100,
                cached_in: 200,
                out: 50,
            },
            cost_usd: 0.001,
            rate_card_verified: false,
            wall_s: 12.5,
            human_review_minutes: 0.0,
            exit_code: 0,
            trust: TrustLevel::VerifiedEmpiricalOutput,
            trust_domain: TrustDomain::ExternalCiAttested,
            assurance_level: AssuranceLevel::BoundedEmpiricalAssurance,
            strategy_sha256: "f".repeat(64),
            eval_split_id: "val-001".into(),
            budget_ref: "b-1".into(),
            approval_ref: None,
            facets: BTreeMap::new(),
        };
        let json = serde_json::to_value(&entry).unwrap();
        assert_eq!(json["trust"], "verified_empirical_output");
        assert_eq!(json["trust_domain"], "external_ci_attested");
        assert_eq!(json["assurance_level"], "bounded_empirical_assurance");
        let back: RunLedgerEntry = serde_json::from_value(json).unwrap();
        assert_eq!(back, entry);
        assert!(back.validate().is_ok());
    }

    #[test]
    fn ledger_entry_validate_enforces_schema_exit_codes_and_finite_metrics() {
        let valid = RunLedgerEntry {
            schema_version: CORTEX_SCHEMA_VERSION.into(),
            run_id: "run-1".into(),
            parent_run_id: None,
            job: "eval-val".into(),
            recorded_at: "2026-12-23T18:00:00Z".into(),
            model_spec: sample_model_spec(),
            token_breakdown: TokenBreakdown::default(),
            cost_usd: 0.0,
            rate_card_verified: true,
            wall_s: 1.0,
            human_review_minutes: 0.0,
            exit_code: 10,
            trust: TrustLevel::VerifiedEmpiricalOutput,
            trust_domain: TrustDomain::Eval,
            assurance_level: AssuranceLevel::BoundedEmpiricalAssurance,
            strategy_sha256: "f".repeat(64),
            eval_split_id: "val-001".into(),
            budget_ref: "b-1".into(),
            approval_ref: None,
            facets: BTreeMap::new(),
        };
        assert!(valid.validate().is_ok());

        let mut bad_ver = valid.clone();
        bad_ver.schema_version = "0.1".into();
        assert!(bad_ver.validate().is_err());

        let mut bad_exit = valid.clone();
        bad_exit.exit_code = 1;
        assert!(bad_exit.validate().is_err());

        let mut bad_cost = valid.clone();
        bad_cost.cost_usd = -0.01;
        assert!(bad_cost.validate().is_err());

        let mut nan_wall = valid.clone();
        nan_wall.wall_s = f64::NAN;
        assert!(nan_wall.validate().is_err());

        let mut nan_discount = valid.clone();
        nan_discount.model_spec.cache_discount_ratio = f64::NAN;
        assert!(nan_discount.validate().is_err());

        let mut neg_discount = valid.clone();
        neg_discount.model_spec.cache_discount_ratio = -1.0;
        assert!(neg_discount.validate().is_err());

        let mut empty_job = valid;
        empty_job.job = "   ".into();
        assert!(empty_job.validate().is_err());
    }

    #[test]
    fn strategy_manifest_and_eval_split_validate() {
        let valid_strat = StrategyManifest {
            schema_version: CORTEX_SCHEMA_VERSION.into(),
            strategy_id: "s-1".into(),
            parent_sha256: None,
            created_at: "2026-12-23T18:00:00Z".into(),
            model_spec: sample_model_spec(),
            verifier_tier: "tier1".into(),
            knobs: BTreeMap::new(),
            prompt_sha256: "c".repeat(64),
            routing_policy: "static".into(),
        };
        assert!(valid_strat.validate().is_ok());

        let mut bad_strat = valid_strat.clone();
        bad_strat.schema_version = "0.1".into();
        assert!(bad_strat.validate().is_err());

        let mut blank_parent = valid_strat.clone();
        blank_parent.parent_sha256 = Some("   ".into());
        assert!(blank_parent.validate().is_err());

        let mut neg_discount = valid_strat;
        neg_discount.model_spec.cache_discount_ratio = -0.1;
        assert!(neg_discount.validate().is_err());

        let split = EvalSplit {
            split_id: "val-001".into(),
            kind: EvalSplitKind::Val,
            corpus_sha256: "b".repeat(64),
            access_budget: 2,
            access_count: 0,
            retired_at: None,
            contamination_risk: "low".into(),
            repos: vec![],
        };
        assert!(split.validate().is_ok());

        let mut over_budget = split.clone();
        over_budget.access_count = 3;
        assert!(over_budget.validate().is_err());

        let mut bad_split = split;
        bad_split.split_id = "".into();
        assert!(bad_split.validate().is_err());
    }
}
