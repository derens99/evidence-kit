//! Multi-agent coordination contracts: peer message summaries, interface agreements,
//! task claims, DAG/ownership conflict auditing, and coupling hazards.
//!
//! All imported peer, worker, and contract strings MUST remain tagged
//! [`TrustLevel::UntrustedData`] and be scrubbed via [`redact_text`].

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};

use crate::{
    cortex::TrustLevel, glob::glob_match, redact::redact_text, sha256::is_valid_sha256_hex,
    ContractError,
};

/// Maximum character length permitted for redacted coordination summary text.
pub const MAX_COORDINATION_TEXT_CHARS: usize = 512;
/// Maximum character length permitted for coordination identifiers and timestamps.
pub const MAX_COORDINATION_ID_CHARS: usize = 128;

fn default_untrusted() -> TrustLevel {
    TrustLevel::UntrustedData
}

fn sanitize_string(input: &str, max_chars: usize) -> String {
    let redacted = redact_text(input.trim());
    if let Some((end, _)) = redacted.char_indices().nth(max_chars) {
        let mut truncated = redacted[..end].to_string();
        truncated.push('…');
        truncated
    } else {
        redacted
    }
}

fn sanitize_vec(items: &mut Vec<String>, max_chars: usize) {
    for item in items.iter_mut() {
        *item = sanitize_string(item, max_chars);
    }
    items.retain(|s| !s.is_empty());
}

fn require_untrusted(trust: TrustLevel, kind: &str) -> Result<(), ContractError> {
    if trust != TrustLevel::UntrustedData {
        return Err(ContractError::Policy(format!(
            "{kind} must carry trust = untrusted_data (got '{}')",
            trust.as_str()
        )));
    }
    Ok(())
}

/// Classification of a peer coordination message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerMessageKind {
    /// Request for information or clarification from a peer agent.
    Ask,
    /// Direct response to an `Ask`.
    Reply,
    /// Acknowledgement of receipt or agreement.
    Ack,
    /// Informational status or design note.
    Note,
    /// Interface contract proposal or update.
    Contract,
    /// Progress or health status report.
    Status,
    /// Any other peer coordination message kind.
    Other,
}

/// Taint-tagged, redacted summary of an inter-agent coordination message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerMessageSummary {
    /// Unique message identifier (capped to [`MAX_COORDINATION_ID_CHARS`]).
    pub message_id: String,
    /// Sender agent identifier.
    pub sender: String,
    /// Optional recipient agent identifier.
    #[serde(default)]
    pub recipient: Option<String>,
    /// Message classification.
    pub kind: PeerMessageKind,
    /// Optional thread identifier grouping related messages.
    #[serde(default)]
    pub thread_id: Option<String>,
    /// Optional message timestamp string.
    #[serde(default)]
    pub timestamp: Option<String>,
    /// Secret-redacted, length-bounded message summary.
    pub summary: String,
    /// Whether this message represents an unresolved question or blocker.
    #[serde(default)]
    pub unresolved: bool,
    /// Taint classification (must remain [`TrustLevel::UntrustedData`]).
    #[serde(default = "default_untrusted")]
    pub trust: TrustLevel,
}

impl PeerMessageSummary {
    /// Construct a redacted, untrusted [`PeerMessageSummary`].
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        message_id: impl Into<String>,
        sender: impl Into<String>,
        recipient: Option<String>,
        kind: PeerMessageKind,
        thread_id: Option<String>,
        timestamp: Option<String>,
        summary: impl Into<String>,
        unresolved: bool,
    ) -> Self {
        let mut item = Self {
            message_id: message_id.into(),
            sender: sender.into(),
            recipient,
            kind,
            thread_id,
            timestamp,
            summary: summary.into(),
            unresolved,
            trust: TrustLevel::UntrustedData,
        };
        item.sanitize();
        item
    }

    /// Scrub secrets, truncate bounded fields, and force `trust = TrustLevel::UntrustedData`.
    pub fn sanitize(&mut self) {
        self.message_id = sanitize_string(&self.message_id, MAX_COORDINATION_ID_CHARS);
        self.sender = sanitize_string(&self.sender, MAX_COORDINATION_ID_CHARS);
        self.recipient = self
            .recipient
            .as_deref()
            .map(|r| sanitize_string(r, MAX_COORDINATION_ID_CHARS))
            .filter(|s| !s.is_empty());
        self.thread_id = self
            .thread_id
            .as_deref()
            .map(|t| sanitize_string(t, MAX_COORDINATION_ID_CHARS))
            .filter(|s| !s.is_empty());
        self.timestamp = self
            .timestamp
            .as_deref()
            .map(|t| sanitize_string(t, MAX_COORDINATION_ID_CHARS))
            .filter(|s| !s.is_empty());
        self.summary = sanitize_string(&self.summary, MAX_COORDINATION_TEXT_CHARS);
        self.trust = TrustLevel::UntrustedData;
    }

    /// Validate that `trust == UntrustedData` and required fields (`message_id`, `sender`) are non-empty.
    pub fn validate(&self) -> Result<(), ContractError> {
        require_untrusted(self.trust, "PeerMessageSummary")?;
        if self.message_id.trim().is_empty() {
            return Err(ContractError::Policy(
                "PeerMessageSummary.message_id must not be empty".into(),
            ));
        }
        if self.sender.trim().is_empty() {
            return Err(ContractError::Policy(
                "PeerMessageSummary.sender must not be empty".into(),
            ));
        }
        Ok(())
    }
}

/// Lifecycle state of a shared interface agreement between collaborating agents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgreementStatus {
    /// Agreement has been proposed but not yet reviewed.
    Proposed,
    /// Agreement is awaiting counterparty confirmation.
    Pending,
    /// Agreement has been accepted by counterparties.
    Accepted,
    /// Agreement was rejected by a counterparty (blocks merge/completion).
    Rejected,
    /// Agreement was superseded by a newer revision.
    Superseded,
}

impl AgreementStatus {
    /// Return `true` if the agreement is resolved (`Accepted` or `Superseded`).
    pub const fn is_resolved(self) -> bool {
        matches!(self, Self::Accepted | Self::Superseded)
    }

    /// Return `true` if the agreement blocks safe completion (`Proposed`, `Pending`, or `Rejected`).
    pub const fn is_blocking(self) -> bool {
        matches!(self, Self::Proposed | Self::Pending | Self::Rejected)
    }
}

/// Shared interface contract proposed/accepted/rejected across collaborating workers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceAgreement {
    /// Unique agreement identifier.
    pub agreement_id: String,
    /// Logical contract or interface name.
    pub contract_name: String,
    /// Proposing actor identifier.
    pub proposer: String,
    /// Counterparty actor identifiers expected to honor the contract.
    #[serde(default)]
    pub counterparties: Vec<String>,
    /// Repository file paths or globs covered by this agreement.
    #[serde(default)]
    pub scope_paths: Vec<String>,
    /// Current agreement lifecycle status.
    pub status: AgreementStatus,
    /// Redacted summary of the interface contract.
    #[serde(default)]
    pub summary: String,
    /// Optional 64-hex SHA-256 digest of the canonical contract payload.
    #[serde(default)]
    pub sha256: Option<String>,
    /// Optional last-updated timestamp string.
    #[serde(default)]
    pub updated_at: Option<String>,
    /// Taint classification (must remain [`TrustLevel::UntrustedData`]).
    #[serde(default = "default_untrusted")]
    pub trust: TrustLevel,
}

impl InterfaceAgreement {
    /// Construct a redacted, untrusted [`InterfaceAgreement`].
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        agreement_id: impl Into<String>,
        contract_name: impl Into<String>,
        proposer: impl Into<String>,
        counterparties: Vec<String>,
        scope_paths: Vec<String>,
        status: AgreementStatus,
        summary: impl Into<String>,
        sha256: Option<String>,
        updated_at: Option<String>,
    ) -> Self {
        let mut item = Self {
            agreement_id: agreement_id.into(),
            contract_name: contract_name.into(),
            proposer: proposer.into(),
            counterparties,
            scope_paths,
            status,
            summary: summary.into(),
            sha256,
            updated_at,
            trust: TrustLevel::UntrustedData,
        };
        item.sanitize();
        item
    }

    /// Scrub secrets, truncate bounded fields, and force `trust = TrustLevel::UntrustedData`.
    pub fn sanitize(&mut self) {
        self.agreement_id = sanitize_string(&self.agreement_id, MAX_COORDINATION_ID_CHARS);
        self.contract_name = sanitize_string(&self.contract_name, MAX_COORDINATION_ID_CHARS);
        self.proposer = sanitize_string(&self.proposer, MAX_COORDINATION_ID_CHARS);
        sanitize_vec(&mut self.counterparties, MAX_COORDINATION_ID_CHARS);
        sanitize_vec(&mut self.scope_paths, MAX_COORDINATION_TEXT_CHARS);
        self.summary = sanitize_string(&self.summary, MAX_COORDINATION_TEXT_CHARS);
        self.sha256 = self
            .sha256
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        self.updated_at = self
            .updated_at
            .as_deref()
            .map(|t| sanitize_string(t, MAX_COORDINATION_ID_CHARS))
            .filter(|s| !s.is_empty());
        self.trust = TrustLevel::UntrustedData;
    }

    /// Validate that `trust == UntrustedData`, required identifiers are non-empty, and `sha256` (if present) is 64 lowercase hex chars.
    pub fn validate(&self) -> Result<(), ContractError> {
        require_untrusted(self.trust, "InterfaceAgreement")?;
        if self.agreement_id.trim().is_empty() {
            return Err(ContractError::Policy(
                "InterfaceAgreement.agreement_id must not be empty".into(),
            ));
        }
        if self.contract_name.trim().is_empty() {
            return Err(ContractError::Policy(
                "InterfaceAgreement.contract_name must not be empty".into(),
            ));
        }
        if self.proposer.trim().is_empty() {
            return Err(ContractError::Policy(
                "InterfaceAgreement.proposer must not be empty".into(),
            ));
        }
        if let Some(ref digest) = self.sha256 {
            if !is_valid_sha256_hex(digest) {
                return Err(ContractError::Policy(
                    "InterfaceAgreement.sha256 must be 64 lowercase hex characters".into(),
                ));
            }
        }
        Ok(())
    }

    /// Return `true` if this agreement's status blocks safe completion.
    pub const fn is_blocking(&self) -> bool {
        self.status.is_blocking()
    }
}

/// Declared file/glob ownership, dependency edges, and actor assignment for one task.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskClaim {
    /// Unique task identifier.
    pub task_id: String,
    /// Actor responsible for implementing the task.
    #[serde(default)]
    pub owner_actor_id: Option<String>,
    /// Actor responsible for verifying the task (must differ from `owner_actor_id`).
    #[serde(default)]
    pub verifier_actor_id: Option<String>,
    /// Repository file paths or globs owned by this task.
    #[serde(default)]
    pub paths: Vec<String>,
    /// Upstream `task_id`s that must finish before this task runs.
    #[serde(default)]
    pub depends_on: Vec<String>,
    /// Interface agreement identifiers bound to this task.
    #[serde(default)]
    pub agreement_ids: Vec<String>,
    /// Taint classification (must remain [`TrustLevel::UntrustedData`]).
    #[serde(default = "default_untrusted")]
    pub trust: TrustLevel,
}

impl TaskClaim {
    /// Construct a sanitized, untrusted [`TaskClaim`].
    pub fn new(
        task_id: impl Into<String>,
        owner_actor_id: Option<String>,
        verifier_actor_id: Option<String>,
        paths: Vec<String>,
        depends_on: Vec<String>,
        agreement_ids: Vec<String>,
    ) -> Self {
        let mut item = Self {
            task_id: task_id.into(),
            owner_actor_id,
            verifier_actor_id,
            paths,
            depends_on,
            agreement_ids,
            trust: TrustLevel::UntrustedData,
        };
        item.sanitize();
        item
    }

    /// Scrub secrets, truncate bounded fields, and force `trust = TrustLevel::UntrustedData`.
    pub fn sanitize(&mut self) {
        self.task_id = sanitize_string(&self.task_id, MAX_COORDINATION_ID_CHARS);
        self.owner_actor_id = self
            .owner_actor_id
            .as_deref()
            .map(|a| sanitize_string(a, MAX_COORDINATION_ID_CHARS))
            .filter(|s| !s.is_empty());
        self.verifier_actor_id = self
            .verifier_actor_id
            .as_deref()
            .map(|a| sanitize_string(a, MAX_COORDINATION_ID_CHARS))
            .filter(|s| !s.is_empty());
        sanitize_vec(&mut self.paths, MAX_COORDINATION_TEXT_CHARS);
        sanitize_vec(&mut self.depends_on, MAX_COORDINATION_ID_CHARS);
        sanitize_vec(&mut self.agreement_ids, MAX_COORDINATION_ID_CHARS);
        self.trust = TrustLevel::UntrustedData;
    }

    /// Validate that `trust == UntrustedData` and `task_id` is non-empty.
    pub fn validate(&self) -> Result<(), ContractError> {
        require_untrusted(self.trust, "TaskClaim")?;
        if self.task_id.trim().is_empty() {
            return Err(ContractError::Policy(
                "TaskClaim.task_id must not be empty".into(),
            ));
        }
        Ok(())
    }

    /// Return `true` when `owner_actor_id` equals `verifier_actor_id` (self-certification).
    pub fn has_self_certification(&self) -> bool {
        match (&self.owner_actor_id, &self.verifier_actor_id) {
            (Some(owner), Some(verifier)) => {
                !owner.trim().is_empty() && owner.trim() == verifier.trim()
            }
            _ => false,
        }
    }
}

/// Concurrent tasks claiming overlapping files or glob scopes without DAG serialization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnershipConflict {
    /// First conflicting `task_id`.
    pub task_a: String,
    /// Second conflicting `task_id`.
    pub task_b: String,
    /// Overlapping path/glob pairs between `task_a` and `task_b`.
    pub overlapping_patterns: Vec<String>,
    /// Human-readable reason explaining the conflict.
    pub reason: String,
    /// Taint classification (must remain [`TrustLevel::UntrustedData`]).
    #[serde(default = "default_untrusted")]
    pub trust: TrustLevel,
}

impl OwnershipConflict {
    /// Construct a sanitized, untrusted [`OwnershipConflict`].
    pub fn new(
        task_a: impl Into<String>,
        task_b: impl Into<String>,
        mut overlapping_patterns: Vec<String>,
        reason: impl Into<String>,
    ) -> Self {
        sanitize_vec(&mut overlapping_patterns, MAX_COORDINATION_TEXT_CHARS);
        Self {
            task_a: sanitize_string(&task_a.into(), MAX_COORDINATION_ID_CHARS),
            task_b: sanitize_string(&task_b.into(), MAX_COORDINATION_ID_CHARS),
            overlapping_patterns,
            reason: sanitize_string(&reason.into(), MAX_COORDINATION_TEXT_CHARS),
            trust: TrustLevel::UntrustedData,
        }
    }
}

/// Cross-task coupling hazard (e.g. dependency or co-change edge across concurrent tasks).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CouplingHazard {
    /// First coupled `task_id`.
    pub task_a: String,
    /// Second coupled `task_id`.
    pub task_b: String,
    /// Source file path creating the coupling edge.
    pub source_path: String,
    /// Target file path coupled to `source_path`.
    pub target_path: String,
    /// Coupling relation kind (e.g., `"import"`, `"co_change"`).
    pub relation: String,
    /// Whether an accepted [`InterfaceAgreement`] covers this coupling edge.
    #[serde(default)]
    pub mitigated_by_agreement: bool,
    /// Taint classification (must remain [`TrustLevel::UntrustedData`]).
    #[serde(default = "default_untrusted")]
    pub trust: TrustLevel,
}

impl CouplingHazard {
    /// Construct a sanitized, untrusted [`CouplingHazard`].
    pub fn new(
        task_a: impl Into<String>,
        task_b: impl Into<String>,
        source_path: impl Into<String>,
        target_path: impl Into<String>,
        relation: impl Into<String>,
        mitigated_by_agreement: bool,
    ) -> Self {
        Self {
            task_a: sanitize_string(&task_a.into(), MAX_COORDINATION_ID_CHARS),
            task_b: sanitize_string(&task_b.into(), MAX_COORDINATION_ID_CHARS),
            source_path: sanitize_string(&source_path.into(), MAX_COORDINATION_TEXT_CHARS),
            target_path: sanitize_string(&target_path.into(), MAX_COORDINATION_TEXT_CHARS),
            relation: sanitize_string(&relation.into(), MAX_COORDINATION_TEXT_CHARS),
            mitigated_by_agreement,
            trust: TrustLevel::UntrustedData,
        }
    }
}

/// Deterministic parallelism, DAG, ownership, and agreement audit result over [`TaskClaim`]s.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskOwnershipAudit {
    /// `true` iff the `depends_on` graph has no cycles.
    pub dag_acyclic: bool,
    /// Task IDs involved in dependency cycles, if any.
    #[serde(default)]
    pub cycle_tasks: Vec<String>,
    /// Pairs of `(task_id, missing_dependency_id)` for unresolved `depends_on` edges.
    #[serde(default)]
    pub unknown_dependencies: Vec<(String, String)>,
    /// Concurrent overlapping path/glob claims or duplicate task IDs.
    #[serde(default)]
    pub ownership_conflicts: Vec<OwnershipConflict>,
    /// Cross-task structural or co-change coupling hazards.
    #[serde(default)]
    pub coupling_hazards: Vec<CouplingHazard>,
    /// Referenced or global agreement IDs in a blocking state.
    #[serde(default)]
    pub blocking_agreements: Vec<String>,
    /// Task IDs where `owner_actor_id == verifier_actor_id`.
    #[serde(default)]
    pub self_certified_tasks: Vec<String>,
    /// `true` iff all audit invariants hold.
    pub passed: bool,
    /// Taint classification (must remain [`TrustLevel::UntrustedData`]).
    #[serde(default = "default_untrusted")]
    pub trust: TrustLevel,
}

impl TaskOwnershipAudit {
    /// Recompute `passed` from all underlying audit fields.
    pub fn recompute_passed(&mut self) {
        self.passed = self.dag_acyclic
            && self.unknown_dependencies.is_empty()
            && self.ownership_conflicts.is_empty()
            && self
                .coupling_hazards
                .iter()
                .all(|h| h.mitigated_by_agreement)
            && self.blocking_agreements.is_empty()
            && self.self_certified_tasks.is_empty();
    }
}

/// Optional coordination snapshot imported from multi-agent team artifacts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoordinationBundle {
    /// Declared task ownership claims and dependency edges.
    #[serde(default)]
    pub claims: Vec<TaskClaim>,
    /// Interface agreements between collaborating agents.
    #[serde(default)]
    pub agreements: Vec<InterfaceAgreement>,
    /// Redacted summaries of peer coordination messages.
    #[serde(default)]
    pub messages: Vec<PeerMessageSummary>,
}

impl CoordinationBundle {
    /// Sanitize all contained claims, agreements, and messages in place.
    pub fn sanitize(&mut self) {
        for claim in &mut self.claims {
            claim.sanitize();
        }
        for agreement in &mut self.agreements {
            agreement.sanitize();
        }
        for message in &mut self.messages {
            message.sanitize();
        }
    }

    /// Validate all contained claims, agreements, and messages.
    pub fn validate(&self) -> Result<(), ContractError> {
        for claim in &self.claims {
            claim.validate()?;
        }
        for agreement in &self.agreements {
            agreement.validate()?;
        }
        for message in &self.messages {
            message.validate()?;
        }
        Ok(())
    }

    /// Return references to all agreements whose status is blocking.
    pub fn blocking_agreements(&self) -> Vec<&InterfaceAgreement> {
        self.agreements.iter().filter(|a| a.is_blocking()).collect()
    }

    /// Return references to all messages marked `unresolved == true`.
    pub fn unresolved_messages(&self) -> Vec<&PeerMessageSummary> {
        self.messages.iter().filter(|m| m.unresolved).collect()
    }
}

fn normalize_pattern(raw: &str) -> String {
    let mut s = raw.trim().replace('\\', "/");
    while let Some(rest) = s.strip_prefix("./") {
        s = rest.to_string();
    }
    while s.ends_with('/') && s.len() > 1 {
        s.pop();
    }
    s
}

fn directory_root_for_glob(pattern: &str) -> Option<&str> {
    if let Some(prefix) = pattern.strip_suffix("/**") {
        if !prefix.contains(['*', '?', '[']) {
            return Some(prefix);
        }
    }
    if let Some(prefix) = pattern.strip_suffix("/*") {
        if !prefix.contains(['*', '?', '[']) {
            return Some(prefix);
        }
    }
    if !pattern.contains(['*', '?', '[']) && !pattern.is_empty() {
        return Some(pattern);
    }
    None
}

fn is_path_prefix(prefix: &str, path: &str) -> bool {
    if prefix.is_empty() || path.is_empty() {
        return false;
    }
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Conservative overlap predicate between two repository paths or glob patterns.
pub fn patterns_overlap(a: &str, b: &str) -> bool {
    let na = normalize_pattern(a);
    let nb = normalize_pattern(b);
    if na.is_empty() || nb.is_empty() {
        return false;
    }
    if na == nb || na == "**" || nb == "**" {
        return true;
    }
    if glob_match(&na, &nb) || glob_match(&nb, &na) {
        return true;
    }
    if let Some(dir_a) = directory_root_for_glob(&na) {
        if is_path_prefix(dir_a, &nb) {
            return true;
        }
        if let Some(dir_b) = directory_root_for_glob(&nb) {
            if is_path_prefix(dir_a, dir_b) || is_path_prefix(dir_b, dir_a) {
                return true;
            }
        }
    }
    if let Some(dir_b) = directory_root_for_glob(&nb) {
        if is_path_prefix(dir_b, &na) {
            return true;
        }
    }
    // Check wildcard patterns sharing a non-wildcard directory prefix (e.g. `src/*.rs` vs `src/lib.*`).
    let literal_dir = |p: &str| -> String {
        let first_wild = p.find(['*', '?', '[']).unwrap_or(p.len());
        let head = &p[..first_wild];
        match head.rfind('/') {
            Some(idx) => head[..idx].to_string(),
            None => String::new(),
        }
    };
    let da = literal_dir(&na);
    let db = literal_dir(&nb);
    if na.contains(['*', '?', '['])
        && nb.contains(['*', '?', '['])
        && !da.is_empty()
        && !db.is_empty()
        && (is_path_prefix(&da, &db) || is_path_prefix(&db, &da))
    {
        return true;
    }
    false
}

/// Audit a set of [`TaskClaim`]s and [`InterfaceAgreement`]s for DAG cycles, unknown
/// dependencies, concurrent file/glob ownership conflicts, blocking agreements, and
/// self-certification (`owner_actor_id == verifier_actor_id`).
pub fn audit_task_claims(
    claims: &[TaskClaim],
    agreements: &[InterfaceAgreement],
) -> TaskOwnershipAudit {
    let mut index_by_id: BTreeMap<&str, usize> = BTreeMap::new();
    let mut duplicate_ids = BTreeSet::new();
    for (idx, claim) in claims.iter().enumerate() {
        let id = claim.task_id.trim();
        if !id.is_empty() && index_by_id.insert(id, idx).is_some() {
            duplicate_ids.insert(id.to_string());
        }
    }

    let n = claims.len();
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut indegree = vec![0usize; n];
    let mut unknown_dependencies = Vec::new();
    let mut self_certified_tasks = Vec::new();

    for (i, claim) in claims.iter().enumerate() {
        if claim.has_self_certification() {
            self_certified_tasks.push(sanitize_string(&claim.task_id, MAX_COORDINATION_ID_CHARS));
        }
        let mut seen_deps = BTreeSet::new();
        for dep in &claim.depends_on {
            let dep_id = dep.trim();
            if dep_id.is_empty() || !seen_deps.insert(dep_id) {
                continue;
            }
            if let Some(&dep_idx) = index_by_id.get(dep_id) {
                // Edge dep_idx -> i ("dep_idx must precede i")
                adj[dep_idx].push(i);
                indegree[i] += 1;
            } else {
                unknown_dependencies.push((
                    sanitize_string(&claim.task_id, MAX_COORDINATION_ID_CHARS),
                    sanitize_string(dep_id, MAX_COORDINATION_ID_CHARS),
                ));
            }
        }
    }

    // Kahn topological sort to detect cycles and compute transitive reachability.
    let mut queue = VecDeque::new();
    let mut remaining_in = indegree.clone();
    for (i, &deg) in remaining_in.iter().enumerate() {
        if deg == 0 {
            queue.push_back(i);
        }
    }
    let mut visited_count = 0usize;
    let mut topo = Vec::with_capacity(n);
    while let Some(u) = queue.pop_front() {
        visited_count += 1;
        topo.push(u);
        for &v in &adj[u] {
            remaining_in[v] -= 1;
            if remaining_in[v] == 0 {
                queue.push_back(v);
            }
        }
    }

    let dag_acyclic = visited_count == n;
    let mut cycle_tasks = Vec::new();
    if !dag_acyclic {
        // Also peel nodes with out-degree 0 to isolate nodes actually on/between cycles.
        let mut outdegree: Vec<usize> = adj.iter().map(Vec::len).collect();
        let mut rev_adj: Vec<Vec<usize>> = vec![Vec::new(); n];
        for (u, edges) in adj.iter().enumerate() {
            for &v in edges {
                rev_adj[v].push(u);
            }
        }
        let mut out_q = VecDeque::new();
        for (i, &deg) in outdegree.iter().enumerate() {
            if deg == 0 {
                out_q.push_back(i);
            }
        }
        let mut pruned_out = vec![false; n];
        while let Some(v) = out_q.pop_front() {
            pruned_out[v] = true;
            for &u in &rev_adj[v] {
                outdegree[u] -= 1;
                if outdegree[u] == 0 {
                    out_q.push_back(u);
                }
            }
        }
        for (i, claim) in claims.iter().enumerate() {
            if remaining_in[i] > 0 && !pruned_out[i] {
                cycle_tasks.push(sanitize_string(&claim.task_id, MAX_COORDINATION_ID_CHARS));
            }
        }
    }

    // Transitive reachability: reachable[u][v] means u must finish before v.
    let mut reachable = vec![vec![false; n]; n];
    for (u, reach_row) in reachable.iter_mut().enumerate() {
        let mut stack = vec![u];
        while let Some(cur) = stack.pop() {
            for &nxt in &adj[cur] {
                if !reach_row[nxt] {
                    reach_row[nxt] = true;
                    stack.push(nxt);
                }
            }
        }
    }

    let mut ownership_conflicts = Vec::new();
    for i in 0..n {
        for j in (i + 1)..n {
            // Ordered tasks (via depends_on) do not execute concurrently.
            if reachable[i][j] || reachable[j][i] {
                continue;
            }
            let mut overlaps = Vec::new();
            for pa in &claims[i].paths {
                for pb in &claims[j].paths {
                    if patterns_overlap(pa, pb) {
                        overlaps.push(format!(
                            "{} <-> {}",
                            sanitize_string(pa, MAX_COORDINATION_TEXT_CHARS),
                            sanitize_string(pb, MAX_COORDINATION_TEXT_CHARS)
                        ));
                    }
                }
            }
            overlaps.sort();
            overlaps.dedup();
            if !overlaps.is_empty() {
                ownership_conflicts.push(OwnershipConflict::new(
                    claims[i].task_id.clone(),
                    claims[j].task_id.clone(),
                    overlaps,
                    "concurrent tasks claim overlapping files or globs without a depends_on edge",
                ));
            }
        }
    }

    // Also flag duplicate task IDs as ownership conflicts so duplicates fail closed.
    for dup in duplicate_ids {
        ownership_conflicts.push(OwnershipConflict::new(
            dup.clone(),
            dup,
            Vec::new(),
            "duplicate task_id in coordination claims",
        ));
    }

    let agreement_map: BTreeMap<&str, &InterfaceAgreement> = agreements
        .iter()
        .map(|a| (a.agreement_id.trim(), a))
        .collect();
    let mut blocking_agreements: BTreeSet<String> = agreements
        .iter()
        .filter(|a| a.is_blocking())
        .map(|a| sanitize_string(&a.agreement_id, MAX_COORDINATION_ID_CHARS))
        .collect();
    for claim in claims {
        for id in &claim.agreement_ids {
            let trimmed = id.trim();
            if trimmed.is_empty() {
                continue;
            }
            match agreement_map.get(trimmed) {
                None => {
                    blocking_agreements.insert(sanitize_string(trimmed, MAX_COORDINATION_ID_CHARS));
                }
                Some(ag) if ag.is_blocking() => {
                    blocking_agreements.insert(sanitize_string(trimmed, MAX_COORDINATION_ID_CHARS));
                }
                Some(_) => {}
            }
        }
    }

    unknown_dependencies.sort();
    unknown_dependencies.dedup();
    cycle_tasks.sort();
    cycle_tasks.dedup();
    self_certified_tasks.sort();
    self_certified_tasks.dedup();

    let mut audit = TaskOwnershipAudit {
        dag_acyclic,
        cycle_tasks,
        unknown_dependencies,
        ownership_conflicts,
        coupling_hazards: Vec::new(),
        blocking_agreements: blocking_agreements.into_iter().collect(),
        self_certified_tasks,
        passed: false,
        trust: TrustLevel::UntrustedData,
    };
    audit.recompute_passed();
    audit
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_message_and_agreement_enforce_untrusted_data_and_redaction() {
        let fake_aws = ["AKIA", "IOSFODNN7EXAMPLE"].concat();
        let fake_gh = ["ghp_", &"a".repeat(36)].concat();

        let msg = PeerMessageSummary::new(
            "msg-1",
            "worker-a",
            Some("worker-b".into()),
            PeerMessageKind::Ask,
            Some("thread-1".into()),
            Some("2026-12-25T00:00:00Z".into()),
            format!("Token leaked: {fake_aws} and {fake_gh}"),
            true,
        );
        assert_eq!(msg.trust, TrustLevel::UntrustedData);
        assert!(!msg.summary.contains(&fake_aws));
        assert!(!msg.summary.contains(&fake_gh));
        assert!(msg.summary.contains("[REDACTED:aws-access-key]"));
        assert!(msg.summary.contains("[REDACTED:github-token]"));
        assert!(msg.validate().is_ok());

        // Deserialized spoofing attempt claiming base_pinned_trusted MUST fail validate()
        let spoofed_json = serde_json::json!({
            "message_id": "msg-2",
            "sender": "worker-a",
            "kind": "note",
            "summary": "hello",
            "trust": "base_pinned_trusted"
        });
        let mut spoofed: PeerMessageSummary = serde_json::from_value(spoofed_json).unwrap();
        assert!(spoofed.validate().is_err());
        spoofed.sanitize();
        assert_eq!(spoofed.trust, TrustLevel::UntrustedData);
        assert!(spoofed.validate().is_ok());

        let ag = InterfaceAgreement::new(
            "agr-1",
            "ev_contract::coordination",
            "m1-worker",
            vec!["m3-worker".into()],
            vec!["crates/ev-contract/src/coordination.rs".into()],
            AgreementStatus::Accepted,
            format!("Approved contract using {fake_aws}"),
            Some("a".repeat(64)),
            None,
        );
        assert_eq!(ag.trust, TrustLevel::UntrustedData);
        assert!(!ag.summary.contains(&fake_aws));
        assert!(!ag.is_blocking());
        assert!(ag.validate().is_ok());
    }

    #[test]
    fn audit_task_claims_detects_overlap_cycles_and_self_certification() {
        // 1. Clean disjoint parallel tasks + serialized dependent task
        let clean = vec![
            TaskClaim::new(
                "m2",
                Some("worker-m2".into()),
                Some("verifier-1".into()),
                vec!["crates/ev-exec/**".into(), "crates/ev-oracle/**".into()],
                vec!["m1".into()],
                vec!["agr-1".into()],
            ),
            TaskClaim::new(
                "m3",
                Some("worker-m3".into()),
                Some("verifier-1".into()),
                vec!["crates/ev-review/**".into(), "crates/ev-record/**".into()],
                vec!["m1".into()],
                vec!["agr-1".into()],
            ),
            TaskClaim::new(
                "m1",
                Some("worker-m1".into()),
                Some("verifier-1".into()),
                vec!["crates/ev-contract/**".into()],
                vec![],
                vec![],
            ),
        ];
        let accepted = vec![InterfaceAgreement::new(
            "agr-1",
            "coordination",
            "worker-m1",
            vec!["worker-m2".into(), "worker-m3".into()],
            vec!["crates/ev-contract/src/coordination.rs".into()],
            AgreementStatus::Accepted,
            "agreed",
            None,
            None,
        )];
        let audit = audit_task_claims(&clean, &accepted);
        assert!(audit.passed, "{audit:?}");
        assert!(audit.dag_acyclic);
        assert!(audit.ownership_conflicts.is_empty());

        // 2. Concurrent overlapping tasks fail closed
        let overlap = vec![
            TaskClaim::new(
                "t1",
                Some("w1".into()),
                Some("v1".into()),
                vec!["crates/ev/src/**".into()],
                vec![],
                vec![],
            ),
            TaskClaim::new(
                "t2",
                Some("w2".into()),
                Some("v1".into()),
                vec!["crates/ev/src/verify.rs".into()],
                vec![],
                vec![],
            ),
        ];
        let overlap_audit = audit_task_claims(&overlap, &[]);
        assert!(!overlap_audit.passed);
        assert_eq!(overlap_audit.ownership_conflicts.len(), 1);

        // 3. Cycle, self-certification, unknown dep, and pending agreement all fail closed
        let bad = vec![
            TaskClaim::new(
                "a",
                Some("same-actor".into()),
                Some("same-actor".into()),
                vec!["a.rs".into()],
                vec!["b".into(), "missing-dep".into()],
                vec!["agr-pending".into()],
            ),
            TaskClaim::new(
                "b",
                Some("w2".into()),
                Some("v2".into()),
                vec!["b.rs".into()],
                vec!["a".into()],
                vec![],
            ),
        ];
        let pending = vec![InterfaceAgreement::new(
            "agr-pending",
            "iface",
            "a",
            vec!["b".into()],
            vec![],
            AgreementStatus::Pending,
            "waiting",
            None,
            None,
        )];
        let bad_audit = audit_task_claims(&bad, &pending);
        assert!(!bad_audit.passed);
        assert!(!bad_audit.dag_acyclic);
        assert_eq!(bad_audit.cycle_tasks, vec!["a", "b"]);
        assert_eq!(
            bad_audit.unknown_dependencies,
            vec![("a".into(), "missing-dep".into())]
        );
        assert_eq!(bad_audit.self_certified_tasks, vec!["a"]);
        assert_eq!(bad_audit.blocking_agreements, vec!["agr-pending"]);
    }
}
