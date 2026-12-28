//! Paired review times from the per-repository human decision log.
use crate::ContractError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// A single human accept/reject decision entry from `decisions.jsonl`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecisionRecord {
    /// RFC 3339 UTC timestamp when the decision was recorded.
    pub timestamp: String,
    /// Evidence bundle `run_id` reviewed.
    pub evidence_run_id: String,
    /// Candidate tree hash under review.
    pub candidate_tree_hash: String,
    /// Decision value (`"accept"` or `"reject"`).
    pub decision: String,
    /// Reviewer rationale.
    pub reason: String,
    /// Measured or entered human review duration in minutes.
    pub human_review_minutes: Option<f64>,
    /// Optional source of the review timing measurement (e.g., `"timer"` or `"manual"`).
    #[serde(default)]
    pub timing_source: Option<String>,
    /// Optional pull request number for paired baseline comparisons.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr: Option<u64>,
    /// Optional baseline review time in minutes for paired PR savings calculations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub baseline_minutes: Option<f64>,
}

/// Aggregated statistics computed across a repository's [`DecisionRecord`] log.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct DecisionStats {
    /// Total number of decision records parsed.
    pub total: usize,
    /// Number of `"accept"` decisions.
    pub accepted: usize,
    /// Number of `"reject"` decisions.
    pub rejected: usize,
    /// Mean `human_review_minutes` across timed decisions, if any.
    pub avg_human_review_minutes: Option<f64>,
    /// Number of unique PRs with both `baseline_minutes` and `human_review_minutes`.
    pub paired_prs: usize,
    /// Mean `baseline_minutes - human_review_minutes` across paired PRs, if any.
    pub avg_minutes_saved: Option<f64>,
}

impl DecisionRecord {
    /// Validate decision enum, non-negative finite review durations, and paired PR invariants.
    pub fn validate(&self) -> Result<(), ContractError> {
        if !matches!(self.decision.as_str(), "accept" | "reject")
            || self
                .human_review_minutes
                .is_some_and(|m| !m.is_finite() || m < 0.0)
            || self.pr == Some(0)
            || self.baseline_minutes.is_some_and(|m| {
                !m.is_finite()
                    || m < 0.0
                    || self.pr.is_none()
                    || self.human_review_minutes.is_none()
            })
        {
            return Err(ContractError::Policy("a comparison requires a positive PR number and two finite non-negative review times".into()));
        }
        Ok(())
    }
}

impl DecisionStats {
    /// Parse and validate newline-delimited JSON [`DecisionRecord`] entries into [`DecisionStats`].
    pub fn parse(text: &str) -> Result<Self, ContractError> {
        let mut stats = Self::default();
        let mut timed = 0;
        let mut total_minutes = 0.0;
        let mut pairs = BTreeMap::new();
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            let row: DecisionRecord = serde_json::from_str(line)
                .map_err(|e| ContractError::Envelope(format!("invalid review record: {e}")))?;
            row.validate()?;
            stats.total += 1;
            if row.decision == "accept" {
                stats.accepted += 1;
            } else {
                stats.rejected += 1;
            }
            if let Some(minutes) = row.human_review_minutes {
                timed += 1;
                total_minutes += minutes;
                if let (Some(pr), Some(baseline)) = (row.pr, row.baseline_minutes) {
                    // Count each PR once, using its latest complete comparison.
                    pairs.insert(pr, baseline - minutes);
                }
            }
        }
        stats.paired_prs = pairs.len();
        stats.avg_human_review_minutes = (timed > 0).then(|| total_minutes / timed as f64);
        stats.avg_minutes_saved =
            (!pairs.is_empty()).then(|| pairs.values().sum::<f64>() / pairs.len() as f64);
        Ok(stats)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(pr: Option<u64>, baseline: Option<f64>, minutes: Option<f64>) -> String {
        serde_json::json!({
            "timestamp":"2026-12-24T12:00:00Z","evidence_run_id":"test",
            "candidate_tree_hash":"a".repeat(40),"decision":"accept","reason":"example",
            "pr":pr,"baseline_minutes":baseline,"human_review_minutes":minutes
        })
        .to_string()
    }

    #[test]
    fn latest_pair_per_pr_can_show_a_slowdown() {
        let legacy = r#"{"timestamp":"2026-12-24T11:00:00Z","evidence_run_id":"test","candidate_tree_hash":"a","decision":"reject","reason":"example","human_review_minutes":null}"#;
        let rows = [
            legacy.to_owned(),
            row(Some(1), Some(10.), Some(4.)),
            row(Some(1), Some(10.), Some(9.)),
            row(Some(2), Some(9.), Some(12.)),
            row(Some(3), None, Some(3.)),
        ];
        let stats = DecisionStats::parse(&rows.join("\n")).unwrap();
        assert_eq!((stats.total, stats.accepted, stats.rejected), (5, 4, 1));
        assert_eq!(stats.avg_human_review_minutes, Some(7.));
        assert_eq!(stats.paired_prs, 2);
        assert_eq!(stats.avg_minutes_saved, Some(-1.));
        assert_eq!(
            DecisionStats::parse(legacy).unwrap().avg_minutes_saved,
            None
        );
    }

    #[test]
    fn partial_or_invalid_baselines_do_not_count() {
        for invalid in [
            row(Some(1), Some(4.), None),
            row(None, Some(4.), Some(3.)),
            row(Some(0), Some(4.), Some(3.)),
            row(Some(1), Some(-1.), Some(3.)),
        ] {
            assert!(DecisionStats::parse(&invalid).is_err());
        }
    }
}
