//! Minimal SARIF 2.1.0 builder and merger.

use crate::{canonical_sha256_strict, parse_json_strict_no_dup_keys, ContractError};
/// Relative path inside an evidence bundle where SARIF findings are stored.
pub const BUNDLE_SARIF: &str = "artifacts/findings.sarif";

use serde::{Deserialize, Serialize};
use serde_json::json;

/// Top-level SARIF 2.1.0 log envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifLog {
    /// JSON Schema URI (`https://json.schemastore.org/sarif-2.1.0.json`).
    #[serde(rename = "$schema")]
    pub schema: String,
    /// SARIF specification version (`"2.1.0"`).
    pub version: String,
    /// Tool execution runs recorded in this log.
    pub runs: Vec<SarifRun>,
}

/// A single tool execution run inside a [`SarifLog`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifRun {
    /// Tool metadata for this run.
    pub tool: SarifTool,
    /// Findings reported by the tool.
    #[serde(default)]
    pub results: Vec<SarifResult>,
}

/// Tool wrapper containing the primary [`SarifDriver`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifTool {
    /// Primary analysis tool driver.
    pub driver: SarifDriver,
}

/// Tool driver name and version metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifDriver {
    /// Tool name (e.g., `"ev-tier0"`).
    pub name: String,
    /// Tool version string.
    #[serde(default)]
    pub version: String,
}

/// Single diagnostic or security finding within a [`SarifRun`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifResult {
    /// Rule identifier that produced this finding.
    #[serde(rename = "ruleId")]
    pub rule_id: String,
    /// Severity level (`"error"`, `"warning"`, `"note"`).
    pub level: String,
    /// Human-readable diagnostic message.
    pub message: SarifMessage,
    /// Source locations associated with the finding.
    #[serde(default)]
    pub locations: Vec<SarifLocation>,
}

/// Diagnostic message wrapper for a [`SarifResult`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifMessage {
    /// Plain-text diagnostic message.
    pub text: String,
}

/// Source location wrapper for a [`SarifResult`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifLocation {
    /// Physical file and line region location.
    #[serde(rename = "physicalLocation")]
    pub physical_location: SarifPhysicalLocation,
}

/// Physical artifact path and optional line region.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifPhysicalLocation {
    /// Artifact URI locating the file.
    #[serde(rename = "artifactLocation")]
    pub artifact_location: SarifArtifactLocation,
    /// Optional 1-based line region.
    #[serde(default)]
    pub region: Option<SarifRegion>,
}

/// Artifact URI locator.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifArtifactLocation {
    /// Relative repository path or URI.
    pub uri: String,
}

/// Source line region within an artifact.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SarifRegion {
    /// 1-based starting line number.
    #[serde(rename = "startLine")]
    pub start_line: u64,
}

impl SarifLog {
    /// Compute the strict RFC 8785 JCS SHA-256 digest of this SARIF 2.1.0 log.
    pub fn digest(&self) -> Result<String, ContractError> {
        if self.version != "2.1.0" || self.runs.is_empty() {
            return Err(ContractError::Envelope(
                "expected SARIF 2.1.0 with at least one run".into(),
            ));
        }
        let value = serde_json::to_value(self)
            .map_err(|e| ContractError::Envelope(format!("serialize SARIF: {e}")))?;
        canonical_sha256_strict(&value)
    }

    /// Hash the complete JSON input before deserialization drops extension fields.
    /// Callers enforce a file size cap before parsing.
    pub fn parse(bytes: &[u8], expected: Option<&str>) -> Result<Self, ContractError> {
        let raw = std::str::from_utf8(bytes)
            .map_err(|_| ContractError::Envelope("invalid SARIF encoding".into()))?;
        let value = parse_json_strict_no_dup_keys(raw)
            .map_err(|_| ContractError::Envelope("invalid SARIF JSON".into()))?;
        let digest = canonical_sha256_strict(&value)?;
        let log: Self = serde_json::from_value(value)
            .map_err(|_| ContractError::Envelope("invalid SARIF structure".into()))?;
        if log.version != "2.1.0" {
            return Err(ContractError::Envelope("expected SARIF 2.1.0".into()));
        }
        if let Some(expected) = expected {
            if log.runs.is_empty() {
                return Err(ContractError::Envelope("no SARIF runs".into()));
            }
            if digest != expected {
                return Err(ContractError::Envelope("SARIF digest mismatch".into()));
            }
        }
        Ok(log)
    }

    /// Construct an empty SARIF 2.1.0 log with zero runs.
    pub fn empty() -> Self {
        Self {
            schema: "https://json.schemastore.org/sarif-2.1.0.json".into(),
            version: "2.1.0".into(),
            runs: Vec::new(),
        }
    }

    /// Construct a SARIF 2.1.0 log containing a single tool run.
    pub fn with_run(tool_name: &str, tool_version: &str, results: Vec<SarifResult>) -> Self {
        Self {
            schema: "https://json.schemastore.org/sarif-2.1.0.json".into(),
            version: "2.1.0".into(),
            runs: vec![SarifRun {
                tool: SarifTool {
                    driver: SarifDriver {
                        name: tool_name.into(),
                        version: tool_version.into(),
                    },
                },
                results,
            }],
        }
    }

    /// Append all runs from `other` into `self`.
    pub fn merge(&mut self, other: SarifLog) {
        self.runs.extend(other.runs);
    }

    /// Total number of findings across all runs in this log.
    pub fn total_results(&self) -> usize {
        self.runs.iter().map(|r| r.results.len()).sum()
    }

    /// Convert this log to a `serde_json::Value`.
    pub fn to_json_value(&self) -> serde_json::Value {
        serde_json::to_value(self).unwrap_or_else(|_| json!({"version": "2.1.0", "runs": []}))
    }
}

impl SarifResult {
    /// Construct a single-location [`SarifResult`] finding.
    pub fn simple(
        rule_id: impl Into<String>,
        level: impl Into<String>,
        message: impl Into<String>,
        file: impl Into<String>,
        line: Option<u64>,
    ) -> Self {
        Self {
            rule_id: rule_id.into(),
            level: level.into(),
            message: SarifMessage {
                text: message.into(),
            },
            locations: vec![SarifLocation {
                physical_location: SarifPhysicalLocation {
                    artifact_location: SarifArtifactLocation { uri: file.into() },
                    region: line.map(|start_line| SarifRegion { start_line }),
                },
            }],
        }
    }
}
