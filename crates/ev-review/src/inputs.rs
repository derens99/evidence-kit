//! Input handling shared by the offline review commands.
use std::path::Path;

use anyhow::{ensure, Context, Result};
use ev_contract::{InTotoStatement, SarifLog};

/// Maximum evidence or SARIF byte size accepted for offline review (`8 MiB`).
pub const MAX_REVIEW_BYTES: usize = 8 * 1024 * 1024;
pub(super) use ev_contract::sarif::BUNDLE_SARIF;

/// Return the entire file or fail before parsing any truncated prefix.
/// Callers must still verify the envelope before trusting its contents.
pub fn read_evidence_bytes(path: &Path) -> Result<Vec<u8>> {
    let (bytes, truncated) = ev_exec::read_file_no_follow(path, MAX_REVIEW_BYTES)?;
    ensure!(!truncated, "evidence exceeds 8 MiB");
    Ok(bytes)
}

/// An explicit SARIF path takes precedence. Auto-discovery is limited to
/// the standard companion when the statement actually references it.
pub fn read_review_sarif(
    evidence: &Path,
    stmt: &InTotoStatement,
    explicit: Option<&Path>,
) -> Result<Option<SarifLog>> {
    let reference = stmt.predicate.findings_sarif_ref.as_deref();
    let ((bytes, truncated), source) = if let Some(path) = explicit {
        (
            ev_exec::read_file_no_follow(path, MAX_REVIEW_BYTES)
                .context("cannot read --sarif. Check the supplied file")?,
            "--sarif",
        )
    } else if let Some(name) = reference {
        // Never interpret arbitrary text from the envelope as a local path.
        ensure!(
            name == BUNDLE_SARIF,
            "unknown SARIF reference. Supply the matching file with ev-review render --sarif"
        );
        let dir = evidence.parent().unwrap_or(Path::new("."));
        (
            ev_exec::read_no_follow_bounded(dir, Path::new(BUNDLE_SARIF), MAX_REVIEW_BYTES)
                .context(
                    "cannot read referenced SARIF. Restore artifacts/findings.sarif from this run",
                )?,
            BUNDLE_SARIF,
        )
    } else {
        return Ok(None);
    };
    ensure!(!truncated, "SARIF exceeds 8 MiB in {source}");
    let expected = stmt
        .predicate
        .findings_sarif_digest
        .as_deref()
        .context("no bound SARIF digest. Use evidence that references this report")?;
    let log = SarifLog::parse(&bytes, Some(expected)).map_err(|e| {
        anyhow::anyhow!("invalid SARIF in {source}. {e}. Restore the original companion")
    })?;
    Ok(Some(log))
}
