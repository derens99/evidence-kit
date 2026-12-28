//! Publish one invocation's managed files together. Keep the evidence entry
//! point absent while its companion files change, and restore it last on error.
use anyhow::{bail, ensure, Context, Result};
use ev_contract::SubReport;
use std::{fs, io, path::Path};

pub const STAGES: [&str; 3] = ["tier0-report.json", "oracle-report.json", "osv-report.json"];
const FIXED: [&str; 5] = [
    "evidence.json",
    "binding.json",
    "run-meta.json",
    "artifacts/findings.sarif",
    "review.html",
];
const PUBLISH: &str = ".ev-publish";

#[derive(Debug)]
pub struct OutputError;

impl std::fmt::Display for OutputError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Cannot publish reports in --out-dir")
    }
}

fn existing(out: &Path, name: &str) -> Result<Option<fs::FileType>> {
    match fs::symlink_metadata(out.join(name)) {
        Ok(meta) => Ok(Some(meta.file_type())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("cannot inspect {name}")),
    }
}

fn check_destinations(out: &Path, stages: usize) -> Result<()> {
    ensure!(
        (1..=STAGES.len()).contains(&stages),
        "unexpected number of stage reports"
    );
    if let Some(kind) = existing(out, "artifacts")? {
        ensure!(
            kind.is_dir(),
            "artifacts must be a directory. Links and files cannot hold reports"
        );
    }
    for name in FIXED.iter().chain(&STAGES[..stages]) {
        if let Some(kind) = existing(out, name)? {
            ensure!(kind.is_file(), "{name} must be a regular file or absent");
        }
    }
    Ok(())
}

pub fn preflight(out: &Path, stages: usize) -> Result<()> {
    ensure!(
        existing(out, PUBLISH)?.is_none(),
        "{PUBLISH} exists from an active or interrupted run. Use a separate --out-dir"
    );
    check_destinations(out, stages)
}

fn previous_report(out: &Path, name: &str, cap: usize) -> bool {
    matches!(ev_exec::read_file_no_follow(&out.join(name), cap),
        Ok((bytes, false)) if serde_json::from_slice::<SubReport>(&bytes).is_ok())
}

pub fn publish(
    out: &Path,
    stages: usize,
    cap: usize,
    stage: impl FnOnce(&Path) -> Result<()>,
) -> Result<()> {
    fs::create_dir_all(out).context("cannot create the output directory")?;
    // Creating this exact directory is exclusive. Never take over an existing
    // publisher or discard backups left by an interrupted process.
    let mut builder = tempfile::Builder::new();
    builder.prefix(PUBLISH).rand_bytes(0);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    let mut transaction = builder
        .tempdir_in(out)
        .context("cannot create .ev-publish")?;
    let new = transaction.path().join("new");
    let old = transaction.path().join("previous");
    fs::create_dir_all(old.join("artifacts"))?;
    stage(&new)?;
    check_destinations(out, stages)?;
    fs::create_dir_all(out.join("artifacts")).context("cannot create artifacts")?;

    // While the only copy of a previous file may be here, even unwinding
    // must leave the backup directory intact. Clean up explicitly below.
    transaction.disable_cleanup(true);
    let mut saved = Vec::new();
    let mut installed = Vec::new();
    let update = (|| -> Result<()> {
        for name in FIXED.into_iter().chain(STAGES) {
            if !existing(out, name)?.is_some_and(|kind| kind.is_file()) {
                continue;
            }
            // Retire skipped stages only when they are recognizable reports.
            if STAGES[stages..].contains(&name) && !previous_report(out, name, cap) {
                continue;
            }
            fs::rename(out.join(name), old.join(name))
                .with_context(|| format!("cannot back up {name}"))?;
            saved.push(name);
        }
        for name in FIXED
            .into_iter()
            .chain(STAGES[..stages].iter().copied())
            .rev()
        {
            fs::rename(new.join(name), out.join(name))
                .with_context(|| format!("cannot publish {name}"))?;
            installed.push(name);
        }
        Ok(())
    })();
    if let Err(error) = &update {
        // Do not drop the last copy of a prior report if the filesystem also
        // refuses rollback. Leave the transaction for manual recovery.
        for name in installed.into_iter().rev() {
            if let Err(e) = fs::remove_file(out.join(name)) {
                bail!("{error:#}. Cannot roll back {name} ({e}). Inspect .ev-publish/previous");
            }
        }
        for name in saved.into_iter().rev() {
            if let Err(e) = fs::rename(old.join(name), out.join(name)) {
                bail!("{error:#}. Cannot restore {name} ({e}). Inspect .ev-publish/previous");
            }
        }
    }
    let cleanup = transaction.close().context("cannot clean up .ev-publish");
    update.and(cleanup)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn staging_failure_and_busy_destination_leave_the_previous_run_intact() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path();
        fs::write(out.join("evidence.json"), b"old").unwrap();
        let error = publish(out, 1, 1024, |new| {
            preflight(out, 1).unwrap_err();
            publish(out, 1, 1024, |_| panic!("second publisher")).unwrap_err();
            fs::create_dir(new)?;
            fs::write(new.join("evidence.json"), b"new")?;
            bail!("interrupted staging")
        })
        .unwrap_err();
        assert!(error.to_string().contains("interrupted staging"));
        assert_eq!(fs::read(out.join("evidence.json")).unwrap(), b"old");
        assert!(!out.join(PUBLISH).exists());
    }

    #[test]
    fn last_rename_failure_restores_old_files_and_removes_new_ones() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path();
        fs::create_dir(out.join("artifacts")).unwrap();
        for name in FIXED {
            fs::write(out.join(name), name).unwrap();
        }
        let error = publish(out, 2, 1024, |new| {
            fs::create_dir_all(new.join("artifacts"))?;
            // Simulate loss of the last staged file during publication.
            for name in FIXED.into_iter().skip(1).chain(STAGES[..2].iter().copied()) {
                fs::write(new.join(name), b"new")?;
            }
            Ok(())
        })
        .unwrap_err();
        assert!(error.to_string().contains("cannot publish evidence.json"));
        for name in FIXED {
            assert_eq!(fs::read_to_string(out.join(name)).unwrap(), name);
        }
        for name in STAGES {
            assert!(!out.join(name).exists());
        }
        assert!(!out.join(PUBLISH).exists());
    }
}
