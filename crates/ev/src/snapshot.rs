//! Capture a staged tree without writing to the user's index, refs or object store.
use anyhow::{ensure, Context, Result};
use ev_contract::is_valid_git_sha;
use ev_tier0::git_util::repository_git as git;
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};
use tempfile::TempDir;

// A caller may be staging against an alternate index. Honor it for source
// reads only, never for the private repository or any detached checkout.
fn source_git(repo: &Path) -> Command {
    let mut cmd = git(repo);
    if let Some(index) = std::env::var_os("GIT_INDEX_FILE") {
        cmd.env("GIT_INDEX_FILE", index);
    }
    cmd
}

// Never forward status, index or hook output into a diagnostic.
fn output(cmd: &mut Command, message: &str) -> Result<Vec<u8>> {
    let result = cmd.output().context("cannot start Git")?;
    ensure!(result.status.success(), "{message}");
    Ok(result.stdout)
}

fn line(cmd: &mut Command, message: &str) -> Result<String> {
    let bytes = output(cmd, message)?;
    let s = std::str::from_utf8(&bytes)?
        .strip_suffix('\n')
        .context("invalid Git response")?;
    ensure!(
        !s.is_empty() && !s.contains(['\n', '\r']),
        "expected one Git response"
    );
    Ok(s.to_owned())
}

/// Porcelain v1 with rename detection off has one NUL-terminated XY entry
/// per path. A partially staged path counts once, including in staged mode.
pub fn excluded_paths(repo: &Path, staged_index: Option<&Path>) -> Result<usize> {
    let mut cmd = source_git(repo);
    if let Some(index) = staged_index {
        cmd.env("GIT_INDEX_FILE", index);
    } else if line(
        git(repo).args(["rev-parse", "--is-bare-repository"]),
        "cannot inspect Git repository",
    )? == "true"
    {
        return Ok(0);
    }
    let bytes = output(
        cmd.args([
            "status",
            "--porcelain=v1",
            "-z",
            "--no-renames",
            "--untracked-files=all",
        ]),
        "cannot count excluded local edits",
    )?;
    // A staged deletion followed by an untracked replacement has two
    // porcelain entries but represents just one local path.
    let mut paths = std::collections::HashSet::new();
    for row in bytes.split(|b| *b == 0).filter(|r| !r.is_empty()) {
        ensure!(
            row.len() > 3 && row[2] == b' ',
            "unexpected Git status entry"
        );
        if staged_index.is_none() || row[1] != b' ' {
            paths.insert(&row[3..]);
        }
    }
    Ok(paths.len())
}

/// Keep the synthetic commit private. Its only purpose is to let the normal
/// detached checkout and retry machinery consume exactly the frozen tree.
pub struct Snapshot {
    _temp: TempDir,
    pub repo: PathBuf,
    pub commit: String,
    pub tree: String,
    pub excluded: usize,
}

impl Snapshot {
    pub fn capture(repo: &Path, base: &str) -> Result<Self> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().canonicalize()?;
        let private = root.join("snapshot.git");
        let index = root.join("index");
        let git_path = |name| {
            line(
                source_git(repo).args(["rev-parse", "--path-format=absolute", "--git-path", name]),
                "cannot locate Git files",
            )
        };
        // Git replaces the index atomically. Copy it once so even cache-tree
        // updates from write-tree are confined to scratch space.
        fs::copy(git_path("index")?, &index).context("cannot copy the Git index")?;
        let objects = git_path("objects")?;
        let format = if base.len() == 64 { "sha256" } else { "sha1" };
        output(
            git(&root)
                .args(["init", "--bare", "--quiet", "--template="])
                .arg(format!("--object-format={format}"))
                .arg(&private),
            "cannot create temporary Git repository",
        )?;
        let store = private.join("objects");
        fs::write(store.join("info/alternates"), format!("{objects}\n"))?;
        let tree = line(
            git(repo)
                .env("GIT_INDEX_FILE", &index)
                .env("GIT_OBJECT_DIRECTORY", &store)
                .args(["-c", "core.splitIndex=false", "write-tree"]),
            "Cannot snapshot the Git index. Resolve any unmerged entries and retry ev verify --staged.",
        )?;
        ensure!(is_valid_git_sha(&tree), "invalid staged tree");
        let excluded = excluded_paths(repo, Some(&index))?;
        let commit = line(
            git(&private).args([
                "-c",
                "user.name=Evidence Kit",
                "-c",
                "user.email=local@invalid",
                "commit-tree",
                "--no-gpg-sign",
                &tree,
                "-p",
                base,
                "-m",
                "Temporary staged snapshot",
            ]),
            "cannot prepare staged snapshot",
        )?;
        ensure!(is_valid_git_sha(&commit), "invalid snapshot ID");
        Ok(Self {
            _temp: temp,
            repo: private,
            tree,
            commit,
            excluded,
        })
    }
}
