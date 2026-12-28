//! Git helpers for reading base-pinned trust roots and computing repo/tree digests.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

use anyhow::{bail, ensure, Context, Result};
use ev_contract::{canonical_sha256, sha256_hex, Policy, Repro};
use ev_exec::{LeafOutput, LeafPlan};
use serde_json::json;

/// Keep explicit repository operations independent of the calling Git process.
/// In particular, worktree creation must never write a parent process's index.
pub fn repository_git(repo: &Path) -> Command {
    let mut cmd = Command::new("git");
    for name in [
        "GIT_DIR",
        "GIT_COMMON_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_PREFIX",
    ] {
        cmd.env_remove(name);
    }
    cmd.arg("-C").arg(repo).args([
        "--no-optional-locks",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.fsmonitor=false",
    ]);
    cmd
}

fn git_bytes(repo: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let out = repository_git(repo)
        .args(args)
        .output()
        .with_context(|| format!("failed to run git {}", args.join(" ")))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        bail!("git {} failed: {}", args.join(" "), err.trim());
    }
    Ok(out.stdout)
}

/// Run a Git command in `repo` and return its decoded UTF-8 stdout.
pub fn git_stdout(repo: &Path, args: &[&str]) -> Result<String> {
    Ok(String::from_utf8_lossy(&git_bytes(repo, args)?).into_owned())
}

/// Resolve the tree object SHA for revision `rev`.
pub fn git_tree_hash(repo: &Path, rev: &str) -> Result<String> {
    let spec = format!("{rev}^{{tree}}");
    Ok(git_stdout(repo, &["rev-parse", &spec])?.trim().to_string())
}

/// Resolve the commit SHA for revision `rev`.
pub fn git_commit_hash(repo: &Path, rev: &str) -> Result<String> {
    Ok(git_stdout(repo, &["rev-parse", rev])?.trim().to_string())
}

/// Review both paths of a move regardless of the user's rename settings.
/// Git's NUL format preserves whitespace and does not quote non-ASCII names.
pub fn git_changed_files(repo: &Path, base: &str, candidate: &str) -> Result<Vec<String>> {
    let bytes = git_bytes(
        repo,
        &[
            "diff",
            "--name-only",
            "-z",
            "--no-renames",
            "--no-relative",
            base,
            candidate,
            "--",
        ],
    )?;
    let paths = String::from_utf8(bytes).context("changed Git paths must be UTF-8")?;
    ensure!(
        paths.is_empty() || paths.ends_with('\0'),
        "truncated Git path list"
    );
    Ok(paths.split_terminator('\0').map(str::to_owned).collect())
}

/// Compute the `--unified=0` diff between `base` and `candidate` with canonical `a/` and `b/` prefixes.
pub fn git_diff_unified(repo: &Path, base: &str, candidate: &str) -> Result<String> {
    git_stdout(
        repo,
        &[
            "diff",
            "--unified=0",
            "--no-color",
            "--no-relative",
            "--src-prefix=a/",
            "--dst-prefix=b/",
            base,
            candidate,
            "--",
        ],
    )
}

/// One invocation's literal paths from a single Git tree. Read contents lazily
/// so unused Cargo files never affect projects with their own test commands.
pub struct BaseFiles<'a> {
    repo: &'a Path,
    rev: String,
    entries: BTreeMap<String, Option<String>>,
}

impl<'a> BaseFiles<'a> {
    /// Return the resolved base commit SHA pinned by this handle.
    pub fn rev(&self) -> &str {
        &self.rev
    }

    /// List all blob paths in the pinned base Git tree.
    pub fn list_tree_paths(&self) -> Result<Vec<String>> {
        list_base_tree_paths(self.repo, &self.rev)
    }

    /// Read bounded UTF-8 blob contents from the pinned base Git tree matching `predicate`.
    pub fn read_filtered(
        &self,
        predicate: impl FnMut(&str) -> bool,
        max_files: usize,
        max_total_bytes: usize,
        max_file_bytes: usize,
    ) -> Result<(BTreeMap<String, String>, bool)> {
        read_base_tree_files(
            self.repo,
            &self.rev,
            predicate,
            max_files,
            max_total_bytes,
            max_file_bytes,
        )
    }

    /// Snapshot metadata for `paths` from a single pinned commit `rev` in `repo`.
    pub fn new(repo: &'a Path, rev: &str, paths: &[&str]) -> Result<Self> {
        ensure!(
            !paths.is_empty() && paths.iter().all(|p| !p.is_empty()),
            "empty Git path"
        );
        // The host has already resolved both commits. Pin symbolic inputs
        // from standalone callers before deriving the policy source.
        let rev = if ev_contract::is_valid_git_sha(rev) {
            rev.to_owned()
        } else {
            resolve_commit(repo, rev)?
        };
        let mut entries: BTreeMap<_, _> = paths.iter().map(|p| (p.to_string(), None)).collect();
        let out = repository_git(repo)
            .args(["ls-tree", "--full-tree", "-lz", &rev, "--"])
            .args(entries.keys().map(|p| format!(":(literal){p}")))
            .output()
            .context("list base files")?;
        ensure!(out.status.success(), "cannot list base files at {rev}");
        // -z preserves tabs, newlines and non-ASCII paths. -l includes the
        // blob length, so a separate cat-file -s per input is unnecessary.
        let list = String::from_utf8(out.stdout)?;
        ensure!(
            list.is_empty() || list.ends_with('\0'),
            "truncated Git tree listing"
        );
        for record in list.split_terminator('\0') {
            let (header, name) = record.split_once('\t').context("invalid Git tree entry")?;
            let slot = entries
                .get_mut(name)
                .context("unexpected path in Git tree listing")?;
            ensure!(
                slot.replace(header.to_owned()).is_none(),
                "duplicate Git tree entry"
            );
        }
        Ok(Self { repo, rev, entries })
    }

    /// Missing is distinct from unrequested, oversized, unreadable or invalid.
    pub fn read(&self, path: &str) -> Result<Option<String>> {
        let Some(header) = self.entries.get(path).context("unrequested base file")? else {
            return Ok(None);
        };
        let fields: Vec<_> = header.split_ascii_whitespace().collect();
        let [_, "blob", oid, length] = fields.as_slice() else {
            bail!("{path} must be a Git blob");
        };
        ensure!(
            ev_contract::is_valid_git_sha(oid),
            "invalid Git blob ID for {path}"
        );
        let size = length
            .parse::<usize>()
            .with_context(|| format!("invalid Git object size for {path}"))?;
        ensure!(size <= 1_048_576, "{path} exceeds 1 MiB");
        let bytes = repository_git(self.repo)
            .args(["cat-file", "blob", oid])
            .output()?;
        ensure!(
            bytes.status.success() && bytes.stdout.len() == size,
            "failed to read {}:{path}",
            self.rev
        );
        let text = String::from_utf8(bytes.stdout)
            .with_context(|| format!("base file {path} is not UTF-8"))?;
        Ok(Some(text))
    }

    /// Parse `policy.toml` from the pinned base tree, or fall back to [`Policy::default_offline`].
    pub fn policy(&self) -> Result<(Policy, String)> {
        if let Some(s) = self.read("policy.toml")? {
            return Ok((
                Policy::from_toml_str(&s)?,
                format!("git:{}:policy.toml", self.rev),
            ));
        }
        Ok((Policy::default_offline(), "default-offline".into()))
    }

    /// Standalone hosts accept explicit owner files outside the repository.
    /// All other trust roots come from this single pinned commit.
    pub fn policy_and_repro(
        &self,
        owner_policy: Option<&Path>,
        owner_repro: Option<&Path>,
    ) -> Result<(Policy, String, Option<Repro>)> {
        let (policy, source) = if let Some(path) = owner_policy {
            load_base_pinned_policy(self.repo, &self.rev, Some(path))?
        } else {
            self.policy()?
        };
        let repro = if let Some(path) = owner_repro {
            load_base_pinned_repro(self.repo, &self.rev, Some(path))?.map(|(r, _)| r)
        } else {
            self.repro()?
        };
        Ok((policy, source, repro))
    }

    /// Select tests from the trusted base. Defer argument parsing and Cargo
    /// reads until after checking whether the policy pins an exact command.
    pub fn test_argv(
        &self,
        policy: &Policy,
        test_cmd: Option<&str>,
        parse: impl FnOnce(&str) -> Result<Vec<String>>,
    ) -> Result<Option<Vec<String>>> {
        if !policy.test_argv.is_empty() {
            if test_cmd.is_some() {
                return Err(ev_exec::ExecError::PolicyDenied(
                    "test_argv is pinned by the base policy. Omit --test-cmd".into(),
                )
                .into());
            }
            return Ok(Some(policy.test_argv.clone()));
        }
        if let Some(cmd) = test_cmd {
            return Ok(Some(parse(cmd)?));
        }
        if !policy.is_required("tier1_affected_tests") {
            return Ok(None);
        }
        if self.read("Cargo.toml")?.is_some() {
            let mut argv = vec!["cargo".into(), "test".into(), "--workspace".into()];
            if self.read("Cargo.lock")?.is_some() {
                argv.push("--locked".into());
            }
            return Ok(Some(argv));
        }
        Ok(None)
    }

    /// Parse optional `repro.json` from the pinned base tree.
    pub fn repro(&self) -> Result<Option<Repro>> {
        self.read("repro.json")?
            .map(|s| Repro::from_json_str(&s).map_err(Into::into))
            .transpose()
    }
}

/// Read an optional UTF-8 file `path` from a single pinned commit `rev`.
pub fn git_show_optional(repo: &Path, rev: &str, path: &str) -> Result<Option<String>> {
    BaseFiles::new(repo, rev, &[path])?.read(path)
}

/// List all blob paths present in a single pinned base commit tree.
/// Reads strictly from `rev` in Git's object database, never candidate or working copy.
pub fn list_base_tree_paths(repo: &Path, rev: &str) -> Result<Vec<String>> {
    let commit = if ev_contract::is_valid_git_sha(rev) {
        rev.to_owned()
    } else {
        resolve_commit(repo, rev)?
    };
    let out = git_bytes(
        repo,
        &["ls-tree", "-r", "--full-tree", "-z", "--name-only", &commit],
    )?;
    let list = String::from_utf8(out).context("base Git tree paths must be UTF-8")?;
    ensure!(
        list.is_empty() || list.ends_with('\0'),
        "truncated Git tree listing"
    );
    Ok(list.split_terminator('\0').map(str::to_owned).collect())
}

/// Read UTF-8 blob contents from a single pinned base commit tree for paths matching `predicate`.
/// Returns `(files, incomplete)` where `incomplete` is true if any matching file exceeded caps
/// or was not valid UTF-8. Never reads from `candidate_sha` or the working tree.
pub fn read_base_tree_files(
    repo: &Path,
    rev: &str,
    mut predicate: impl FnMut(&str) -> bool,
    max_files: usize,
    max_total_bytes: usize,
    max_file_bytes: usize,
) -> Result<(BTreeMap<String, String>, bool)> {
    use std::io::Write;
    use std::process::Stdio;

    let commit = if ev_contract::is_valid_git_sha(rev) {
        rev.to_owned()
    } else {
        resolve_commit(repo, rev)?
    };
    let out = git_bytes(repo, &["ls-tree", "-r", "--full-tree", "-lz", &commit])?;
    let list = String::from_utf8(out).context("base Git tree listing must be UTF-8")?;
    ensure!(
        list.is_empty() || list.ends_with('\0'),
        "truncated Git tree listing"
    );

    let mut selected: Vec<(String, String, usize)> = Vec::new();
    let mut total_bytes = 0usize;
    let mut incomplete = false;

    for record in list.split_terminator('\0') {
        let (header, path) = record.split_once('\t').context("invalid Git tree entry")?;
        if !predicate(path) {
            continue;
        }
        let fields: Vec<_> = header.split_ascii_whitespace().collect();
        let [_, kind, oid, length] = fields.as_slice() else {
            bail!("invalid Git tree header for {path}");
        };
        if *kind != "blob" {
            continue;
        }
        ensure!(
            ev_contract::is_valid_git_sha(oid),
            "invalid Git blob ID for {path}"
        );
        let size = length
            .parse::<usize>()
            .with_context(|| format!("invalid Git object size for {path}"))?;
        if size > max_file_bytes
            || selected.len() >= max_files
            || total_bytes.saturating_add(size) > max_total_bytes
        {
            incomplete = true;
            continue;
        }
        total_bytes += size;
        selected.push((path.to_owned(), (*oid).to_owned(), size));
    }

    if selected.is_empty() {
        return Ok((BTreeMap::new(), incomplete));
    }

    let mut child = repository_git(repo)
        .args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .context("spawn git cat-file --batch")?;

    if let Some(mut stdin) = child.stdin.take() {
        for (_, oid, _) in &selected {
            writeln!(stdin, "{oid}")?;
        }
    }
    let batch_out = child.wait_with_output()?;
    ensure!(
        batch_out.status.success(),
        "git cat-file --batch failed at {commit}"
    );

    let raw = batch_out.stdout.as_slice();
    let mut pos = 0usize;
    let mut files = BTreeMap::new();
    for (path, oid, expected_size) in selected {
        let nl = raw[pos..]
            .iter()
            .position(|&b| b == b'\n')
            .context("truncated git cat-file --batch header")?;
        let hdr = std::str::from_utf8(&raw[pos..pos + nl])
            .context("non-UTF-8 git cat-file --batch header")?;
        pos += nl + 1;
        let parts: Vec<_> = hdr.split_ascii_whitespace().collect();
        let [got_oid, "blob", got_size_str] = parts.as_slice() else {
            bail!("unexpected git cat-file --batch header '{hdr}' for {path}");
        };
        ensure!(
            *got_oid == oid,
            "mismatched oid from git cat-file --batch for {path}"
        );
        let got_size: usize = got_size_str
            .parse()
            .context("invalid size in git cat-file --batch")?;
        ensure!(
            got_size == expected_size,
            "mismatched size from git cat-file --batch for {path}"
        );
        ensure!(
            pos + got_size < raw.len() && raw[pos + got_size] == b'\n',
            "truncated git cat-file --batch blob payload for {path}"
        );
        let payload = &raw[pos..pos + got_size];
        pos += got_size + 1;
        match std::str::from_utf8(payload) {
            Ok(text) => {
                files.insert(path, text.to_owned());
            }
            Err(_) => {
                incomplete = true;
            }
        }
    }

    Ok((files, incomplete))
}

fn owner_path(repo: &Path, path: &Path) -> Result<()> {
    let root = git_stdout(repo, &["rev-parse", "--show-toplevel"])?;
    if path.canonicalize()?.starts_with(root.trim()) {
        return Err(ev_exec::ExecError::PolicyDenied(
            "owner overrides must be outside the Git checkout".into(),
        )
        .into());
    }
    Ok(())
}

/// Read `policy.toml` strictly from `base_sha` (or an owner-owned path outside the repo).
/// NEVER reads from `candidate_sha`.
pub fn load_base_pinned_policy(
    repo: &Path,
    base: &str,
    owner_policy_path: Option<&Path>,
) -> Result<(Policy, String)> {
    if let Some(p) = owner_policy_path {
        owner_path(repo, p)?;
        let (bytes, truncated) = ev_exec::read_file_no_follow(p, 1_048_576)?;
        if truncated {
            bail!("owner policy.toml exceeds 1 MiB cap");
        }
        let s = String::from_utf8(bytes).context("owner policy.toml is not UTF-8")?;
        return Ok((Policy::from_toml_str(&s)?, format!("owner:{}", p.display())));
    }
    // Standalone callers can supply a revision or a raw object ID. Require
    // a commit here too, as the verification host does before batching.
    let commit = resolve_commit(repo, base)?;
    BaseFiles::new(repo, &commit, &["policy.toml"])?.policy()
}

/// Read `repro.json` strictly from `base_sha` (or an owner-owned path outside the repo).
/// NEVER reads from `candidate_sha`.
pub fn load_base_pinned_repro(
    repo: &Path,
    base: &str,
    owner_repro_path: Option<&Path>,
) -> Result<Option<(Repro, String)>> {
    if let Some(p) = owner_repro_path {
        owner_path(repo, p)?;
        let (bytes, truncated) = ev_exec::read_file_no_follow(p, 1_048_576)?;
        if truncated {
            bail!("owner repro.json exceeds 1 MiB cap");
        }
        let s = String::from_utf8(bytes).context("owner repro.json is not UTF-8")?;
        return Ok(Some((
            Repro::from_json_str(&s)?,
            format!("owner:{}", p.display()),
        )));
    }
    let files = BaseFiles::new(repo, base, &["repro.json"])?;
    Ok(files
        .repro()?
        .map(|r| (r, format!("git:{}:repro.json", files.rev))))
}

/// Extract gitlink (submodule) pins from a git tree.
pub fn git_submodule_pins(repo: &Path, rev: &str) -> Result<BTreeMap<String, String>> {
    let mut pins = BTreeMap::new();
    let out = git_stdout(repo, &["ls-tree", "-r", rev])?;
    for line in out.lines() {
        // Format: "160000 commit <sha>\t<path>"
        if let Some(rest) = line.strip_prefix("160000 commit ") {
            if let Some((sha, path)) = rest.split_once('\t') {
                pins.insert(path.trim().to_string(), sha.trim().to_string());
            }
        }
    }
    Ok(pins)
}

/// Compute the RFC 8785 JCS SHA-256 digest of submodule pin mappings.
pub fn submodule_pins_digest(pins: &BTreeMap<String, String>) -> Result<String> {
    let val = json!({ "submodules": pins });
    Ok(canonical_sha256(&val)?)
}

/// Compute a digest capturing `rustc`, `git`, OS, and architecture for binding reproducibility.
pub fn toolchain_digest() -> String {
    let rustc = Command::new("rustc")
        .arg("--version")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|| "rustc:unknown".into());
    let git = Command::new("git")
        .arg("--version")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|| "git:unknown".into());
    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;
    sha256_hex(format!("{rustc}|{git}|{os}|{arch}").as_bytes())
}

/// Compute the Tier 0 audit configuration digest from policy source and sandbox mode.
pub fn audit_digest(policy_source: &str, sandbox_mode: &str, extra: &str) -> String {
    sha256_hex(format!("ev-kit-0.1|{policy_source}|{sandbox_mode}|{extra}").as_bytes())
}

/// One added line extracted from a unified diff (`--unified=0`).
#[derive(Debug, Clone)]
pub struct DiffAddedLine {
    /// Repository-relative file path.
    pub file: String,
    /// 1-based line number in the candidate file.
    pub line: u64,
    /// Added line content without the leading `'+'`.
    pub content: String,
}

// Git patch headers use C quoting, including octal escapes for individual
// UTF-8 bytes. A tab after an unquoted path is a delimiter, not whitespace
// to trim from either end of the actual filename.
fn patch_path(header: &str) -> Option<String> {
    let name = header.strip_suffix('\t').unwrap_or(header);
    if let Some(path) = name.strip_prefix("b/") {
        return Some(path.to_owned());
    }
    let quoted = name.strip_prefix("\"b/")?.strip_suffix('"')?;
    let mut bytes = quoted.bytes();
    let mut path = Vec::new();
    while let Some(byte) = bytes.next() {
        if byte != b'\\' {
            path.push(byte);
            continue;
        }
        path.push(match bytes.next()? {
            b'a' => 7,
            b'b' => 8,
            b't' => 9,
            b'n' => 10,
            b'v' => 11,
            b'f' => 12,
            b'r' => 13,
            c @ (b'"' | b'\\') => c,
            first @ b'0'..=b'3' => {
                let digits = [first, bytes.next()?, bytes.next()?];
                u8::from_str_radix(std::str::from_utf8(&digits).ok()?, 8).ok()?
            }
            _ => return None,
        });
    }
    String::from_utf8(path).ok()
}

/// Parse unified diff (`--unified=0`) and extract only added lines with file & new line number.
pub fn parse_added_lines(diff: &str) -> Vec<DiffAddedLine> {
    let mut added = Vec::new();
    let mut current_file: Option<String> = None;
    let mut current_line = None;

    for raw in diff.lines() {
        if raw.starts_with("diff --git ") {
            current_file = None;
            current_line = None;
        } else if let Some(rest) = raw.strip_prefix("@@ ") {
            current_line = rest.split(' ').find_map(|tok| {
                tok.strip_prefix('+')?
                    .split(',')
                    .next()?
                    .parse::<u64>()
                    .ok()
            });
        } else if let (Some(file), Some(line)) = (&current_file, &mut current_line) {
            // In a hunk even "+++" is content, not a file header.
            if let Some(content) = raw.strip_prefix('+') {
                added.push(DiffAddedLine {
                    file: file.clone(),
                    line: *line,
                    content: content.to_owned(),
                });
                *line += 1;
            } else if raw.starts_with(' ') {
                *line += 1;
            }
        } else if let Some(header) = raw.strip_prefix("+++ ") {
            current_file = patch_path(header);
        }
    }
    added
}

/// Resolve symbolic revisions once before any planning or execution.
pub fn resolve_commit(repo: &Path, rev: &str) -> Result<String> {
    Ok(git_stdout(
        repo,
        &[
            "rev-parse",
            "--verify",
            "--end-of-options",
            &format!("{rev}^{{commit}}"),
        ],
    )
    .with_context(|| format!("cannot resolve {rev:?}. Supply a committed Git revision"))?
    .trim()
    .to_owned())
}

/// Resolve both trees together. Only accept two complete Git object IDs, in argument order.
fn tree_pair(repo: &Path, base: &str, candidate: &str) -> Result<(String, String)> {
    let out = git_stdout(
        repo,
        &[
            "rev-parse",
            "--revs-only",
            "--end-of-options",
            &format!("{base}^{{tree}}"),
            &format!("{candidate}^{{tree}}"),
        ],
    )?;
    let mut trees = out.lines();
    match (trees.next(), trees.next(), trees.next()) {
        (Some(a), Some(b), None)
            if ev_contract::is_valid_git_sha(a) && ev_contract::is_valid_git_sha(b) =>
        {
            Ok((a.to_owned(), b.to_owned()))
        }
        _ => bail!("cannot resolve both Git trees"),
    }
}

/// Construct a fresh [`ev_contract::Binding`] with a CSPRNG nonce and resolved tree/policy digests.
pub fn new_binding(
    repo: &Path,
    base: &str,
    candidate: &str,
    policy: &Policy,
    source: &str,
    repro: Option<&Repro>,
    sandbox: &str,
) -> Result<ev_contract::Binding> {
    // Independent read-only probes can overlap. No sandbox, build products,
    // or decisions are shared between runs.
    let (base_tree_hash, candidate_tree_hash, pins, toolchain_digest) =
        std::thread::scope(|scope| -> Result<_> {
            let tools = scope.spawn(toolchain_digest);
            let (a, b) = tree_pair(repo, base, candidate)?;
            let pins = submodule_pins_digest(&git_submodule_pins(repo, &b)?)?;
            let digest = tools
                .join()
                .map_err(|_| anyhow::anyhow!("toolchain probe failed"))?;
            Ok((a, b, pins, digest))
        })?;
    let nonce = ev_contract::csprng_nonce_hex()?;
    Ok(ev_contract::Binding {
        run_id: format!("run-{}", &nonce[..16]),
        nonce,
        created_at: ev_contract::now_rfc3339(),
        ttl_seconds: 604_800,
        revocation_ref: None,
        base_tree_hash,
        candidate_tree_hash,
        submodule_pins_digest: pins,
        policy_digest: policy.digest()?,
        repro_digest: repro.map(Repro::digest).transpose()?,
        env_digest: None,
        toolchain_digest,
        harness_digest: policy.harness_globs_digest()?,
        audit_digest: audit_digest(source, sandbox, ""),
        env_diff_digest: None,
        trace_digest: None,
    })
}

/// Reject any Git `120000` symlink in `rev` whose target is empty, contains NUL,
/// starts with `/`, or resolves outside the repository root (resolving symlink chains
/// in-memory up to 32 hops). Never checks out the tree to disk.
pub fn check_tree_no_escaping_symlinks(repo: &Path, rev: &str) -> Result<()> {
    use std::collections::VecDeque;
    use std::io::Write;
    use std::process::Stdio;

    let commit = if ev_contract::is_valid_git_sha(rev) {
        rev.to_owned()
    } else {
        resolve_commit(repo, rev)?
    };
    let out = git_bytes(repo, &["ls-tree", "-r", "--full-tree", "-z", &commit])?;
    let list = String::from_utf8(out)
        .map_err(|_| ev_exec::ExecError::PolicyDenied("non-UTF-8 path in Git tree".into()))?;
    ensure!(
        list.is_empty() || list.ends_with('\0'),
        "truncated Git tree listing"
    );

    let mut link_entries: Vec<(String, String)> = Vec::new();
    for record in list.split_terminator('\0') {
        let (header, path) = record.split_once('\t').context("invalid Git tree entry")?;
        let fields: Vec<_> = header.split_ascii_whitespace().collect();
        let [mode, kind, oid] = fields.as_slice() else {
            bail!("invalid Git tree header for {path}");
        };
        if *mode == "120000" {
            if *kind != "blob" || !ev_contract::is_valid_git_sha(oid) {
                return Err(ev_exec::ExecError::PolicyDenied(format!(
                    "invalid symlink object at {path}"
                ))
                .into());
            }
            link_entries.push((path.to_owned(), (*oid).to_owned()));
        }
    }

    if link_entries.is_empty() {
        return Ok(());
    }

    let mut child = repository_git(repo)
        .args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .context("spawn git cat-file --batch")?;

    if let Some(mut stdin) = child.stdin.take() {
        for (_, oid) in &link_entries {
            writeln!(stdin, "{oid}")?;
        }
    }
    let batch_out = child.wait_with_output()?;
    ensure!(
        batch_out.status.success(),
        "git cat-file --batch failed at {commit}"
    );

    let raw = batch_out.stdout.as_slice();
    let mut pos = 0usize;
    let mut symlinks: BTreeMap<String, String> = BTreeMap::new();
    for (path, oid) in link_entries {
        let nl = raw[pos..]
            .iter()
            .position(|&b| b == b'\n')
            .context("truncated git cat-file --batch header")?;
        let hdr = std::str::from_utf8(&raw[pos..pos + nl])
            .context("non-UTF-8 git cat-file --batch header")?;
        pos += nl + 1;
        let parts: Vec<_> = hdr.split_ascii_whitespace().collect();
        let [got_oid, "blob", got_size_str] = parts.as_slice() else {
            bail!("unexpected git cat-file --batch header '{hdr}' for {path}");
        };
        ensure!(
            *got_oid == oid,
            "mismatched oid from git cat-file --batch for {path}"
        );
        let got_size: usize = got_size_str
            .parse()
            .context("invalid size in git cat-file --batch")?;
        ensure!(
            pos + got_size < raw.len() && raw[pos + got_size] == b'\n',
            "truncated git cat-file --batch symlink payload for {path}"
        );
        let payload = &raw[pos..pos + got_size];
        pos += got_size + 1;

        if got_size == 0 || got_size > 4096 || payload.contains(&0) {
            return Err(ev_exec::ExecError::PolicyDenied(format!(
                "invalid or empty symlink target at {path}"
            ))
            .into());
        }
        let target = std::str::from_utf8(payload).map_err(|_| {
            ev_exec::ExecError::PolicyDenied(format!("non-UTF-8 symlink target at {path}"))
        })?;
        if target.starts_with('/') {
            return Err(ev_exec::ExecError::PolicyDenied(format!(
                "absolute symlink target refused at {path}"
            ))
            .into());
        }
        symlinks.insert(path, target.to_owned());
    }

    for (start_link, start_target) in &symlinks {
        let mut resolved: Vec<String> = match start_link.rsplit_once('/') {
            Some((parent, _)) if !parent.is_empty() => {
                parent.split('/').map(str::to_owned).collect()
            }
            _ => Vec::new(),
        };
        let mut pending: VecDeque<String> = start_target.split('/').map(str::to_owned).collect();
        let mut hops = 0usize;

        while let Some(comp) = pending.pop_front() {
            if comp.is_empty() || comp == "." {
                continue;
            }
            if comp == ".." {
                if resolved.pop().is_none() {
                    return Err(ev_exec::ExecError::PolicyDenied(format!(
                        "symlink escapes repository root: {start_link}"
                    ))
                    .into());
                }
                continue;
            }
            resolved.push(comp);
            let cur_path = resolved.join("/");
            if let Some(next_target) = symlinks.get(&cur_path) {
                hops += 1;
                if hops > 32 {
                    return Err(ev_exec::ExecError::PolicyDenied(format!(
                        "symlink chain exceeds 32 hops at {start_link}"
                    ))
                    .into());
                }
                if next_target.is_empty()
                    || next_target.contains('\0')
                    || next_target.starts_with('/')
                {
                    return Err(ev_exec::ExecError::PolicyDenied(format!(
                        "escaping symlink target refused in chain at {start_link}"
                    ))
                    .into());
                }
                resolved.pop();
                for seg in next_target.split('/').rev() {
                    pending.push_front(seg.to_owned());
                }
            }
        }
    }

    Ok(())
}

/// Detached checkout in a private directory. Never clean or switch the user's worktree.
pub struct Checkout {
    repo: std::path::PathBuf,
    commit: String,
    _temp: tempfile::TempDir,
    /// Path to the clean detached Git worktree directory.
    pub path: std::path::PathBuf,
}

impl Checkout {
    /// Materialize a clean detached Git worktree for `commit` after validating no escaping symlinks exist.
    pub fn new(repo: &Path, commit: &str) -> Result<Self> {
        let commit = if ev_contract::is_valid_git_sha(commit) {
            commit.to_owned()
        } else {
            resolve_commit(repo, commit)?
        };
        let repo = repo.canonicalize()?;
        check_tree_no_escaping_symlinks(&repo, &commit)?;
        let temp = tempfile::tempdir()?;
        let path = temp.path().canonicalize()?.join("checkout");
        let result = repository_git(&repo)
            .args(["worktree", "add", "--detach", "--quiet"])
            .arg(&path)
            .arg(&commit)
            .output()?;
        if !result.status.success() {
            bail!(
                "cannot prepare checkout: {}",
                String::from_utf8_lossy(&result.stderr)
            );
        }
        Ok(Self {
            repo,
            commit,
            _temp: temp,
            path,
        })
    }

    /// Host adapter for an ordered set of leaf plans. After a leaf has write
    /// access, give subsequent candidate runs (including retries and mutations)
    /// a fresh checkout of the pinned commit. Base plans retain their own paths.
    pub fn isolate_writes<'a>(
        &'a self,
        mut execute: impl FnMut(&LeafPlan) -> Result<LeafOutput> + 'a,
    ) -> impl FnMut(&LeafPlan) -> Result<LeafOutput> + 'a {
        let mut used_for_writes = false;
        move |plan| {
            if !plan.cwd.starts_with(&self.path) {
                return execute(plan);
            }
            if !used_for_writes {
                used_for_writes = plan
                    .writable_paths
                    .iter()
                    .any(|p| p.starts_with(&self.path));
                return execute(plan);
            }
            let fresh = Self::new(&self.repo, &self.commit)?;
            let mut isolated = plan.clone();
            for path in std::iter::once(&mut isolated.cwd)
                .chain(&mut isolated.read_only_paths)
                .chain(&mut isolated.writable_paths)
            {
                if *path == self.path {
                    path.clone_from(&fresh.path);
                } else if let Ok(relative) = path.strip_prefix(&self.path) {
                    *path = fresh.path.join(relative);
                }
            }
            execute(&isolated)
        }
    }
}

impl Drop for Checkout {
    fn drop(&mut self) {
        let _ = repository_git(&self.repo)
            .args(["worktree", "remove", "--force"])
            .arg(&self.path)
            .output();
    }
}

/// Run ID and nonce belong to the originating host, all other inputs must agree.
pub fn validate_binding(
    actual: &ev_contract::Binding,
    expected: &ev_contract::Binding,
) -> Result<()> {
    let mut reference = expected.to_ref();
    reference.run_id.clone_from(&actual.run_id);
    reference.nonce.clone_from(&actual.nonce);
    actual.verify_subreport_ref(&reference)?;
    Ok(())
}
