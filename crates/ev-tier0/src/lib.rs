//! Tier 0-fast offline checks (harness-diff, secret-diff, lockfile-diff, diff-scoped Semgrep,
//! non-code surface tagger) plus isolated HTTP-only `fetch-advisories` (`osv-scanner`).
//!
//! # Examples
//!
//! ```
//! use ev_tier0::tag_non_code_surfaces;
//!
//! let tags = tag_non_code_surfaces(&[
//!     "db/schema.sql".into(),
//!     "infra/main.tf".into(),
//!     "src/lib.rs".into(),
//! ]);
//! assert_eq!(tags, vec!["sql:db/schema.sql", "iac:infra/main.tf"]);
//! ```

#![warn(missing_docs)]

pub mod git_util;

use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::Result;
use ev_contract::{
    diff_submodule_pins, is_lockfile_path, redact, Assurance, Binding, BindingRef, CheckResult,
    CheckStatus, ExitCode, Policy, SarifLog, SarifResult, SubReport,
};
use ev_exec::{command_exists, resolve_backend, run_leaf, LeafPlan, SandboxBackend};

use git_util::{
    git_changed_files, git_diff_unified, git_submodule_pins, load_base_pinned_policy, new_binding,
    parse_added_lines, resolve_commit, validate_binding, BaseFiles, Checkout,
};

/// Result bundle produced by [`run_tier0`], [`run_tier0_with`], or [`run_tier0_to_dir`].
pub struct Tier0Output {
    /// Number of changed file paths between `base` and `candidate`.
    pub changed_path_count: usize,
    /// Structured Tier 0 [`SubReport`] ready for assembly by `ev-assemble`.
    pub report: SubReport,
    /// Combined SARIF 2.1.0 findings log from Tier 0 checks.
    pub sarif: SarifLog,
    /// Non-code high-impact surface tags (SQL, IaC, YAML, prompts).
    pub non_code_surfaces: Vec<String>,
    /// Worst-priority required check [`ExitCode`].
    pub exit_code: ExitCode,
}

/// Configuration for running Tier 0 checks and persisting reports via [`run_tier0_to_dir`].
#[derive(Debug, Clone)]
pub struct Tier0RunOptions {
    /// Repository root path.
    pub repo: PathBuf,
    /// Base Git revision (branch, tag, or commit SHA).
    pub base: String,
    /// Candidate Git revision (defaults to `"HEAD"` in CLI).
    pub candidate: String,
    /// Output directory where `binding.json`, `run-meta.json`, `tier0-report.json`, and
    /// `artifacts/findings.sarif` are written.
    pub out_dir: PathBuf,
    /// Optional owner-supplied `policy.toml` path outside the repository.
    pub owner_policy: Option<PathBuf>,
    /// Optional owner-supplied `repro.json` path outside the repository.
    pub owner_repro: Option<PathBuf>,
    /// Optional pre-generated `binding.json` to validate against the pinned Git trees.
    pub binding_file: Option<PathBuf>,
    /// Explicit opt-in to run without an OS sandbox (requires policy opt-in).
    pub unsafe_no_sandbox: bool,
}

/// Configuration for running the isolated `osv-scanner` advisory fetcher via [`fetch_advisories_to_file`].
#[derive(Debug, Clone)]
pub struct FetchAdvisoriesOptions {
    /// Repository root path.
    pub repo: PathBuf,
    /// Base Git revision used to load base-pinned `policy.toml`.
    pub base: String,
    /// Output file path for the resulting check or `SubReport` JSON.
    pub out: PathBuf,
    /// Optional owner-supplied `policy.toml` path outside the repository.
    pub owner_policy: Option<PathBuf>,
    /// Optional `binding.json` path; when present, wraps the check in a [`SubReport`].
    pub binding_file: Option<PathBuf>,
    /// Explicit opt-in to run without an OS sandbox (requires policy opt-in).
    pub unsafe_no_sandbox: bool,
}

/// Tag non-code high-impact surfaces (SQL, IaC, CI/YAML, prompts).
pub fn tag_non_code_surfaces(changed_files: &[String]) -> Vec<String> {
    let mut tags = Vec::new();
    for f in changed_files {
        let lower = f.to_lowercase();
        if lower.ends_with(".sql") || lower.contains("migrations/") {
            tags.push(format!("sql:{f}"));
        }
        if lower.ends_with(".tf") || lower.ends_with(".tfvars") || lower.contains("terraform/") {
            tags.push(format!("iac:{f}"));
        }
        if lower.ends_with(".yml") || lower.ends_with(".yaml") {
            tags.push(format!("yaml:{f}"));
        }
        if lower.contains("prompt") || lower.ends_with("agents.md") || lower.ends_with("claude.md")
        {
            tags.push(format!("prompt:{f}"));
        }
    }
    tags
}

/// Standalone host for offline checks. Resolve refs in the caller's repository
/// before opening the candidate worktree, where HEAD has a different meaning.
pub fn run_tier0(
    repo: &Path,
    base: &str,
    candidate: &str,
    policy: &Policy,
    binding: BindingRef,
    backend: SandboxBackend,
) -> Result<Tier0Output> {
    let base = git_util::resolve_commit(repo, base)?;
    let candidate = git_util::resolve_commit(repo, candidate)?;
    anyhow::ensure!(
        git_util::git_tree_hash(repo, &base)? == binding.base_tree_hash
            && git_util::git_tree_hash(repo, &candidate)? == binding.candidate_tree_hash,
        "Tier 0 revisions do not match the bound Git trees"
    );
    let checkout = git_util::Checkout::new(repo, &candidate)?;
    run_tier0_with(&checkout.path, &base, &candidate, policy, binding, |plan| {
        run_leaf(plan, policy, backend)
    })
}

/// For a host that already prepared a clean checkout of the bound candidate.
/// Pass the pinned commit IDs and the checkout root so Git and file-based
/// checks see the same files. The host executes each plan in one sandbox.
pub fn run_tier0_with(
    repo: &Path,
    base: &str,
    candidate: &str,
    policy: &Policy,
    binding: BindingRef,
    execute: impl Fn(&LeafPlan) -> Result<ev_exec::LeafOutput, ev_exec::ExecError>,
) -> Result<Tier0Output> {
    let root = repo.canonicalize()?;
    let repo = root.as_path();
    let start = Instant::now();
    let changed_files = git_changed_files(repo, base, candidate)?;
    let diff = git_diff_unified(repo, base, candidate)?;
    let added = parse_added_lines(&diff);
    let non_code_surfaces = tag_non_code_surfaces(&changed_files);

    let mut checks = Vec::new();
    let mut sarif = SarifLog::empty();
    let mut unknowns = Vec::new();

    if !non_code_surfaces.is_empty() {
        unknowns.push(format!(
            "non-code surfaces modified: {}",
            non_code_surfaces.join(", ")
        ));
    }

    // 1. Harness-diff check (exit 60 if any harness glob or submodule pin changed).
    let t_h = Instant::now();
    let mut harness_hits = policy.matched_harness_paths(&changed_files);
    let base_pins = git_submodule_pins(repo, base)?;
    let cand_pins = git_submodule_pins(repo, candidate)?;
    let pin_changes = diff_submodule_pins(&base_pins, &cand_pins);
    for ch in &pin_changes {
        harness_hits.push(format!("submodule:{}", ch.path));
    }
    // Keep this prefix in both outcomes. Offline v0.1 readers use it for
    // change-size warnings without access to the original Git repository.
    let count = changed_files.len();
    let unit = if count == 1 { "path" } else { "paths" };
    let checked = format!("{count} {unit} checked");
    let harness_check = if !harness_hits.is_empty() {
        let mut results = Vec::new();
        for h in &harness_hits {
            results.push(SarifResult::simple(
                "ev/harness-modified",
                "error",
                format!("Candidate modified protected harness/config path: {h}"),
                h.clone(),
                None,
            ));
        }
        sarif.merge(SarifLog::with_run("ev-tier0-harness", "0.1.0", results));
        CheckResult {
            id: "tier0_harness_diff".into(),
            tier: 0,
            required: policy.is_required("tier0_harness_diff"),
            status: CheckStatus::HarnessModified,
            exit_code: ExitCode::HarnessModified,
            assurance: Assurance::Deterministic,
            detail: Some(format!("{checked}, modified: {}", harness_hits.join(", "))),
            duration_ms: Some(t_h.elapsed().as_millis() as u64),
        }
    } else {
        CheckResult {
            id: "tier0_harness_diff".into(),
            tier: 0,
            required: policy.is_required("tier0_harness_diff"),
            status: CheckStatus::Pass,
            exit_code: ExitCode::Pass,
            assurance: Assurance::Deterministic,
            detail: Some(format!("{checked}, 0 harness edits")),
            duration_ms: Some(t_h.elapsed().as_millis() as u64),
        }
    };
    checks.push(harness_check);

    // 2. Secret-diff check (gitleaks via ev-exec if installed + built-in regex scanner).
    let t_s = Instant::now();
    let mut secret_results = Vec::new();
    let mut used_gitleaks = false;
    if command_exists("gitleaks") {
        let plan = LeafPlan {
            id: "tier0-gitleaks".into(),
            argv: vec![
                "gitleaks".into(),
                "stdin".into(),
                "--no-banner".into(),
                "--report-format".into(),
                "sarif".into(),
                "--report-path".into(),
                "-".into(),
            ],
            cwd: repo.to_path_buf(),
            stdin: diff.clone(),
            read_only_paths: vec![repo.to_path_buf()],
            writable_paths: vec![],
            allow_network: false,
            env_overrides: vec![],
            timeout_ms: policy.budgets.tier0_timeout_s * 1000,
            max_output_bytes: policy.budgets.max_artifact_bytes,
        };
        match execute(&plan) {
            Ok(out) if out.exit_code == Some(0) || out.exit_code == Some(1) => {
                used_gitleaks = true;
                if let Ok(gl_sarif) = serde_json::from_slice::<SarifLog>(&out.stdout) {
                    if gl_sarif.total_results() > 0 {
                        sarif.merge(gl_sarif);
                        secret_results.push(SarifResult::simple(
                            "ev/gitleaks-secret",
                            "error",
                            "gitleaks detected potential secret in diff".to_string(),
                            "diff".to_string(),
                            None,
                        ));
                    }
                }
            }
            Ok(out) => {
                let err_snip: String = String::from_utf8_lossy(&out.stderr)
                    .trim()
                    .chars()
                    .take(120)
                    .collect();
                unknowns.push(format!(
                    "gitleaks exited {:?} ({err_snip}); fell back to built-in regex scanner",
                    out.exit_code
                ));
            }
            Err(e) => {
                unknowns.push(format!(
                    "gitleaks failed to launch ({e}); fell back to built-in regex scanner"
                ));
            }
        }
    }
    if !used_gitleaks {
        unknowns.push(
            "gitleaks not installed; used built-in secret regex scanner (reduced coverage)".into(),
        );
    }
    for line in &added {
        for hit in redact::scan_line(&line.content) {
            secret_results.push(SarifResult::simple(
                format!("ev/secret/{}", hit.rule_id),
                "error",
                format!("{} ({})", hit.description, hit.redacted_preview),
                line.file.clone(),
                Some(line.line),
            ));
        }
    }
    let secret_check = if !secret_results.is_empty() {
        let count = secret_results.len();
        sarif.merge(SarifLog::with_run(
            "ev-tier0-secrets",
            "0.1.0",
            secret_results,
        ));
        CheckResult {
            id: "tier0_secret_diff".into(),
            tier: 0,
            required: policy.is_required("tier0_secret_diff"),
            status: CheckStatus::Failed,
            exit_code: ExitCode::CandidateFailed,
            assurance: Assurance::Deterministic,
            detail: Some(format!(
                "{count} potential secret(s) detected in diff (redacted)"
            )),
            duration_ms: Some(t_s.elapsed().as_millis() as u64),
        }
    } else {
        CheckResult {
            id: "tier0_secret_diff".into(),
            tier: 0,
            required: policy.is_required("tier0_secret_diff"),
            status: CheckStatus::Pass,
            exit_code: ExitCode::Pass,
            assurance: Assurance::Deterministic,
            detail: Some(format!("{} added lines scanned, 0 secrets", added.len())),
            duration_ms: Some(t_s.elapsed().as_millis() as u64),
        }
    };
    checks.push(secret_check);

    // 3. Lockfile / pinned-SHA diff check.
    let t_l = Instant::now();
    let lock_hits: Vec<String> = changed_files
        .iter()
        .filter(|f| is_lockfile_path(f))
        .cloned()
        .collect();
    let mut lock_sarif = Vec::new();
    let mut new_dep_lines = 0usize;
    if !lock_hits.is_empty() {
        for line in &added {
            if is_lockfile_path(&line.file) {
                let trim = line.content.trim();
                if !trim.is_empty() && !trim.starts_with('#') && !trim.starts_with("//") {
                    new_dep_lines += 1;
                }
            }
        }
        for lf in &lock_hits {
            lock_sarif.push(SarifResult::simple(
                "ev/lockfile-modified",
                "warning",
                format!("Dependency manifest/lockfile modified ({lf}); awaiting online OSV/registry review"),
                lf.clone(),
                None,
            ));
        }
        sarif.merge(SarifLog::with_run("ev-tier0-lockfile", "0.1.0", lock_sarif));
        unknowns.push(format!(
            "lockfile/manifest modified ({}); live OSV/registry lookup deferred to CI/online fetcher",
            lock_hits.join(", ")
        ));
    }
    let lock_check = if !lock_hits.is_empty() {
        CheckResult {
            id: "tier0_lockfile_diff".into(),
            tier: 0,
            required: policy.is_required("tier0_lockfile_diff"),
            status: CheckStatus::HarnessModified,
            exit_code: ExitCode::HarnessModified,
            assurance: Assurance::Deterministic,
            detail: Some(format!(
                "lockfiles touched: {} ({new_dep_lines} added lines) -> awaiting_human",
                lock_hits.join(", ")
            )),
            duration_ms: Some(t_l.elapsed().as_millis() as u64),
        }
    } else {
        CheckResult {
            id: "tier0_lockfile_diff".into(),
            tier: 0,
            required: policy.is_required("tier0_lockfile_diff"),
            status: CheckStatus::Pass,
            exit_code: ExitCode::Pass,
            assurance: Assurance::Deterministic,
            detail: Some("0 lockfile/manifest edits".into()),
            duration_ms: Some(t_l.elapsed().as_millis() as u64),
        }
    };
    checks.push(lock_check);

    // 4. Optional diff-scoped offline Semgrep check (only runs when local rules exist).
    if command_exists("semgrep") {
        let local_rules = if repo.join(".semgrep.yml").exists() {
            Some(repo.join(".semgrep.yml"))
        } else if repo.join(".semgrep").is_dir() {
            Some(repo.join(".semgrep"))
        } else {
            None
        };
        let existing_changed: Vec<String> = changed_files
            .iter()
            .filter(|f| repo.join(f).is_file())
            .cloned()
            .collect();
        if let (Some(rules_path), false) = (local_rules, existing_changed.is_empty()) {
            let t_sg = Instant::now();
            let sg_tmp = tempfile::tempdir().ok();
            let mut argv = vec![
                "semgrep".to_string(),
                "scan".to_string(),
                "--config".to_string(),
                rules_path.display().to_string(),
                "--sarif".to_string(),
                "--quiet".to_string(),
                "--metrics=off".to_string(),
                "--disable-version-check".to_string(),
                "--".to_string(),
            ];
            argv.extend(existing_changed);
            let mut writable = Vec::new();
            let mut env_overrides = Vec::new();
            if let Some(ref td) = sg_tmp {
                let raw = td.path().to_path_buf();
                let canon = std::fs::canonicalize(&raw).unwrap_or_else(|_| raw.clone());
                let s = canon.display().to_string();
                // Keep the sandbox launcher's own state outside the scanner's scratch space.
                argv.splice(0..0, ["/usr/bin/env".to_owned(), format!("HOME={s}")]);
                env_overrides.push(("TMPDIR".into(), s.clone()));
                env_overrides.push(("XDG_CACHE_HOME".into(), s.clone()));
                env_overrides.push(("PYTHONDONTWRITEBYTECODE".into(), "1".into()));
                env_overrides.push(("SEMGREP_SETTINGS_FILE".into(), format!("{s}/settings.yml")));
                writable.push(canon.clone());
                if canon != raw {
                    writable.push(raw);
                }
            }
            if Path::new("/opt/homebrew/etc/ca-certificates/cert.pem").exists() {
                env_overrides.push((
                    "SSL_CERT_FILE".into(),
                    "/opt/homebrew/etc/ca-certificates/cert.pem".into(),
                ));
            }
            let plan = LeafPlan {
                id: "tier0-semgrep".into(),
                argv,
                cwd: repo.to_path_buf(),
                stdin: String::new(),
                read_only_paths: vec![repo.to_path_buf()],
                writable_paths: writable,
                allow_network: false,
                env_overrides,
                timeout_ms: policy.budgets.tier0_timeout_s.max(15) * 1000,
                max_output_bytes: policy.budgets.max_artifact_bytes,
            };
            let out = execute(&plan)?;
            if out.timed_out {
                checks.push(CheckResult {
                    id: "tier0_sast_semgrep".into(),
                    tier: 0,
                    required: false,
                    status: CheckStatus::Timeout,
                    exit_code: ExitCode::Inconclusive,
                    assurance: Assurance::Deterministic,
                    detail: Some("semgrep timed out".into()),
                    duration_ms: Some(t_sg.elapsed().as_millis() as u64),
                });
            } else if let Ok(sg_sarif) = serde_json::from_slice::<SarifLog>(&out.stdout) {
                let n = sg_sarif.total_results();
                sarif.merge(sg_sarif);
                checks.push(CheckResult {
                    id: "tier0_sast_semgrep".into(),
                    tier: 0,
                    required: false,
                    status: if n == 0 {
                        CheckStatus::Pass
                    } else {
                        CheckStatus::Failed
                    },
                    exit_code: if n == 0 {
                        ExitCode::Pass
                    } else {
                        ExitCode::CandidateFailed
                    },
                    assurance: Assurance::Deterministic,
                    detail: Some(format!("{n} semgrep finding(s)")),
                    duration_ms: Some(t_sg.elapsed().as_millis() as u64),
                });
            } else {
                let err_snip = String::from_utf8_lossy(&out.stderr);
                let trimmed = err_snip.trim();
                let chars: Vec<char> = trimmed.chars().collect();
                let start = chars.len().saturating_sub(320);
                let tail: String = chars[start..].iter().collect();
                checks.push(CheckResult {
                    id: "tier0_sast_semgrep".into(),
                    tier: 0,
                    required: false,
                    status: CheckStatus::Inconclusive,
                    exit_code: ExitCode::Inconclusive,
                    assurance: Assurance::Deterministic,
                    detail: Some(format!("semgrep output was not valid SARIF ({tail})")),
                    duration_ms: Some(t_sg.elapsed().as_millis() as u64),
                });
            }
        } else {
            unknowns.push(
                "semgrep skipped (no offline .semgrep.yml or no existing changed files)".into(),
            );
            checks.push(CheckResult {
                id: "tier0_sast_semgrep".into(),
                tier: 0,
                required: false,
                status: CheckStatus::NotRun,
                exit_code: ExitCode::Declined,
                assurance: Assurance::Deterministic,
                detail: Some("no offline .semgrep.yml or no changed files".into()),
                duration_ms: Some(0),
            });
        }
    } else {
        unknowns.push("semgrep not installed; tier0_sast_semgrep not_run".into());
        checks.push(CheckResult {
            id: "tier0_sast_semgrep".into(),
            tier: 0,
            required: false,
            status: CheckStatus::NotRun,
            exit_code: ExitCode::Declined,
            assurance: Assurance::Deterministic,
            detail: Some("semgrep not installed".into()),
            duration_ms: Some(0),
        });
    }

    if checks.iter().any(|c| {
        c.id == "tier0_sast_semgrep"
            && matches!(c.status, CheckStatus::Timeout | CheckStatus::Inconclusive)
    }) {
        unknowns.push(
            "Semgrep did not complete. Check the local rules and sandbox configuration.".into(),
        );
    }
    // Choose worst exit code deterministically (60 > 30 > 40 > 10 > 20 > 50 > 0).
    let exit_code = worst_tier0_exit(&checks);
    let report = SubReport {
        schema_version: ev_contract::SCHEMA_VERSION.into(),
        producer: "ev-tier0".into(),
        binding,
        checks,
        coverage: Some(ev_contract::Coverage {
            changed_lines: added.len() as u64,
            ..ev_contract::Coverage::default()
        }),
        unknowns,
        duration_ms: start.elapsed().as_millis() as u64,
        tier: 0,
        sarif_path: Some("artifacts/findings.sarif".into()),
        trace_path: None,
    };

    Ok(Tier0Output {
        changed_path_count: changed_files.len(),
        report,
        sarif,
        non_code_surfaces,
        exit_code,
    })
}

fn worst_tier0_exit(checks: &[CheckResult]) -> ExitCode {
    checks
        .iter()
        .filter(|c| c.required)
        .map(|c| c.exit_code)
        .max_by_key(|c| c.priority())
        .unwrap_or(ExitCode::Pass)
}

/// Separate HTTP-only advisory fetcher wrapping `osv-scanner`.
pub fn fetch_advisories(
    repo: &Path,
    policy: &Policy,
    backend: SandboxBackend,
) -> Result<CheckResult> {
    let root = repo.canonicalize()?;
    let repo = root.as_path();
    if !command_exists("osv-scanner") {
        return Ok(CheckResult {
            id: "tier2_live_registry".into(),
            tier: 2,
            required: policy.is_required("tier2_live_registry"),
            status: CheckStatus::Declined,
            exit_code: ExitCode::Declined,
            assurance: Assurance::Deterministic,
            detail: Some("osv-scanner not installed".into()),
            duration_ms: Some(0),
        });
    }
    let plan = LeafPlan {
        id: "tier2-osv-scanner".into(),
        argv: vec![
            "osv-scanner".into(),
            "scan".into(),
            "source".into(),
            "--format=json".into(),
            repo.display().to_string(),
        ],
        cwd: repo.to_path_buf(),
        stdin: String::new(),
        read_only_paths: vec![repo.to_path_buf()],
        writable_paths: vec![],
        allow_network: true,
        env_overrides: vec![],
        timeout_ms: policy.budgets.tier2_timeout_s * 1000,
        max_output_bytes: policy.budgets.max_artifact_bytes,
    };
    let out = run_leaf(&plan, policy, backend)?;
    let (status, exit_code) = if out.timed_out {
        (CheckStatus::Timeout, ExitCode::Inconclusive)
    } else if out.exit_code == Some(0) {
        (CheckStatus::Pass, ExitCode::Pass)
    } else {
        (CheckStatus::Failed, ExitCode::CandidateFailed)
    };
    let err_snip: String = String::from_utf8_lossy(&out.stderr)
        .trim()
        .chars()
        .take(160)
        .collect();
    let detail = if err_snip.is_empty() {
        format!("osv-scanner exited {:?}", out.exit_code)
    } else {
        format!("osv-scanner exited {:?} ({err_snip})", out.exit_code)
    };
    Ok(CheckResult {
        id: "tier2_live_registry".into(),
        tier: 2,
        required: policy.is_required("tier2_live_registry"),
        status,
        exit_code,
        assurance: Assurance::Deterministic,
        detail: Some(detail),
        duration_ms: Some(out.duration_ms),
    })
}

/// Resolve base-pinned policy/repro/binding, execute Tier 0 checks in a detached candidate
/// worktree, and atomically write `binding.json`, `run-meta.json`, `tier0-report.json`, and
/// `artifacts/findings.sarif` under [`Tier0RunOptions::out_dir`].
pub fn run_tier0_to_dir(opts: Tier0RunOptions) -> Result<Tier0Output> {
    // Freeze both names before reading any policy, binding or file inputs.
    let repo = opts.repo.canonicalize()?;
    let base = resolve_commit(&repo, &opts.base)?;
    let candidate = resolve_commit(&repo, &opts.candidate)?;
    let inputs = BaseFiles::new(&repo, &base, &["policy.toml", "repro.json"])?;
    let (policy, policy_src, repro) =
        inputs.policy_and_repro(opts.owner_policy.as_deref(), opts.owner_repro.as_deref())?;
    let backend = resolve_backend(&policy, opts.unsafe_no_sandbox)?;

    let expected = new_binding(
        &repo,
        &base,
        &candidate,
        &policy,
        &policy_src,
        repro.as_ref(),
        backend.as_str(),
    )?;
    let binding = if let Some(bf) = opts.binding_file {
        let (bytes, truncated) = ev_exec::read_file_no_follow(&bf, 65_536)?;
        anyhow::ensure!(!truncated, "binding exceeds byte limit");
        let binding: Binding = serde_json::from_slice(&bytes)?;
        validate_binding(&binding, &expected)?;
        binding
    } else {
        expected
    };
    let checkout = Checkout::new(&repo, &candidate)?;
    let out = run_tier0_with(
        &checkout.path,
        &base,
        &candidate,
        &policy,
        binding.to_ref(),
        |plan| run_leaf(plan, &policy, backend),
    )?;

    ev_exec::ensure_dir_no_symlink_tail(&opts.out_dir)?;
    ev_exec::ensure_dir_no_symlink_tail(&opts.out_dir.join("artifacts"))?;
    ev_exec::write_atomic(
        &opts.out_dir.join("binding.json"),
        &serde_json::to_vec_pretty(&binding)?,
        &[],
    )?;
    ev_exec::write_atomic(
        &opts.out_dir.join("run-meta.json"),
        &serde_json::to_vec_pretty(&serde_json::json!({
            "sandbox_mode": backend.as_str(),
            "policy_source": policy_src,
            "base": base,
            "candidate": candidate,
        }))?,
        &[],
    )?;
    ev_exec::write_atomic(
        &opts.out_dir.join("tier0-report.json"),
        &serde_json::to_vec_pretty(&out.report)?,
        &[],
    )?;
    ev_exec::write_atomic(
        &opts.out_dir.join("artifacts/findings.sarif"),
        &serde_json::to_vec_pretty(&out.sarif)?,
        &[],
    )?;

    Ok(out)
}

/// Run [`fetch_advisories`] using base-pinned `policy.toml` and persist the result atomically
/// to [`FetchAdvisoriesOptions::out`] (as a [`SubReport`] when `binding_file` is supplied).
pub fn fetch_advisories_to_file(opts: FetchAdvisoriesOptions) -> Result<CheckResult> {
    let (policy, _) =
        load_base_pinned_policy(&opts.repo, &opts.base, opts.owner_policy.as_deref())?;
    let backend = resolve_backend(&policy, opts.unsafe_no_sandbox)?;
    let check = fetch_advisories(&opts.repo, &policy, backend)?;
    if let Some(bf) = opts.binding_file {
        let (bytes, truncated) = ev_exec::read_file_no_follow(&bf, 65_536)?;
        anyhow::ensure!(!truncated, "binding exceeds byte limit");
        let binding: Binding = serde_json::from_slice(&bytes)?;
        let report = SubReport {
            schema_version: ev_contract::SCHEMA_VERSION.into(),
            producer: "ev-tier0-osv".into(),
            binding: binding.to_ref(),
            duration_ms: check.duration_ms.unwrap_or(0),
            checks: vec![check.clone()],
            coverage: None,
            unknowns: vec![],
            tier: 2,
            sarif_path: None,
            trace_path: None,
        };
        ev_exec::write_atomic(&opts.out, &serde_json::to_vec_pretty(&report)?, &[])?;
    } else {
        ev_exec::write_atomic(&opts.out, &serde_json::to_vec_pretty(&check)?, &[])?;
    }
    Ok(check)
}
