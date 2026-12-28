//! Continuous self-awareness and improvement backlog planner (`ev-loop`).
//!
//! Strictly read-only advisor: inspects `evidence-kit`'s own toolchain health, crate test
//! coverage gaps, dependency hygiene (`cargo-deny`, `osv-scanner`), stale/unapproved facts,
//! and ROI ledger (`decisions.jsonl`), emitting a prioritized backlog and trend history.
//! NEVER modifies `policy.toml`, `repro.json`, harness files, or promotes facts without
//! explicit human approval.
//!
//! # Examples
//!
//! ```
//! use std::fs;
//! use ev_contract::ExitCode;
//! use ev_loop::{
//!     build_backlog_with_ecosystem, compute_delta, evaluate_self_audit,
//!     load_history, persist_snapshot, render_report, EcosystemChecks, SelfSnapshot, ToolHealth,
//! };
//!
//! let dir = std::env::temp_dir().join(format!(
//!     "ev-loop-doc-{}",
//!     ev_contract::csprng_nonce_hex().unwrap()
//! ));
//! fs::create_dir_all(&dir).unwrap();
//!
//! let tools = vec![ToolHealth {
//!     name: "nono".into(),
//!     installed: true,
//!     operational: true,
//!     detail: "ok".into(),
//! }];
//! let backlog = build_backlog_with_ecosystem(
//!     &tools,
//!     &[],
//!     true,
//!     0,
//!     None,
//!     0,
//!     0,
//!     0,
//!     &EcosystemChecks {
//!         offline_mode: true,
//!         ..Default::default()
//!     },
//! );
//! let snap = SelfSnapshot {
//!     schema_version: "0.1".into(),
//!     timestamp: "2026-12-27T04:00:00Z".into(),
//!     git_head: "deadbeef".into(),
//!     tools,
//!     cargo_deny_ok: true,
//!     offline_mode: true,
//!     backlog,
//!     ..Default::default()
//! };
//! assert_eq!(evaluate_self_audit(&dir, &snap, true), ExitCode::Pass);
//! persist_snapshot(&dir, &snap).unwrap();
//! let history = load_history(&dir.join("history.jsonl")).unwrap();
//! assert_eq!(history.len(), 1);
//! let delta = compute_delta(None, &snap);
//! assert!(render_report(&snap, &delta).contains("evidence-kit self-audit"));
//! let _ = fs::remove_dir_all(&dir);
//! ```

#![warn(missing_docs)]

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::Result;
use ev_contract::{now_rfc3339, ExitCode, InTotoStatement, Policy, Verdict};
use ev_exec::{command_exists, self_test_sandbox, ExecError, SandboxBackend};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Default repository-relative path for the human review decision log.
pub const DEFAULT_DECISIONS_REL: &str = ".ev-state/decisions.jsonl";
/// Legacy repository-relative decision log path checked for path-drift detection.
pub const LEGACY_DECISIONS_REL: &str = "out/decisions.jsonl";
/// Default repository-relative path for the local candidate facts store.
pub const DEFAULT_REPO_FACTS_REL: &str = ".ev-state/facts.json";
/// Default repository-relative path for the Cortex/ROI ledger JSONL file.
pub const DEFAULT_LEDGER_REL: &str = ".ev-state/ledger.jsonl";
/// Standard filename inside an owner-owned P6b facts directory.
pub const FACTS_FILENAME: &str = "facts.json";

/// Status of CI verification/attestation workflow files in a repository.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkflowHealth {
    /// Whether `.github/workflows/verify-and-attest.yml` exists.
    pub active_exists: bool,
    /// Whether draft `ci/verify-and-attest.yml` exists.
    pub draft_exists: bool,
    /// Human-readable summary of CI workflow readiness.
    pub detail: String,
}

/// Resolution result for `decisions.jsonl`, including legacy path-drift metadata.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ResolvedDecisions {
    /// Effective path selected for reading decision records.
    pub path: PathBuf,
    /// `true` when falling back to legacy `./out/decisions.jsonl`.
    pub used_legacy: bool,
    /// Warning emitted when legacy `./out/decisions.jsonl` is active or coexists with primary.
    pub legacy_drift_warning: Option<String>,
}

/// Supplementary ecosystem signals folded into backlog generation.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EcosystemChecks {
    /// Warning if legacy `out/decisions.jsonl` drift was detected.
    #[serde(default)]
    pub decisions_drift_warning: Option<String>,
    /// CI workflow readiness status.
    #[serde(default)]
    pub workflow: Option<WorkflowHealth>,
    /// Number of unapproved candidate facts still tagged `untrusted_data`.
    #[serde(default)]
    pub unapproved_untrusted_facts: usize,
    /// Whether provider rate cards are verified in recorded decisions/ledger entries.
    #[serde(default)]
    pub rate_card_verified: Option<bool>,
    /// Model ID recorded in the previous snapshot, if any.
    #[serde(default)]
    pub prev_model_id: Option<String>,
    /// Active model ID detected for the current snapshot, if any.
    #[serde(default)]
    pub curr_model_id: Option<String>,
    /// Candidate facts file paths inspected during this run.
    #[serde(default)]
    pub facts_paths_checked: Vec<String>,
    /// Outcome of `cargo fmt --all --check`, or `None` if unavailable.
    #[serde(default)]
    pub fmt_ok: Option<bool>,
    /// Local path dependencies missing explicit `version` or `workspace = true`.
    #[serde(default)]
    pub wildcard_path_deps: Vec<String>,
    /// Status of `out/evidence.json` (`"fresh"`, `"stale"`, `"blocked"`, etc.), if present.
    #[serde(default)]
    pub out_bundle_status: Option<String>,
    /// Whether online checks (such as OSV lookup) were skipped for offline execution.
    #[serde(default)]
    pub offline_mode: bool,
}

/// Resolve default owner-owned P6b facts directory (`$XDG_DATA_HOME/evidence-kit/facts` or `$HOME/.local/share/evidence-kit/facts`).
pub fn default_facts_dir_from(xdg_data_home: Option<&str>, home: Option<&str>) -> Option<PathBuf> {
    if let Some(xdg) = xdg_data_home.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(xdg).join("evidence-kit").join("facts"));
    }
    home.map(str::trim).filter(|s| !s.is_empty()).map(|h| {
        PathBuf::from(h)
            .join(".local")
            .join("share")
            .join("evidence-kit")
            .join("facts")
    })
}

/// Resolve candidate facts JSON paths to inspect. When neither `--facts-dir` nor `--facts` is
/// supplied, checks both the default P6b owner-owned directory and `<repo>/.ev-state/facts.json`.
pub fn resolve_facts_paths(
    repo: &Path,
    facts_dir: Option<&Path>,
    explicit_facts: Option<&Path>,
    xdg_data_home: Option<&str>,
    home: Option<&str>,
) -> Vec<PathBuf> {
    if let Some(dir) = facts_dir {
        return vec![dir.join(FACTS_FILENAME)];
    }
    if let Some(file) = explicit_facts {
        return vec![file.to_path_buf()];
    }
    let mut paths = Vec::new();
    if let Some(dir) = default_facts_dir_from(xdg_data_home, home) {
        paths.push(dir.join(FACTS_FILENAME));
    }
    let repo_facts = repo.join(DEFAULT_REPO_FACTS_REL);
    if !paths.contains(&repo_facts) {
        paths.push(repo_facts);
    }
    paths
}

/// Resolve `decisions.jsonl` path: prefer `<repo>/.ev-state/decisions.jsonl`, falling back to
/// legacy `<repo>/out/decisions.jsonl` while flagging path drift.
pub fn resolve_decisions_path(repo: &Path, explicit: Option<&Path>) -> ResolvedDecisions {
    let primary = repo.join(DEFAULT_DECISIONS_REL);
    let legacy = repo.join(LEGACY_DECISIONS_REL);

    if let Some(path) = explicit {
        let is_default_primary = path == Path::new(DEFAULT_DECISIONS_REL)
            || path == Path::new("./.ev-state/decisions.jsonl")
            || path == primary.as_path();
        if !path.is_file() && is_default_primary && legacy.is_file() {
            return ResolvedDecisions {
                path: legacy,
                used_legacy: true,
                legacy_drift_warning: Some(
                    "path drift: reading legacy ./out/decisions.jsonl because ./.ev-state/decisions.jsonl is missing".into(),
                ),
            };
        }
        let drift = if is_default_primary && path.is_file() && legacy.is_file() {
            Some("path drift: legacy ./out/decisions.jsonl still exists alongside ./.ev-state/decisions.jsonl".into())
        } else {
            None
        };
        return ResolvedDecisions {
            path: path.to_path_buf(),
            used_legacy: false,
            legacy_drift_warning: drift,
        };
    }

    if primary.is_file() {
        let drift = legacy.is_file().then(|| {
            "path drift: legacy ./out/decisions.jsonl still exists alongside ./.ev-state/decisions.jsonl".into()
        });
        return ResolvedDecisions {
            path: primary,
            used_legacy: false,
            legacy_drift_warning: drift,
        };
    }
    if legacy.is_file() {
        return ResolvedDecisions {
            path: legacy,
            used_legacy: true,
            legacy_drift_warning: Some(
                "path drift: reading legacy ./out/decisions.jsonl because ./.ev-state/decisions.jsonl is missing".into(),
            ),
        };
    }
    ResolvedDecisions {
        path: primary,
        used_legacy: false,
        legacy_drift_warning: None,
    }
}

/// Check whether `.github/workflows/verify-and-attest.yml` is active vs draft-only `ci/verify-and-attest.yml`.
pub fn check_ci_workflow(repo: &Path) -> WorkflowHealth {
    let active_exists = repo
        .join(".github/workflows/verify-and-attest.yml")
        .is_file();
    let draft_exists = repo.join("ci/verify-and-attest.yml").is_file();
    let detail = match (active_exists, draft_exists) {
        (true, _) => "active .github/workflows/verify-and-attest.yml present".into(),
        (false, true) => {
            "only draft ci/verify-and-attest.yml exists; promote to .github/workflows/verify-and-attest.yml to enable CI attestation".into()
        }
        (false, false) => "missing .github/workflows/verify-and-attest.yml".into(),
    };
    WorkflowHealth {
        active_exists,
        draft_exists,
        detail,
    }
}

/// Inspect `rate_card_verified` flags across `decisions.jsonl` and optional `ledger.jsonl`.
/// Returns `Some(true)` only when at least one record declares `rate_card_verified` and all are `true`,
/// `Some(false)` when any record declares `false`, and `None` when unrecorded.
pub fn check_rate_card_verified(decisions_path: &Path, ledger_path: Option<&Path>) -> Option<bool> {
    let mut saw_any = false;
    let mut saw_unverified = false;
    for p in std::iter::once(decisions_path).chain(ledger_path) {
        if !p.is_file() {
            continue;
        }
        let Ok(text) = fs::read_to_string(p) else {
            continue;
        };
        for line in text.lines() {
            let Ok(v) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            if let Some(flag) = v.get("rate_card_verified").and_then(|x| x.as_bool()) {
                saw_any = true;
                if !flag {
                    saw_unverified = true;
                }
            }
        }
    }
    if !saw_any {
        None
    } else {
        Some(!saw_unverified)
    }
}

fn read_latest_model_id(decisions_path: &Path, ledger_path: Option<&Path>) -> Option<String> {
    for p in ledger_path
        .into_iter()
        .chain(std::iter::once(decisions_path))
    {
        if !p.is_file() {
            continue;
        }
        let Ok(text) = fs::read_to_string(p) else {
            continue;
        };
        for line in text.lines().rev() {
            let Ok(v) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            if let Some(m) = v
                .pointer("/model_spec/model_id")
                .or_else(|| v.get("model_id"))
                .and_then(|x| x.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return Some(m.to_string());
            }
        }
    }
    None
}

/// Health probe status for an external sandbox or companion CLI tool.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolHealth {
    /// Tool or binary name (for example `"nono"`, `"cargo-deny"`, `"git"`).
    pub name: String,
    /// Whether the tool was found on `PATH` (or system path for `sandbox-exec`).
    pub installed: bool,
    /// Whether the tool passed its offline self-test or version check.
    pub operational: bool,
    /// Sanitized diagnostic detail describing tool status.
    pub detail: String,
}

/// Test-count summary scanned for a single workspace member crate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrateTestStat {
    /// Directory/crate name under `crates/`, `adapters/`, or `tests/`.
    pub name: String,
    /// Repository-relative path to the crate directory.
    pub path: String,
    /// Number of `#[test]` occurrences detected in Rust source files.
    pub test_fn_count: usize,
}

/// Prioritized read-only improvement recommendation emitted by `ev-loop`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BacklogItem {
    /// Stable identifier (for example `"deps/osv-vulns"` or `"hygiene/cargo-fmt"`).
    pub id: String,
    /// Severity tier (`"P0"`, `"P1"`, or `"P2"`).
    pub priority: String,
    /// Functional category (`"security"`, `"deps"`, `"sandbox"`, `"hygiene"`, etc.).
    pub category: String,
    /// Short actionable summary of the finding.
    pub title: String,
    /// Observed evidence supporting this item.
    pub evidence: String,
    /// Suggested remediation step for a human maintainer.
    pub suggested_action: String,
    /// Whether executing the suggested change requires explicit human approval.
    pub requires_human_approval: bool,
    /// Trust classification of the underlying evidence (`"trusted_host_tool"` or `"untrusted_data"`).
    pub trust: String,
}

/// Point-in-time self-audit snapshot persisted to `history.jsonl`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SelfSnapshot {
    /// Snapshot schema version (`"0.1"`).
    pub schema_version: String,
    /// RFC 3339 UTC timestamp when the inspection completed.
    pub timestamp: String,
    /// Short Git `HEAD` commit hash, or `"unknown"`.
    pub git_head: String,
    /// Probed sandbox and CLI tool health entries.
    pub tools: Vec<ToolHealth>,
    /// Workspace member test-count statistics.
    pub crates: Vec<CrateTestStat>,
    /// Whether `cargo deny check` succeeded.
    pub cargo_deny_ok: bool,
    /// Count of duplicate crate family warnings reported by `cargo deny`.
    pub cargo_deny_duplicates: usize,
    /// Number of vulnerabilities reported by `osv-scanner`, or `None` if skipped/unavailable.
    pub osv_vuln_count: Option<usize>,
    /// Total human review decisions parsed from `decisions.jsonl`.
    pub total_decisions: usize,
    /// Mean human review time in minutes across timed decisions, if any.
    pub avg_human_review_minutes: Option<f64>,
    /// Count of candidate facts marked stale by anchor drift checks.
    pub stale_facts: usize,
    /// Count of candidate facts awaiting human approval.
    pub unapproved_facts: usize,
    /// Subset of `unapproved_facts` still tagged `untrusted_data`.
    #[serde(default)]
    pub unapproved_untrusted_facts: usize,
    /// Rate-card verification status across decisions and ledger records.
    #[serde(default)]
    pub rate_card_verified: Option<bool>,
    /// CI workflow readiness status.
    #[serde(default)]
    pub workflow: Option<WorkflowHealth>,
    /// Active model identifier observed during this snapshot.
    #[serde(default)]
    pub model_id: Option<String>,
    /// Effective `decisions.jsonl` path used for this snapshot.
    #[serde(default)]
    pub decisions_path_used: Option<String>,
    /// Warning if legacy `out/decisions.jsonl` drift was detected.
    #[serde(default)]
    pub decisions_drift_warning: Option<String>,
    /// Outcome of `cargo fmt --all --check`, or `None` if skipped/unavailable.
    #[serde(default)]
    pub fmt_ok: Option<bool>,
    /// Path dependencies lacking explicit `version` or `workspace = true`.
    #[serde(default)]
    pub wildcard_path_deps: Vec<String>,
    /// Status of `out/evidence.json`, if present.
    #[serde(default)]
    pub out_bundle_status: Option<String>,
    /// Whether this snapshot ran in offline mode.
    #[serde(default)]
    pub offline_mode: bool,
    /// Prioritized backlog items derived from this snapshot.
    pub backlog: Vec<BacklogItem>,
}

/// Difference between the previous and current [`SelfSnapshot`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotDelta {
    /// Backlog item IDs newly introduced in the current snapshot.
    pub new_items: Vec<String>,
    /// Backlog item IDs resolved since the previous snapshot.
    pub resolved_items: Vec<String>,
    /// Change in count of operational tools (`curr - prev`).
    pub tools_operational_delta: i64,
    /// Change in OSV vulnerability count (`curr - prev`), when both are known.
    pub osv_vuln_delta: Option<i64>,
}

// Host diagnostics always use the built-in offline profile. Test each adapter
// explicitly so a working fallback cannot mask a broken installation.
fn probe_sandboxes(
    installed: impl Fn(&str) -> bool,
    mut self_test: impl FnMut(SandboxBackend, &Policy) -> Result<(), ExecError>,
) -> Vec<ToolHealth> {
    let policy = Policy::default_offline();
    let mut out = Vec::new();
    for (name, backend) in [
        ("nono", SandboxBackend::Nono),
        ("srt", SandboxBackend::Srt),
        ("sandbox-exec", SandboxBackend::Seatbelt),
        ("container", SandboxBackend::AppleContainer),
        ("firecracker", SandboxBackend::Firecracker),
    ] {
        let present = match backend {
            SandboxBackend::Seatbelt => {
                cfg!(target_os = "macos") && installed("/usr/bin/sandbox-exec")
            }
            SandboxBackend::AppleContainer => cfg!(target_os = "macos") && installed("container"),
            SandboxBackend::Firecracker => {
                cfg!(target_os = "linux") && installed("/dev/kvm") && installed("firecracker")
            }
            SandboxBackend::Nono | SandboxBackend::Srt | SandboxBackend::None => installed(name),
        };
        let (operational, detail) = if present {
            match self_test(backend, &policy) {
                Ok(()) => (true, "ev-exec offline self-test passed".into()),
                Err(err) => {
                    // Runner errors may include raw tool stderr or private host paths.
                    let reason = match err {
                        ExecError::NestedSandbox(_) => "run ev-loop outside the sandbox",
                        ExecError::NoSandboxBackend(_) => "check backend installation and version",
                        ExecError::PolicyDenied(_) => "policy denied the probe, check the backend version and offline requirements",
                        ExecError::InvalidPlan(_) => "invalid self-test plan",
                        ExecError::Io(_) => "check sandbox startup and isolation on this host",
                    };
                    (
                        false,
                        format!(
                            "ev-exec self-test failed (exit {}): {reason}",
                            err.exit_code().as_i32()
                        ),
                    )
                }
            }
        } else {
            (false, "not installed".into())
        };
        out.push(ToolHealth {
            name: name.into(),
            installed: present,
            operational,
            detail,
        });
    }
    out
}

/// Probe local sandbox backends (`nono`, `srt`, `sandbox-exec`) via `ev-exec` offline
/// self-tests and check companion security/build CLI tools on `PATH`.
pub fn probe_tools() -> Vec<ToolHealth> {
    let mut out = probe_sandboxes(
        |name| {
            if name == "/dev/kvm" {
                Path::new(name).exists()
            } else {
                command_exists(name)
            }
        },
        self_test_sandbox,
    );
    let specs: &[(&str, &[&str])] = &[
        ("gitleaks", &["version"]),
        ("semgrep", &["--version"]),
        ("osv-scanner", &["--version"]),
        ("cargo-deny", &["deny", "--version"]),
        ("cargo-mutants", &["mutants", "--version"]),
        ("difft", &["--version"]),
        ("cosign", &["version"]),
        ("rustc", &["--version"]),
        ("git", &["--version"]),
    ];

    for &(name, args) in specs {
        let bin = if name == "cargo-deny" || name == "cargo-mutants" {
            "cargo"
        } else {
            name
        };
        if !command_exists(name) {
            out.push(ToolHealth {
                name: name.into(),
                installed: false,
                operational: false,
                detail: "not installed".into(),
            });
            continue;
        }
        let (operational, detail) = match Command::new(bin).args(args).output() {
            Ok(o) if o.status.success() => {
                let stdout = String::from_utf8_lossy(&o.stdout);
                let detail = extract_tool_version_line(name, &stdout);
                (true, detail)
            }
            Ok(o) => (false, format!("exited {:?}", o.status.code())),
            Err(e) => (false, format!("exec error: {e}")),
        };
        out.push(ToolHealth {
            name: name.into(),
            installed: true,
            operational,
            detail,
        });
    }
    out
}

fn extract_tool_version_line(tool: &str, stdout: &str) -> String {
    if tool == "cosign" {
        if let Some(ver) = stdout
            .lines()
            .map(str::trim)
            .find(|line| line.starts_with("GitVersion:"))
        {
            return ver.split_whitespace().collect::<Vec<_>>().join(" ");
        }
        if let Some(line) = stdout
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty() && line.chars().any(|c| c.is_ascii_alphanumeric()))
        {
            return line.to_string();
        }
    }
    stdout.lines().next().unwrap_or("ok").trim().to_string()
}

/// Scan `crates/`, `adapters/`, and `tests/` under `repo` and count `#[test]` functions per crate.
pub fn scan_crate_tests(repo: &Path) -> Vec<CrateTestStat> {
    let mut stats = Vec::new();
    for root_name in ["crates", "adapters", "tests"] {
        let root = repo.join(root_name);
        if !root.is_dir() {
            continue;
        }
        let Ok(entries) = fs::read_dir(&root) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.join("Cargo.toml").is_file() {
                continue;
            }
            let name = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("unknown")
                .to_string();
            let mut count = 0usize;
            for w in walkdir::WalkDir::new(&path).into_iter().flatten() {
                if w.path().extension().and_then(|e| e.to_str()) == Some("rs") {
                    if let Ok(content) = fs::read_to_string(w.path()) {
                        count += content.matches("#[test]").count();
                    }
                }
            }
            stats.push(CrateTestStat {
                name,
                path: path
                    .strip_prefix(repo)
                    .unwrap_or(&path)
                    .display()
                    .to_string(),
                test_fn_count: count,
            });
        }
    }
    stats.sort_by(|a, b| a.name.cmp(&b.name));
    stats
}

/// Run `cargo fmt --all --check` for `repo` and return `Some(passed)`, or `None` if unavailable.
pub fn check_cargo_fmt(repo: &Path) -> Option<bool> {
    let manifest = repo.join("Cargo.toml");
    if !manifest.is_file() || !command_exists("cargo") {
        return None;
    }
    let out = Command::new("cargo")
        .arg("fmt")
        .arg("--manifest-path")
        .arg(manifest)
        .args(["--all", "--check"])
        .output()
        .ok()?;
    Some(out.status.success())
}

fn collect_wildcard_deps_in_table(
    rel_toml: &str,
    section: &str,
    table: &toml::map::Map<String, toml::Value>,
    out: &mut Vec<String>,
) {
    for (dep_name, val) in table {
        let Some(spec) = val.as_table() else {
            continue;
        };
        if !spec.contains_key("path") {
            continue;
        }
        let uses_workspace = spec.get("workspace").and_then(|v| v.as_bool()) == Some(true);
        let has_version = spec
            .get("version")
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.trim().is_empty());
        if !uses_workspace && !has_version {
            out.push(format!("{rel_toml}:{section}.{dep_name}"));
        }
    }
}

/// Find local `path` dependencies across workspace manifests lacking `version` or `workspace = true`.
pub fn find_wildcard_path_deps(repo: &Path) -> Vec<String> {
    let mut manifests = Vec::new();
    let root_toml = repo.join("Cargo.toml");
    if root_toml.is_file() {
        manifests.push(root_toml);
    }
    for root_name in ["crates", "adapters", "tests"] {
        let dir = repo.join(root_name);
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let m = entry.path().join("Cargo.toml");
                if m.is_file() {
                    manifests.push(m);
                }
            }
        }
    }

    let mut out = Vec::new();
    for path in manifests {
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(doc) = toml::from_str::<toml::Value>(&raw) else {
            continue;
        };
        let rel = path
            .strip_prefix(repo)
            .unwrap_or(&path)
            .display()
            .to_string();
        for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
            if let Some(tbl) = doc.get(section).and_then(|v| v.as_table()) {
                collect_wildcard_deps_in_table(&rel, section, tbl, &mut out);
            }
        }
        if let Some(ws_deps) = doc
            .get("workspace")
            .and_then(|w| w.get("dependencies"))
            .and_then(|v| v.as_table())
        {
            collect_wildcard_deps_in_table(&rel, "workspace.dependencies", ws_deps, &mut out);
        }
        if let Some(targets) = doc.get("target").and_then(|v| v.as_table()) {
            for (target_cfg, target_val) in targets {
                for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
                    if let Some(tbl) = target_val.get(section).and_then(|v| v.as_table()) {
                        collect_wildcard_deps_in_table(
                            &rel,
                            &format!("target.{target_cfg}.{section}"),
                            tbl,
                            &mut out,
                        );
                    }
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Inspect `<repo>/out/evidence.json` (no-follow + verified) and classify it as
/// `"fresh"`, `"stale"`, `"blocked"`, `"incomplete"`, `"verified"`, or `"invalid: ..."`.
pub fn check_out_bundle_status(repo: &Path) -> Option<String> {
    let ev_path = repo.join("out/evidence.json");
    match fs::symlink_metadata(&ev_path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(e) => return Some(format!("invalid: {e}")),
    }
    let bytes = match ev_exec::read_file_no_follow(&ev_path, 8 * 1024 * 1024) {
        Ok((b, false)) => b,
        Ok((_, true)) => return Some("invalid: evidence exceeds 8 MiB".into()),
        Err(e) => return Some(format!("invalid: {e}")),
    };
    let stmt = match InTotoStatement::verify_bytes(&bytes, 8 * 1024 * 1024, None, None) {
        Ok(s) => s,
        Err(e) => return Some(format!("invalid: {e}")),
    };
    match stmt.predicate.execution.aggregate_verdict {
        Verdict::Blocked => Some("blocked".into()),
        Verdict::Incomplete => Some("incomplete".into()),
        Verdict::Verified => {
            let head_tree = Command::new("git")
                .arg("-C")
                .arg(repo)
                .args(["rev-parse", "HEAD^{tree}"])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
            match head_tree {
                Some(tree) if tree == stmt.predicate.binding.candidate_tree_hash => {
                    Some("fresh".into())
                }
                Some(_) => Some("stale".into()),
                None => Some("verified".into()),
            }
        }
    }
}

fn count_cargo_deny(repo: &Path, offline: bool) -> (bool, usize) {
    let manifest = repo.join("Cargo.toml");
    if !manifest.is_file() {
        return (true, 0);
    }
    if !command_exists("cargo-deny") {
        return (false, 0);
    }
    let mut cmd = Command::new("cargo");
    cmd.arg("deny").arg("--manifest-path").arg(&manifest);
    let deny_cfg = repo.join("deny.toml");
    if deny_cfg.is_file() {
        cmd.arg("--config").arg(&deny_cfg);
    }
    if offline {
        cmd.arg("--offline");
    }
    cmd.args(["check", "--hide-inclusion-graph"]);
    let Ok(out) = cmd.output() else {
        return (false, 0);
    };
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let dups = combined.matches("warning[duplicate]").count();
    (out.status.success(), dups)
}

fn count_osv_vulns(repo: &Path, offline: bool) -> Option<usize> {
    if offline || !command_exists("osv-scanner") {
        return None;
    }
    let mut cmd = Command::new("osv-scanner");
    cmd.args(["scan", "source"]);
    let osv_cfg = repo.join("osv-scanner.toml");
    if osv_cfg.is_file() {
        cmd.arg("--config").arg(osv_cfg);
    }
    cmd.arg("--format=json").arg(repo);
    let out = cmd.output().ok()?;
    let val: Value = serde_json::from_slice(&out.stdout).ok()?;
    let results = val.get("results")?.as_array()?;
    let mut total = 0usize;
    for r in results {
        if let Some(pkgs) = r.get("packages").and_then(|p| p.as_array()) {
            for p in pkgs {
                if let Some(vs) = p.get("vulnerabilities").and_then(|v| v.as_array()) {
                    total += vs.len();
                }
            }
        }
    }
    Some(total)
}

fn read_decisions_summary(path: &Path) -> ev_contract::reviews::DecisionStats {
    let Ok((bytes, false)) = ev_exec::read_file_no_follow(path, 4 * 1_048_576) else {
        return Default::default();
    };
    std::str::from_utf8(&bytes)
        .ok()
        .and_then(|s| ev_contract::reviews::DecisionStats::parse(s).ok())
        .unwrap_or_default()
}

fn read_facts_summary_multi(paths: &[PathBuf]) -> (usize, usize, usize) {
    let mut stale = 0usize;
    let mut unapproved = 0usize;
    let mut unapproved_untrusted = 0usize;
    for path in paths {
        if !path.is_file() {
            continue;
        }
        let Ok(text) = fs::read_to_string(path) else {
            continue;
        };
        let Ok(v) = serde_json::from_str::<Value>(&text) else {
            continue;
        };
        let Some(arr) = v.get("facts").and_then(|f| f.as_array()) else {
            continue;
        };
        for f in arr {
            if f.get("stale").and_then(|b| b.as_bool()) == Some(true) {
                stale += 1;
            }
            if f.get("approved_by_human").and_then(|b| b.as_bool()) != Some(true) {
                unapproved += 1;
                let trust = f
                    .get("trust")
                    .and_then(|t| t.as_str())
                    .unwrap_or("untrusted_data");
                if trust == "untrusted_data" {
                    unapproved_untrusted += 1;
                }
            }
        }
    }
    (stale, unapproved, unapproved_untrusted)
}

fn git_head(repo: &Path) -> String {
    Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["rev-parse", "--short", "HEAD"])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".into())
}

/// Build a prioritized improvement backlog from core health metrics using default [`EcosystemChecks`].
#[allow(clippy::too_many_arguments)]
pub fn build_backlog(
    tools: &[ToolHealth],
    crates: &[CrateTestStat],
    cargo_deny_ok: bool,
    cargo_deny_duplicates: usize,
    osv_vuln_count: Option<usize>,
    paired_prs: usize,
    stale_facts: usize,
    unapproved_facts: usize,
) -> Vec<BacklogItem> {
    build_backlog_with_ecosystem(
        tools,
        crates,
        cargo_deny_ok,
        cargo_deny_duplicates,
        osv_vuln_count,
        paired_prs,
        stale_facts,
        unapproved_facts,
        &EcosystemChecks::default(),
    )
}

/// Build a prioritized improvement backlog from core health metrics and [`EcosystemChecks`].
#[allow(clippy::too_many_arguments)]
pub fn build_backlog_with_ecosystem(
    tools: &[ToolHealth],
    crates: &[CrateTestStat],
    cargo_deny_ok: bool,
    cargo_deny_duplicates: usize,
    osv_vuln_count: Option<usize>,
    paired_prs: usize,
    stale_facts: usize,
    unapproved_facts: usize,
    eco: &EcosystemChecks,
) -> Vec<BacklogItem> {
    let mut items = Vec::new();

    if let Some(v) = osv_vuln_count {
        if v > 0 {
            items.push(BacklogItem {
                id: "deps/osv-vulns".into(),
                priority: "P0".into(),
                category: "security".into(),
                title: format!("Fix {v} known OSV dependency vulnerability(ies)"),
                evidence: format!("osv-scanner reported {v} vulnerability(ies) in Cargo.lock"),
                suggested_action: "Run `osv-scanner scan source .`, update affected crates, re-run `cargo deny check` and tests.".into(),
                requires_human_approval: true,
                trust: "trusted_host_tool".into(),
            });
        }
    }

    if !cargo_deny_ok {
        items.push(BacklogItem {
            id: "deps/cargo-deny-fail".into(),
            priority: "P0".into(),
            category: "deps".into(),
            title: "Resolve cargo-deny check failure".into(),
            evidence: "cargo deny check exited non-zero".into(),
            suggested_action:
                "Run `cargo deny check` and upgrade/resolve flagged advisories, bans, or licenses."
                    .into(),
            requires_human_approval: true,
            trust: "trusted_host_tool".into(),
        });
    }

    for t in tools {
        if t.installed && !t.operational {
            items.push(BacklogItem {
                id: format!("tool/degraded/{}", t.name),
                priority: "P1".into(),
                category: "sandbox".into(),
                title: format!("Restore operational health of `{}`", t.name),
                evidence: t.detail.clone(),
                suggested_action: format!("Inspect `{}` host prerequisites or keep fallback backend active in policy.toml.", t.name),
                requires_human_approval: true,
                trust: "untrusted_data".into(),
            });
        }
    }

    for c in crates {
        if c.test_fn_count == 0 {
            items.push(BacklogItem {
                id: format!("tests/empty/{}", c.name),
                priority: "P1".into(),
                category: "test_gap".into(),
                title: format!("Add unit/integration tests for `{}`", c.name),
                evidence: format!("{} has 0 `#[test]` functions", c.path),
                suggested_action: format!(
                    "Add focused tests in {}/src/lib.rs or {}/tests/ covering core failure paths.",
                    c.path, c.path
                ),
                requires_human_approval: false,
                trust: "trusted_host_tool".into(),
            });
        }
    }

    if stale_facts > 0 {
        items.push(BacklogItem {
            id: "memory/stale-facts".into(),
            priority: "P1".into(),
            category: "memory".into(),
            title: format!("Re-verify or prune {stale_facts} stale fact(s)"),
            evidence: format!("{stale_facts} fact(s) failed anchor hash verification"),
            suggested_action: "Review drifted anchors and either update or remove stale facts before exporting context_pack.json.".into(),
            requires_human_approval: true,
            trust: "untrusted_data".into(),
        });
    }

    if unapproved_facts > 0 {
        let untrusted_note = if eco.unapproved_untrusted_facts > 0 {
            format!(
                " ({} tagged untrusted_data)",
                eco.unapproved_untrusted_facts
            )
        } else {
            String::new()
        };
        items.push(BacklogItem {
            id: "memory/unapproved-facts".into(),
            priority: "P2".into(),
            category: "memory".into(),
            title: format!("Review {unapproved_facts} pending unapproved fact(s)"),
            evidence: format!(
                "{unapproved_facts} candidate fact(s){untrusted_note} waiting for human sign-off"
            ),
            suggested_action:
                "Inspect candidate facts and approve valid ones via `ev-record approve-fact`."
                    .into(),
            requires_human_approval: true,
            trust: "untrusted_data".into(),
        });
    }

    if let Some(ref wf) = eco.workflow {
        if !wf.active_exists && wf.draft_exists {
            items.push(BacklogItem {
                id: "ci/workflow-draft-only".into(),
                priority: "P1".into(),
                category: "ci".into(),
                title: "Promote draft ci/verify-and-attest.yml to .github/workflows/".into(),
                evidence: wf.detail.clone(),
                suggested_action: "Copy/review `ci/verify-and-attest.yml` into `.github/workflows/verify-and-attest.yml` and confirm CI signing permissions.".into(),
                requires_human_approval: true,
                trust: "trusted_host_tool".into(),
            });
        } else if !wf.active_exists && !wf.draft_exists {
            items.push(BacklogItem {
                id: "ci/workflow-missing".into(),
                priority: "P2".into(),
                category: "ci".into(),
                title: "Add .github/workflows/verify-and-attest.yml CI workflow".into(),
                evidence: wf.detail.clone(),
                suggested_action: "Create `.github/workflows/verify-and-attest.yml` for GitHub Artifact Attestations.".into(),
                requires_human_approval: true,
                trust: "trusted_host_tool".into(),
            });
        }
    }

    if let Some(ref drift) = eco.decisions_drift_warning {
        items.push(BacklogItem {
            id: "paths/decisions-legacy-drift".into(),
            priority: "P2".into(),
            category: "hygiene".into(),
            title: "Consolidate legacy decisions.jsonl path to ./.ev-state/decisions.jsonl".into(),
            evidence: drift.clone(),
            suggested_action: "Merge any entries from `./out/decisions.jsonl` into `./.ev-state/decisions.jsonl` and remove the legacy file.".into(),
            requires_human_approval: true,
            trust: "trusted_host_tool".into(),
        });
    }

    if eco.rate_card_verified == Some(false) {
        items.push(BacklogItem {
            id: "roi/rate-card-unverified".into(),
            priority: "P2".into(),
            category: "roi".into(),
            title: "Verify provider rate card before trusting USD ROI figures".into(),
            evidence: "one or more ledger/decision entries have rate_card_verified=false".into(),
            suggested_action: "Confirm current provider pricing, update the pinned rate card SHA-256, and re-run ROI reporting.".into(),
            requires_human_approval: true,
            trust: "trusted_host_tool".into(),
        });
    } else if eco.workflow.is_some() && eco.rate_card_verified.is_none() {
        items.push(BacklogItem {
            id: "roi/rate-card-unverified".into(),
            priority: "P2".into(),
            category: "roi".into(),
            title: "Record verified rate_card_verified flag in ROI ledger".into(),
            evidence: "no ledger/decision entry declares rate_card_verified=true".into(),
            suggested_action: "Verify provider pricing and record `rate_card_verified` in `.ev-state/ledger.jsonl` before citing cost ROI.".into(),
            requires_human_approval: false,
            trust: "trusted_host_tool".into(),
        });
    }

    if let (Some(prev), Some(curr)) = (&eco.prev_model_id, &eco.curr_model_id) {
        if prev != curr {
            items.push(BacklogItem {
                id: "eval/harness-deletion-ablation".into(),
                priority: "P2".into(),
                category: "ablation".into(),
                title: "Run Bitter-Lesson harness-deletion ablation on new frontier model".into(),
                evidence: format!("model_id changed from '{prev}' to '{curr}'"),
                suggested_action: format!(
                    "Run a Freehand-style ablation deleting optional harness scaffolding on the val split to test what '{curr}' still needs."
                ),
                requires_human_approval: false,
                trust: "trusted_host_tool".into(),
            });
        }
    }

    if eco.fmt_ok == Some(false) {
        items.push(BacklogItem {
            id: "hygiene/cargo-fmt".into(),
            priority: "P0".into(),
            category: "hygiene".into(),
            title: "Format Rust workspace with cargo fmt".into(),
            evidence: "`cargo fmt --all --check` failed".into(),
            suggested_action: "Run `cargo fmt --all` and re-run `cargo fmt --all --check`.".into(),
            requires_human_approval: false,
            trust: "trusted_host_tool".into(),
        });
    }

    if !eco.wildcard_path_deps.is_empty() {
        items.push(BacklogItem {
            id: "deps/wildcard-path-deps".into(),
            priority: "P0".into(),
            category: "deps".into(),
            title: format!(
                "Pin version or workspace inheritance on {} path dependency(ies)",
                eco.wildcard_path_deps.len()
            ),
            evidence: eco.wildcard_path_deps.join(", "),
            suggested_action:
                "Add `version = \"0.1.0\"` or `.workspace = true` to each local path dependency."
                    .into(),
            requires_human_approval: true,
            trust: "trusted_host_tool".into(),
        });
    }

    if let Some(ref status) = eco.out_bundle_status {
        if status != "fresh" && status != "verified" {
            items.push(BacklogItem {
                id: "verify/out-bundle-stale".into(),
                priority: "P1".into(),
                category: "verification".into(),
                title: "Refresh out/evidence.json verification bundle".into(),
                evidence: format!("out/evidence.json status is `{status}`"),
                suggested_action: "Run `ev self-verify` or `ev verify` to produce a verified bundle matching HEAD.".into(),
                requires_human_approval: false,
                trust: "trusted_host_tool".into(),
            });
        }
    }

    if cargo_deny_duplicates > 0 {
        items.push(BacklogItem {
            id: "deps/duplicates".into(),
            priority: "P2".into(),
            category: "deps".into(),
            title: format!("Trim {cargo_deny_duplicates} duplicate transitive crate family(ies)"),
            evidence: format!("cargo-deny reported {cargo_deny_duplicates} duplicate crate warnings"),
            suggested_action: "Align major versions (e.g. getrandom/thiserror/tempfile) when updating dependencies.".into(),
            requires_human_approval: true,
            trust: "trusted_host_tool".into(),
        });
    }

    if paired_prs < 5 {
        items.push(BacklogItem {
            id: "roi/collect-baseline".into(),
            priority: "P2".into(),
            category: "roi".into(),
            title: "Collect paired ROI review comparisons".into(),
            evidence: format!("{paired_prs} distinct PRs with paired review times (target >= 5)"),
            suggested_action: "Run `ev decide --pr ... --minutes ... --baseline-minutes ...` on real PRs to build empirical baseline comparisons.".into(),
            requires_human_approval: false,
            trust: "trusted_host_tool".into(),
        });
    }

    items
}

/// Configuration for [`inspect_repo_with_config`].
#[derive(Debug, Clone, Default)]
pub struct InspectConfig<'a> {
    /// Explicit `decisions.jsonl` path override.
    pub decisions: Option<&'a Path>,
    /// Owner-owned P6b facts directory override (`<facts_dir>/facts.json`).
    pub facts_dir: Option<&'a Path>,
    /// Explicit `facts.json` file path override.
    pub facts: Option<&'a Path>,
    /// Current model identifier override for ablation reminders.
    pub model_id: Option<&'a str>,
    /// Previous model identifier from prior snapshot history.
    pub prev_model_id: Option<&'a str>,
    /// Skip online vulnerability lookups (`osv-scanner`) and pass `--offline` to `cargo deny`.
    pub offline: bool,
}

/// Inspect `repo` with explicit `decisions_log` and `facts_store` paths.
pub fn inspect_repo(repo: &Path, decisions_log: &Path, facts_store: &Path) -> SelfSnapshot {
    inspect_repo_with_options(
        repo,
        Some(decisions_log),
        None,
        Some(facts_store),
        None,
        None,
    )
}

/// Inspect `repo` with optional path and model overrides (online mode).
pub fn inspect_repo_with_options(
    repo: &Path,
    decisions_opt: Option<&Path>,
    facts_dir_opt: Option<&Path>,
    facts_opt: Option<&Path>,
    model_id_override: Option<&str>,
    prev_model_id: Option<&str>,
) -> SelfSnapshot {
    inspect_repo_with_config(
        repo,
        InspectConfig {
            decisions: decisions_opt,
            facts_dir: facts_dir_opt,
            facts: facts_opt,
            model_id: model_id_override,
            prev_model_id,
            offline: false,
        },
    )
}

/// Run a read-only repository self-audit according to `cfg` and return a [`SelfSnapshot`].
pub fn inspect_repo_with_config(repo: &Path, cfg: InspectConfig<'_>) -> SelfSnapshot {
    let tools = probe_tools();
    let crates = scan_crate_tests(repo);
    let (cargo_deny_ok, cargo_deny_duplicates) = count_cargo_deny(repo, cfg.offline);
    let osv_vuln_count = count_osv_vulns(repo, cfg.offline);
    let fmt_ok = check_cargo_fmt(repo);
    let wildcard_path_deps = find_wildcard_path_deps(repo);
    let out_bundle_status = check_out_bundle_status(repo);

    let resolved_decisions = resolve_decisions_path(repo, cfg.decisions);
    let stats = read_decisions_summary(&resolved_decisions.path);

    let xdg = std::env::var("XDG_DATA_HOME").ok();
    let home = std::env::var("HOME").ok();
    let facts_paths = resolve_facts_paths(
        repo,
        cfg.facts_dir,
        cfg.facts,
        xdg.as_deref(),
        home.as_deref(),
    );
    let (stale_facts, unapproved_facts, unapproved_untrusted_facts) =
        read_facts_summary_multi(&facts_paths);

    let workflow = check_ci_workflow(repo);
    let ledger_path = repo.join(DEFAULT_LEDGER_REL);
    let rate_card_verified = check_rate_card_verified(&resolved_decisions.path, Some(&ledger_path));
    let env_model_id = std::env::var("EV_MODEL_ID")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let curr_model_id = cfg
        .model_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .or(env_model_id)
        .or_else(|| read_latest_model_id(&resolved_decisions.path, Some(&ledger_path)));

    let eco = EcosystemChecks {
        decisions_drift_warning: resolved_decisions.legacy_drift_warning.clone(),
        workflow: Some(workflow.clone()),
        unapproved_untrusted_facts,
        rate_card_verified,
        prev_model_id: cfg.prev_model_id.map(String::from),
        curr_model_id: curr_model_id.clone(),
        facts_paths_checked: facts_paths
            .iter()
            .map(|p| p.display().to_string())
            .collect(),
        fmt_ok,
        wildcard_path_deps: wildcard_path_deps.clone(),
        out_bundle_status: out_bundle_status.clone(),
        offline_mode: cfg.offline,
    };
    let backlog = build_backlog_with_ecosystem(
        &tools,
        &crates,
        cargo_deny_ok,
        cargo_deny_duplicates,
        osv_vuln_count,
        stats.paired_prs,
        stale_facts,
        unapproved_facts,
        &eco,
    );

    SelfSnapshot {
        schema_version: "0.1".into(),
        timestamp: now_rfc3339(),
        git_head: git_head(repo),
        tools,
        crates,
        cargo_deny_ok,
        cargo_deny_duplicates,
        osv_vuln_count,
        total_decisions: stats.total,
        avg_human_review_minutes: stats.avg_human_review_minutes,
        stale_facts,
        unapproved_facts,
        unapproved_untrusted_facts,
        rate_card_verified,
        workflow: Some(workflow),
        model_id: curr_model_id,
        decisions_path_used: Some(resolved_decisions.path.display().to_string()),
        decisions_drift_warning: resolved_decisions.legacy_drift_warning,
        fmt_ok,
        wildcard_path_deps,
        out_bundle_status,
        offline_mode: cfg.offline,
        backlog,
    }
}

/// Evaluate a self-audit snapshot into an exact reserved exit code (`0`, `10`, `30`, or `40`).
/// Returns `Pass` (`0`) only when zero P0 blockers exist:
/// - `cargo_deny_ok == true`
/// - `wildcard_path_deps.is_empty()`
/// - `fmt_ok != Some(false)`
/// - `osv_vuln_count == Some(0)` (or `None` when `offline == true`)
/// - required sandbox backend (from `<repo>/policy.toml` or any operational fallback) is healthy.
pub fn evaluate_self_audit(repo: &Path, snap: &SelfSnapshot, offline: bool) -> ExitCode {
    let mut codes: Vec<ExitCode> = Vec::new();

    // Check required sandbox health against repo policy.toml (if present).
    let policy_path = repo.join("policy.toml");
    let policy_res = match fs::symlink_metadata(&policy_path) {
        Ok(_) => ev_exec::read_file_no_follow(&policy_path, 1_048_576)
            .map_err(|e| e.exit_code())
            .and_then(|(bytes, truncated)| {
                if truncated {
                    Err(ExitCode::PolicyDenied)
                } else {
                    std::str::from_utf8(&bytes)
                        .map_err(|_| ExitCode::PolicyDenied)
                        .and_then(|s| Policy::from_toml_str(s).map_err(|_| ExitCode::PolicyDenied))
                }
            }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Policy::default_offline()),
        Err(_) => Err(ExitCode::InfraError),
    };
    match policy_res {
        Err(code) => codes.push(code),
        Ok(policy) => {
            if policy_path.is_file() {
                let req_tool = match policy.sandbox.backend.as_str() {
                    "nono" => Some("nono"),
                    "srt" => Some("srt"),
                    "seatbelt" => Some("sandbox-exec"),
                    "apple_container" => Some("container"),
                    "firecracker" => Some("firecracker"),
                    "none" if policy.sandbox.allow_unsafe_no_sandbox => None,
                    "none" => {
                        codes.push(ExitCode::PolicyDenied);
                        None
                    }
                    _ => {
                        codes.push(ExitCode::PolicyDenied);
                        None
                    }
                };
                if let Some(tool_name) = req_tool {
                    let healthy = snap
                        .tools
                        .iter()
                        .any(|t| t.name == tool_name && t.installed && t.operational);
                    if !healthy {
                        codes.push(ExitCode::InfraError);
                    }
                }
            } else {
                let any_op = snap.tools.iter().any(|t| {
                    matches!(t.name.as_str(), "nono" | "srt" | "sandbox-exec") && t.operational
                });
                let any_degraded = snap.tools.iter().any(|t| {
                    matches!(t.name.as_str(), "nono" | "srt" | "sandbox-exec")
                        && t.installed
                        && !t.operational
                });
                if !any_op || any_degraded {
                    codes.push(ExitCode::InfraError);
                }
            }
        }
    }

    if !snap.cargo_deny_ok {
        let missing_deny = snap
            .tools
            .iter()
            .any(|t| t.name == "cargo-deny" && !t.installed);
        codes.push(if missing_deny {
            ExitCode::InfraError
        } else {
            ExitCode::CandidateFailed
        });
    }

    match snap.osv_vuln_count {
        Some(v) if v > 0 => codes.push(ExitCode::CandidateFailed),
        None if !offline => codes.push(ExitCode::InfraError),
        _ => {}
    }

    if snap.fmt_ok == Some(false) {
        codes.push(ExitCode::CandidateFailed);
    }

    if !snap.wildcard_path_deps.is_empty() {
        codes.push(ExitCode::CandidateFailed);
    }

    codes
        .into_iter()
        .max_by_key(|c| c.priority())
        .unwrap_or(ExitCode::Pass)
}

/// Compute the [`SnapshotDelta`] between an optional previous [`SelfSnapshot`] and `curr`.
pub fn compute_delta(prev: Option<&SelfSnapshot>, curr: &SelfSnapshot) -> SnapshotDelta {
    let Some(p) = prev else {
        return SnapshotDelta {
            new_items: curr.backlog.iter().map(|i| i.id.clone()).collect(),
            resolved_items: vec![],
            tools_operational_delta: 0,
            osv_vuln_delta: None,
        };
    };
    let prev_ids: BTreeSet<&str> = p.backlog.iter().map(|i| i.id.as_str()).collect();
    let curr_ids: BTreeSet<&str> = curr.backlog.iter().map(|i| i.id.as_str()).collect();
    let new_items = curr_ids
        .difference(&prev_ids)
        .map(|s| (*s).to_string())
        .collect();
    let resolved_items = prev_ids
        .difference(&curr_ids)
        .map(|s| (*s).to_string())
        .collect();
    let p_ops = p.tools.iter().filter(|t| t.operational).count() as i64;
    let c_ops = curr.tools.iter().filter(|t| t.operational).count() as i64;
    let osv_vuln_delta = match (p.osv_vuln_count, curr.osv_vuln_count) {
        (Some(a), Some(b)) => Some(b as i64 - a as i64),
        _ => None,
    };
    SnapshotDelta {
        new_items,
        resolved_items,
        tools_operational_delta: c_ops - p_ops,
        osv_vuln_delta,
    }
}

/// Load historical [`SelfSnapshot`] entries from a `history.jsonl` file.
pub fn load_history(history_path: &Path) -> Result<Vec<SelfSnapshot>> {
    if !history_path.is_file() {
        return Ok(vec![]);
    }
    let text = fs::read_to_string(history_path)?;
    let mut out = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        out.push(serde_json::from_str::<SelfSnapshot>(line)?);
    }
    Ok(out)
}

/// Append `snap` to `<state_dir>/history.jsonl` and atomically write `<state_dir>/backlog.json`.
pub fn persist_snapshot(state_dir: &Path, snap: &SelfSnapshot) -> Result<()> {
    fs::create_dir_all(state_dir)?;
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(state_dir.join("history.jsonl"))?;
    writeln!(f, "{}", serde_json::to_string(snap)?)?;
    ev_exec::fs_safe::write_atomic(
        &state_dir.join("backlog.json"),
        &serde_json::to_vec_pretty(&snap.backlog)?,
        &[],
    )?;
    Ok(())
}

/// Render a human-readable self-audit report summarizing `snap` and `delta`.
pub fn render_report(snap: &SelfSnapshot, delta: &SnapshotDelta) -> String {
    let ops = snap.tools.iter().filter(|t| t.operational).count();
    let inst = snap.tools.iter().filter(|t| t.installed).count();
    let mut out = String::new();
    out.push_str(&format!(
        "evidence-kit self-audit @ {} ({})\n",
        snap.git_head, snap.timestamp
    ));
    out.push_str(&format!(
        "  Tools: {ops}/{inst} installed operational ({} total tracked)\n",
        snap.tools.len()
    ));
    out.push_str(&format!(
        "  Supply chain: cargo-deny={} (dups={}), osv_vulns={}, fmt={}, wildcard_path_deps={}, out_bundle={}\n",
        if snap.cargo_deny_ok { "PASS" } else { "FAIL" },
        snap.cargo_deny_duplicates,
        snap.osv_vuln_count
            .map(|n| n.to_string())
            .unwrap_or_else(|| "n/a".into()),
        match snap.fmt_ok {
            Some(true) => "PASS",
            Some(false) => "FAIL",
            None => "n/a",
        },
        snap.wildcard_path_deps.len(),
        snap.out_bundle_status.as_deref().unwrap_or("absent"),
    ));
    out.push_str(&format!(
        "  ROI & memory: decisions={}, avg_review_min={}, rate_card_verified={}, stale_facts={}, unapproved_facts={} (untrusted_data={})\n",
        snap.total_decisions,
        snap.avg_human_review_minutes
            .map(|v| format!("{v:.1}"))
            .unwrap_or_else(|| "n/a".into()),
        snap.rate_card_verified
            .map(|v| v.to_string())
            .unwrap_or_else(|| "unrecorded".into()),
        snap.stale_facts,
        snap.unapproved_facts,
        snap.unapproved_untrusted_facts
    ));
    if let Some(ref wf) = snap.workflow {
        out.push_str(&format!("  CI workflow: {}\n", wf.detail));
    }
    if let Some(ref drift) = snap.decisions_drift_warning {
        out.push_str(&format!("  WARNING: {drift}\n"));
    }
    if !delta.resolved_items.is_empty() || !delta.new_items.is_empty() {
        out.push_str(&format!(
            "  Delta: +{} new, -{} resolved, tools_op_delta={:+}\n",
            delta.new_items.len(),
            delta.resolved_items.len(),
            delta.tools_operational_delta
        ));
    }
    out.push_str(&format!(
        "  Prioritized backlog ({} items):\n",
        snap.backlog.len()
    ));
    for item in &snap.backlog {
        let gate = if item.requires_human_approval {
            " [human-gate]"
        } else {
            ""
        };
        out.push_str(&format!(
            "    - [{} {}]{gate} {} — {}\n",
            item.priority, item.category, item.title, item.evidence
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_self_tests_track_each_installed_backend_independently() {
        let mut calls = Vec::new();
        let tools = probe_sandboxes(
            |_| true,
            |backend, policy| {
                calls.push(backend);
                assert_eq!(policy.network.worker_egress, "deny");
                assert!(!policy.sandbox.allow_unsafe_no_sandbox);
                if backend == SandboxBackend::Srt {
                    Err(ExecError::Io("private stderr".into()))
                } else {
                    Ok(())
                }
            },
        );
        let mut expected = vec![SandboxBackend::Nono, SandboxBackend::Srt];
        if cfg!(target_os = "macos") {
            expected.push(SandboxBackend::Seatbelt);
            expected.push(SandboxBackend::AppleContainer);
        }
        if cfg!(target_os = "linux") {
            expected.push(SandboxBackend::Firecracker);
        }
        assert_eq!(calls, expected);
        assert!(tools[0].operational);
        assert!(tools[1].installed && !tools[1].operational);
        assert_eq!(tools[2].operational, cfg!(target_os = "macos"));
        assert_eq!(tools[3].name, "container");
        assert_eq!(tools[3].operational, cfg!(target_os = "macos"));
        assert_eq!(tools[4].name, "firecracker");
        assert_eq!(tools[4].operational, cfg!(target_os = "linux"));
        let items = build_backlog(&tools, &[], true, 0, Some(0), 0, 0, 0);
        let degraded: Vec<_> = items
            .iter()
            .filter(|i| i.id.starts_with("tool/degraded/"))
            .collect();
        assert_eq!(degraded.len(), 1);
        assert_eq!(degraded[0].id, "tool/degraded/srt");
        assert_eq!(degraded[0].trust, "untrusted_data");
        assert!(degraded[0].requires_human_approval);
        assert!(degraded[0].evidence.contains("exit 40"));
        assert!(!degraded[0].evidence.contains("private stderr"));
    }

    #[test]
    fn missing_tools_are_skipped_and_refused_probes_are_never_healthy() {
        for err in [
            ExecError::NestedSandbox("nested".into()),
            ExecError::PolicyDenied("denied".into()),
        ] {
            let code = err.exit_code().as_i32();
            let mut failure = Some(err);
            let tools = probe_sandboxes(
                |bin| bin == "nono",
                |backend, _| {
                    assert_eq!(backend, SandboxBackend::Nono);
                    Err(failure.take().unwrap())
                },
            );
            assert!(tools[0].installed && !tools[0].operational);
            assert!(tools[0].detail.contains(&format!("exit {code}")));
            assert!(tools[1..].iter().all(|t| !t.installed && !t.operational));
        }
    }

    #[test]
    fn backlog_prioritizes_vulns_and_zero_test_crates() {
        let tools = vec![ToolHealth {
            name: "nono".into(),
            installed: true,
            operational: false,
            detail: "permission denied".into(),
        }];
        let crates = vec![
            CrateTestStat {
                name: "ev-assemble".into(),
                path: "crates/ev-assemble".into(),
                test_fn_count: 0,
            },
            CrateTestStat {
                name: "ev-contract".into(),
                path: "crates/ev-contract".into(),
                test_fn_count: 16,
            },
        ];
        let items = build_backlog(&tools, &crates, false, 2, Some(1), 1, 1, 1);
        assert!(items
            .iter()
            .any(|i| i.id == "deps/osv-vulns" && i.priority == "P0"));
        assert!(items
            .iter()
            .any(|i| i.id == "deps/cargo-deny-fail" && i.priority == "P0"));
        assert!(items
            .iter()
            .any(|i| i.id == "tool/degraded/nono" && i.requires_human_approval));
        assert!(items.iter().any(|i| i.id == "tests/empty/ev-assemble"));
        assert!(!items.iter().any(|i| i.id == "tests/empty/ev-contract"));
        assert!(items
            .iter()
            .any(|i| i.id == "memory/stale-facts" && i.requires_human_approval));
    }

    #[test]
    fn delta_tracks_resolved_and_new_items() {
        let base = SelfSnapshot {
            schema_version: "0.1".into(),
            timestamp: "2026-12-23T00:00:00Z".into(),
            git_head: "aaa".into(),
            tools: vec![],
            crates: vec![],
            cargo_deny_ok: false,
            cargo_deny_duplicates: 0,
            osv_vuln_count: Some(2),
            total_decisions: 0,
            avg_human_review_minutes: None,
            stale_facts: 0,
            unapproved_facts: 0,
            unapproved_untrusted_facts: 0,
            rate_card_verified: None,
            workflow: None,
            model_id: None,
            decisions_path_used: None,
            decisions_drift_warning: None,
            backlog: vec![BacklogItem {
                id: "deps/osv-vulns".into(),
                priority: "P0".into(),
                category: "security".into(),
                title: "fix".into(),
                evidence: "2".into(),
                suggested_action: "update".into(),
                requires_human_approval: true,
                trust: "trusted_host_tool".into(),
            }],
            ..Default::default()
        };
        let mut curr = base.clone();
        curr.osv_vuln_count = Some(0);
        curr.backlog = vec![BacklogItem {
            id: "roi/collect-baseline".into(),
            priority: "P2".into(),
            category: "roi".into(),
            title: "collect".into(),
            evidence: "0".into(),
            suggested_action: "log".into(),
            requires_human_approval: false,
            trust: "trusted_host_tool".into(),
        }];
        let d = compute_delta(Some(&base), &curr);
        assert_eq!(d.resolved_items, vec!["deps/osv-vulns"]);
        assert_eq!(d.new_items, vec!["roi/collect-baseline"]);
        assert_eq!(d.osv_vuln_delta, Some(-2));
    }

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ev-loop-{label}-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn resolves_legacy_decisions_fallback_and_coexistence_drift() {
        let dir = temp_dir("decisions");
        fs::create_dir_all(dir.join("out")).unwrap();
        let legacy = dir.join("out/decisions.jsonl");
        fs::write(&legacy, "{}\n").unwrap();

        let res = resolve_decisions_path(&dir, None);
        assert_eq!(res.path, legacy);
        assert!(res.used_legacy);
        assert!(res.legacy_drift_warning.unwrap().contains("legacy"));

        // Once primary exists, prefer primary while still warning about legacy drift.
        fs::create_dir_all(dir.join(".ev-state")).unwrap();
        let primary = dir.join(".ev-state/decisions.jsonl");
        fs::write(&primary, "{}\n").unwrap();
        let res2 = resolve_decisions_path(&dir, None);
        assert_eq!(res2.path, primary);
        assert!(!res2.used_legacy);
        assert!(res2.legacy_drift_warning.unwrap().contains("still exists"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn checks_workflow_rate_card_facts_and_harness_deletion_ablation() {
        let dir = temp_dir("eco");
        fs::create_dir_all(dir.join("ci")).unwrap();
        fs::write(dir.join("ci/verify-and-attest.yml"), "name: draft\n").unwrap();
        let wf = check_ci_workflow(&dir);
        assert!(!wf.active_exists);
        assert!(wf.draft_exists);

        let decisions = dir.join("decisions.jsonl");
        fs::write(&decisions, r#"{"rate_card_verified":false}"#).unwrap();
        assert_eq!(check_rate_card_verified(&decisions, None), Some(false));

        let eco = EcosystemChecks {
            decisions_drift_warning: Some("legacy drift".into()),
            workflow: Some(wf),
            unapproved_untrusted_facts: 2,
            rate_card_verified: Some(false),
            prev_model_id: Some("model-v1".into()),
            curr_model_id: Some("model-v2".into()),
            facts_paths_checked: vec![],
            ..Default::default()
        };
        let items = build_backlog_with_ecosystem(&[], &[], true, 0, Some(0), 2, 0, 2, &eco);
        assert!(items.iter().any(|i| i.id == "ci/workflow-draft-only"));
        assert!(items.iter().any(|i| i.id == "paths/decisions-legacy-drift"));
        assert!(items.iter().any(|i| i.id == "roi/rate-card-unverified"));
        assert!(items.iter().any(|i| i.id == "roi/collect-baseline"));
        assert!(items
            .iter()
            .any(|i| i.id == "memory/unapproved-facts" && i.evidence.contains("untrusted_data")));
        assert!(items
            .iter()
            .any(|i| i.id == "eval/harness-deletion-ablation"
                && i.evidence.contains("model-v1")
                && i.evidence.contains("model-v2")));

        // Active workflow clears draft-only warning.
        fs::create_dir_all(dir.join(".github/workflows")).unwrap();
        fs::write(
            dir.join(".github/workflows/verify-and-attest.yml"),
            "name: active\n",
        )
        .unwrap();
        let wf_active = check_ci_workflow(&dir);
        assert!(wf_active.active_exists);

        // Facts path resolution covers XDG P6b dir + repo .ev-state/facts.json.
        let paths = resolve_facts_paths(&dir, None, None, Some("/xdg"), Some("/home/u"));
        assert_eq!(paths.len(), 2);
        assert_eq!(
            paths[0],
            PathBuf::from("/xdg/evidence-kit/facts/facts.json")
        );
        assert_eq!(paths[1], dir.join(".ev-state/facts.json"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn scans_tests_dir_detects_wildcard_deps_and_evaluates_strict_exit_codes() {
        let dir = temp_dir("strict");
        fs::create_dir_all(dir.join("tests/adversarial/tests")).unwrap();
        fs::write(
            dir.join("tests/adversarial/Cargo.toml"),
            "[package]\nname = \"adversarial\"\nversion = \"0.1.0\"\n[dependencies]\nev = { path = \"../../crates/ev\" }\n",
        )
        .unwrap();
        fs::write(
            dir.join("tests/adversarial/tests/redteam.rs"),
            "#[test]\nfn s1() {}\n",
        )
        .unwrap();
        let scanned = scan_crate_tests(&dir);
        assert_eq!(scanned.len(), 1);
        assert_eq!(scanned[0].name, "adversarial");
        assert_eq!(scanned[0].test_fn_count, 1);

        let wild = find_wildcard_path_deps(&dir);
        assert_eq!(wild, vec!["tests/adversarial/Cargo.toml:dependencies.ev"]);

        let clean_snap = SelfSnapshot {
            tools: vec![
                ToolHealth {
                    name: "nono".into(),
                    installed: true,
                    operational: true,
                    detail: "ok".into(),
                },
                ToolHealth {
                    name: "cargo-deny".into(),
                    installed: true,
                    operational: true,
                    detail: "ok".into(),
                },
            ],
            cargo_deny_ok: true,
            osv_vuln_count: Some(0),
            fmt_ok: Some(true),
            wildcard_path_deps: vec![],
            ..Default::default()
        };
        assert_eq!(
            evaluate_self_audit(&dir, &clean_snap, false),
            ExitCode::Pass
        );

        let mut offline_snap = clean_snap.clone();
        offline_snap.osv_vuln_count = None;
        assert_eq!(
            evaluate_self_audit(&dir, &offline_snap, true),
            ExitCode::Pass
        );
        assert_eq!(
            evaluate_self_audit(&dir, &offline_snap, false),
            ExitCode::InfraError
        );

        let mut fmt_bad = clean_snap.clone();
        fmt_bad.fmt_ok = Some(false);
        assert_eq!(
            evaluate_self_audit(&dir, &fmt_bad, false),
            ExitCode::CandidateFailed
        );

        let mut deny_bad = clean_snap.clone();
        deny_bad.cargo_deny_ok = false;
        assert_eq!(
            evaluate_self_audit(&dir, &deny_bad, false),
            ExitCode::CandidateFailed
        );

        let mut wild_bad = clean_snap.clone();
        wild_bad.wildcard_path_deps = wild;
        assert_eq!(
            evaluate_self_audit(&dir, &wild_bad, false),
            ExitCode::CandidateFailed
        );

        // Policy-pinned sandbox degraded -> InfraError (40).
        fs::write(
            dir.join("policy.toml"),
            "schema_version = \"0.1\"\n[sandbox]\nbackend = \"nono\"\n",
        )
        .unwrap();
        let mut degraded = clean_snap.clone();
        degraded.tools[0].operational = false;
        assert_eq!(
            evaluate_self_audit(&dir, &degraded, false),
            ExitCode::InfraError
        );

        // Policy-pinned apple_container / firecracker fail closed with InfraError (40) when absent,
        // while standard seatbelt policy remains unaffected by absent microVM runtimes.
        fs::write(
            dir.join("policy.toml"),
            "schema_version = \"0.1\"\n[sandbox]\nbackend = \"apple_container\"\n[sandbox.microvm]\nimage = \"alpine:3.20\"\n",
        )
        .unwrap();
        assert_eq!(
            evaluate_self_audit(&dir, &clean_snap, false),
            ExitCode::InfraError
        );

        fs::write(
            dir.join("policy.toml"),
            "schema_version = \"0.1\"\n[sandbox]\nbackend = \"firecracker\"\n[sandbox.microvm]\nkernel_image = \"/tmp/vmlinux\"\nrootfs_image = \"/tmp/rootfs.ext4\"\n",
        )
        .unwrap();
        assert_eq!(
            evaluate_self_audit(&dir, &clean_snap, false),
            ExitCode::InfraError
        );

        let mut seatbelt_snap = clean_snap;
        seatbelt_snap.tools.push(ToolHealth {
            name: "sandbox-exec".into(),
            installed: true,
            operational: true,
            detail: "ok".into(),
        });
        seatbelt_snap.tools.push(ToolHealth {
            name: "container".into(),
            installed: false,
            operational: false,
            detail: "not installed".into(),
        });
        seatbelt_snap.tools.push(ToolHealth {
            name: "firecracker".into(),
            installed: false,
            operational: false,
            detail: "not installed".into(),
        });
        fs::write(
            dir.join("policy.toml"),
            "schema_version = \"0.1\"\n[sandbox]\nbackend = \"seatbelt\"\n",
        )
        .unwrap();
        assert_eq!(
            evaluate_self_audit(&dir, &seatbelt_snap, false),
            ExitCode::Pass
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn extract_tool_version_line_handles_cosign_ascii_art_and_fallback() {
        let cosign_ascii = r#"
  ______   ______        _______. __    _______ .__   __.
 /      | /  __  \      /       ||  |  /  _____||  \ |  |
|  ,----'|  |  |  |    |   (----`|  | |  |  __  |   \|  |
GitVersion:    v2.4.1
GitCommit:     abc1234
"#;
        assert_eq!(
            extract_tool_version_line("cosign", cosign_ascii),
            "GitVersion: v2.4.1"
        );

        let cosign_fallback = "  \n---====---\ncosign 2.4.0\n";
        assert_eq!(
            extract_tool_version_line("cosign", cosign_fallback),
            "cosign 2.4.0"
        );

        assert_eq!(
            extract_tool_version_line("rustc", "rustc 1.85.0 (4d91de4e4 2025-02-17)\n"),
            "rustc 1.85.0 (4d91de4e4 2025-02-17)"
        );
    }
}
