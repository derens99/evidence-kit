//! Host-side verification orchestrator (`ev verify`).

use super::output::{self, OutputError};
use super::snapshot::{excluded_paths, Snapshot};
use anyhow::{ensure, Context, Result};
use clap::Args;
use ev_contract::{
    CandidateSource, Comparison, ExitCode, InTotoStatement, Policy, SarifLog, SubReport,
};
use ev_exec::{resolve_backend, run_leaf};
use ev_oracle::workflow::{evaluate_with_runner_and_cwd, OracleInput};
use ev_tier0::git_util::{self as git, Checkout};
use std::path::{Path, PathBuf};

/// CLI and library options for running `ev verify`.
#[derive(Debug, Clone, Args)]
pub struct Options {
    /// Print one JSON result on stdout, including argument and setup errors.
    #[arg(long)]
    pub json: bool,
    /// Git repository containing both revisions.
    #[arg(long, default_value = ".")]
    pub repo: PathBuf,
    /// Trusted revision. Defaults to the candidate's first parent.
    #[arg(long)]
    pub base: Option<String>,
    /// Committed revision to verify. Local edits are excluded.
    #[arg(long, default_value = "HEAD")]
    pub candidate: String,
    /// Verify the staged tree against HEAD. Unstaged edits and untracked files are excluded.
    #[arg(long, conflicts_with_all = ["base", "candidate"])]
    pub staged: bool,
    /// Report directory, relative to the current directory.
    #[arg(long, default_value = "out")]
    pub out_dir: PathBuf,
    /// Policy file within the base commit. Defaults to policy.toml.
    #[arg(long)]
    pub policy: Option<String>,
    /// Test program and arguments when the base has no test_argv. No implicit shell.
    #[arg(long)]
    pub test_cmd: Option<String>,
    /// Adaptive or full test discovery scope options.
    #[command(flatten)]
    pub scope: Scope,
    /// Per-attempt Tier 1 timeout in seconds when the base has no committed policy.toml.
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..=3600))]
    pub timeout_s: Option<u64>,
    /// Require a minimum effective count in discovered suites or Cargo-compatible output.
    #[arg(long)]
    pub expected_min_tests: Option<u64>,
    /// Request a mutation run with the selected language adapter.
    #[arg(long,value_parser=["rust","python","js","ts"])]
    pub lang: Option<String>,
    /// Include the separate online OSV advisory check.
    #[arg(long)]
    pub online: bool,
    /// Only permitted when the trusted policy explicitly allows it.
    #[arg(long)]
    pub unsafe_no_sandbox: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            json: false,
            repo: PathBuf::from("."),
            base: None,
            candidate: "HEAD".into(),
            staged: false,
            out_dir: PathBuf::from("out"),
            policy: None,
            test_cmd: None,
            scope: Scope::default(),
            timeout_s: None,
            expected_min_tests: None,
            lang: None,
            online: false,
            unsafe_no_sandbox: false,
        }
    }
}

impl Options {
    /// Construct [`Options`] targeting committed revisions `base..candidate` in `repo`.
    pub fn new(
        repo: impl Into<PathBuf>,
        base: impl Into<String>,
        candidate: impl Into<String>,
    ) -> Self {
        Self {
            repo: repo.into(),
            base: Some(base.into()),
            candidate: candidate.into(),
            ..Self::default()
        }
    }

    /// Construct [`Options`] targeting staged index changes against `HEAD` in `repo`.
    pub fn for_staged(repo: impl Into<PathBuf>) -> Self {
        Self {
            repo: repo.into(),
            staged: true,
            ..Self::default()
        }
    }
}

/// Structured outcome returned by [`run_quiet`] containing exit code, tree hashes,
/// verified [`InTotoStatement`], and merged [`SarifLog`].
pub struct VerifyOutcome {
    /// Reserved [`ExitCode`] reduced from the run.
    pub exit_code: ExitCode,
    /// Resolved base Git tree hash, if reached.
    pub base_tree: Option<String>,
    /// Resolved candidate Git tree hash, if reached.
    pub candidate_tree: Option<String>,
    /// Verified evidence envelope, if produced.
    pub statement: Option<InTotoStatement>,
    /// Merged SARIF 2.1.0 findings log, if produced.
    pub sarif: Option<SarifLog>,
}

fn write_json(dir: &Path, name: &str, value: &impl serde::Serialize, cap: usize) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(value)?;
    ensure!(
        bytes.len() <= cap,
        "{name} exceeds policy limit of {cap} bytes"
    );
    super::save(&dir.join(name), &bytes).with_context(|| format!("cannot stage {name}"))
}

// Verification never produced a decision. Never point at a previous report.
fn json_failure(code: ExitCode, kind: &str, message: &str, next_step: &str) -> ExitCode {
    println!("{}", failure_fields(code, kind, message, next_step));
    code
}

fn failure_fields(code: ExitCode, kind: &str, message: &str, next_step: &str) -> serde_json::Value {
    serde_json::json!({
        "schema_version":"0.1",
        "exit_code":code,
        "outcome":code.name(),
        "verdict":null,
        "has_committed_changes":null,
        "artifacts":null,
        "diagnostic":{"kind":kind,"trust":"untrusted_data","message":message},
        "next_step":next_step
    })
}

/// Emit a structured JSON diagnostic for a `clap` argument parse failure on `ev verify --json`.
pub fn argument_error(err: &clap::Error) -> ExitCode {
    use clap::error::{ContextKind, ContextValue, ErrorKind};

    // The formatted clap error can include arbitrary input, including values
    // from --test-cmd. Only report option names from our own declarations.
    let options = Options::augment_args(clap::Command::new("verify"));
    let flag = match err.get(ContextKind::InvalidArg) {
        Some(ContextValue::String(arg)) => {
            let name = arg
                .split_ascii_whitespace()
                .next()
                .and_then(|s| s.strip_prefix("--"));
            options
                .get_arguments()
                .filter_map(clap::Arg::get_long)
                .find(|&long| Some(long) == name)
        }
        _ => None,
    };
    let message = match (err.kind(), flag) {
        (ErrorKind::ArgumentConflict, Some(name)) => {
            format!("Duplicate or conflicting option --{name}.")
        }
        (ErrorKind::TooManyValues, Some(name)) => format!("Unexpected value for --{name}."),
        (ErrorKind::InvalidValue | ErrorKind::ValueValidation, Some(name)) => {
            format!("Missing or invalid value for --{name}.")
        }
        (ErrorKind::UnknownArgument, _) => "Unexpected argument to ev verify.".into(),
        _ => "Invalid arguments to ev verify.".into(),
    };
    let next = match (err.kind(), flag) {
        (ErrorKind::InvalidValue | ErrorKind::ValueValidation, Some("expected-min-tests")) => {
            "Supply a nonnegative integer for --expected-min-tests."
        }
        (ErrorKind::InvalidValue, Some("lang")) => "Choose rust, python, js or ts for --lang.",
        _ => "Check the options with ev verify --help and retry.",
    };
    json_failure(ExitCode::InfraError, "invalid_arguments", &message, next)
}

/// Execute `ev verify` with terminal/JSON output according to `options` and return its [`ExitCode`].
pub fn run(options: Options) -> Result<ExitCode> {
    let json = options.json;
    match verify(options, false) {
        Ok(outcome) => Ok(outcome.exit_code),
        Err(error) if json => {
            let code = super::error_code(&error);
            let next = if error.is::<OutputError>() {
                "Check the named output path or retry with a fresh --out-dir. Do not use reports from an earlier run for this candidate."
            } else if code == ExitCode::PolicyDenied {
                "Check the base policy and requested options."
            } else {
                "Check the Git revisions, tools and output paths."
            };
            // Return the code directly so main does not repeat the raw error on stderr.
            Ok(json_failure(
                code,
                "setup_error",
                &ev_contract::redact::redact_text(&format!("{error:#}")),
                next,
            ))
        }
        Err(error) => Err(error),
    }
}

/// Execute `ev verify` without printing progress or terminal summary and return [`VerifyOutcome`].
pub fn run_quiet(options: Options) -> Result<VerifyOutcome> {
    verify(options, true)
}

/// Verify pinned commits offline using the same base policy and report publisher as the CLI.
pub fn verify_commits(
    repo: &Path,
    base: &str,
    candidate: &str,
    out_dir: &Path,
    scope: &Scope,
) -> Result<ExitCode> {
    Ok(verify(
        Options {
            repo: repo.into(),
            base: Some(base.into()),
            candidate: candidate.into(),
            out_dir: out_dir.into(),
            staged: false,
            scope: scope.clone(),
            json: false,
            online: false,
            unsafe_no_sandbox: false,
            policy: None,
            test_cmd: None,
            timeout_s: None,
            expected_min_tests: None,
            lang: None,
        },
        true,
    )?
    .exit_code)
}

/// Test-selection scope flags for `ev verify`.
#[derive(Debug, Clone, Default, Args, serde::Serialize, serde::Deserialize)]
pub struct Scope {
    /// Compare selected tests on both revisions.
    #[arg(long, conflicts_with = "full")]
    pub adaptive: bool,
    /// Compare the complete scoped suite on both revisions.
    #[arg(long)]
    pub full: bool,
    /// Repository-relative discovery root to disambiguate polyglot or monorepo suites.
    #[arg(long)]
    pub test_root: Vec<String>,
}

fn infer_pinned_runner(argv: &[String]) -> &'static str {
    let Some(first) = argv.first().map(String::as_str) else {
        return "custom";
    };
    let bin = Path::new(first)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(first);
    match bin {
        "cargo" if argv.get(1).is_some_and(|a| a == "test") => "cargo",
        "pytest" => "pytest",
        "uv" if argv.iter().any(|a| a == "pytest") => "pytest",
        "uv" if argv.iter().any(|a| a == "unittest") => "unittest",
        "python" | "python3" if argv.windows(2).any(|w| w == ["-m", "pytest"]) => "pytest",
        "python" | "python3" if argv.windows(2).any(|w| w == ["-m", "unittest"]) => "unittest",
        "node" if argv.iter().any(|a| a == "--test") => "node:test",
        "vitest" => "vitest",
        "jest" => "jest",
        "bun" if argv.get(1).is_some_and(|a| a == "test") => "bun",
        "go" if argv.get(1).is_some_and(|a| a == "test") => "go",
        "swift" if argv.get(1).is_some_and(|a| a == "test") => "SwiftPM",
        "mvn" | "mvnw" => "maven",
        "gradle" | "gradlew" => "gradle",
        "ctest" => "ctest",
        "rspec" => "rspec",
        "bundle" if argv.windows(2).any(|w| w == ["exec", "rspec"]) => "rspec",
        "dotnet" if argv.get(1).is_some_and(|a| a == "test") => "dotnet",
        "mix" if argv.get(1).is_some_and(|a| a == "test") => "mix",
        _ => "custom",
    }
}

fn verify(options: Options, quiet: bool) -> Result<VerifyOutcome> {
    macro_rules! progress {
        ($($arg:tt)*) => { if !quiet && !options.json { println!($($arg)*); } };
    }
    let repo = options.repo.canonicalize().context("cannot open --repo")?;
    let snapshot;
    let (repo, base, candidate, comparison) = if options.staged {
        let base = git::resolve_commit(&repo, "HEAD")?;
        snapshot = Snapshot::capture(&repo, &base)?;
        let comparison = Comparison {
            source: CandidateSource::Staged,
            excluded_path_count: snapshot.excluded,
        };
        if git::git_tree_hash(&snapshot.repo, &base)? == snapshot.tree {
            let message = "No staged changes against HEAD.";
            let next = "Stage the intended edits and run ev verify --staged.";
            if options.json {
                let mut result = failure_fields(ExitCode::Declined, "empty_index", message, next);
                result["source"] = serde_json::json!(comparison.source);
                result["base"] = serde_json::json!(base);
                result["base_tree"] = serde_json::json!(snapshot.tree);
                result["candidate_tree"] = serde_json::json!(snapshot.tree);
                result["excluded_path_count"] = serde_json::json!(snapshot.excluded);
                result["exclusion_notice"] =
                    serde_json::json!(ev_review::exclusion_notice(comparison));
                println!("{result}");
                return Ok(VerifyOutcome {
                    exit_code: ExitCode::Declined,
                    base_tree: Some(snapshot.tree.clone()),
                    candidate_tree: Some(snapshot.tree.clone()),
                    statement: None,
                    sarif: None,
                });
            }
            let hint = ev_review::exclusion_notice(comparison);
            eprintln!("{message} {}", hint.as_deref().unwrap_or(next));
            return Ok(VerifyOutcome {
                exit_code: ExitCode::Declined,
                base_tree: Some(snapshot.tree.clone()),
                candidate_tree: Some(snapshot.tree.clone()),
                statement: None,
                sarif: None,
            });
        }
        (
            snapshot.repo.clone(),
            base,
            snapshot.commit.clone(),
            comparison,
        )
    } else {
        let candidate = git::resolve_commit(&repo, &options.candidate)?;
        let parent = format!("{candidate}^");
        let base = git::resolve_commit(&repo, options.base.as_deref().unwrap_or(&parent))?;
        let excluded_path_count = excluded_paths(&repo, None)?;
        (
            repo,
            base,
            candidate,
            Comparison {
                source: CandidateSource::Committed,
                excluded_path_count,
            },
        )
    };
    let candidate_commit = (!options.staged).then_some(&candidate);
    let out = &options.out_dir;
    if let Some(name) = &options.policy {
        ensure!(
            Path::new(name)
                .components()
                .all(|c| matches!(c, std::path::Component::Normal(_))),
            "--policy must name a file in the base commit"
        );
    }
    let inputs = git::BaseFiles::new(
        &repo,
        &base,
        &[
            options.policy.as_deref().unwrap_or("policy.toml"),
            "repro.json",
            "Cargo.toml",
            "Cargo.lock",
        ],
    )?;
    let (mut policy, source) = if let Some(name) = &options.policy {
        let raw = inputs
            .read(name)?
            .with_context(|| format!("missing policy {name} at {base}"))?;
        let mut selected = Policy::from_toml_str(&raw)?;
        if !selected.effective_harness_globs().contains(name) {
            selected.harness.extra_globs.push(name.clone());
        }
        (selected, format!("git:{base}:{name}"))
    } else {
        inputs.policy()?
    };
    if let Some(secs) = options.timeout_s {
        if source != "default-offline" {
            let message = "Cannot override tier1_timeout_s when a base policy is committed.";
            let next = "Update budgets.tier1_timeout_s in the base policy or remove --timeout-s.";
            if options.json {
                return Ok(VerifyOutcome {
                    exit_code: json_failure(ExitCode::PolicyDenied, "policy_denied", message, next),
                    base_tree: None,
                    candidate_tree: None,
                    statement: None,
                    sarif: None,
                });
            }
            eprintln!("{message} {next}");
            return Ok(VerifyOutcome {
                exit_code: ExitCode::PolicyDenied,
                base_tree: None,
                candidate_tree: None,
                statement: None,
                sarif: None,
            });
        }
        policy.budgets.tier1_timeout_s = secs;
    }
    let repro = inputs.repro()?;
    let backend = resolve_backend(&policy, options.unsafe_no_sandbox)?;
    let mut argv = inputs.test_argv(&policy, options.test_cmd.as_deref(), super::parse_argv)?;
    let cargo = argv.as_ref().is_some_and(|args| {
        args.first().is_some_and(|v| v == "cargo") && args.get(1).is_some_and(|v| v == "test")
    });
    let binding = git::new_binding(
        &repo,
        &base,
        &candidate,
        &policy,
        &source,
        repro.as_ref(),
        backend.as_str(),
    )?;
    let cap = policy.budgets.max_artifact_bytes;
    ensure!(
        !options.json || out.to_str().is_some(),
        "--json requires a UTF-8 --out-dir"
    );
    output::preflight(out, 1).context(OutputError)?;
    progress!(
        "Checking {} trees {} → {}  ·  {}",
        if options.staged {
            "staged"
        } else {
            "committed"
        },
        &binding.base_tree_hash[..10],
        &binding.candidate_tree_hash[..10],
        backend.as_str()
    );
    progress!("Policy   {source}");
    let candidate_dir = Checkout::new(&repo, &candidate)?;
    let root = candidate_dir.path.as_path();
    let tier0 =
        ev_tier0::run_tier0_with(root, &base, &candidate, &policy, binding.to_ref(), |plan| {
            run_leaf(plan, &policy, backend)
        })?;
    let files = tier0.changed_path_count;
    progress!("Changes  {}  ·  paths checked {files}", tier0.exit_code);
    ensure!(
        options.scope.test_root.is_empty() || argv.is_none(),
        "cannot scope a configured command or required Cargo suite"
    );
    if tier0.exit_code == ExitCode::Pass {
        git::check_tree_no_escaping_symlinks(&repo, &candidate)?;
    }
    let mut impact = None;
    let mut runner = if options.test_cmd.is_none() && !policy.test_argv.is_empty() {
        infer_pinned_runner(argv.as_deref().unwrap_or(&[]))
    } else {
        "custom"
    };
    let mut subproject_root: Option<String> = None;
    let mut decline_reason: Option<String> = None;
    if options.scope.adaptive || options.scope.full {
        let pristine = Checkout::new(&repo, &base)?;
        let plan = super::adaptive::discover(
            &repo,
            &base,
            &candidate,
            &pristine.path,
            options.scope.test_root,
            options.scope.full || options.expected_min_tests.is_some(),
            argv,
        )?;
        argv = plan.argv;
        runner = plan.runner;
        subproject_root = plan.subproject_root;
        let mut report = plan.report;
        if tier0.exit_code == ExitCode::Pass && argv.is_some() {
            output::preflight(out, if options.online { 3 } else { 2 }).context(OutputError)?;
            progress!("Base     {} tests", report.mode);
            let (_, observation) = super::adaptive::observe(
                OracleInput {
                    repo: &pristine.path,
                    base_dir: None,
                    policy: &policy,
                    binding: &binding,
                    repro: None,
                    changed_lines: 0,
                    test_argv: argv.clone(),
                    expected_min_tests: options.expected_min_tests,
                    lang: None,
                },
                &pristine,
                runner,
                subproject_root.as_deref(),
                |p| Ok(ev_exec::run_offline_leaf(p, &policy, backend)?),
            )?;
            report.baseline = observation;
        }
        impact = Some(report);
    } else if argv.is_none()
        && policy.is_required("tier1_affected_tests")
        && tier0.exit_code == ExitCode::Pass
    {
        let pristine = Checkout::new(&repo, &base)?;
        let plan = super::adaptive::discover(
            &repo,
            &base,
            &candidate,
            &pristine.path,
            options.scope.test_root,
            true,
            None,
        )?;
        argv = plan.argv;
        runner = plan.runner;
        subproject_root = plan.subproject_root;
        if argv.is_none() {
            decline_reason = Some(plan.report.reason);
        }
    }
    let mut reports = vec![tier0.report];
    let mut unknowns = vec![];
    if tier0.exit_code == ExitCode::Pass {
        output::preflight(out, if options.online { 3 } else { 2 }).context(OutputError)?;
        let base_checkout = if repro.is_some() {
            Some(Checkout::new(&repo, &base)?)
        } else {
            None
        };
        if let Some(args) = argv.as_ref().filter(|_| impact.is_none()) {
            progress!(
                "Tests    {}",
                ev_contract::redact::redact_text(&args.join(" "))
            );
        }
        let changed_lines = reports[0].coverage.as_ref().map_or(0, |c| c.changed_lines);
        let lang = options
            .lang
            .as_deref()
            .or((cargo && policy.is_required("tier2_mutation")).then_some("rust"));
        let input = OracleInput {
            repo: root,
            base_dir: base_checkout.as_ref().map(|c| c.path.as_path()),
            policy: &policy,
            binding: &binding,
            repro: repro.as_ref(),
            changed_lines,
            test_argv: argv,
            expected_min_tests: options.expected_min_tests,
            lang,
        };
        let run = |plan: &ev_exec::LeafPlan| super::runner::execute(plan, &policy, backend);
        let mut oracle = if let Some(report) = &mut impact {
            let (mut oracle, observation) = super::adaptive::observe(
                input,
                &candidate_dir,
                runner,
                subproject_root.as_deref(),
                run,
            )?;
            report.candidate = observation;
            if let Some(check) = oracle
                .checks
                .iter_mut()
                .find(|c| c.id == "tier1_affected_tests")
            {
                ev_oracle::regression::compare(report, check);
                if let Some(base) = &report.baseline {
                    oracle.duration_ms += base.duration_ms;
                }
                if report.mode == "unavailable" {
                    check.detail = Some(report.reason.clone());
                }
            }
            oracle
        } else {
            let mut oracle = evaluate_with_runner_and_cwd(
                input,
                Some(runner),
                subproject_root.as_deref(),
                candidate_dir.isolate_writes(run),
            )?;
            if let Some(reason) = decline_reason {
                if let Some(check) = oracle
                    .checks
                    .iter_mut()
                    .find(|c| c.id == "tier1_affected_tests")
                {
                    check.detail = Some(reason);
                }
            }
            oracle
        };
        if let Some(check) = oracle
            .checks
            .iter_mut()
            .find(|c| c.id == "tier1_affected_tests")
        {
            progress!(
                "Tests    {}  ·  {}",
                check.exit_code,
                check.detail.as_deref().unwrap_or_default()
            );
        }
        reports.push(oracle);
        if options.online {
            let pristine = Checkout::new(&repo, &candidate)?;
            let check = ev_tier0::fetch_advisories(&pristine.path, &policy, backend)?;
            reports.push(SubReport {
                schema_version: ev_contract::SCHEMA_VERSION.into(),
                producer: "ev-tier0-osv".into(),
                binding: binding.to_ref(),
                duration_ms: check.duration_ms.unwrap_or_default(),
                checks: vec![check],
                coverage: None,
                unknowns: vec![],
                tier: 2,
                sarif_path: None,
                trace_path: None,
            });
        }
    } else {
        unknowns.push("Tests deferred until the required change checks pass.".into());
    }
    // Assemble only reports created during this invocation. Never scan a reused output directory.
    let (statement, sarif) = ev_assemble::assemble(
        binding.clone(),
        &policy,
        backend.as_str().into(),
        ev_exec::detect_resource_limits(),
        reports.clone(),
        tier0.sarif,
        unknowns,
    )?;
    let statement = statement.with_comparison(comparison)?;
    let statement = if let Some(report) = impact {
        statement.with_impact(report)?
    } else {
        statement
    };
    let bytes = serde_json::to_vec_pretty(&statement)?;
    let stmt = InTotoStatement::verify_bytes(
        &bytes,
        cap,
        Some(&binding.base_tree_hash),
        Some(&binding.candidate_tree_hash),
    )?;
    let warning = super::review_warning(&stmt, Some(files));
    output::publish(out, reports.len(), cap, |dir| {
        write_json(dir, "binding.json", &binding, cap)?;
        write_json(
            dir,
            "run-meta.json",
            &serde_json::json!({
                "sandbox_mode": backend.as_str(),
                "policy_source": source,
                "base": base,
                "candidate": candidate_commit,
                "source": comparison.source,
                "excluded_path_count": comparison.excluded_path_count,
                "base_tree": binding.base_tree_hash,
                "candidate_tree": binding.candidate_tree_hash,
            }),
            cap,
        )?;
        for (report, name) in reports.iter().zip(output::STAGES) {
            write_json(dir, name, report, cap)?;
        }
        write_json(dir, "artifacts/findings.sarif", &sarif, cap)?;
        super::save(&dir.join("evidence.json"), &bytes).context("cannot stage evidence.json")?;
        let page = ev_review::render_html(&stmt, Some(&sarif), None, warning.as_deref());
        super::save(&dir.join("review.html"), page.as_bytes()).context("cannot stage review.html")
    })
    .context(OutputError)?;
    if !quiet && !options.json {
        print!(
            "{}",
            ev_review::render_terminal(&stmt, Some(&sarif), warning.as_deref())
        );
        progress!("Review   {}", out.join("review.html").display());
    }
    let code = ev_assemble::result_code(&stmt);
    if options.json {
        let p = &stmt.predicate;
        let checks: Vec<_> = p
            .required_checks
            .iter()
            .map(|check| {
                let mut item = serde_json::json!({
                    "id":check.id, "required":check.required, "status":check.status,
                    "exit_code":check.exit_code, "duration_ms":check.duration_ms,
                });
                if check.exit_code == ExitCode::HarnessModified {
                    let mut message = ev_contract::redact::redact_text(
                        check.detail.as_deref().unwrap_or_default(),
                    );
                    if let Some((end, _)) = message.char_indices().nth(512) {
                        message.truncate(end);
                        message.push_str("… See the full review.");
                    }
                    item["diagnostic"] = serde_json::json!({
                        "trust":"untrusted_data", "message":message,
                    });
                } else if check.id == "tier1_affected_tests" && check.exit_code != ExitCode::Pass {
                    let message = ev_review::check_detail(check, p.execution.workflow_state);
                    item["diagnostic"] = serde_json::json!({
                        "trust":"untrusted_data", "message":message,
                    });
                    if let Some(kind) = ev_contract::diagnostics::TestCountHint::from_check(check) {
                        item["diagnostic"]["kind"] = serde_json::json!(kind);
                    } else if let Some(kind) =
                        ev_contract::diagnostics::CargoSetupHint::from_check(check)
                    {
                        item["diagnostic"]["kind"] = serde_json::json!(kind);
                    }
                }
                item
            })
            .collect();
        println!(
            "{}",
            serde_json::json!({
                "schema_version":"0.1",
                "run_id":p.binding.run_id,
                "base":base,
                "candidate":candidate_commit,
                "source":comparison.source,
                "base_tree":binding.base_tree_hash,
                "candidate_tree":binding.candidate_tree_hash,
                "excluded_path_count":comparison.excluded_path_count,
                "exclusion_notice":ev_review::exclusion_notice(comparison),
                "changed_path_count":files,
                "has_committed_changes":(!options.staged).then(|| ev_review::has_committed_changes(&stmt)),
                "exit_code":code,
                "outcome":code.name(),
                "verdict":p.execution.aggregate_verdict,
                "workflow_state":p.execution.workflow_state,
                "risk":ev_review::classify_risk(&stmt,Some(&sarif)).label(),
                "checks":checks,
                "impact":compact_impact_for_json(p.impact.as_ref()),
                "unknown_count":p.unknowns.len(),
                "next_step":ev_review::guidance(&stmt),
                "artifacts":{"evidence":out.join("evidence.json"), "review":out.join("review.html"), "sarif":out.join("artifacts/findings.sarif")}
            })
        );
    }
    progress!("Evidence {}", out.join("evidence.json").display());
    progress!("Result   {code}");
    Ok(VerifyOutcome {
        exit_code: code,
        base_tree: Some(binding.base_tree_hash),
        candidate_tree: Some(binding.candidate_tree_hash),
        statement: Some(stmt),
        sarif: Some(sarif),
    })
}

const JSON_SELECTED_FILES_LIMIT: usize = 40;

fn compact_impact_for_json(impact: Option<&ev_contract::impact::Impact>) -> serde_json::Value {
    let Some(impact) = impact else {
        return serde_json::Value::Null;
    };
    let mut val = serde_json::to_value(impact).unwrap_or(serde_json::Value::Null);
    if impact.selected_files.len() > JSON_SELECTED_FILES_LIMIT {
        if let Some(obj) = val.as_object_mut() {
            let total = impact.selected_files.len();
            obj.insert(
                "selected_files".into(),
                serde_json::json!(&impact.selected_files[..JSON_SELECTED_FILES_LIMIT]),
            );
            obj.insert("selected_files_count".into(), serde_json::json!(total));
            obj.insert("selected_files_truncated".into(), serde_json::json!(true));
        }
    }
    val
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_builders_construct_expected_defaults() {
        let opts = Options::new("/tmp/repo", "main", "HEAD");
        assert_eq!(opts.repo, PathBuf::from("/tmp/repo"));
        assert_eq!(opts.base.as_deref(), Some("main"));
        assert_eq!(opts.candidate, "HEAD");
        assert!(!opts.staged);
        assert_eq!(opts.out_dir, PathBuf::from("out"));

        let staged = Options::for_staged("/tmp/repo");
        assert!(staged.staged);
        assert!(staged.base.is_none());
    }

    #[test]
    fn compact_impact_for_json_handles_none_under_limit_and_truncated() {
        assert_eq!(compact_impact_for_json(None), serde_json::Value::Null);

        let under = ev_contract::impact::Impact {
            selected_files: (0..40).map(|i| format!("tests/test_{i}.rs")).collect(),
            mode: "focused".into(),
            ..Default::default()
        };
        let under_json = compact_impact_for_json(Some(&under));
        assert_eq!(under_json["selected_files"].as_array().unwrap().len(), 40);
        assert!(under_json.get("selected_files_truncated").is_none());
        assert!(under_json.get("selected_files_count").is_none());

        let over = ev_contract::impact::Impact {
            selected_files: (0..55).map(|i| format!("tests/test_{i}.rs")).collect(),
            mode: "full".into(),
            ..Default::default()
        };
        let over_json = compact_impact_for_json(Some(&over));
        let files = over_json["selected_files"].as_array().unwrap();
        assert_eq!(files.len(), 40);
        assert_eq!(files[0], "tests/test_0.rs");
        assert_eq!(files[39], "tests/test_39.rs");
        assert_eq!(over_json["selected_files_count"], 55);
        assert_eq!(over_json["selected_files_truncated"], true);
    }
}
