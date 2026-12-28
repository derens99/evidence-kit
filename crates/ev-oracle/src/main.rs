use std::path::PathBuf;
use std::process::ExitCode as ProcExit;

use anyhow::Result;
use clap::{Parser, Subcommand};
use ev_contract::{Binding, ExitCode};
use ev_exec::{is_inside_sandbox, resolve_backend, run_offline_leaf};
use ev_oracle::parse_shell_words;
use ev_oracle::workflow::{evaluate, OracleInput};
use ev_tier0::git_util::{new_binding, resolve_commit, BaseFiles, Checkout};

#[derive(Parser)]
#[command(
    name = "ev-oracle",
    about = "Dual-mode P3b deterministic oracle runner"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Execute Tier 1/2 oracle checks (standalone host mode — refuses nested sandboxes with exit 40).
    Run {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long)]
        base: String,
        /// Committed revision to check in a detached worktree. Local edits are excluded.
        #[arg(long, default_value = "HEAD")]
        candidate: String,
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long)]
        repro: Option<PathBuf>,
        #[arg(long)]
        binding_file: Option<PathBuf>,
        #[arg(long, default_value = "./out/oracle-report.json")]
        out: PathBuf,
        /// Shell-quoted test command (parsed without invoking a shell) when the base has no test_argv.
        /// If both are absent, required tests use Cargo when the base has Cargo.toml.
        #[arg(long)]
        test_cmd: Option<String>,
        #[arg(long)]
        expected_min_tests: Option<u64>,
        #[arg(long)]
        lang: Option<String>,
        #[arg(long)]
        check_base: bool,
        #[arg(long)]
        unsafe_no_sandbox: bool,
    },
}

fn main() -> ProcExit {
    match real_main() {
        Ok(code) => ProcExit::from(code.as_i32() as u8),
        Err(err) => {
            eprintln!("ev-oracle error: {err:#}");
            let code = err
                .downcast_ref::<ev_exec::ExecError>()
                .map_or(ExitCode::InfraError, ev_exec::ExecError::exit_code);
            ProcExit::from(code.as_i32() as u8)
        }
    }
}

fn real_main() -> Result<ExitCode> {
    // Non-nesting guard FIRST (scenario #15): never silently drop confinement!
    if is_inside_sandbox() {
        eprintln!(
            "ev-oracle error: refusing to run standalone CLI inside an existing P1 sandbox (non-nesting invariant; exit 40)"
        );
        return Ok(ExitCode::InfraError);
    }

    let cli = Cli::parse();
    match cli.cmd {
        Commands::Run {
            repo,
            base,
            candidate,
            policy: owner_policy,
            repro: owner_repro,
            binding_file,
            out,
            test_cmd,
            expected_min_tests,
            lang,
            check_base,
            unsafe_no_sandbox,
        } => {
            // Use one immutable pair for trust roots, coverage, binding and execution.
            let repo = repo.canonicalize()?;
            let base = resolve_commit(&repo, &base)?;
            let candidate = resolve_commit(&repo, &candidate)?;
            let inputs = BaseFiles::new(
                &repo,
                &base,
                &["policy.toml", "repro.json", "Cargo.toml", "Cargo.lock"],
            )?;
            let (policy, policy_src, repro) =
                inputs.policy_and_repro(owner_policy.as_deref(), owner_repro.as_deref())?;
            let backend = resolve_backend(&policy, unsafe_no_sandbox)?;
            let test_argv = inputs.test_argv(&policy, test_cmd.as_deref(), parse_shell_words)?;

            let diff_text = ev_tier0::git_util::git_diff_unified(&repo, &base, &candidate)?;
            let changed_lines = ev_tier0::git_util::parse_added_lines(&diff_text).len() as u64;
            let expected = new_binding(
                &repo,
                &base,
                &candidate,
                &policy,
                &policy_src,
                repro.as_ref(),
                backend.as_str(),
            )?;
            let binding = if let Some(bf) = binding_file {
                let (bytes, truncated) = ev_exec::read_file_no_follow(&bf, 65_536)?;
                anyhow::ensure!(!truncated, "binding exceeds byte limit");
                let binding: Binding = serde_json::from_slice(&bytes)?;
                ev_tier0::git_util::validate_binding(&binding, &expected)?;
                binding
            } else {
                expected
            };
            let candidate_checkout = Checkout::new(&repo, &candidate)?;
            let base_checkout = if check_base && repro.is_some() {
                Some(Checkout::new(&repo, &base)?)
            } else {
                None
            };
            let report = evaluate(
                OracleInput {
                    repo: &candidate_checkout.path,
                    base_dir: base_checkout.as_ref().map(|c| c.path.as_path()),
                    policy: &policy,
                    binding: &binding,
                    repro: repro.as_ref(),
                    changed_lines,
                    test_argv,
                    expected_min_tests,
                    lang: lang.as_deref(),
                },
                candidate_checkout
                    .isolate_writes(|plan| Ok(run_offline_leaf(plan, &policy, backend)?)),
            )?;
            ev_exec::write_atomic(&out, &serde_json::to_vec_pretty(&report)?, &[])?;

            let worst = report
                .checks
                .iter()
                .filter(|c| c.required)
                .map(|c| c.exit_code)
                .max_by_key(|c| c.priority())
                .unwrap_or(ExitCode::Pass);
            println!(
                "ev-oracle: {} ({} checks, {} ms, sandbox={})",
                worst,
                report.checks.len(),
                report.duration_ms,
                backend.as_str()
            );
            Ok(worst)
        }
    }
}
