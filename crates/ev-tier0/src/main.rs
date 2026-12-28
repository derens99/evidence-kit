use std::path::PathBuf;
use std::process::ExitCode as ProcExit;

use anyhow::Result;
use clap::{Parser, Subcommand};
use ev_contract::ExitCode;
use ev_tier0::{
    fetch_advisories_to_file, run_tier0_to_dir, FetchAdvisoriesOptions, Tier0RunOptions,
};

#[derive(Parser)]
#[command(
    name = "ev-tier0",
    about = "Offline Tier 0-fast gate & isolated advisory fetcher"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run offline Tier 0-fast checks (harness-diff, secret-diff, lockfile-diff, diff Semgrep).
    Run {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long)]
        base: String,
        /// Committed revision to inspect in a detached worktree. Local edits are excluded.
        #[arg(long, default_value = "HEAD")]
        candidate: String,
        #[arg(long, default_value = "./out")]
        out_dir: PathBuf,
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long)]
        repro: Option<PathBuf>,
        #[arg(long)]
        binding_file: Option<PathBuf>,
        #[arg(long)]
        unsafe_no_sandbox: bool,
    },
    /// Isolated HTTP-only advisory scan wrapping osv-scanner.
    FetchAdvisories {
        #[arg(long)]
        base: String,
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long, default_value = "./out/osv-check.json")]
        out: PathBuf,
        #[arg(long)]
        policy: Option<PathBuf>,
        #[arg(long)]
        binding_file: Option<PathBuf>,
        #[arg(long)]
        unsafe_no_sandbox: bool,
    },
}

fn main() -> ProcExit {
    match real_main() {
        Ok(code) => ProcExit::from(code.as_i32() as u8),
        Err(err) => {
            eprintln!("ev-tier0 error: {err:#}");
            let code = err
                .downcast_ref::<ev_exec::ExecError>()
                .map_or(ExitCode::InfraError, ev_exec::ExecError::exit_code);
            ProcExit::from(code.as_i32() as u8)
        }
    }
}

fn real_main() -> Result<ExitCode> {
    let cli = Cli::parse();
    match cli.cmd {
        Commands::Run {
            repo,
            base,
            candidate,
            out_dir,
            policy: owner_policy,
            repro: owner_repro,
            binding_file,
            unsafe_no_sandbox,
        } => {
            let meta_path = out_dir.join("run-meta.json");
            let out = run_tier0_to_dir(Tier0RunOptions {
                repo,
                base,
                candidate,
                out_dir,
                owner_policy,
                owner_repro,
                binding_file,
                unsafe_no_sandbox,
            })?;
            let sandbox_mode = ev_exec::read_file_no_follow(&meta_path, 16_384)
                .ok()
                .and_then(|(b, _)| serde_json::from_slice::<serde_json::Value>(&b).ok())
                .and_then(|v| {
                    v.get("sandbox_mode")
                        .and_then(|s| s.as_str())
                        .map(String::from)
                })
                .unwrap_or_else(|| "unknown".into());

            println!(
                "ev-tier0: {} ({} checks, {} SARIF finding(s), {} ms, sandbox={})",
                out.exit_code,
                out.report.checks.len(),
                out.sarif.total_results(),
                out.report.duration_ms,
                sandbox_mode
            );
            Ok(out.exit_code)
        }
        Commands::FetchAdvisories {
            base,
            repo,
            out,
            policy: owner_policy,
            binding_file,
            unsafe_no_sandbox,
        } => {
            let check = fetch_advisories_to_file(FetchAdvisoriesOptions {
                repo,
                base,
                out,
                owner_policy,
                binding_file,
                unsafe_no_sandbox,
            })?;
            println!(
                "ev-tier0 fetch-advisories: {} ({:?})",
                check.exit_code, check.detail
            );
            Ok(check.exit_code)
        }
    }
}
