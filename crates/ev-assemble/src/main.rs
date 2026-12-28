use std::path::PathBuf;
use std::process::ExitCode as ProcExit;

use anyhow::Result;
use clap::Parser;
use ev_assemble::{assemble_from_dir, result_code, verify_bundle_file, AssembleOptions};
use ev_contract::ExitCode;

#[derive(Parser)]
#[command(
    name = "ev-assemble",
    about = "Assemble and verify fail-closed Merkle-bound in-toto evidence.json"
)]
struct Cli {
    /// Verify an existing evidence.json file instead of assembling one.
    #[arg(long)]
    verify: Option<PathBuf>,
    #[arg(long)]
    expected_base_tree: Option<String>,
    #[arg(long)]
    expected_candidate_tree: Option<String>,

    #[arg(long, default_value = ".")]
    repo: PathBuf,
    #[arg(long)]
    base: Option<String>,
    #[arg(long, default_value = "HEAD")]
    candidate: String,
    #[arg(long)]
    policy: Option<PathBuf>,
    #[arg(long)]
    repro: Option<PathBuf>,
    #[arg(long, default_value = "./out")]
    reports_dir: PathBuf,
    #[arg(long, default_value = "./out/evidence.json")]
    out: PathBuf,
    #[arg(long)]
    sandbox_mode: Option<String>,
    #[arg(long, default_value_t = 1_048_576)]
    max_bytes: usize,
}

fn main() -> ProcExit {
    match real_main() {
        Ok(code) => ProcExit::from(code.as_i32() as u8),
        Err(err) => {
            eprintln!("ev-assemble error: {err:#}");
            let code = err
                .downcast_ref::<ev_exec::ExecError>()
                .map_or(ExitCode::InfraError, ev_exec::ExecError::exit_code);
            ProcExit::from(code.as_i32() as u8)
        }
    }
}

fn real_main() -> Result<ExitCode> {
    let cli = Cli::parse();

    if let Some(verify_path) = cli.verify {
        let stmt = verify_bundle_file(
            &verify_path,
            cli.expected_base_tree.as_deref(),
            cli.expected_candidate_tree.as_deref(),
            cli.max_bytes,
        )?;
        println!(
            "ev-assemble verify OK: verdict={:?}, state={:?}",
            stmt.predicate.execution.aggregate_verdict, stmt.predicate.execution.workflow_state
        );
        return Ok(result_code(&stmt));
    }

    let base = cli
        .base
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("--base <rev> is required when assembling"))?
        .to_string();

    let stmt = assemble_from_dir(AssembleOptions {
        repo: cli.repo,
        base,
        candidate: cli.candidate,
        owner_policy: cli.policy,
        owner_repro: cli.repro,
        reports_dir: cli.reports_dir,
        out: cli.out,
        sandbox_mode: cli.sandbox_mode,
    })?;

    let v = stmt.predicate.execution.aggregate_verdict;
    let s = stmt.predicate.execution.workflow_state;
    println!(
        "ev-assemble: verdict={v:?}, state={s:?}, checks={}, unknowns={}",
        stmt.predicate.required_checks.len(),
        stmt.predicate.unknowns.len()
    );
    Ok(result_code(&stmt))
}
