use std::path::{Path, PathBuf};
use std::process::ExitCode as ProcExit;
use std::thread;
use std::time::Duration;

use anyhow::Result;
use clap::{Parser, Subcommand};
use ev_contract::ExitCode;
use ev_loop::{
    compute_delta, evaluate_self_audit, inspect_repo_with_config, load_history, persist_snapshot,
    render_report, InspectConfig, SelfSnapshot,
};

#[derive(Parser)]
#[command(
    name = "ev-loop",
    about = "Continuous self-audit & prioritized improvement backlog advisor (read-only)"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Run a single self-audit, persist history/backlog, and print prioritized next steps.
    ///
    /// Run on the host. Installed sandboxes use ev-exec's built-in offline
    /// self-test independently. A passing probe does not verify a project.
    Inspect {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long, default_value = "./.ev-state")]
        state_dir: PathBuf,
        /// Decisions log path (defaults to `<repo>/.ev-state/decisions.jsonl`, with fallback to legacy `./out/decisions.jsonl`).
        #[arg(long)]
        decisions: Option<PathBuf>,
        /// Owner-owned P6b facts directory (reads `<facts-dir>/facts.json`).
        #[arg(long, conflicts_with = "facts")]
        facts_dir: Option<PathBuf>,
        /// Explicit facts JSON file path (defaults to checking both P6b facts dir and `<repo>/.ev-state/facts.json`).
        #[arg(long, conflicts_with = "facts_dir")]
        facts: Option<PathBuf>,
        /// Current frontier model ID for Bitter-Lesson harness-deletion ablation reminders.
        #[arg(long)]
        model_id: Option<String>,
        /// Run offline supply-chain checks (`cargo deny --offline`, skip online OSV lookup).
        #[arg(long)]
        offline: bool,
        /// Exit non-zero (`10`/`30`/`40`) when any P0 self-audit blocker is present.
        #[arg(long)]
        strict: bool,
        #[arg(long)]
        json: bool,
    },
    /// Run a strict self-audit (equivalent to `inspect --strict`), returning reserved exit codes.
    Check {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long, default_value = "./.ev-state")]
        state_dir: PathBuf,
        #[arg(long)]
        decisions: Option<PathBuf>,
        #[arg(long, conflicts_with = "facts")]
        facts_dir: Option<PathBuf>,
        #[arg(long, conflicts_with = "facts_dir")]
        facts: Option<PathBuf>,
        #[arg(long)]
        model_id: Option<String>,
        /// Run offline supply-chain checks (`cargo deny --offline`, skip online OSV lookup).
        #[arg(long)]
        offline: bool,
        #[arg(long)]
        json: bool,
    },
    /// Continuously inspect on an interval, tracking trends and resolved/new backlog items.
    ///
    /// Each inspection runs the same offline sandbox self-tests as inspect.
    Watch {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long, default_value = "./.ev-state")]
        state_dir: PathBuf,
        #[arg(long)]
        decisions: Option<PathBuf>,
        #[arg(long, conflicts_with = "facts")]
        facts_dir: Option<PathBuf>,
        #[arg(long, conflicts_with = "facts_dir")]
        facts: Option<PathBuf>,
        #[arg(long)]
        model_id: Option<String>,
        #[arg(long, default_value_t = 300)]
        interval_secs: u64,
        #[arg(long)]
        max_runs: Option<u64>,
    },
    /// Show historical trend from history.jsonl.
    History {
        #[arg(long, default_value = "./.ev-state")]
        state_dir: PathBuf,
    },
}

fn main() -> ProcExit {
    match real_main() {
        Ok(c) => ProcExit::from(c.as_i32() as u8),
        Err(e) => {
            eprintln!("ev-loop error: {e:#}");
            ProcExit::from(ExitCode::InfraError.as_i32() as u8)
        }
    }
}

struct RunOnceConfig<'a> {
    repo: &'a Path,
    state_dir: &'a Path,
    decisions: Option<&'a Path>,
    facts_dir: Option<&'a Path>,
    facts: Option<&'a Path>,
    model_id: Option<&'a str>,
    offline: bool,
    json_out: bool,
}

fn run_once(cfg: RunOnceConfig<'_>) -> Result<SelfSnapshot> {
    let history = load_history(&cfg.state_dir.join("history.jsonl"))?;
    let prev_model_id = history.last().and_then(|s| s.model_id.as_deref());
    let snap = inspect_repo_with_config(
        cfg.repo,
        InspectConfig {
            decisions: cfg.decisions,
            facts_dir: cfg.facts_dir,
            facts: cfg.facts,
            model_id: cfg.model_id,
            prev_model_id,
            offline: cfg.offline,
        },
    );
    let delta = compute_delta(history.last(), &snap);
    persist_snapshot(cfg.state_dir, &snap)?;
    if cfg.json_out {
        println!("{}", serde_json::to_string_pretty(&snap)?);
    } else {
        print!("{}", render_report(&snap, &delta));
    }
    Ok(snap)
}

fn real_main() -> Result<ExitCode> {
    let cli = Cli::parse();
    match cli.cmd {
        Commands::Inspect {
            repo,
            state_dir,
            decisions,
            facts_dir,
            facts,
            model_id,
            offline,
            strict,
            json,
        } => {
            let snap = run_once(RunOnceConfig {
                repo: &repo,
                state_dir: &state_dir,
                decisions: decisions.as_deref(),
                facts_dir: facts_dir.as_deref(),
                facts: facts.as_deref(),
                model_id: model_id.as_deref(),
                offline,
                json_out: json,
            })?;
            if strict {
                Ok(evaluate_self_audit(&repo, &snap, offline))
            } else {
                Ok(ExitCode::Pass)
            }
        }
        Commands::Check {
            repo,
            state_dir,
            decisions,
            facts_dir,
            facts,
            model_id,
            offline,
            json,
        } => {
            let snap = run_once(RunOnceConfig {
                repo: &repo,
                state_dir: &state_dir,
                decisions: decisions.as_deref(),
                facts_dir: facts_dir.as_deref(),
                facts: facts.as_deref(),
                model_id: model_id.as_deref(),
                offline,
                json_out: json,
            })?;
            Ok(evaluate_self_audit(&repo, &snap, offline))
        }
        Commands::Watch {
            repo,
            state_dir,
            decisions,
            facts_dir,
            facts,
            model_id,
            interval_secs,
            max_runs,
        } => {
            let mut n = 0u64;
            loop {
                run_once(RunOnceConfig {
                    repo: &repo,
                    state_dir: &state_dir,
                    decisions: decisions.as_deref(),
                    facts_dir: facts_dir.as_deref(),
                    facts: facts.as_deref(),
                    model_id: model_id.as_deref(),
                    offline: false,
                    json_out: false,
                })?;
                n += 1;
                if max_runs == Some(n) {
                    break;
                }
                thread::sleep(Duration::from_secs(interval_secs.max(1)));
            }
            Ok(ExitCode::Pass)
        }
        Commands::History { state_dir } => {
            let hist = load_history(&state_dir.join("history.jsonl"))?;
            for s in &hist {
                println!(
                    "{} | {} | deny={} | osv={} | backlog={} | decisions={}",
                    s.timestamp,
                    s.git_head,
                    if s.cargo_deny_ok { "ok" } else { "FAIL" },
                    s.osv_vuln_count
                        .map(|n| n.to_string())
                        .unwrap_or_else(|| "n/a".into()),
                    s.backlog.len(),
                    s.total_decisions
                );
            }
            Ok(ExitCode::Pass)
        }
    }
}
