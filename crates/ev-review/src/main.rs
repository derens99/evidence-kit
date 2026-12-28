use std::path::PathBuf;
use std::process::ExitCode as ProcExit;

use anyhow::Result;
use clap::{Parser, Subcommand};
use ev_contract::{now_rfc3339, ExitCode, InTotoStatement};
use ev_review::{
    check_pr_slice_warning, evidence_diff, record_decision, render_html, render_terminal,
    summarize_decisions, write_timer_file, DecideOptions, DEFAULT_DECISIONS_LOG,
    DEFAULT_TIMER_FILE,
};

#[derive(Parser)]
#[command(
    name = "ev-review",
    about = "Risk-tiered evidence reviewer (terminal + offline HTML)"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Render terminal summary and optional self-contained offline HTML report.
    Render {
        evidence: PathBuf,
        /// Read this SARIF 2.1.0 file instead of the referenced companion. Missing files fail the review.
        #[arg(long)]
        sarif: Option<PathBuf>,
        /// Save the review in a file separate from the evidence and SARIF inputs.
        #[arg(long)]
        html: Option<PathBuf>,
        /// Recover missing path counts. For an HTML diff, supply --base and --candidate matching the recorded trees.
        #[arg(long)]
        repo: Option<PathBuf>,
        #[arg(long)]
        base: Option<String>,
        #[arg(long)]
        candidate: Option<String>,
        #[arg(long, default_value_t = 15)]
        max_files: usize,
        #[arg(long, default_value_t = 400)]
        max_lines: u64,
        /// Inspect invalid evidence as untrusted JSON. Verification failures still exit 10.
        #[arg(long)]
        allow_unverified: bool,
    },
    /// Record a review session start timestamp (RFC 3339 UTC) for instrumented triage timing.
    StartTimer {
        #[arg(long, default_value = DEFAULT_TIMER_FILE)]
        out: PathBuf,
    },
    /// Append a human accept/reject decision with paired review minutes.
    Decide {
        #[arg(long)]
        evidence: PathBuf,
        #[arg(long, conflicts_with = "reject")]
        accept: bool,
        #[arg(long, conflicts_with = "accept")]
        reject: bool,
        #[arg(long)]
        reason: String,
        /// Pull request number within this repository.
        #[arg(long)]
        pr: Option<u64>,
        /// Measured review time without Evidence Kit for the same pull request.
        #[arg(long, requires = "pr")]
        baseline_minutes: Option<f64>,
        #[arg(long, conflicts_with_all = ["duration_s", "started_at", "timer_file"])]
        minutes: Option<f64>,
        #[arg(long, conflicts_with_all = ["minutes", "started_at", "timer_file"])]
        duration_s: Option<f64>,
        #[arg(long, conflicts_with_all = ["minutes", "duration_s", "timer_file"])]
        started_at: Option<String>,
        #[arg(long, conflicts_with_all = ["minutes", "duration_s", "started_at"])]
        timer_file: Option<PathBuf>,
        #[arg(long, default_value = DEFAULT_DECISIONS_LOG)]
        log: PathBuf,
    },
    /// Summarize accept/reject counts and mean human review minutes from decisions.jsonl.
    Stats {
        #[arg(long, default_value = DEFAULT_DECISIONS_LOG)]
        log: PathBuf,
    },
}

fn main() -> ProcExit {
    match real_main() {
        Ok(c) => ProcExit::from(c.as_i32() as u8),
        Err(e) => {
            eprintln!("ev-review error: {e:#}");
            let code = e
                .downcast_ref::<ev_exec::ExecError>()
                .map_or(ExitCode::InfraError, ev_exec::ExecError::exit_code);
            ProcExit::from(code.as_i32() as u8)
        }
    }
}

fn real_main() -> Result<ExitCode> {
    let cli = Cli::parse();
    match cli.cmd {
        Commands::Render {
            evidence,
            sarif,
            html,
            repo,
            base,
            candidate,
            max_files,
            max_lines,
            allow_unverified,
        } => {
            let bytes = ev_review::read_evidence_bytes(&evidence)?;
            let stmt: InTotoStatement = match InTotoStatement::verify_bytes(
                &bytes,
                ev_review::MAX_REVIEW_BYTES,
                None,
                None,
            ) {
                Ok(s) => s,
                Err(err) if allow_unverified => {
                    // Never send unverified claims through the normal verdict renderer.
                    let (text, page) = ev_review::inspect_unverified(&bytes, &err)?;
                    eprintln!("[UNVERIFIED] Evidence verification failed.");
                    if let Some(path) = html.as_deref() {
                        ev_review::export_html(path, &evidence, sarif.as_deref(), &page)?;
                    }
                    print!("{text}");
                    return Ok(ExitCode::CandidateFailed);
                }
                Err(err) => {
                    eprintln!(
                        "ev-review error: refusing to render unverified/tampered evidence bundle: {err} (pass --allow-unverified to inspect anyway)"
                    );
                    return Ok(ExitCode::CandidateFailed);
                }
            };
            let sarif_log = ev_review::read_review_sarif(&evidence, &stmt, sarif.as_deref())?;

            let diff_text = match (repo.as_deref(), base.as_deref(), candidate.as_deref()) {
                (Some(r), Some(b), Some(c)) if html.is_some() => evidence_diff(&stmt, r, b, c)
                    .unwrap_or_else(|err| {
                        eprintln!("Diff preview omitted. {err}");
                        None
                    }),
                _ => None,
            };
            let changed_files_count = ev_review::recover_path_count(&stmt, repo.as_deref());
            let warn = check_pr_slice_warning(
                changed_files_count,
                stmt.predicate.coverage.changed_lines,
                max_files,
                max_lines,
            );
            if let Some(html_path) = &html {
                let content = render_html(
                    &stmt,
                    sarif_log.as_ref(),
                    diff_text.as_deref(),
                    warn.as_deref(),
                );
                ev_review::export_html(html_path, &evidence, sarif.as_deref(), &content)?;
            }
            print!(
                "{}",
                render_terminal(&stmt, sarif_log.as_ref(), warn.as_deref())
            );
            if let Some(html_path) = html {
                println!("wrote HTML report to {}", html_path.display());
            }
            Ok(ExitCode::Pass)
        }
        Commands::StartTimer { out } => {
            let started_at = now_rfc3339();
            write_timer_file(&out, &started_at)?;
            println!("{started_at}");
            eprintln!(
                "ev-review: recorded review timer start -> {}",
                out.display()
            );
            Ok(ExitCode::Pass)
        }
        Commands::Decide {
            evidence,
            accept,
            reject,
            reason,
            pr,
            baseline_minutes,
            minutes,
            duration_s,
            started_at,
            timer_file,
            log,
        } => {
            if !accept && !reject {
                anyhow::bail!("must specify either --accept or --reject");
            }
            let rec = record_decision(DecideOptions {
                evidence: &evidence,
                accept,
                reason,
                pr,
                baseline_minutes,
                minutes,
                duration_s,
                started_at,
                timer_file: timer_file.as_deref(),
                log: &log,
            })?;
            println!(
                "recorded {} decision for {} in {}",
                rec.decision,
                rec.evidence_run_id,
                log.display()
            );
            Ok(ExitCode::Pass)
        }
        Commands::Stats { log } => {
            let stats = summarize_decisions(&log)?;
            println!("{}", serde_json::to_string_pretty(&stats)?);
            Ok(ExitCode::Pass)
        }
    }
}
