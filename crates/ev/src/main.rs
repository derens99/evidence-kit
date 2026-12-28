//! User-facing host for the evidence-kit workflow.
use anyhow::Result;
use clap::{Parser, Subcommand};
use ev::init::{init_policy, InitOptions};
use ev::{doctor, error_code, review_warning, self_verify, verify};
use ev_contract::{now_rfc3339, ExitCode, InTotoStatement};
use ev_review::{
    record_decision, write_timer_file, DecideOptions, DEFAULT_DECISIONS_LOG, DEFAULT_TIMER_FILE,
};
use std::{path::PathBuf, process::ExitCode as ProcessExit};

#[derive(Parser)]
#[command(
    version,
    about = "Verify committed or staged changes and review the evidence",
    after_help = "Start with ev verify --base main. Run ev verify --help for test configuration."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Write a starter policy without replacing an existing one.
    Init {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        /// Program and arguments, parsed without a shell.
        #[arg(long)]
        test_cmd: Option<String>,
        /// Print a single JSON summary on stdout.
        #[arg(long)]
        json: bool,
    },
    /// Inspect repository ecosystems, policy validity, sandboxes, and installed tools.
    Doctor {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        /// Print a single JSON report on stdout.
        #[arg(long)]
        json: bool,
    },
    /// Inspect changes, run checks, verify evidence and render an offline report.
    Verify(verify::Options),
    /// Reopen a saved bundle and check its integrity, without rerunning tests.
    Review {
        #[arg(default_value = "out/evidence.json")]
        evidence: PathBuf,
        /// Save HTML in a file separate from the evidence and its companion reports.
        #[arg(long)]
        html: Option<PathBuf>,
    },
    /// Record a human accept/reject decision for a verified evidence bundle.
    Decide {
        #[arg(long, default_value = "out/evidence.json")]
        evidence: PathBuf,
        #[arg(long, conflicts_with = "reject")]
        accept: bool,
        #[arg(long, conflicts_with = "accept")]
        reject: bool,
        #[arg(long)]
        reason: String,
        #[arg(long)]
        pr: Option<u64>,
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
    /// Record a review session start timestamp (RFC 3339 UTC) for instrumented timing.
    StartTimer {
        #[arg(long, default_value = DEFAULT_TIMER_FILE)]
        out: PathBuf,
    },
    /// Summarize recorded human review decisions.
    Stats {
        #[arg(long, default_value = DEFAULT_DECISIONS_LOG)]
        log: PathBuf,
    },
    /// Run ev-loop self-audit and ev verify end-to-end, revalidating the output bundle.
    SelfVerify(self_verify::Options),
}

fn run_init(repo: PathBuf, test_cmd: Option<String>, json: bool) -> Result<ExitCode> {
    let outcome = init_policy(InitOptions { repo, test_cmd })?;
    let policy = &outcome.policy;
    let probe = outcome.probe.as_ref();
    let path = &outcome.policy_path;

    if json {
        let langs = probe.map(|p| &p.languages[..]).unwrap_or(&[]);
        let frameworks = probe.map(|p| &p.frameworks[..]).unwrap_or(&[]);
        let subproject = probe.and_then(|p| p.subproject_root.as_deref());
        println!(
            "{}",
            serde_json::json!({
                "schema_version": "0.1",
                "exit_code": ExitCode::Pass,
                "outcome": ExitCode::Pass.name(),
                "policy_path": path,
                "sandbox_backend": policy.sandbox.backend,
                "test_argv": policy.test_argv,
                "detected_languages": langs,
                "detected_frameworks": frameworks,
                "runner": outcome.runner,
                "subproject_root": subproject,
            })
        );
    } else {
        println!(
            "Created {}. Review and commit the policy before using that commit as your base.",
            path.display()
        );
        println!("Sandbox  {}", policy.sandbox.backend);
        if let Some(p) = probe {
            if !p.languages.is_empty() || !p.frameworks.is_empty() {
                println!(
                    "Detected languages=[{}] frameworks=[{}]",
                    p.languages.join(", "),
                    p.frameworks.join(", ")
                );
            }
            if !policy.test_argv.is_empty() {
                println!("Tests    {}", policy.test_argv.join(" "));
            } else if let Some(ref sub) = p.subproject_root {
                println!("Tests    subproject at {sub} (auto-discovered at verify time)");
            } else if policy.test_argv.is_empty() {
                println!(
                    "Tests    none configured ({}). Supply --test-cmd or --test-root when verifying.",
                    p.reason
                );
            }
        }
    }
    Ok(ExitCode::Pass)
}

fn run() -> Result<ExitCode> {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => {
            // A parse error leaves us without Options. Only honor the exact flag
            // on verify, before the option terminator. Keep clap's normal help.
            let mut args = std::env::args_os().skip(1);
            if err.use_stderr()
                && args.next().is_some_and(|arg| arg == "verify")
                && args
                    .take_while(|arg| arg != "--")
                    .any(|arg| arg == "--json")
            {
                return Ok(verify::argument_error(&err));
            }
            let _ = err.print();
            return Ok(if err.use_stderr() {
                ExitCode::InfraError
            } else {
                ExitCode::Pass
            });
        }
    };
    match cli.command {
        Commands::Verify(options) => return verify::run(options),
        Commands::Init {
            repo,
            test_cmd,
            json,
        } => {
            return match run_init(repo, test_cmd, json) {
                Ok(code) => Ok(code),
                Err(err) if json => {
                    let code = error_code(&err);
                    println!(
                        "{}",
                        serde_json::json!({
                            "schema_version": "0.1",
                            "exit_code": code,
                            "outcome": code.name(),
                            "error": ev_contract::redact::redact_text(&format!("{err:#}")),
                        })
                    );
                    Ok(code)
                }
                Err(err) => Err(err),
            };
        }
        Commands::Doctor { repo, json } => return doctor::run(&repo, json),
        Commands::Review { evidence, html } => {
            let bytes = ev_review::read_evidence_bytes(&evidence)?;
            let stmt =
                InTotoStatement::verify_bytes(&bytes, ev_review::MAX_REVIEW_BYTES, None, None)?;
            let sarif = ev_review::read_review_sarif(&evidence, &stmt, None)?;
            let warning = review_warning(&stmt, ev_review::recorded_path_count(&stmt));
            if let Some(path) = &html {
                let page = ev_review::render_html(&stmt, sarif.as_ref(), None, warning.as_deref());
                ev_review::export_html(path, &evidence, None, &page)?;
            }
            print!(
                "{}",
                ev_review::render_terminal(&stmt, sarif.as_ref(), warning.as_deref())
            );
            if let Some(path) = html {
                println!("Review   {}", path.display());
            }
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
        }
        Commands::StartTimer { out } => {
            let started_at = now_rfc3339();
            write_timer_file(&out, &started_at)?;
            println!("{started_at}");
            eprintln!("ev: recorded review timer start -> {}", out.display());
        }
        Commands::Stats { log } => {
            let stats = ev_review::summarize_decisions(&log)?;
            println!(
                "{} reviews, {} accepted, {} rejected",
                stats.total, stats.accepted, stats.rejected
            );
            if let Some(minutes) = stats.avg_human_review_minutes {
                println!("Average review time {minutes:.1} min");
            }
            if let Some(delta) = stats.avg_minutes_saved {
                println!(
                    "{} paired PRs, average minutes saved {delta:.1}",
                    stats.paired_prs
                );
            }
            if stats.total == 0 {
                println!("Record decisions with ev decide --help");
            }
        }
        Commands::SelfVerify(options) => return self_verify::run(options),
    }
    Ok(ExitCode::Pass)
}

fn main() -> ProcessExit {
    let code = run().unwrap_or_else(|error| {
        let code = error_code(&error);
        eprintln!("ev {code} — {error:#}");
        code
    });
    ProcessExit::from(code.as_i32() as u8)
}
