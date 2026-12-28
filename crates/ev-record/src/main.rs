use std::fs;
use std::path::PathBuf;
use std::process::ExitCode as ProcExit;

use anyhow::Result;
use clap::{Parser, Subcommand};
use ev_contract::ExitCode;
use ev_record::{
    compute_routing_priors, diff_atif, export_otel_gen_ai, import_session_jsonl, parse_atif_jsonl,
    resolve_facts_store_path, serialize_atif_jsonl, FactStore,
};

#[derive(Parser)]
#[command(
    name = "ev-record",
    about = "Redacted ATIF v2 sink, replay/diff & human-gated curator"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Import a Harbor / Claude Code / Codex CLI JSONL session into redacted taint-tagged ATIF v2.
    Import {
        input: PathBuf,
        #[arg(long, default_value = "harbor")]
        source: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Step-level A/B diff between two ATIF v2 traces.
    Diff { a: PathBuf, b: PathBuf },
    /// Export ATIF v2 trace as OTel gen_ai.* JSON (Development-tier spec).
    ExportOtel {
        input: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Compute empirical routing priors table from an ATIF v2 file.
    Priors { input: PathBuf },
    /// Propose a candidate fact (always unapproved & untrusted_data).
    ProposeFact {
        /// Owner-owned P6b facts directory (defaults to `$XDG_DATA_HOME/evidence-kit/facts` or `$HOME/.local/share/evidence-kit/facts`).
        #[arg(long, conflicts_with = "store")]
        facts_dir: Option<PathBuf>,
        /// Backward-compatible alias pointing directly to a facts JSON file.
        #[arg(long, conflicts_with = "facts_dir")]
        store: Option<PathBuf>,
        #[arg(long)]
        id: String,
        #[arg(long)]
        statement: String,
        #[arg(long, default_value = "trace")]
        source_trace: String,
        #[arg(long)]
        anchor_path: PathBuf,
        #[arg(long)]
        valid_from: Option<String>,
        #[arg(long)]
        ttl_at: Option<String>,
    },
    /// Explicitly approve a candidate fact for context-pack export.
    ApproveFact {
        #[arg(long, conflicts_with = "store")]
        facts_dir: Option<PathBuf>,
        #[arg(long, conflicts_with = "facts_dir")]
        store: Option<PathBuf>,
        #[arg(long)]
        id: String,
    },
    /// Verify anchor hashes and auto-mark drifted facts stale.
    VerifyFacts {
        #[arg(long, conflicts_with = "store")]
        facts_dir: Option<PathBuf>,
        #[arg(long, conflicts_with = "facts_dir")]
        store: Option<PathBuf>,
        #[arg(long, default_value = ".")]
        repo: PathBuf,
    },
    /// Export ONLY human-approved non-stale facts to context_pack.json.
    ExportContextPack {
        #[arg(long, conflicts_with = "store")]
        facts_dir: Option<PathBuf>,
        #[arg(long, conflicts_with = "facts_dir")]
        store: Option<PathBuf>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Export approved non-stale facts in Beads-compatible JSONL format.
    ExportBeads {
        #[arg(long, conflicts_with = "store")]
        facts_dir: Option<PathBuf>,
        #[arg(long, conflicts_with = "facts_dir")]
        store: Option<PathBuf>,
        #[arg(long)]
        out: PathBuf,
    },
}

fn main() -> ProcExit {
    match real_main() {
        Ok(c) => ProcExit::from(c.as_i32() as u8),
        Err(e) => {
            eprintln!("ev-record error: {e:#}");
            ProcExit::from(ExitCode::InfraError.as_i32() as u8)
        }
    }
}

fn real_main() -> Result<ExitCode> {
    let cli = Cli::parse();
    match cli.cmd {
        Commands::Import { input, source, out } => {
            let (bytes, _) = ev_exec::read_file_no_follow(&input, 16 * 1_048_576)?;
            let raw = String::from_utf8_lossy(&bytes);
            let events = import_session_jsonl(&raw, &source);
            let jsonl = serialize_atif_jsonl(&events)?;
            if let Some(parent) = out.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&out, format!("{jsonl}\n"))?;
            println!(
                "imported {} redacted ATIF v2 event(s) -> {}",
                events.len(),
                out.display()
            );
            Ok(ExitCode::Pass)
        }
        Commands::Diff { a, b } => {
            let (ba, _) = ev_exec::read_file_no_follow(&a, 16 * 1_048_576)?;
            let (bb, _) = ev_exec::read_file_no_follow(&b, 16 * 1_048_576)?;
            let ea = parse_atif_jsonl(&String::from_utf8_lossy(&ba))?;
            let eb = parse_atif_jsonl(&String::from_utf8_lossy(&bb))?;
            let diffs = diff_atif(&ea, &eb);
            println!("{}", serde_json::to_string_pretty(&diffs)?);
            Ok(ExitCode::Pass)
        }
        Commands::ExportOtel { input, out } => {
            let (b, _) = ev_exec::read_file_no_follow(&input, 16 * 1_048_576)?;
            let events = parse_atif_jsonl(&String::from_utf8_lossy(&b))?;
            let otel = export_otel_gen_ai(&events);
            if let Some(parent) = out.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&out, serde_json::to_vec_pretty(&otel)?)?;
            println!(
                "exported {} OTel gen_ai.* spans -> {}",
                events.len(),
                out.display()
            );
            Ok(ExitCode::Pass)
        }
        Commands::Priors { input } => {
            let (b, _) = ev_exec::read_file_no_follow(&input, 16 * 1_048_576)?;
            let events = parse_atif_jsonl(&String::from_utf8_lossy(&b))?;
            let priors = compute_routing_priors(&events);
            println!("{}", serde_json::to_string_pretty(&priors)?);
            Ok(ExitCode::Pass)
        }
        Commands::ProposeFact {
            facts_dir,
            store,
            id,
            statement,
            source_trace,
            anchor_path,
            valid_from,
            ttl_at,
        } => {
            let store_path = resolve_facts_store_path(facts_dir.as_deref(), store.as_deref())?;
            let mut fs_store = FactStore::load(&store_path)?;
            let (bytes, _) = ev_exec::read_file_no_follow(&anchor_path, 1_048_576)?;
            fs_store.propose_fact_with_validity(
                id.clone(),
                statement,
                source_trace,
                anchor_path.display().to_string(),
                &bytes,
                valid_from,
                ttl_at,
            );
            fs_store.save(&store_path)?;
            println!(
                "proposed fact '{id}' (trust=untrusted_data, approved=false) -> {}",
                store_path.display()
            );
            Ok(ExitCode::Pass)
        }
        Commands::ApproveFact {
            facts_dir,
            store,
            id,
        } => {
            let store_path = resolve_facts_store_path(facts_dir.as_deref(), store.as_deref())?;
            let mut fs_store = FactStore::load(&store_path)?;
            fs_store.approve_fact(&id)?;
            fs_store.save(&store_path)?;
            println!(
                "approved fact '{id}' (trust=human_approved) -> {}",
                store_path.display()
            );
            Ok(ExitCode::Pass)
        }
        Commands::VerifyFacts {
            facts_dir,
            store,
            repo,
        } => {
            let store_path = resolve_facts_store_path(facts_dir.as_deref(), store.as_deref())?;
            let mut fs_store = FactStore::load(&store_path)?;
            let stale = fs_store.verify_anchors(&repo);
            fs_store.save(&store_path)?;
            println!(
                "verified fact anchors in {}: {stale} fact(s) marked stale",
                store_path.display()
            );
            Ok(ExitCode::Pass)
        }
        Commands::ExportContextPack {
            facts_dir,
            store,
            out,
        } => {
            let store_path = resolve_facts_store_path(facts_dir.as_deref(), store.as_deref())?;
            let fs_store = FactStore::load(&store_path)?;
            let pack = fs_store.export_context_pack();
            if let Some(parent) = out.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&out, serde_json::to_vec_pretty(&pack)?)?;
            println!(
                "exported {} human-approved fact(s) -> {}",
                pack["facts"].as_array().map(|a| a.len()).unwrap_or(0),
                out.display()
            );
            Ok(ExitCode::Pass)
        }
        Commands::ExportBeads {
            facts_dir,
            store,
            out,
        } => {
            let store_path = resolve_facts_store_path(facts_dir.as_deref(), store.as_deref())?;
            let fs_store = FactStore::load(&store_path)?;
            let jsonl = fs_store.export_beads_jsonl();
            if let Some(parent) = out.parent() {
                fs::create_dir_all(parent)?;
            }
            let body = if jsonl.is_empty() {
                String::new()
            } else {
                format!("{jsonl}\n")
            };
            fs::write(&out, body)?;
            println!("exported Beads JSONL -> {}", out.display());
            Ok(ExitCode::Pass)
        }
    }
}
