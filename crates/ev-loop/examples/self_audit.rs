//! Offline example demonstrating `build_backlog_with_ecosystem`, `evaluate_self_audit`,
//! `compute_delta`, `persist_snapshot`, and `render_report` via `ev-loop`.

use std::fs;

use ev_contract::ExitCode;
use ev_loop::{
    build_backlog_with_ecosystem, compute_delta, evaluate_self_audit, load_history,
    persist_snapshot, render_report, CrateTestStat, EcosystemChecks, SelfSnapshot, ToolHealth,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let dir = std::env::temp_dir().join(format!(
        "ev-loop-example-{}",
        ev_contract::csprng_nonce_hex()?
    ));
    let state_dir = dir.join(".ev-state");
    fs::create_dir_all(&state_dir)?;

    let tools = vec![
        ToolHealth {
            name: "nono".into(),
            installed: true,
            operational: true,
            detail: "ev-exec offline self-test passed".into(),
        },
        ToolHealth {
            name: "cargo-deny".into(),
            installed: true,
            operational: true,
            detail: "cargo-deny 0.16".into(),
        },
    ];
    let crates = vec![CrateTestStat {
        name: "ev-example".into(),
        path: "crates/ev-example".into(),
        test_fn_count: 12,
    }];

    let eco = EcosystemChecks {
        unapproved_untrusted_facts: 1,
        fmt_ok: Some(true),
        offline_mode: true,
        ..Default::default()
    };
    let backlog = build_backlog_with_ecosystem(&tools, &crates, true, 0, None, 3, 0, 1, &eco);

    let snap = SelfSnapshot {
        schema_version: "0.1".into(),
        timestamp: "2026-12-27T04:00:00Z".into(),
        git_head: "0123abcd".into(),
        tools,
        crates,
        cargo_deny_ok: true,
        unapproved_facts: 1,
        unapproved_untrusted_facts: 1,
        fmt_ok: Some(true),
        offline_mode: true,
        backlog,
        ..Default::default()
    };

    let code = evaluate_self_audit(&dir, &snap, true);
    assert_eq!(code, ExitCode::Pass);

    let prev = load_history(&state_dir.join("history.jsonl"))?;
    let delta = compute_delta(prev.last(), &snap);
    persist_snapshot(&state_dir, &snap)?;

    println!("Exit code: {:?} ({})", code, code.as_i32());
    print!("{}", render_report(&snap, &delta));

    fs::remove_dir_all(&dir)?;
    Ok(())
}
