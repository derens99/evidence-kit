//! Display bounded test diagnostics for the verification CLI.
use anyhow::Result;
use ev_contract::Policy;
use ev_exec::{LeafOutput, LeafPlan, SandboxBackend};

pub fn execute(plan: &LeafPlan, policy: &Policy, backend: SandboxBackend) -> Result<LeafOutput> {
    // Cargo stderr can contain source lines and panic payloads. Oracle emits
    // only the bounded test names and source locations from the first attempt.
    let cargo_test =
        matches!(plan.argv.as_slice(), [bin, sub, ..] if bin == "cargo" && sub == "test");
    let output = ev_exec::run_offline_leaf(plan, policy, backend)?;
    if !cargo_test
        && output.exit_code != Some(0)
        && !output.stderr.is_empty()
        && plan.id == "tier1-affected-tests"
    {
        let text = ev_contract::redact::redact_text(&String::from_utf8_lossy(&output.stderr));
        let tail = text.lines().rev().take(10).collect::<Vec<_>>();
        for line in tail.iter().rev() {
            let safe: String = line.chars().filter(|c| !c.is_control()).take(240).collect();
            eprintln!("  [untrusted_data] {safe}");
        }
    }
    Ok(output)
}
