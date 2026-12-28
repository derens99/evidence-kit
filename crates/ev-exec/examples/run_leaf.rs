//! Offline example demonstrating `LeafPlan`, `Policy::default_offline()`,
//! `resolve_backend`, `apply_env_allowlist`, `build_seatbelt_profile`, and `fs_safe::write_atomic`.

use std::path::Path;
use std::process::Command;

use ev_contract::Policy;
use ev_exec::{
    apply_env_allowlist, build_seatbelt_profile, fs_safe, is_inside_sandbox, resolve_backend,
    LeafPlan, INSIDE_SANDBOX_MARKER,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let work_dir = tmp.path();

    let policy = Policy::default_offline();
    let plan = LeafPlan {
        id: "example-leaf".into(),
        argv: vec!["/bin/echo".into(), "hello-evidence-kit".into()],
        cwd: work_dir.to_path_buf(),
        stdin: String::new(),
        read_only_paths: vec![work_dir.to_path_buf()],
        writable_paths: vec![],
        allow_network: false,
        env_overrides: vec![],
        timeout_ms: policy.budgets.tier1_timeout_s * 1000,
        max_output_bytes: policy.budgets.max_artifact_bytes,
    };

    // 1. Atomic symlink-safe artifact write and bounded no-follow read back.
    let artifact_path = work_dir.join("leaf-plan.json");
    let encoded = serde_json::to_vec_pretty(&plan)?;
    fs_safe::write_atomic(&artifact_path, &encoded, &[])?;
    let (loaded, truncated) =
        fs_safe::read_no_follow_bounded(work_dir, Path::new("leaf-plan.json"), 65_536)?;
    assert!(!truncated);
    assert_eq!(loaded, encoded);

    // 2. Scrub environment variables to policy.env.allow + INSIDE_SANDBOX_MARKER.
    let mut cmd = Command::new(&plan.argv[0]);
    cmd.args(&plan.argv[1..]);
    apply_env_allowlist(&mut cmd, &policy, true);
    assert!(cmd.get_envs().any(|(k, _)| k == INSIDE_SANDBOX_MARKER));

    // 3. Inspect SBPL profile and check whether an OS sandbox backend is installed on this host.
    let sbpl = build_seatbelt_profile(&plan, &policy);
    assert!(sbpl.contains("(deny network*)"));
    if !is_inside_sandbox() {
        match resolve_backend(&policy, false) {
            Ok(backend) => println!("Resolved P1 backend: {}", backend.as_str()),
            Err(err) => {
                println!("No OS sandbox installed on host (expected in minimal envs): {err}")
            }
        }
    }

    println!(
        "Prepared offline LeafPlan '{}' ({} bytes) safely in {}",
        plan.id,
        loaded.len(),
        work_dir.display()
    );
    Ok(())
}
