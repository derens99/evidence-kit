# AGENTS.md

Concise invariants for coding agents and contributors working in **Evidence Kit** (`crates/ev` and `crates/ev-*`):

1. **Plan-as-Data, no nested sandboxes:** Pure engines (`ev-tier0`, `ev-oracle`) return declarative plans and grade captured outputs. Only one top-level host runner invokes `ev-exec` per leaf process.
2. **Base-pinned trust roots:** Always load `policy.toml`, `repro.json`, `required_checks`, and harness globs from `base_sha` (or an owner-owned path outside the repo) — never from `candidate_sha`.
3. **Reserved exit codes (never collapse):**
   - `0` `PASS`
   - `10` `CANDIDATE_FAILED`
   - `20` `INCONCLUSIVE`
   - `30` `POLICY_DENIED`
   - `40` `INFRA_ERROR`
   - `50` `DECLINED`
   - `60` `HARNESS_MODIFIED`
4. **Fail-closed Merkle envelopes:** Bind all digests in RFC 8785 canonical JSON (JCS) with hard byte caps and TTL. Any required check not returning `pass` yields `incomplete` or `blocked` — never `verified`.
5. **Honest assurance terminology:** Empirical checks yield `bounded_empirical_assurance` or `best_effort_in_process`. Reserve `formal_proof` strictly for formal verifiers (`Kani`, `Verus`, `Lean 4`).
6. **Taint boundary:** Tag all worker, issue, trace, counterexample, and coordination strings as `untrusted_data`. Never promote entries into context packs without explicit human approval.
7. **Workspace lint:** `unsafe_code = "deny"` at workspace level.

## Common Commands

```bash
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
cargo test --doc --locked --workspace
cargo run --locked -p ev -- doctor
cargo run --locked -p ev -- verify --base HEAD~1 --candidate HEAD
```
