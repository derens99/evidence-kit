# Threat Model & Assurance Honesty

## Assurance Terminology (Never Conflate)

| Label (`AssuranceLevel`) | Meaning | Allowed Producers |
| :--- | :--- | :--- |
| **`bounded_empirical_assurance`** | Diff-scoped mutation checks, reproducers, differential testing, PBT, and SAST over concrete inputs | `ev-oracle`, `ev-tier0` |
| **`best_effort_in_process`** | Tests executing in the same process/address space as candidate code (subject to monkey-patching or skipping) | In-process test suites (`cargo test`, `pytest`, `unittest`, `node:test`) |
| **`formal_proof`** | Machine-checked mathematical proof over a formal spec | **Strictly reserved** for `Kani`, `Verus`, `Lean 4` |
| **`unverified`** | Not executed, declined, incomplete, or missing required evidence | Any skipped/missing/partial check or bundle |

**Empirical checks are never labeled "proofs."** Mixed or empirical evidence bundles never emit `formal_proof`.

## Trust Boundaries

| Mechanism | Protects Against | Does **Not** Protect Against | Mode |
| :--- | :--- | :--- | :--- |
| **SHA-256 digests + strict RFC 8785 JCS** | Corruption, truncation, mix-and-match splicing, duplicate-key parser confusion, IEEE-754 integer rounding | Intentional forgery by any writer able to recompute digests | Local fast feedback |
| **Local Ed25519 signature** (owner key outside sandbox) | Tampering by **sandboxed** workers denied key read access | Same-UID host compromise, unsandboxed fallback runs | Single-machine tamper resistance |
| **Clean CI ephemeral runner + `actions/attest@v4` / `cosign` OIDC** (`in-toto` DSSE) | Laptop compromise, dirty local toolchains, stale `base_sha`, forged local bundles | Compromised CI runner image, compromised upstream `base_sha`, unmodeled spec flaws | **Team, shared branch & merge root of trust** |
| **SLSA v1.2 Source Track L4** (system-enforced two-party review) | Unilateral merges, insider subversion, post-approval bait-and-switch commits | Colluding reviewers, unmodeled requirements | Protected branch merge policy |

## Sandboxing Realism & Known CVEs

- **`nono >= 0.55.0`:** Minimum version enforced by `ev-exec` (`CVE-2026-47128`: prior Linux Landlock/seccomp policy permitted Unix domain socket access enabling `systemd-run --user` escape). On macOS, `ev-exec` places `XDG_STATE_HOME` outside `/private`, passes `--allow-cwd`, and places its self-test sentinel under `$HOME/.cache/`.
- **`srt >= 0.0.16`:** Minimum version enforced by `ev-exec` (`CVE-2025-66479`: omitting `allowedDomains` left network access unrestricted). `ev-exec` writes an explicit deny-by-default `--settings <temp_json>`.
- **macOS `seatbelt`:** Supported as a local fallback, with OS deprecation caveats (`CVE-2026-110451`). Prefer `nono >= 0.55.0` or a microVM tier when stronger isolation is required.
- **Opt-in microVM tier:** `apple/container >= 1.0.0` (macOS Apple Silicon lightweight Linux OCI VMs, `backend = "apple_container"`) or **Firecracker** (Linux KVM, `backend = "firecracker"`). `ev-exec` refuses to silently downgrade pinned microVM backends to host sandboxes (`ExitCode::InfraError`, `40`) and rejects symlinked kernel/rootfs images or broad `/` / `$HOME` mounts.

## Agentic Security & Taint Control

- **Base-pinned trust roots:** Loading `policy.toml`, `repro.json`, and `HARNESS_MODIFIED` globs from `base_sha` prevents candidate branches from weakening their own verification rules.
- **CaMeL-aligned taint lattice (`TrustLevel`):** Every worker, issue, trace, counterexample, and coordination payload enters as `untrusted_data` (0). Combining inputs uses `combine_taint = min` (never `max`). Promotion into curated context packs requires `human_approved` (3) or `base_pinned_trusted` (4); `ev-record` fails closed if stored rows claim `approved_by_human: true` while tagged `untrusted_data`, and `ev_contract::coordination` rejects any coordination record not carrying `TrustLevel::UntrustedData`.
- **Causal-claim gate:** `MemoryEntry` rejects `causal_claim: true` without a non-empty `interventional_trial_ref`.
- **Eval-split vaulting:** `EvalSplit::consume_access` fails closed with `POLICY_DENIED` (`30`) once retired or exhausted.

## Known Gaps & Mitigations

1. **Same-UID host compromise:** Cannot be prevented on a single developer laptop; clean CI attestation ([.github/workflows/verify-and-attest.yml](../.github/workflows/verify-and-attest.yml)) is required for merge trust.
2. **Epistemic / spec manipulation:** A declarative reproducer DSL prevents arbitrary shell execution, not an incorrect expected output in a prompt-injected issue. Human sign-off or a base-pinned contract is required before `tier1_repro = true`.
3. **In-process test suites:** Candidate code executing inside the same process as tests can theoretically monkey-patch assertions or skip tests. `ev-oracle` mitigates this via effective test-count and ignored-test checks and labels results honestly as `best_effort_in_process`.
4. **Missing optional scanners:** When `gitleaks` is absent, Tier 0 falls back to its built-in regex scanner and reports reduced coverage. `semgrep` is optional. Required checks without results keep the bundle incomplete; optional checks yield an amber review.
5. **Unsandboxed fallback:** Allowed only when the caller explicitly passes `--unsafe-no-sandbox` **and** `allow_unsafe_no_sandbox = true` is set in base-pinned `policy.toml`, stamping `sandbox_mode = "none"` in `evidence.json`. Environment-variable bypasses are ignored.
