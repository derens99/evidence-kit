# Open Standards & Ecosystem Alignment

| Standard / Framework | Where Used | Status & Scope |
| :--- | :--- | :--- |
| **SLSA v1.2 Source Track (`L1–L4`)** | Trust boundary & CI merge policy | L1 (version controlled), L2 (immutable history & provenance), L3 (continuous technical controls), **L4 (system-enforced two-party review)** with stale-approval dismissal. |
| **`in-toto` Statement v1 + DSSE** | `evidence.json`, `.github/workflows/verify-and-attest.yml` | `_type: "https://in-toto.io/Statement/v1"`, `predicateType: "https://evidence-kit.local/evidence/v0.1"`. `subject.digest` emits `git_tree` plus `sha1` (40-hex) or `sha256` (64-hex), never mislabeling SHA-1 as `sha256`. Required `predicate_digest` over RFC 8785 JCS. |
| **`actions/attest@v4` (+ `cosign` fallback)** | `.github/workflows/verify-and-attest.yml` | Keyless Sigstore/OIDC artifact attestation via `subject-path: ev-out/evidence.json`, with optional `cosign sign-blob` DSSE fallback when `ENABLE_COSIGN_DSSE == 'true'`. |
| **SCITT (`RFC 9943`)** | Transparency log receipts | **Deferred.** IETF Supply Chain Integrity, Transparency, and Trust architecture (COSE + append-only log) is tracked as a future external receipt layer. |
| **OWASP Top 10 for Agentic Applications (`ASI01–ASI10`)** | Threat model & controls | Maps risks from Agent Goal Hijack through Rogue Agents to base-pinned policies, sandbox isolation, taint tracking, and human-gated promotion. |
| **CaMeL taint lattice** | `ev-contract::TrustLevel` | Ordered levels: `untrusted_data` (0) < `derived_from_untrusted` (1) < `verified_empirical_output` (2) < `human_approved` (3) < `base_pinned_trusted` (4). Taint propagates via `combine_taint = min` (never `max`); only `human_approved` / `base_pinned_trusted` may auto-promote into context packs. |
| **OpenTelemetry GenAI (`gen_ai.*`)** | `ev-record export-otel` (adapter edge only) | Isolated behind the exporter edge so upstream schema churn cannot break L0 contracts. |
| **Strict RFC 8785 JCS + SHA-256** | `ev-contract::jcs` | `parse_json_strict_no_dup_keys` rejects duplicate keys (including escaped forms) and nesting > 128; `canonicalize_strict` / `canonical_sha256_strict` reject integers outside IEEE-754 safe range `±(2^53 - 1)` (requiring string encoding). |
| **JSON Schema `2020-12`** | [schemas/](../schemas/) | Contracts for `policy`, `repro`, `predicate`, `coordination`, `strategy`, `ledger-entry`, `eval-split`, and `memory-entry`, backed by deterministic fixtures in [schemas/fixtures/](../schemas/fixtures/). |
| **SARIF 2.1.0** | `ev-tier0`, `ev-assemble`, `ev-review` | Findings from secret-diff, lockfile-diff, Semgrep, and optional CodeQL upload. |
| **ATIF v2 (`.atif-e.jsonl`)** | `ev-record` | Redacted, taint-tagged (`trust: "untrusted_data"`) step-level trajectory log. |

## Notes on CI Workflow

- [.github/workflows/verify-and-attest.yml](../.github/workflows/verify-and-attest.yml) defaults to `workflow_dispatch` so repositories opt into CI runs explicitly.
- When enabled, the matrix runs full workspace tests on the host and uses `ev verify` for the isolated self-check. Linux installs a checksum-pinned `nono` release and loads `policy.ci-linux.toml` from the base commit (configurable via `EV_CI_POLICY`). macOS uses `policy.toml`.
- Repository variables `ENABLE_COSIGN_DSSE` and `EV_UPLOAD_SARIF` opt into `cosign` DSSE signing and GitHub Code Scanning SARIF uploads respectively.
