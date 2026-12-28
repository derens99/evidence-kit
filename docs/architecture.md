# Architecture — Evidence Kit

Evidence Kit uses an acyclic 4-layer, Plan-as-Data, non-nesting architecture organized into clear trust planes:

- **L0 (`ev-contract`):** Open standards (`in-toto` Statement v1 + DSSE, SARIF 2.1.0, ATIF v2, OpenLineage-shaped ledger facets) and minimal domain contracts (`policy.toml`, `repro.json` with `Repro::validate`, reserved exit codes `0/10/20/30/40/50/60`, default `HARNESS_MODIFIED` globs, strict RFC 8785 JCS with duplicate-key and IEEE-754 `±(2^53 - 1)` safe-integer guards, FIPS 180-4 SHA-256 canonical digests, Merkle `Binding`/`BindingRef`, fail-closed verdict reducer, multi-agent coordination contracts in `coordination.rs`, and trust/assurance/ledger schemas).
  - JSON Schema `2020-12` contracts live under [schemas/](../schemas/), backed by deterministic fixtures in [schemas/fixtures/](../schemas/fixtures/) tested by `crates/ev-contract/tests/fixtures.rs`.
- **L1 (`ev-exec`):** Non-nesting leaf execution primitive (`run_leaf`, `resolve_backend`, `apply_env_allowlist`, `self_test_sandbox`, `offline::run_offline_leaf`). A single top-level host runner invokes the sandbox once per leaf process:
  - `nono >= 0.55.0` (Linux Landlock/seccomp and macOS sandbox wrapper; handles macOS `XDG_STATE_HOME` outside `/private` and `--allow-cwd`)
  - `srt >= 0.0.16` (passes deny-by-default `--settings <temp_json>`)
  - macOS `seatbelt` (local fallback with explicit deprecation caveats)
  - Opt-in microVM isolation: `apple/container >= 1.0.0` (macOS lightweight Linux OCI VMs) or Firecracker (Linux KVM)
  - Explicit `--unsafe-no-sandbox` (`none`) only when base-pinned `policy.toml` sets `allow_unsafe_no_sandbox = true`
  - Includes environment allowlist scrubbing, `O_NOFOLLOW` filesystem helpers (`write_atomic`, `read_no_follow_bounded`, `read_file_no_follow`), inherited fd-pipe capture, byte caps, wall-clock timeouts, and fail-closed `self_test_sandbox`.
- **L2 (`ev-tier0`, `ev-oracle`, `ev-assemble`):**
  - `ev-tier0`: offline `<5s` Tier 0-fast planner & grader (`run_tier0`, `run_tier0_with`, `run_tier0_to_dir`, `tag_non_code_surfaces`, `git_util`) for harness-diff (`60`), secret-diff (`gitleaks` + regex -> SARIF), lockfile/pinned-SHA diff, diff-scoped `semgrep` -> SARIF, plus opt-in online `fetch_advisories` (`osv-scanner`).
  - `ev-oracle`: dual-mode Plan-as-Data engine library + standalone CLI (`plan_repro`, `grade_repro`, `grade_with_flaky_quarantine`, `parse_shell_words`, `workflow::evaluate`, `impact::plan`, `regression::Attempts`, `plan_mutation_annotated`, `plan_pbt_annotated`, `evaluate_coverage_floor`) for frozen reproducers, ecosystem discovery, impact-scoped paired runs, effective test-count checks, flaky quarantine (`20`), mutation/PBT planning, and changed-line coverage grading.
  - `ev-assemble`: binds sub-reports into Merkle-bound `in-toto` `evidence.json` (`assemble`, `assemble_from_dir`, `load_subreports_from_dir`, `verify_bundle_file`, `verify_sarif_file`, `result_code`, `verdict_exit_code`) verifying all 13 `BindingRef` fields, `subject.digest` (`git_tree` + `sha1`/`sha256`), strict RFC 3339 TTL, and required `predicate_digest`.
- **Host (`ev`):** Single-command verification host library and CLI (`init`, `doctor`, `verify`, `review`, `decide`, `start-timer`, `stats`, `self-verify`). Resolves base/candidate revisions or freezes the Git index (`--staged`), creates fresh isolated worktrees, invokes each leaf once, and atomically publishes verified bundles.
- **L3 (`ev-review`, `ev-record`, `ev-loop`, `.github/workflows/`):** Read-only consumers with zero live back-edges into verification.
  - `ev-review`: risk-tiered terminal + self-contained offline HTML report (`render_terminal`, `render_html`, `export_html`, `classify_risk`, `recover_path_count`, `record_decision`, `summarize_decisions`), `difftastic` wrapper, PR-slicing warnings, review timer, and append-only decision log (`./.ev-state/decisions.jsonl`).
  - `ev-record`: redacted, taint-tagged (`trust: "untrusted_data"`) ATIF v2 `.atif-e.jsonl` writer, session importer, optional OTel `gen_ai.*` exporter, step diff, empirical ROI routing priors, and human-gated bi-temporal fact curator (`$XDG_DATA_HOME/evidence-kit/facts` or `~/.local/share/evidence-kit/facts`).
  - `ev-loop`: continuous read-only self-audit advisor probing sandbox and tool health, CI workflow presence, `cargo-deny`/`osv-scanner` status, formatting, and paired review baseline progress.

## Trust Planes & State Paths

| Trust Plane | Components | Storage / Boundary |
| :--- | :--- | :--- |
| **Policy** | Base-pinned `policy.toml`, `repro.json` | Read strictly from `base_sha` or owner-controlled path outside the repo |
| **Action** | `ev-exec`, isolated leaf processes | Non-nesting allowlist sandbox; no host `/` or `$HOME` reads |
| **Verification** | `ev-tier0`, `ev-oracle`, `ev-assemble` | Temporary worktrees + Merkle-bound `evidence.json` |
| **Review & Knowledge** | `ev-review`, `ev-record`, `ev-loop` | `./.ev-state/decisions.jsonl` and `$XDG_DATA_HOME/evidence-kit/facts` (human-approved only) |
| **External CI-Attested** | `.github/workflows/verify-and-attest.yml` | Ephemeral runner + `actions/attest@v4` (optional `cosign` fallback) |

## Core Invariants

1. **Base-pinned trust roots:** Read `policy.toml`, `repro.json`, `required_checks`, and harness globs exclusively from `base_sha` or an owner path outside the repo.
2. **Allowlist isolation & no nesting:** Zero host `/`, `$HOME`, or credential dotfile read access inside leaf sandboxes; zero `localhost:*` wildcard; never honor environment-variable bypasses.
3. **Separate-process oracle & fd-pipe collection:** Black-box reproducers never share memory with candidate code; in-process suites are labeled honestly as `best_effort_in_process`.
4. **Merkle-bound fail-closed envelope:** Bind all 13 `BindingRef` fields + `predicate_digest` in strict RFC 8785 canonical JSON, enforce hard byte caps and strict RFC 3339 TTL, and fail closed on any required check that is not `pass`.
5. **Local vs. CI root of trust:** Keep local unsigned/local-keyed runs distinct from CI Sigstore/OIDC-attested runs.
6. **Taint lattice:** Tag worker/issue/trace/counterexample/coordination strings as `untrusted_data` and propagate taint via `TrustLevel::combine_taint` (`min`, never `max`); require `human_approved` or `base_pinned_trusted` before promoting entries into context packs.
7. **Tiered verification & offline defaults:** Tier 0-fast (`<5s`, offline) -> Tier 1 (`<30s`, offline tests/repro) -> Tier 2 (budgeted mutation/PBT/advisories; flaky/equivalent -> `20`).
