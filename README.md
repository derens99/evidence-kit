# Evidence Kit (`ev`)

**Tamper-resistant, offline, sandboxed verification for Git changes—built for reviewing AI-generated and human patches without trusting candidate claims.**

Evidence Kit compares a trusted base Git revision against a committed or staged candidate in a fresh worktree, loads rules exclusively from the base commit, blocks unapproved edits to test harnesses and workflows, runs tests offline inside an OS sandbox, and assembles a Merkle-bound [`in-toto`](https://in-toto.io/) Statement (`evidence.json`), SARIF findings, and a self-contained offline HTML review report.

- **Architecture & trust boundaries:** [docs/architecture.md](docs/architecture.md)
- **Threat model & assurance honesty:** [docs/threat-model.md](docs/threat-model.md)
- **Open standards alignment:** [docs/standards.md](docs/standards.md)
- **Security policy:** [SECURITY.md](SECURITY.md)

---

## Why Evidence Kit?

AI coding agents (and rushed commits) frequently produce **false greens**:
- Editing test harnesses, `build.rs`, CI workflows, or linter configs on the candidate branch to make checks pass
- Adding `#[ignore]` / skipping tests so `cargo test` exits `0` with reduced coverage
- Running checks against dirty working trees or relying on network access / local credentials
- Reporting "all tests pass" after running a single cherry-picked test

Evidence Kit fails closed on all of these:
1. **Base-pinned trust roots:** `policy.toml`, `repro.json`, test commands, and protected-file globs are always loaded from `base_sha` (or an owner-controlled path outside the repo)—never from the candidate branch.
2. **Protected-file gate (exit `60`):** Edits to workflows, manifests, test harnesses, or agent instruction files stop test execution and emit a human-review report.
3. **Offline OS sandboxing:** Leaf processes run in temporary Git worktrees with stripped environment variables, no network egress, and allowlist OS sandboxes (`nono >= 0.55.0`, `srt >= 0.0.16`, macOS `seatbelt`, or opt-in microVMs via `apple/container` or Firecracker).
4. **Honest test grading:** Verifies effective test counts, flags ignored tests, quarantines flaky reruns as `inconclusive` (`20`), and distinguishes empirical checks (`bounded_empirical_assurance` / `best_effort_in_process`) from formal proofs.
5. **Tamper-evident artifacts:** Emits an RFC 8785 canonical JSON (JCS) Merkle-bound `in-toto` `evidence.json`, SARIF 2.1.0 findings, and a standalone offline `review.html`.

---

## Quickstart

Requires **Rust 1.87+** and **Git**.

```sh
# Install the `ev` CLI from a checkout
cargo install --locked --path crates/ev

# Inspect your repository, detected test suites, and available sandboxes
ev doctor

# Verify committed changes (HEAD vs HEAD~1 by default)
ev verify

# Verify a branch against main
ev verify --base main --candidate HEAD

# Verify staged changes before committing (leaves unstaged edits untouched)
ev verify --staged

# Reopen and revalidate the last evidence bundle offline
ev review
```

Or run directly from the workspace without installing:

```sh
cargo run --locked -p ev -- verify --base main --candidate HEAD
```

---

## Key Workflows

### Check staged changes before committing

```sh
git diff --cached
ev verify --staged --out-dir out/before
# Fix the issue, re-stage, and re-verify
ev verify --staged --out-dir out/after
ev review out/after/evidence.json
```

`ev verify --staged` freezes the Git index as an immutable candidate tree and compares it against `HEAD`. Unstaged hunks and untracked files are excluded (and counted in the report), and the command never modifies your index, refs, or working copy.

### Compare affected tests on both base and candidate

```sh
# Impact-scoped paired test run on base and candidate
ev verify --adaptive --base main --json --out-dir out/focused

# Full discovered suite paired comparison
ev verify --full --base main --json --out-dir out/full

# Narrow discovery in a multi-language repository
ev verify --staged --adaptive --test-root tests --out-dir out/staged
```

Built-in offline discovery supports **Cargo**, **Python `unittest`** (via `uv`), **Node `node:test`**, and **SwiftPM**. Any other language or runner can be configured with `--test-cmd` or pinned in `policy.toml`:

```sh
# One-off explicit command (split without a shell)
ev verify --base main --test-cmd './scripts/test.sh'

# Generate a starter policy.toml to review and commit on your trusted base
ev init --test-cmd './scripts/test.sh'
```

### Use from a coding agent or automation

```sh
ev verify --json --base main
```

With `--json`, `ev` prints a single JSON object to `stdout` (even on argument or check failure) with `exit_code`, `outcome`, `checks`, `next_step`, and `artifacts.evidence`.

---

## Reserved Exit Codes

Exit codes are strictly preserved across all stages and never collapsed:

| Exit | Outcome | Meaning |
| ---: | :--- | :--- |
| `0` | `PASS` | All required checks passed and evidence verified |
| `10` | `CANDIDATE_FAILED` | Candidate failed a required test, reproducer, or secret check |
| `20` | `INCONCLUSIVE` | Timeout, flaky retry, pre-existing matching failure, or incomplete measurement |
| `30` | `POLICY_DENIED` | Conflicting option, symlink escape, or policy violation |
| `40` | `INFRA_ERROR` | Missing tool, bad revision, sandbox error, or I/O failure |
| `50` | `DECLINED` | Empty staged diff or missing required prerequisite/test command |
| `60` | `HARNESS_MODIFIED` | Protected file edited (CI workflow, harness, manifest); tests deferred for human review |

---

## Reports & Offline Review

Each run atomically publishes a self-contained bundle under `out/` (or `--out-dir`):

- `out/evidence.json` — `in-toto` Statement v1 bound to base/candidate Git trees, policy digest, toolchain digest, TTL, and `predicate_digest`
- `out/artifacts/findings.sarif` — SARIF 2.1.0 report (secret diff, Semgrep) bound by SHA-256 digest
- `out/review.html` — Offline, self-contained HTML review report
- `out/run-meta.json`, `out/tier0-report.json`, `out/oracle-report.json` — Stage details

Reopen and verify any bundle offline:

```sh
ev review out/evidence.json --html review.html
ev-review render out/evidence.json --html review.html --repo . --base main --candidate HEAD
```

Record human review decisions and summarize local review statistics:

```sh
ev start-timer
ev decide out/evidence.json --decision accept --actor alice --reason "Verified fix"
ev stats
```

---

## Sandbox Requirements

- **macOS:** Works out of the box using system `seatbelt`, or [`nono`](https://github.com/nolabs-ai/nono) `>= 0.55.0` (recommended). Opt-in microVM isolation is supported via `apple/container >= 1.0.0`.
- **Linux:** Requires `nono >= 0.55.0` or `srt >= 0.0.16`. Opt-in microVM isolation is supported via Firecracker (`/dev/kvm`).
- **Optional scanners:** `gitleaks` (built-in regex fallback when absent), `semgrep`, `osv-scanner` (online advisory check via `--online`), `difft` (`difftastic`), and mutation/PBT tools (`cargo-mutants`, etc.).
- **No nested sandboxes:** Run `ev` from a normal host terminal. Unsandboxed execution requires both `--unsafe-no-sandbox` and `allow_unsafe_no_sandbox = true` in the base-pinned `policy.toml`.

---

## CI Attestation

A ready-to-use GitHub Actions workflow is included at [.github/workflows/verify-and-attest.yml](.github/workflows/verify-and-attest.yml). It defaults to `workflow_dispatch` (manual trigger) and supports:
- Host test execution + sandboxed `ev verify` on Linux (`nono` + [policy.ci-linux.toml](policy.ci-linux.toml)) and macOS (`seatbelt` + [policy.toml](policy.toml))
- Keyless Sigstore/OIDC artifact attestation via `actions/attest@v4` (with optional `cosign` DSSE signing and SARIF upload)

Uncomment `push` / `pull_request` in the workflow when you are ready to run it automatically in CI.

---

## Workspace Architecture

The workspace enforces an acyclic layered architecture and `unsafe_code = "deny"`:

```text
ev-contract (L0) -> ev-exec (L1) -> ev-tier0 / ev-oracle / ev-assemble (L2)
                                 -> ev-review / ev-record / ev-loop (L3)
                                 -> ev (Host CLI & library)
```

| Crate | Layer | Role |
| :--- | :---: | :--- |
| [`ev`](crates/ev) | Host | Primary CLI (`init`, `doctor`, `verify`, `review`, `decide`, `start-timer`, `stats`, `self-verify`) and host library |
| [`ev-contract`](crates/ev-contract) | L0 | Exit codes `0–60`, `policy.toml` & `repro.json` parsers, strict RFC 8785 JCS, SHA-256, Merkle `Binding`, `in-toto` envelopes, SARIF, taint/assurance contracts |
| [`ev-exec`](crates/ev-exec) | L1 | Non-nesting leaf sandbox runner (`nono`, `srt`, `seatbelt`, `apple_container`, `firecracker`), env allowlist scrubber, `O_NOFOLLOW` FS helpers, offline cache isolation |
| [`ev-tier0`](crates/ev-tier0) | L2 | Offline `<5s` change checks: harness diff (`60`), secret diff (`gitleaks` + regex), lockfile diff, diff-scoped `semgrep`, non-code surface tagger |
| [`ev-oracle`](crates/ev-oracle) | L2 | Plan-as-Data repro runner, ecosystem discovery, impact planner, effective test-count integrity, flaky quarantine (`20`), mutation/PBT & coverage grading |
| [`ev-assemble`](crates/ev-assemble) | L2 | Fail-closed Merkle-bound `in-toto` `evidence.json` + SARIF bundle assembler and standalone verifier |
| [`ev-review`](crates/ev-review) | L3 | Risk-tiered terminal & self-contained HTML reviewer, `difftastic` diff wrapper, PR-slicing warnings, decision log |
| [`ev-record`](crates/ev-record) | L3 | Redacted taint-tagged ATIF v2 trace recorder, OTel `gen_ai.*` exporter, human-gated bi-temporal fact store |
| [`ev-loop`](crates/ev-loop) | L3 | Read-only repository self-audit advisor probing sandbox health, dependency advisories, formatting, and backlog trends |

Every crate exposes a documented Rust API (`#![warn(missing_docs)]`) and a runnable offline example under `crates/<name>/examples/`:

```sh
cargo run --locked -p ev-contract --example verify_envelope
cargo run --locked -p ev-exec --example run_leaf
cargo run --locked -p ev-tier0 --example tier0_check
cargo run --locked -p ev-oracle --example repro_oracle
cargo run --locked -p ev-assemble --example assemble_bundle
cargo run --locked -p ev-review --example render_review
cargo run --locked -p ev-record --example curate_facts
cargo run --locked -p ev-loop --example self_audit
cargo run --locked -p ev --example doctor_and_verify
```

---

## Development & Testing

```sh
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
cargo test --doc --locked --workspace
RUSTDOCFLAGS="-W rustdoc::missing_crate_level_docs -W rustdoc::broken_intra_doc_links -D warnings" \
  cargo doc --locked --workspace --no-deps
```

Run the seven-outcome CLI verification benchmark:

```sh
EV_BENCH_RUNS=3 cargo test --locked -p ev --test cli benchmark_decisions -- --nocapture
```

---

## License

Dual-licensed under either [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT), at your option.
