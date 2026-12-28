//! `policy.toml` schema, default-offline profile, and `HARNESS_MODIFIED` globs.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::{glob::glob_match, jcs::canonical_sha256, ContractError};

/// Layer 0 `policy.toml` / `repro.json` / envelope schema version (`"0.1"`).
pub const SCHEMA_VERSION: &str = "0.1";

/// Allowed values for `sandbox.backend` in `policy.toml` (synced with `schemas/policy.schema.json`).
pub const ALLOWED_SANDBOX_BACKENDS: &[&str] = &[
    "nono",
    "srt",
    "seatbelt",
    "apple_container",
    "firecracker",
    "none",
];

/// Built-in `HARNESS_MODIFIED` globs from the L0 contract.
pub const DEFAULT_HARNESS_GLOBS: &[&str] = &[
    "Cargo.toml",
    "Cargo.lock",
    "build.rs",
    ".cargo/**",
    "rust-toolchain",
    "rust-toolchain.toml",
    ".cargo/mutants.toml",
    "deny.toml",
    "osv-scanner.toml",
    "conftest.py",
    "pytest.ini",
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "sitecustomize.py",
    "usercustomize.py",
    "*.pth",
    "requirements*.txt",
    "uv.lock",
    "poetry.lock",
    "Pipfile",
    "Pipfile.lock",
    "tox.ini",
    "noxfile.py",
    "package.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lock",
    "bun.lockb",
    "bunfig.toml",
    "deno.json",
    "deno.jsonc",
    "deno.lock",
    "jest.config.*",
    "vitest.config.*",
    "tsconfig.json",
    "stryker.config.*",
    "go.mod",
    "go.sum",
    "go.work",
    "go.work.sum",
    "pom.xml",
    "mvnw",
    "mvnw.cmd",
    "build.gradle*",
    "settings.gradle*",
    "gradle.properties",
    "gradlew",
    "gradlew.bat",
    "gradle/**",
    "gradle.lockfile",
    "CMakeLists.txt",
    "CMakePresets.json",
    "CTestConfig.cmake",
    "meson.build",
    "Makefile",
    "GNUmakefile",
    "Gemfile*",
    "Rakefile",
    ".rspec",
    "mix.exs",
    "mix.lock",
    "*.csproj",
    "*.fsproj",
    "*.vbproj",
    "*.sln",
    "Directory.Build.props",
    "Directory.Build.targets",
    "packages.lock.json",
    "global.json",
    "nuget.config",
    "Package.swift",
    "Package.resolved",
    ".npmrc",
    ".yarnrc*",
    ".pip.conf",
    ".gitattributes",
    ".gitmodules",
    ".husky/**",
    ".vscode/**",
    ".envrc",
    ".claude/**",
    "CLAUDE.md",
    "AGENTS.md",
    ".mcp.json",
    ".github/**",
    ".gitlab-ci.yml",
    ".semgrep.yml",
    ".semgrep/**",
    "codeql-config*",
    "**/*.cassette",
    "**/__fixtures__/**",
    "**/cassettes/**",
    "policy.toml",
    "policy.ci-linux.toml",
    "repro.json",
];

/// Lockfile globs that additionally flag new unpinned dependencies for human review.
pub const LOCKFILE_GLOBS: &[&str] = &[
    "Cargo.toml",
    "Cargo.lock",
    "pyproject.toml",
    "requirements*.txt",
    "uv.lock",
    "poetry.lock",
    "Pipfile.lock",
    "package.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lock",
    "bun.lockb",
    "deno.lock",
    "go.mod",
    "go.sum",
    "go.work.sum",
    "gradle.lockfile",
    "Gemfile.lock",
    "mix.lock",
    "packages.lock.json",
    "Package.resolved",
    ".gitmodules",
];

/// Base-pinned verification policy loaded from `policy.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    /// Policy schema version (`"0.1"`).
    pub schema_version: String,
    /// Named policy profile (e.g., `"default-offline"`).
    #[serde(default = "default_profile")]
    pub profile: String,
    /// Optional test command as program and arguments, without a shell.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub test_argv: Vec<String>,
    /// Sandbox backend and unsafe-fallback settings.
    #[serde(default)]
    pub sandbox: SandboxPolicy,
    /// Filesystem read-only subroots, writable overlays, and forbidden dotfiles.
    #[serde(default)]
    pub fs: FsPolicy,
    /// Allowed environment variable pass-through keys.
    #[serde(default)]
    pub env: EnvPolicy,
    /// Worker network egress and loopback controls.
    #[serde(default)]
    pub network: NetworkPolicy,
    /// External LLM prompt redaction and path denial rules.
    #[serde(default)]
    pub model_egress: ModelEgressPolicy,
    /// Per-tier timeouts, retry caps, and artifact size budgets.
    #[serde(default)]
    pub budgets: BudgetPolicy,
    /// Flags indicating which checks are required for `Verdict::Verified`.
    #[serde(default)]
    pub required_checks: RequiredChecksPolicy,
    /// Harness-modification glob configuration.
    #[serde(default)]
    pub harness: HarnessPolicy,
}

fn default_profile() -> String {
    "default-offline".into()
}

/// Sandbox isolation policy (`[sandbox]` in `policy.toml`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxPolicy {
    /// Sandbox backend (`"nono"`, `"srt"`, `"seatbelt"`, `"apple_container"`, `"firecracker"`, or `"none"`).
    #[serde(default = "default_backend")]
    pub backend: String,
    /// Explicit opt-in required when `backend = "none"`.
    #[serde(default)]
    pub allow_unsafe_no_sandbox: bool,
    /// Fail closed if cgroup enforcement is unavailable.
    #[serde(default)]
    pub fail_on_missing_cgroups: bool,
    /// Optional microVM isolation settings (`[sandbox.microvm]` in `policy.toml`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub microvm: Option<MicroVmPolicy>,
}

/// MicroVM isolation settings (`[sandbox.microvm]` in `policy.toml`) for
/// `apple_container` and `firecracker` backends.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MicroVmPolicy {
    /// OCI container image reference for `apple_container`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// Path to Linux kernel (`vmlinux`) image for `firecracker`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kernel_image: Option<PathBuf>,
    /// Path to ext4 root filesystem image for `firecracker`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rootfs_image: Option<PathBuf>,
    /// Guest virtual CPU count (`1..=64`, default `2`).
    #[serde(default = "default_microvm_vcpu_count")]
    pub vcpu_count: u8,
    /// Guest memory size in MiB (`128..=65536`, default `1024`).
    #[serde(default = "default_microvm_mem_mib")]
    pub mem_mib: u32,
}

fn default_microvm_vcpu_count() -> u8 {
    2
}

fn default_microvm_mem_mib() -> u32 {
    1024
}

impl Default for MicroVmPolicy {
    fn default() -> Self {
        Self {
            image: None,
            kernel_image: None,
            rootfs_image: None,
            vcpu_count: default_microvm_vcpu_count(),
            mem_mib: default_microvm_mem_mib(),
        }
    }
}

fn default_backend() -> String {
    "nono".into()
}

impl Default for SandboxPolicy {
    fn default() -> Self {
        Self {
            backend: default_backend(),
            allow_unsafe_no_sandbox: false,
            fail_on_missing_cgroups: false,
            microvm: None,
        }
    }
}

/// Filesystem isolation policy (`[fs]` in `policy.toml`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsPolicy {
    /// Sub-paths within the checkout forced read-only inside the sandbox.
    #[serde(default)]
    pub read_only_subroots: Vec<String>,
    /// Writable overlay names (e.g., `"checkout"`, `"private_tmp"`).
    #[serde(default = "default_overlays")]
    pub writable_overlays: Vec<String>,
    /// Sensitive home-directory dotfiles denied to sandboxed workers.
    #[serde(default = "default_forbidden_dotfiles")]
    pub forbidden_dotfiles: Vec<String>,
}

fn default_overlays() -> Vec<String> {
    vec!["checkout".into(), "private_tmp".into()]
}

fn default_forbidden_dotfiles() -> Vec<String> {
    vec![
        "~/.ssh",
        "~/.aws",
        "~/.config/gcloud",
        "~/.cargo/credentials.toml",
        "~/.npmrc",
        "~/.pypirc",
        "~/.netrc",
        "~/.swarm",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

impl Default for FsPolicy {
    fn default() -> Self {
        Self {
            read_only_subroots: Vec::new(),
            writable_overlays: default_overlays(),
            forbidden_dotfiles: default_forbidden_dotfiles(),
        }
    }
}

/// Environment variable allowlist policy (`[env]` in `policy.toml`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnvPolicy {
    /// Environment variable names permitted inside leaf processes.
    #[serde(default = "default_env_allow")]
    pub allow: Vec<String>,
}

fn default_env_allow() -> Vec<String> {
    vec!["PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "TERM"]
        .into_iter()
        .map(String::from)
        .collect()
}

impl Default for EnvPolicy {
    fn default() -> Self {
        Self {
            allow: default_env_allow(),
        }
    }
}

/// Network egress policy (`[network]` in `policy.toml`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkPolicy {
    /// Worker network egress mode (default `"deny"`).
    #[serde(default = "default_worker_egress")]
    pub worker_egress: String,
    /// Must remain `false`; wildcard loopback is forbidden.
    #[serde(default)]
    pub allow_loopback_wildcard: bool,
    /// Hosts allowed exclusively to the host-side advisory fetcher.
    #[serde(default = "default_online_hosts")]
    pub online_fetcher_hosts: Vec<String>,
}

fn default_worker_egress() -> String {
    "deny".into()
}

fn default_online_hosts() -> Vec<String> {
    vec!["pypi.org", "registry.npmjs.org", "crates.io", "api.osv.dev"]
        .into_iter()
        .map(String::from)
        .collect()
}

impl Default for NetworkPolicy {
    fn default() -> Self {
        Self {
            worker_egress: default_worker_egress(),
            allow_loopback_wildcard: false,
            online_fetcher_hosts: default_online_hosts(),
        }
    }
}

/// Model prompt egress and secret-redaction policy (`[model_egress]` in `policy.toml`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelEgressPolicy {
    /// Whether external LLM provider calls are permitted.
    #[serde(default = "default_true")]
    pub allow_external_llm: bool,
    /// Optional allowlist of external model providers.
    #[serde(default)]
    pub allowed_providers: Vec<String>,
    /// Whether secrets must be redacted before model egress.
    #[serde(default = "default_true")]
    pub redact_secrets: bool,
    /// Maximum allowed prompt size in bytes.
    #[serde(default = "default_max_prompt_bytes")]
    pub max_prompt_bytes: usize,
    /// File globs denied from model prompts.
    #[serde(default = "default_deny_paths")]
    pub deny_paths: Vec<String>,
}

fn default_true() -> bool {
    true
}

fn default_max_prompt_bytes() -> usize {
    262_144
}

fn default_deny_paths() -> Vec<String> {
    vec![".env*", "**/*.pem", "**/*.key", "secrets/**"]
        .into_iter()
        .map(String::from)
        .collect()
}

fn canonical_provider_name(name: &str) -> String {
    let lower = name.trim().to_ascii_lowercase();
    match lower.as_str() {
        "codex" | "codex_cli" => "codex_cli".to_string(),
        _ => lower,
    }
}

fn normalize_egress_path(path: &str) -> String {
    let replaced = path.trim().replace('\\', "/");
    let mut stack: Vec<&str> = Vec::new();
    for seg in replaced.trim_start_matches('/').split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if matches!(stack.last(), Some(last) if *last != "..") {
                    stack.pop();
                } else {
                    stack.push("..");
                }
            }
            other => stack.push(other),
        }
    }
    stack.join("/")
}

fn matches_denied_pattern(pat: &str, candidate: &str) -> bool {
    if candidate.is_empty() {
        return false;
    }
    if glob_match(pat, candidate) {
        return true;
    }
    if !pat.contains('/') {
        if let Some(base) = candidate.rsplit('/').next() {
            if glob_match(pat, base) {
                return true;
            }
        }
    }
    if let Some(prefix) = pat.strip_suffix("/**") {
        if !prefix.is_empty()
            && (candidate == prefix
                || candidate.starts_with(&format!("{prefix}/"))
                || glob_match(prefix, candidate))
        {
            return true;
        }
    }
    false
}

impl ModelEgressPolicy {
    /// Return `true` iff external LLM egress is enabled and `provider_name` is permitted
    /// by `allowed_providers` (treating `"codex"` and `"codex_cli"` as canonical aliases).
    pub fn is_provider_allowed(&self, provider_name: &str) -> bool {
        if !self.allow_external_llm {
            return false;
        }
        if self.allowed_providers.is_empty() {
            return true;
        }
        let target = canonical_provider_name(provider_name);
        if target.is_empty() {
            return false;
        }
        self.allowed_providers
            .iter()
            .map(|p| canonical_provider_name(p))
            .any(|p| !p.is_empty() && p == target)
    }

    /// Return `true` if `path` matches any configured `deny_paths` pattern.
    pub fn matches_denied_path(&self, path: &str) -> bool {
        let norm = normalize_egress_path(path);
        if norm.is_empty() {
            return false;
        }
        let mut stripped = norm.as_str();
        while let Some(rest) = stripped.strip_prefix("../") {
            stripped = rest;
        }
        let candidates: &[&str] = if stripped != norm && !stripped.is_empty() {
            &[norm.as_str(), stripped]
        } else {
            &[norm.as_str()]
        };
        for raw_pat in &self.deny_paths {
            let pat = normalize_egress_path(raw_pat);
            if pat.is_empty() {
                continue;
            }
            if candidates.iter().any(|c| matches_denied_pattern(&pat, c)) {
                return true;
            }
        }
        false
    }

    /// Return all normalized, sorted, deduplicated paths matching `deny_paths`.
    pub fn find_denied_paths<'a>(&self, paths: impl IntoIterator<Item = &'a str>) -> Vec<String> {
        let mut hits = Vec::new();
        for path in paths {
            if self.matches_denied_path(path) {
                hits.push(normalize_egress_path(path));
            }
        }
        hits.sort();
        hits.dedup();
        hits
    }
}

impl Default for ModelEgressPolicy {
    fn default() -> Self {
        Self {
            allow_external_llm: true,
            allowed_providers: Vec::new(),
            redact_secrets: true,
            max_prompt_bytes: default_max_prompt_bytes(),
            deny_paths: default_deny_paths(),
        }
    }
}

/// Timeouts, mutation caps, and byte limits (`[budgets]` in `policy.toml`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BudgetPolicy {
    /// Tier 0 deterministic check timeout in seconds.
    #[serde(default = "default_tier0_timeout")]
    pub tier0_timeout_s: u64,
    /// Tier 1 oracle/test timeout in seconds.
    #[serde(default = "default_tier1_timeout")]
    pub tier1_timeout_s: u64,
    /// Tier 2 mutation/PBT/SAST timeout in seconds.
    #[serde(default = "default_tier2_timeout")]
    pub tier2_timeout_s: u64,
    /// Maximum retries for flaky or transient checks.
    #[serde(default = "default_max_retries")]
    pub max_retries: u32,
    /// Maximum mutants evaluated in Tier 2 mutation testing.
    #[serde(default = "default_max_mutants")]
    pub max_mutants: u32,
    /// Property-based testing seed timeout in seconds.
    #[serde(default = "default_pbt_timeout")]
    pub pbt_seed_timeout_s: u64,
    /// Maximum USD spend budget per verification run.
    #[serde(default = "default_max_total_usd")]
    pub max_total_usd: f64,
    /// Maximum byte size allowed for generated evidence/sub-report artifacts.
    #[serde(default = "default_max_artifact_bytes")]
    pub max_artifact_bytes: usize,
}

fn default_tier0_timeout() -> u64 {
    5
}
fn default_tier1_timeout() -> u64 {
    30
}
fn default_tier2_timeout() -> u64 {
    300
}
fn default_max_retries() -> u32 {
    2
}
fn default_max_mutants() -> u32 {
    40
}
fn default_pbt_timeout() -> u64 {
    30
}
fn default_max_total_usd() -> f64 {
    2.0
}
fn default_max_artifact_bytes() -> usize {
    1_048_576
}

impl Default for BudgetPolicy {
    fn default() -> Self {
        Self {
            tier0_timeout_s: default_tier0_timeout(),
            tier1_timeout_s: default_tier1_timeout(),
            tier2_timeout_s: default_tier2_timeout(),
            max_retries: default_max_retries(),
            max_mutants: default_max_mutants(),
            pbt_seed_timeout_s: default_pbt_timeout(),
            max_total_usd: default_max_total_usd(),
            max_artifact_bytes: default_max_artifact_bytes(),
        }
    }
}

/// Required check toggles (`[required_checks]` in `policy.toml`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequiredChecksPolicy {
    /// Require Tier 0 `HARNESS_MODIFIED` diff scan.
    #[serde(default = "default_true")]
    pub tier0_harness_diff: bool,
    /// Require Tier 0 secret scan across added lines.
    #[serde(default = "default_true")]
    pub tier0_secret_diff: bool,
    /// Require Tier 0 lockfile and submodule pin audit.
    #[serde(default = "default_true")]
    pub tier0_lockfile_diff: bool,
    /// Require Tier 1 reproduction verification when `repro.json` exists.
    #[serde(default)]
    pub tier1_repro: bool,
    /// Require Tier 1 affected test suite verification.
    #[serde(default = "default_true")]
    pub tier1_affected_tests: bool,
    /// Require Tier 2 mutation testing.
    #[serde(default)]
    pub tier2_mutation: bool,
    /// Require Tier 2 CodeQL / SAST analysis.
    #[serde(default)]
    pub tier2_sast_codeql: bool,
    /// Require Tier 2 live registry advisory check.
    #[serde(default)]
    pub tier2_live_registry: bool,
}

impl Default for RequiredChecksPolicy {
    fn default() -> Self {
        Self {
            tier0_harness_diff: true,
            tier0_secret_diff: true,
            tier0_lockfile_diff: true,
            tier1_repro: false,
            tier1_affected_tests: true,
            tier2_mutation: false,
            tier2_sast_codeql: false,
            tier2_live_registry: false,
        }
    }
}

/// Harness glob configuration (`[harness]` in `policy.toml`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HarnessPolicy {
    /// Include [`DEFAULT_HARNESS_GLOBS`] in harness-modification checks.
    #[serde(default = "default_true")]
    pub use_default_globs: bool,
    /// Additional repository-specific globs treated as harness files.
    #[serde(default)]
    pub extra_globs: Vec<String>,
}

impl Default for HarnessPolicy {
    fn default() -> Self {
        Self {
            use_default_globs: true,
            extra_globs: Vec::new(),
        }
    }
}

impl Policy {
    /// Return the default offline verification policy (`default-offline`, `nono` backend).
    pub fn default_offline() -> Self {
        Self {
            schema_version: SCHEMA_VERSION.into(),
            profile: default_profile(),
            test_argv: vec![],
            sandbox: SandboxPolicy::default(),
            fs: FsPolicy::default(),
            env: EnvPolicy::default(),
            network: NetworkPolicy::default(),
            model_egress: ModelEgressPolicy::default(),
            budgets: BudgetPolicy::default(),
            required_checks: RequiredChecksPolicy::default(),
            harness: HarnessPolicy::default(),
        }
    }

    /// Parse and validate a `policy.toml` string.
    pub fn from_toml_str(src: &str) -> Result<Self, ContractError> {
        let policy: Self = toml::from_str(src)
            .map_err(|e| ContractError::Policy(format!("invalid policy.toml: {e}")))?;
        policy.validate()?;
        Ok(policy)
    }

    /// Validate schema version, sandbox backend, network loopback ban, and artifact caps.
    pub fn validate(&self) -> Result<(), ContractError> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(ContractError::Policy(format!(
                "unsupported policy schema_version '{}' (expected '{SCHEMA_VERSION}')",
                self.schema_version
            )));
        }
        if !ALLOWED_SANDBOX_BACKENDS.contains(&self.sandbox.backend.as_str()) {
            return Err(ContractError::Policy(format!(
                "unsupported sandbox.backend '{}' (expected one of: {})",
                self.sandbox.backend,
                ALLOWED_SANDBOX_BACKENDS.join(", ")
            )));
        }
        if self.sandbox.backend == "none" && !self.sandbox.allow_unsafe_no_sandbox {
            return Err(ContractError::Policy(
                "sandbox.backend = \"none\" requires sandbox.allow_unsafe_no_sandbox = true".into(),
            ));
        }
        if let Some(vm) = &self.sandbox.microvm {
            if !(1..=64).contains(&vm.vcpu_count) {
                return Err(ContractError::Policy(format!(
                    "sandbox.microvm.vcpu_count {} out of allowed range 1..=64",
                    vm.vcpu_count
                )));
            }
            if !(128..=65536).contains(&vm.mem_mib) {
                return Err(ContractError::Policy(format!(
                    "sandbox.microvm.mem_mib {} out of allowed range 128..=65536",
                    vm.mem_mib
                )));
            }
            if let Some(img) = &vm.image {
                if !is_valid_microvm_image(img) {
                    return Err(ContractError::Policy(
                        "sandbox.microvm.image must be a non-empty OCI image reference without leading '-', whitespace, or control characters"
                            .into(),
                    ));
                }
            }
            if let Some(kernel) = &vm.kernel_image {
                let s = kernel.to_string_lossy();
                if s.is_empty() || s.contains('\0') || s.contains('\n') {
                    return Err(ContractError::Policy(
                        "sandbox.microvm.kernel_image must be a non-empty path without NUL or newline"
                            .into(),
                    ));
                }
            }
            if let Some(rootfs) = &vm.rootfs_image {
                let s = rootfs.to_string_lossy();
                if s.is_empty() || s.contains('\0') || s.contains('\n') {
                    return Err(ContractError::Policy(
                        "sandbox.microvm.rootfs_image must be a non-empty path without NUL or newline"
                            .into(),
                    ));
                }
            }
        }
        if self.sandbox.backend == "apple_container" {
            let valid = self
                .sandbox
                .microvm
                .as_ref()
                .and_then(|vm| vm.image.as_deref())
                .is_some_and(is_valid_microvm_image);
            if !valid {
                return Err(ContractError::Policy(
                    "sandbox.backend = \"apple_container\" requires a valid non-empty sandbox.microvm.image"
                        .into(),
                ));
            }
        }
        if self.sandbox.backend == "firecracker" {
            let has_images = self
                .sandbox
                .microvm
                .as_ref()
                .is_some_and(|vm| vm.kernel_image.is_some() && vm.rootfs_image.is_some());
            if !has_images {
                return Err(ContractError::Policy(
                    "sandbox.backend = \"firecracker\" requires sandbox.microvm.kernel_image and sandbox.microvm.rootfs_image"
                        .into(),
                ));
            }
        }
        if self.test_argv.first().is_some_and(|s| s.trim().is_empty()) {
            return Err(ContractError::Policy(
                "test_argv must start with a program name".into(),
            ));
        }
        if self.network.allow_loopback_wildcard {
            return Err(ContractError::Policy(
                "network.allow_loopback_wildcard MUST stay false (sidecars use 0700 Unix sockets)"
                    .into(),
            ));
        }
        if self.budgets.max_artifact_bytes < 1024 {
            return Err(ContractError::Policy(
                "budgets.max_artifact_bytes must be >= 1024".into(),
            ));
        }
        if self.model_egress.max_prompt_bytes < 1 {
            return Err(ContractError::Policy(
                "model_egress.max_prompt_bytes must be >= 1".into(),
            ));
        }
        Ok(())
    }

    /// Compute the RFC 8785 JCS SHA-256 digest of this [`Policy`].
    pub fn digest(&self) -> Result<String, ContractError> {
        let val = serde_json::to_value(self)
            .map_err(|e| ContractError::Policy(format!("serialize policy: {e}")))?;
        canonical_sha256(&val)
    }

    /// Return all effective `HARNESS_MODIFIED` globs (defaults if enabled plus `extra_globs`).
    pub fn effective_harness_globs(&self) -> Vec<String> {
        let mut globs = Vec::new();
        if self.harness.use_default_globs {
            globs.extend(DEFAULT_HARNESS_GLOBS.iter().map(|s| s.to_string()));
        }
        globs.extend(self.harness.extra_globs.iter().cloned());
        globs
    }

    /// Return all changed paths that match `HARNESS_MODIFIED` globs (including nested dirs for basename-style entries).
    pub fn matched_harness_paths(&self, changed_paths: &[String]) -> Vec<String> {
        let globs = self.effective_harness_globs();
        let mut hits = Vec::new();
        for path in changed_paths {
            let norm = path.trim_start_matches("./").replace('\\', "/");
            if globs.iter().any(|g| matches_harness_glob(g, &norm)) {
                hits.push(norm);
            }
        }
        hits.sort();
        hits.dedup();
        hits
    }

    /// Return whether `check_id` is marked as required by this [`Policy`].
    pub fn is_required(&self, check_id: &str) -> bool {
        match check_id {
            "tier0_harness_diff" => self.required_checks.tier0_harness_diff,
            "tier0_secret_diff" => self.required_checks.tier0_secret_diff,
            "tier0_lockfile_diff" => self.required_checks.tier0_lockfile_diff,
            "tier1_repro" => self.required_checks.tier1_repro,
            "tier1_affected_tests" => self.required_checks.tier1_affected_tests,
            "tier2_mutation" => self.required_checks.tier2_mutation,
            "tier2_sast_codeql" => self.required_checks.tier2_sast_codeql,
            "tier2_live_registry" => self.required_checks.tier2_live_registry,
            _ => false,
        }
    }

    /// Compute a stable digest over the effective harness glob set.
    pub fn harness_globs_digest(&self) -> Result<String, ContractError> {
        let mut globs = self.effective_harness_globs();
        globs.sort();
        let val = serde_json::json!({ "globs": globs });
        canonical_sha256(&val)
    }
}

fn is_valid_microvm_image(image: &str) -> bool {
    !image.is_empty()
        && !image.starts_with('-')
        && !image.chars().any(|c| c.is_whitespace() || c.is_control())
}

fn matches_harness_glob(pattern: &str, path: &str) -> bool {
    if glob_match(pattern, path) {
        return true;
    }
    // Single-segment harness filenames (e.g. build.rs, conftest.py, package.json) apply in subdirs too.
    if !pattern.contains('/') {
        if let Some(base) = path.rsplit('/').next() {
            if glob_match(pattern, base) {
                return true;
            }
        }
    }
    false
}

/// Return `true` if `path` matches any built-in [`LOCKFILE_GLOBS`] pattern.
pub fn is_lockfile_path(path: &str) -> bool {
    let norm = path.trim_start_matches("./").replace('\\', "/");
    let base = norm.rsplit('/').next().unwrap_or(&norm);
    LOCKFILE_GLOBS
        .iter()
        .any(|g| glob_match(g, &norm) || (!g.contains('/') && glob_match(g, base)))
}

/// Recorded change to a `.gitmodules` submodule commit pin between base and candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmodulePinChange {
    /// Submodule path within the repository.
    pub path: String,
    /// Commit SHA pinned on `base_sha`, if present.
    pub base_sha: Option<String>,
    /// Commit SHA pinned on `candidate_sha`, if present.
    pub candidate_sha: Option<String>,
}

/// Diff two git submodule pin maps (path -> commit sha).
pub fn diff_submodule_pins(
    base_pins: &std::collections::BTreeMap<String, String>,
    candidate_pins: &std::collections::BTreeMap<String, String>,
) -> Vec<SubmodulePinChange> {
    let mut changes = Vec::new();
    for (k, v) in base_pins {
        if candidate_pins.get(k) != Some(v) {
            changes.push(SubmodulePinChange {
                path: k.clone(),
                base_sha: Some(v.clone()),
                candidate_sha: candidate_pins.get(k).cloned(),
            });
        }
    }
    for (k, v) in candidate_pins {
        if !base_pins.contains_key(k) {
            changes.push(SubmodulePinChange {
                path: k.clone(),
                base_sha: None,
                candidate_sha: Some(v.clone()),
            });
        }
    }
    changes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_loopback_wildcard() {
        let raw = r#"
schema_version = "0.1"
[network]
allow_loopback_wildcard = true
"#;
        assert!(Policy::from_toml_str(raw).is_err());
    }

    #[test]
    fn matches_harness_globs_root_and_nested() {
        let p = Policy::default_offline();
        let hits = p.matched_harness_paths(&[
            "src/lib.rs".into(),
            "crates/foo/build.rs".into(),
            "tests/conftest.py".into(),
            ".cargo/mutants.toml".into(),
            "api/v1.cassette".into(),
            "CLAUDE.md".into(),
            ".semgrep.yml".into(),
            "policy.toml".into(),
            "deny.toml".into(),
            "osv-scanner.toml".into(),
            "services/api/pom.xml".into(),
            "mobile/build.gradle.kts".into(),
            "native/CMakeLists.txt".into(),
            "ruby/Gemfile.lock".into(),
            "elixir/mix.exs".into(),
            "dotnet/App.csproj".into(),
            "dotnet/Repo.sln".into(),
            "web/bun.lockb".into(),
            "edge/deno.jsonc".into(),
            "py/tox.ini".into(),
            "py/noxfile.py".into(),
        ]);
        for expected in [
            "crates/foo/build.rs",
            "tests/conftest.py",
            ".cargo/mutants.toml",
            "api/v1.cassette",
            "CLAUDE.md",
            ".semgrep.yml",
            "policy.toml",
            "deny.toml",
            "osv-scanner.toml",
            "services/api/pom.xml",
            "mobile/build.gradle.kts",
            "native/CMakeLists.txt",
            "ruby/Gemfile.lock",
            "elixir/mix.exs",
            "dotnet/App.csproj",
            "dotnet/Repo.sln",
            "web/bun.lockb",
            "edge/deno.jsonc",
            "py/tox.ini",
            "py/noxfile.py",
        ] {
            assert!(hits.contains(&expected.into()), "missing {expected}");
        }
        assert!(!hits.contains(&"src/lib.rs".into()));
    }

    #[test]
    fn validates_sandbox_backend_and_unsafe_none_gate() {
        for valid in ["nono", "srt", "seatbelt"] {
            let raw = format!("schema_version = \"0.1\"\n[sandbox]\nbackend = \"{valid}\"\n");
            assert!(
                Policy::from_toml_str(&raw).is_ok(),
                "backend '{valid}' should be valid"
            );
        }
        for invalid in ["matchlock", "gondolin", "sbx", "fallback", "docker", ""] {
            let raw = format!("schema_version = \"0.1\"\n[sandbox]\nbackend = \"{invalid}\"\n");
            assert!(
                Policy::from_toml_str(&raw).is_err(),
                "backend '{invalid}' must be rejected"
            );
        }
        let none_disallowed = r#"
schema_version = "0.1"
[sandbox]
backend = "none"
allow_unsafe_no_sandbox = false
"#;
        assert!(Policy::from_toml_str(none_disallowed).is_err());

        let none_allowed = r#"
schema_version = "0.1"
[sandbox]
backend = "none"
allow_unsafe_no_sandbox = true
"#;
        assert!(Policy::from_toml_str(none_allowed).is_ok());
        assert_eq!(BudgetPolicy::default().tier1_timeout_s, 30);
    }

    #[test]
    fn validates_microvm_policies_and_preserves_non_microvm_digest() {
        let base_toml = include_str!("../../../policy.toml");
        let base_policy = Policy::from_toml_str(base_toml).unwrap();
        assert!(base_policy.sandbox.microvm.is_none());
        let expected_value = serde_json::to_value(&base_policy).unwrap();
        assert!(expected_value["sandbox"].get("microvm").is_none());

        let valid_apple = r#"
schema_version = "0.1"
[sandbox]
backend = "apple_container"
[sandbox.microvm]
image = "ghcr.io/example/ci-rust:1.85"
"#;
        let apple_p = Policy::from_toml_str(valid_apple).unwrap();
        let vm = apple_p.sandbox.microvm.as_ref().unwrap();
        assert_eq!(vm.vcpu_count, 2);
        assert_eq!(vm.mem_mib, 1024);

        for bad_apple in [
            "schema_version = \"0.1\"\n[sandbox]\nbackend = \"apple_container\"\n",
            "schema_version = \"0.1\"\n[sandbox]\nbackend = \"apple_container\"\n[sandbox.microvm]\nimage = \"\"\n",
            "schema_version = \"0.1\"\n[sandbox]\nbackend = \"apple_container\"\n[sandbox.microvm]\nimage = \"--privileged\"\n",
            "schema_version = \"0.1\"\n[sandbox]\nbackend = \"apple_container\"\n[sandbox.microvm]\nimage = \"alpine:latest --rm\"\n",
            "schema_version = \"0.1\"\n[sandbox]\nbackend = \"apple_container\"\n[sandbox.microvm]\nimage = \"alpine:latest\"\nvcpu_count = 0\n",
            "schema_version = \"0.1\"\n[sandbox]\nbackend = \"apple_container\"\n[sandbox.microvm]\nimage = \"alpine:latest\"\nvcpu_count = 65\n",
            "schema_version = \"0.1\"\n[sandbox]\nbackend = \"apple_container\"\n[sandbox.microvm]\nimage = \"alpine:latest\"\nmem_mib = 64\n",
            "schema_version = \"0.1\"\n[sandbox]\nbackend = \"apple_container\"\n[sandbox.microvm]\nimage = \"alpine:latest\"\nmem_mib = 65537\n",
        ] {
            assert!(
                Policy::from_toml_str(bad_apple).is_err(),
                "expected invalid apple_container policy to be rejected: {bad_apple}"
            );
        }

        let valid_fc = r#"
schema_version = "0.1"
[sandbox]
backend = "firecracker"
[sandbox.microvm]
kernel_image = "/var/lib/fc/vmlinux"
rootfs_image = "/var/lib/fc/rootfs.ext4"
vcpu_count = 4
mem_mib = 2048
"#;
        assert!(Policy::from_toml_str(valid_fc).is_ok());

        for bad_fc in [
            "schema_version = \"0.1\"\n[sandbox]\nbackend = \"firecracker\"\n",
            "schema_version = \"0.1\"\n[sandbox]\nbackend = \"firecracker\"\n[sandbox.microvm]\nkernel_image = \"/var/lib/fc/vmlinux\"\n",
            "schema_version = \"0.1\"\n[sandbox]\nbackend = \"firecracker\"\n[sandbox.microvm]\nrootfs_image = \"/var/lib/fc/rootfs.ext4\"\n",
        ] {
            assert!(
                Policy::from_toml_str(bad_fc).is_err(),
                "expected invalid firecracker policy to be rejected: {bad_fc}"
            );
        }
    }

    #[test]
    fn lockfile_globs_cover_universal_ecosystems() {
        for lock in [
            "Cargo.lock",
            "uv.lock",
            "bun.lock",
            "bun.lockb",
            "deno.lock",
            "Gemfile.lock",
            "mix.lock",
            "sub/packages.lock.json",
            "Package.resolved",
        ] {
            assert!(is_lockfile_path(lock), "expected lockfile match for {lock}");
        }
        assert!(!is_lockfile_path("src/main.rs"));
    }

    #[test]
    fn rejects_zero_max_prompt_bytes() {
        let raw = r#"
schema_version = "0.1"
[model_egress]
max_prompt_bytes = 0
"#;
        let err = Policy::from_toml_str(raw).unwrap_err();
        assert!(err.to_string().contains("max_prompt_bytes"));
    }

    #[test]
    fn model_egress_provider_allowlist_and_codex_aliases() {
        let mut egress = ModelEgressPolicy::default();
        assert!(egress.is_provider_allowed("codex_cli"));
        assert!(egress.is_provider_allowed("codex"));
        assert!(egress.is_provider_allowed("anthropic"));

        egress.allowed_providers = vec!["Codex".into()];
        assert!(egress.is_provider_allowed("codex_cli"));
        assert!(egress.is_provider_allowed("CODEX"));
        assert!(!egress.is_provider_allowed("openai"));

        egress.allowed_providers = vec!["codex_cli".into(), "anthropic".into()];
        assert!(egress.is_provider_allowed("codex"));
        assert!(egress.is_provider_allowed("Anthropic"));
        assert!(!egress.is_provider_allowed("gemini"));

        egress.allow_external_llm = false;
        assert!(!egress.is_provider_allowed("codex_cli"));
        assert!(!egress.is_provider_allowed("codex"));
    }

    #[test]
    fn model_egress_denied_paths_matching_and_deduplication() {
        let egress = ModelEgressPolicy::default();
        assert!(egress.matches_denied_path(".env"));
        assert!(egress.matches_denied_path("./.env.local"));
        assert!(egress.matches_denied_path("apps/web/.env.production"));
        assert!(egress.matches_denied_path("certs/dev.pem"));
        assert!(egress.matches_denied_path("keys\\prod.key"));
        assert!(egress.matches_denied_path("secrets"));
        assert!(egress.matches_denied_path("secrets/*"));
        assert!(egress.matches_denied_path("./secrets/tokens/api.json"));
        assert!(egress.matches_denied_path("foo/../secrets/token.txt"));
        assert!(egress.matches_denied_path("/secrets/token.txt"));
        assert!(egress.matches_denied_path("./foo/../secrets/key.txt"));
        assert!(egress.matches_denied_path("../secrets/token.txt"));
        assert!(egress.matches_denied_path("../../secrets/token.txt"));
        assert!(egress.matches_denied_path("secrets/"));
        assert!(egress.matches_denied_path("secrets\\"));
        assert!(egress.matches_denied_path("secrets\\sub\\"));
        assert!(egress.matches_denied_path("foo/../secrets/"));
        assert!(!egress.matches_denied_path("src/lib.rs"));
        assert!(!egress.matches_denied_path("foo/../src/lib.rs"));
        assert!(!egress.matches_denied_path("../src/lib.rs"));
        assert!(!egress.matches_denied_path("docs/secrets_policy.md"));

        let hits = egress.find_denied_paths([
            "src/lib.rs",
            "./secrets/a.txt",
            "secrets\\a.txt",
            "foo/../secrets/a.txt",
            "/secrets/a.txt",
            "secrets\\",
            "../secrets/token.txt",
            "apps/api/.env",
            "certs/server.pem",
        ]);
        assert_eq!(
            hits,
            vec![
                "../secrets/token.txt",
                "apps/api/.env",
                "certs/server.pem",
                "secrets",
                "secrets/a.txt",
            ]
        );
    }
}
