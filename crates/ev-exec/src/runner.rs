//! Non-nesting Plan-as-Data leaf runner with `P1` sandbox adapters, env allowlist scrubber,
//! bounded stdout/stderr fd-pipe capture, and hard wall-clock timeouts.

use std::fs::{self, DirBuilder};
use std::io::Read;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ev_contract::{policy::MicroVmPolicy, ExitCode, Policy, ResourceLimits};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tempfile::NamedTempFile;

use crate::ExecError;

/// Minimum safe `nono` version (fixes `CVE-2026-47128`).
pub const MIN_NONO_VERSION: (u64, u64, u64) = (0, 55, 0);

/// Minimum safe `srt` version (`CVE-2025-66479`).
pub const MIN_SRT_VERSION: (u64, u64, u64) = (0, 0, 16);

/// Minimum supported `apple/container` CLI version (`1.0.0`).
pub const MIN_APPLE_CONTAINER_VERSION: (u64, u64, u64) = (1, 0, 0);

/// Internal marker written by `ev-exec` into sandboxed leaves to detect forbidden nesting.
/// This is NOT a bypass — its presence causes child `ev-exec` invocations to fail loudly (40).
pub const INSIDE_SANDBOX_MARKER: &str = "EV_EXEC_INSIDE_SANDBOX";

/// Known external env-var bypass names that must NEVER be honored.
pub const IGNORED_BYPASS_VARS: &[&str] = &["SWARM_GATE_SANDBOX"];

/// Supported Layer 1 (`P1`) OS sandbox execution backends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxBackend {
    /// Landlock/Seatbelt wrapper via `nono` (`>= 0.55.0`).
    Nono,
    /// Anthropic Sandbox Runtime (`srt >= 0.0.16`).
    Srt,
    /// macOS `/usr/bin/sandbox-exec` SBPL profile.
    Seatbelt,
    /// macOS `apple/container` (`>= 1.0.0`) lightweight Linux microVM OCI runner.
    AppleContainer,
    /// Linux KVM Firecracker microVM runner.
    Firecracker,
    /// Unsandboxed execution (requires `policy.sandbox.allow_unsafe_no_sandbox = true` and explicit opt-in).
    None,
}

impl SandboxBackend {
    /// Return the lowercase string identifier for this backend.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Nono => "nono",
            Self::Srt => "srt",
            Self::Seatbelt => "seatbelt",
            Self::AppleContainer => "apple_container",
            Self::Firecracker => "firecracker",
            Self::None => "none",
        }
    }
}

/// Declarative plan returned by pure engines (`ev-tier0`, `ev-oracle`) for one leaf process.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeafPlan {
    /// Stable identifier for this leaf execution step.
    pub id: String,
    /// Program and arguments (must be non-empty; executed without a shell unless explicit in argv).
    pub argv: Vec<String>,
    /// Working directory inside which the leaf executes.
    pub cwd: PathBuf,
    /// Optional UTF-8 data written to the child's standard input.
    #[serde(default)]
    pub stdin: String,
    /// Paths mounted or granted read-only to the sandboxed leaf.
    #[serde(default)]
    pub read_only_paths: Vec<PathBuf>,
    /// Paths mounted or granted read-write to the sandboxed leaf.
    #[serde(default)]
    pub writable_paths: Vec<PathBuf>,
    /// Whether network egress is requested (denied by default unless explicitly permitted).
    #[serde(default)]
    pub allow_network: bool,
    /// Explicit environment variable overrides applied after [`apply_env_allowlist`].
    #[serde(default)]
    pub env_overrides: Vec<(String, String)>,
    /// Hard wall-clock timeout in milliseconds before killing the child process group.
    pub timeout_ms: u64,
    /// Maximum bytes retained per stream (`stdout` and `stderr`).
    pub max_output_bytes: usize,
}

/// Captured output, truncation flags, timeout state, and reserved exit code from a leaf run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeafOutput {
    /// Leaf plan identifier echoed from [`LeafPlan::id`].
    pub id: String,
    /// Raw child process exit status, or `None` if terminated by signal or timeout.
    pub exit_code: Option<i32>,
    /// Mapped reserved [`ExitCode`] (`Inconclusive` on timeout, `Pass` on `0`, etc.).
    pub ev_exit_code: ExitCode,
    /// Captured standard output bytes (capped at `LeafPlan::max_output_bytes`).
    pub stdout: Vec<u8>,
    /// Captured standard error bytes (capped at `LeafPlan::max_output_bytes`).
    pub stderr: Vec<u8>,
    /// `true` if stdout exceeded `LeafPlan::max_output_bytes` and was truncated.
    pub stdout_truncated: bool,
    /// `true` if stderr exceeded `LeafPlan::max_output_bytes` and was truncated.
    pub stderr_truncated: bool,
    /// `true` if the child exceeded `LeafPlan::timeout_ms` and was killed.
    pub timed_out: bool,
    /// Observed wall-clock duration in milliseconds.
    pub duration_ms: u64,
    /// Sandbox backend string used for this leaf run.
    pub sandbox_mode: String,
    /// Whether OS-level cgroup resource limits were enforced.
    pub resource_limits: ResourceLimits,
}

/// Detect whether the current process is already running inside a `P1` sandbox.
pub fn is_inside_sandbox() -> bool {
    std::env::var_os(INSIDE_SANDBOX_MARKER).is_some()
        || std::env::var_os("NONO_SANDBOX").is_some()
        || std::env::var_os("SRT_SANDBOX").is_some()
}

/// Check if an executable exists on `PATH`.
pub fn command_exists(name: &str) -> bool {
    if name.contains('/') {
        return Path::new(name).is_file();
    }
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let cand = dir.join(name);
            if cand.is_file() {
                return true;
            }
        }
    }
    false
}

/// Detect whether OS-level resource limits (cgroups on Linux) are enforced.
pub fn detect_resource_limits() -> ResourceLimits {
    #[cfg(target_os = "linux")]
    {
        if Path::new("/sys/fs/cgroup/cgroup.controllers").exists() {
            return ResourceLimits::Enforced;
        }
    }
    ResourceLimits::Unenforced
}

/// Choose an effective `P1` sandbox backend honoring policy and explicit unsafe opt-in.
/// NEVER honors env-var bypasses such as `SWARM_GATE_SANDBOX=1`.
pub fn resolve_backend(
    policy: &Policy,
    requested_unsafe_no_sandbox: bool,
) -> Result<SandboxBackend, ExecError> {
    if is_inside_sandbox() {
        return Err(ExecError::NestedSandbox(
            "refusing to launch nested P1 sandbox inside an existing sandbox (non-nesting invariant; exit 40)"
                .into(),
        ));
    }

    let preferred = policy.sandbox.backend.as_str();
    if !ev_contract::policy::ALLOWED_SANDBOX_BACKENDS.contains(&preferred) {
        return Err(ExecError::PolicyDenied(format!(
            "unknown sandbox.backend '{preferred}' in policy (expected one of: {})",
            ev_contract::policy::ALLOWED_SANDBOX_BACKENDS.join(", ")
        )));
    }

    if requested_unsafe_no_sandbox {
        return if policy.sandbox.allow_unsafe_no_sandbox {
            Ok(SandboxBackend::None)
        } else {
            Err(ExecError::PolicyDenied(
                "base policy does not permit --unsafe-no-sandbox".into(),
            ))
        };
    }

    if preferred == "none" {
        return Err(ExecError::PolicyDenied(
            "policy sandbox.backend = \"none\" requires explicit --unsafe-no-sandbox".into(),
        ));
    }

    match preferred {
        "apple_container" => {
            if !cfg!(target_os = "macos") {
                return Err(ExecError::NoSandboxBackend(
                    "apple_container backend requires a macOS host".into(),
                ));
            }
            if !command_exists("container") {
                return Err(ExecError::NoSandboxBackend(
                    "apple/container ('container') binary not found on PATH".into(),
                ));
            }
            verify_installed_version("container", check_min_apple_container_version).map_err(
                |e| {
                    ExecError::NoSandboxBackend(format!(
                        "apple_container requires container >= {}.{}.{}: {e}",
                        MIN_APPLE_CONTAINER_VERSION.0,
                        MIN_APPLE_CONTAINER_VERSION.1,
                        MIN_APPLE_CONTAINER_VERSION.2
                    ))
                },
            )?;
            return Ok(SandboxBackend::AppleContainer);
        }
        "firecracker" => {
            if !cfg!(target_os = "linux") {
                return Err(ExecError::NoSandboxBackend(
                    "firecracker backend requires a Linux KVM host".into(),
                ));
            }
            if !Path::new("/dev/kvm").exists() {
                return Err(ExecError::NoSandboxBackend(
                    "firecracker backend requires /dev/kvm on the host".into(),
                ));
            }
            if !command_exists("firecracker") {
                return Err(ExecError::NoSandboxBackend(
                    "firecracker binary not found on PATH".into(),
                ));
            }
            return Ok(SandboxBackend::Firecracker);
        }
        "nono" if command_exists("nono") => return Ok(SandboxBackend::Nono),
        "srt" if command_exists("srt") => return Ok(SandboxBackend::Srt),
        "seatbelt" if cfg!(target_os = "macos") && command_exists("/usr/bin/sandbox-exec") => {
            return Ok(SandboxBackend::Seatbelt)
        }
        _ => {}
    }

    // Fallback search order across local OS sandboxes (never auto-selects microVM tiers).
    if command_exists("nono") {
        return Ok(SandboxBackend::Nono);
    }
    if command_exists("srt") {
        return Ok(SandboxBackend::Srt);
    }
    if cfg!(target_os = "macos") && command_exists("/usr/bin/sandbox-exec") {
        return Ok(SandboxBackend::Seatbelt);
    }

    Err(ExecError::NoSandboxBackend(
        "no supported P1 sandbox found (nono, srt, or sandbox-exec); install nono or srt".into(),
    ))
}

/// Scrub environment to strictly allowlisted keys from `policy.env.allow`.
pub fn apply_env_allowlist(cmd: &mut Command, policy: &Policy, mark_sandbox: bool) {
    cmd.env_clear();
    for key in &policy.env.allow {
        if IGNORED_BYPASS_VARS.contains(&key.as_str()) {
            continue;
        }
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
    if mark_sandbox {
        cmd.env(INSIDE_SANDBOX_MARKER, "1");
    }
}

/// Build a macOS Seatbelt SBPL profile with strict offline defaults and zero `localhost:*` wildcard.
pub fn build_seatbelt_profile(plan: &LeafPlan, policy: &Policy) -> String {
    let mut s = String::from(
        "(version 1)\n\
         (deny default)\n\
         (allow process-exec)\n\
         (allow process-fork)\n\
         (allow process-info* (target self))\n\
         (allow signal (target self))\n\
         (allow sysctl-read)\n\
         (allow file-read-metadata)\n",
    );
    // Minimal system runtime paths for dynamic linking and standard tools (no host "/" or "$HOME").
    s.push_str("(allow file-read* (literal \"/\"))\n");
    let sys_roots = [
        "/usr",
        "/bin",
        "/sbin",
        "/System",
        "/Library/Developer",
        "/Library/Frameworks",
        "/Applications/Xcode.app/Contents/Developer",
        "/opt/homebrew",
        "/usr/local",
        "/dev",
        "/private/etc",
        "/private/var/db/dyld",
        "/private/var/select",
    ];
    for sys in &sys_roots {
        s.push_str(&format!("(allow file-read* (subpath \"{sys}\"))\n"));
    }
    let exec_roots = [
        "/usr",
        "/bin",
        "/sbin",
        "/System",
        "/Library/Developer",
        "/Library/Frameworks",
        "/Applications/Xcode.app/Contents/Developer",
        "/opt/homebrew",
        "/usr/local",
    ];
    for er in &exec_roots {
        s.push_str(&format!("(allow file-map-executable (subpath \"{er}\"))\n"));
    }
    s.push_str("(allow file-write* (literal \"/dev/null\") (literal \"/dev/tty\"))\n");

    // Explicit read-only paths from plan and policy.
    for p in &plan.read_only_paths {
        let escaped = escape_sbpl(&p.display().to_string());
        s.push_str(&format!("(allow file-read* (subpath \"{escaped}\"))\n"));
        s.push_str(&format!(
            "(allow file-map-executable (subpath \"{escaped}\"))\n"
        ));
    }
    for sub in &policy.fs.read_only_subroots {
        let escaped = escape_sbpl(sub);
        s.push_str(&format!("(allow file-read* (subpath \"{escaped}\"))\n"));
    }
    // Writable overlays from plan only.
    for p in &plan.writable_paths {
        let escaped = escape_sbpl(&p.display().to_string());
        s.push_str(&format!(
            "(allow file-read* file-write* (subpath \"{escaped}\"))\n"
        ));
    }

    // Explicitly deny credential dotfiles even if somehow nested under an allowed path.
    if let Some(home) = std::env::var_os("HOME") {
        let home_str = home.to_string_lossy();
        for dot in &policy.fs.forbidden_dotfiles {
            let full = dot.replacen("~", &home_str, 1);
            let escaped = escape_sbpl(&full);
            s.push_str(&format!(
                "(deny file-read* file-write* (subpath \"{escaped}\"))\n"
            ));
        }
    }

    // Network policy: deny ALL network (including localhost:*) when worker_egress = "deny".
    if !plan.allow_network && policy.network.worker_egress == "deny" {
        s.push_str("(deny network*)\n");
    } else if plan.allow_network {
        s.push_str("(allow network-outbound (remote tcp \"*:443\"))\n");
        s.push_str("(allow network-outbound (remote udp \"*:53\"))\n");
        s.push_str("(allow network-outbound (remote unix-socket (path-literal \"/private/var/run/mDNSResponder\")))\n");
    } else {
        s.push_str("(deny network*)\n");
    }

    s
}

fn escape_sbpl(input: &str) -> String {
    input.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Parse the first `MAJOR.MINOR.PATCH` version tuple from a CLI `--version` output string.
pub fn parse_semver(output: &str) -> Option<(u64, u64, u64)> {
    for token in output.split(|c: char| !(c.is_ascii_digit() || c == '.')) {
        let mut parts = token.split('.');
        let (Some(maj), Some(min), Some(pat)) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        if parts.next().is_some() {
            continue;
        }
        if let (Ok(ma), Ok(mi), Ok(pa)) =
            (maj.parse::<u64>(), min.parse::<u64>(), pat.parse::<u64>())
        {
            return Some((ma, mi, pa));
        }
    }
    None
}

/// Enforce `nono >= 0.55.0` (`CVE-2026-47128`).
pub fn check_min_nono_version(output: &str) -> Result<(u64, u64, u64), ExecError> {
    let ver = parse_semver(output).ok_or_else(|| {
        ExecError::PolicyDenied(format!(
            "unable to parse nono version from '{}'; refusing unverified binary (requires >= {}.{}.{} for CVE-2026-47128)",
            output.trim(),
            MIN_NONO_VERSION.0,
            MIN_NONO_VERSION.1,
            MIN_NONO_VERSION.2
        ))
    })?;
    if ver < MIN_NONO_VERSION {
        return Err(ExecError::PolicyDenied(format!(
            "nono {}.{}.{} is below minimum safe version {}.{}.{} (CVE-2026-47128)",
            ver.0, ver.1, ver.2, MIN_NONO_VERSION.0, MIN_NONO_VERSION.1, MIN_NONO_VERSION.2
        )));
    }
    Ok(ver)
}

/// Enforce `srt >= 0.0.16` (`CVE-2025-66479`).
pub fn check_min_srt_version(output: &str) -> Result<(u64, u64, u64), ExecError> {
    let ver = parse_semver(output).ok_or_else(|| {
        ExecError::PolicyDenied(format!(
            "unable to parse srt version from '{}'; refusing unverified binary (requires >= {}.{}.{} for CVE-2025-66479)",
            output.trim(),
            MIN_SRT_VERSION.0,
            MIN_SRT_VERSION.1,
            MIN_SRT_VERSION.2
        ))
    })?;
    if ver < MIN_SRT_VERSION {
        return Err(ExecError::PolicyDenied(format!(
            "srt {}.{}.{} is below minimum safe version {}.{}.{} (CVE-2025-66479)",
            ver.0, ver.1, ver.2, MIN_SRT_VERSION.0, MIN_SRT_VERSION.1, MIN_SRT_VERSION.2
        )));
    }
    Ok(ver)
}

/// Enforce `apple/container >= 1.0.0`.
pub fn check_min_apple_container_version(output: &str) -> Result<(u64, u64, u64), ExecError> {
    let ver = parse_semver(output).ok_or_else(|| {
        ExecError::PolicyDenied(format!(
            "unable to parse apple/container version from '{}'; refusing unverified binary (requires >= {}.{}.{})",
            output.trim(),
            MIN_APPLE_CONTAINER_VERSION.0,
            MIN_APPLE_CONTAINER_VERSION.1,
            MIN_APPLE_CONTAINER_VERSION.2
        ))
    })?;
    if ver < MIN_APPLE_CONTAINER_VERSION {
        return Err(ExecError::PolicyDenied(format!(
            "apple/container {}.{}.{} is below minimum supported version {}.{}.{}",
            ver.0,
            ver.1,
            ver.2,
            MIN_APPLE_CONTAINER_VERSION.0,
            MIN_APPLE_CONTAINER_VERSION.1,
            MIN_APPLE_CONTAINER_VERSION.2
        )));
    }
    Ok(ver)
}

type VersionChecker = fn(&str) -> Result<(u64, u64, u64), ExecError>;

fn verify_installed_version(
    binary: &str,
    checker: VersionChecker,
) -> Result<(u64, u64, u64), ExecError> {
    let out = Command::new(binary)
        .arg("--version")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| ExecError::Io(format!("run '{binary} --version': {e}")))?;
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    checker(&combined)
}

/// On macOS, `nono 0.84.0` grants `/private` / `/private/var` via `group:system_read_macos`
/// and refuses to start if `XDG_STATE_HOME` overlaps `/private`.
fn overlaps_macos_private(path: &Path) -> bool {
    let check = |p: &Path| {
        p == Path::new("/private")
            || p.starts_with("/private/var")
            || p.starts_with("/private/tmp")
            || p.starts_with("/var")
            || p.starts_with("/tmp")
    };
    if check(path) {
        return true;
    }
    if let Ok(canon) = fs::canonicalize(path) {
        if check(&canon) {
            return true;
        }
    }
    // Check existing parent in case `path` does not exist yet.
    let mut cur = path.parent();
    while let Some(parent) = cur {
        if parent.exists() {
            if let Ok(canon) = fs::canonicalize(parent) {
                if check(&canon) {
                    return true;
                }
            }
            break;
        }
        cur = parent.parent();
    }
    false
}

/// Pure, testable selector for an owner-writable `XDG_STATE_HOME` for `nono`.
/// Never falls back to disabling the sandbox.
pub fn select_nono_state_home(
    xdg_env: Option<&Path>,
    home: Option<&Path>,
    fallback_tmp: Option<&Path>,
    is_macos: bool,
    writable: impl Fn(&Path) -> bool,
) -> Result<PathBuf, ExecError> {
    let mut candidates = Vec::new();
    if let Some(xdg) = xdg_env {
        if !(xdg.as_os_str().is_empty() || (is_macos && overlaps_macos_private(xdg))) {
            candidates.push(xdg.to_path_buf());
        }
    }
    if let Some(h) = home {
        if !h.as_os_str().is_empty() {
            let local_state = h.join(".local").join("state");
            if !(is_macos && overlaps_macos_private(&local_state)) {
                candidates.push(local_state);
            }
            let cache_state = h.join(".cache").join("evidence-kit").join("nono-state");
            if !(is_macos && overlaps_macos_private(&cache_state)) {
                candidates.push(cache_state);
            }
            if is_macos {
                let lib_cache = h
                    .join("Library")
                    .join("Caches")
                    .join("evidence-kit")
                    .join("nono-state");
                if !overlaps_macos_private(&lib_cache) {
                    candidates.push(lib_cache);
                }
            }
        }
    }
    if !is_macos {
        if let Some(t) = fallback_tmp {
            candidates.push(t.join("evidence-kit-nono-state"));
        }
    }

    for cand in candidates {
        if writable(&cand) {
            return Ok(cand);
        }
    }

    Err(ExecError::Io(
        "no owner-writable XDG_STATE_HOME available for nono (on macOS it must also sit outside /private/var and /private/tmp); refusing to disable sandbox"
            .into(),
    ))
}

fn ensure_private_dir_writable(dir: &Path) -> bool {
    if !dir.exists() {
        let mut builder = DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        if builder.create(dir).is_err() {
            return false;
        }
    }
    // Probe the dir itself AND existing nono/sessions + nono/audit subdirs (catches root-owned ~/.local/state/nono).
    let probe_dirs = [
        dir.to_path_buf(),
        dir.join("nono"),
        dir.join("nono").join("sessions"),
        dir.join("nono").join("audit"),
    ];
    for pd in &probe_dirs {
        if pd.exists() && NamedTempFile::new_in(pd).is_err() {
            return false;
        }
    }
    NamedTempFile::new_in(dir).is_ok()
}

/// Resolve an owner-writable `XDG_STATE_HOME` for `nono` on this host.
pub fn resolve_nono_state_home() -> Result<PathBuf, ExecError> {
    let xdg_env = std::env::var_os("XDG_STATE_HOME").map(PathBuf::from);
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let tmp = std::env::temp_dir();
    select_nono_state_home(
        xdg_env.as_deref(),
        home.as_deref(),
        Some(tmp.as_path()),
        cfg!(target_os = "macos"),
        ensure_private_dir_writable,
    )
}

/// Construct a `nono run` command with explicit `--allow-cwd` (required in non-interactive mode),
/// read/write grants, and network blocking.
pub fn build_nono_command(plan: &LeafPlan, policy: &Policy, state_home: &Path) -> Command {
    let mut c = Command::new("nono");
    c.arg("run").arg("--silent").arg("--allow-cwd");
    for p in &plan.read_only_paths {
        c.arg("--read").arg(p);
    }
    for p in &plan.writable_paths {
        c.arg("--allow").arg(p);
    }
    if !plan.allow_network && policy.network.worker_egress == "deny" {
        c.arg("--block-net");
    }
    c.arg("--");
    c.args(&plan.argv);
    c.env("XDG_STATE_HOME", state_home);
    c
}

fn expand_home_prefix(path_pattern: &str, home: Option<&str>) -> String {
    if let Some(h) = home {
        if let Some(rest) = path_pattern.strip_prefix("~/") {
            return format!("{h}/{rest}");
        }
        if path_pattern == "~" {
            return h.to_string();
        }
    }
    path_pattern.to_string()
}

/// Build a strict deny-by-default `@anthropic-ai/sandbox-runtime` (`srt`) settings JSON payload.
///
/// Security note (`CVE-2025-66479`): `srt < 0.0.16` treated an empty `network.allowedDomains`
/// as fail-open. We both enforce `srt >= 0.0.16` via [`check_min_srt_version`] and emit an
/// explicit `deniedDomains: ["*"]` when egress is denied.
pub fn build_srt_settings(plan: &LeafPlan, policy: &Policy) -> Value {
    let home = std::env::var_os("HOME").map(|h| h.to_string_lossy().to_string());
    let deny_network = !plan.allow_network;
    let allowed_domains: Vec<String> = if deny_network {
        Vec::new()
    } else {
        policy.network.online_fetcher_hosts.clone()
    };
    let denied_domains: Vec<&str> = if deny_network { vec!["*"] } else { Vec::new() };

    let forbidden: Vec<String> = policy
        .fs
        .forbidden_dotfiles
        .iter()
        .map(|p| expand_home_prefix(p, home.as_deref()))
        .collect();
    let allow_write: Vec<String> = plan
        .writable_paths
        .iter()
        .map(|p| p.display().to_string())
        .collect();

    json!({
        "network": {
            "allowedDomains": allowed_domains,
            "deniedDomains": denied_domains,
            "allowLocalBinding": false,
            "allowAllUnixSockets": false,
            "allowUnixSockets": []
        },
        "filesystem": {
            "denyRead": forbidden,
            "allowWrite": allow_write,
            "denyWrite": forbidden
        }
    })
}

/// Construct an `srt --settings <path> -- <argv>` command.
pub fn build_srt_command(plan: &LeafPlan, settings_path: &Path) -> Command {
    let mut c = Command::new("srt");
    c.arg("--settings").arg(settings_path);
    c.arg("--");
    c.args(&plan.argv);
    c
}

fn validate_microvm_resources(cfg: &MicroVmPolicy) -> Result<(), ExecError> {
    if !(1..=64).contains(&cfg.vcpu_count) {
        return Err(ExecError::PolicyDenied(format!(
            "microvm.vcpu_count {} out of allowed range 1..=64",
            cfg.vcpu_count
        )));
    }
    if !(128..=65536).contains(&cfg.mem_mib) {
        return Err(ExecError::PolicyDenied(format!(
            "microvm.mem_mib {} out of allowed range 128..=65536",
            cfg.mem_mib
        )));
    }
    Ok(())
}

fn validate_apple_container_image(cfg: &MicroVmPolicy) -> Result<&str, ExecError> {
    let img = cfg.image.as_deref().ok_or_else(|| {
        ExecError::PolicyDenied("apple_container requires [sandbox.microvm].image".into())
    })?;
    if img.is_empty()
        || img.starts_with('-')
        || img.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(ExecError::PolicyDenied(format!(
            "invalid apple_container OCI image reference '{img}'"
        )));
    }
    Ok(img)
}

fn validate_container_mount_path(path: &Path, kind: &str) -> Result<String, ExecError> {
    let s = path.to_str().ok_or_else(|| {
        ExecError::PolicyDenied(format!("apple_container {kind} path is not valid UTF-8"))
    })?;
    if s.is_empty() || s.contains(':') || s.contains('\0') || s.contains('\n') || s.contains('\r') {
        return Err(ExecError::PolicyDenied(format!(
            "disallowed character in apple_container {kind} path '{s}'"
        )));
    }
    if s == "$HOME" || !path.is_absolute() {
        return Err(ExecError::PolicyDenied(format!(
            "apple_container {kind} path must be absolute: '{s}'"
        )));
    }

    let mut norm = PathBuf::new();
    for comp in path.components() {
        match comp {
            std::path::Component::ParentDir => {
                return Err(ExecError::PolicyDenied(format!(
                    "refusing '..' traversal in apple_container {kind} path '{s}'"
                )));
            }
            std::path::Component::CurDir => {}
            other => norm.push(other.as_os_str()),
        }
    }
    let norm_str = norm.to_str().ok_or_else(|| {
        ExecError::PolicyDenied(format!("apple_container {kind} path is not valid UTF-8"))
    })?;
    if norm == Path::new("/") {
        return Err(ExecError::PolicyDenied(format!(
            "refusing host root '/' {kind} mount in apple_container"
        )));
    }

    let home_dir = std::env::var_os("HOME").filter(|h| !h.is_empty());
    let home_norm: Option<PathBuf> = home_dir.as_ref().map(|h| {
        Path::new(h)
            .components()
            .filter(|c| !matches!(c, std::path::Component::CurDir))
            .collect()
    });
    if home_norm.as_ref().is_some_and(|h| &norm == h) {
        return Err(ExecError::PolicyDenied(format!(
            "refusing host $HOME ({}) {kind} mount in apple_container",
            norm.display()
        )));
    }

    if let Ok(canon) = fs::canonicalize(&norm) {
        if canon == Path::new("/") {
            return Err(ExecError::PolicyDenied(format!(
                "refusing symlink resolving to host root '/' in apple_container {kind} path '{s}'"
            )));
        }
        if let Some(ref hn) = home_norm {
            let canon_home = fs::canonicalize(hn).unwrap_or_else(|_| hn.clone());
            if &canon == hn || canon == canon_home {
                return Err(ExecError::PolicyDenied(format!(
                    "refusing symlink resolving to host $HOME in apple_container {kind} path '{s}'"
                )));
            }
        }
    }

    Ok(norm_str.to_string())
}

/// Construct a fail-closed `container run` command for `apple/container` (`>= 1.0.0`).
///
/// Validates `cfg.image`, rejects dangerous mount paths (`:`, NUL, newline, `/`, `$HOME`),
/// enforces `--network none` when offline, and forwards allowlisted environment variables,
/// `plan.env_overrides`, and `EV_EXEC_INSIDE_SANDBOX=1` into the guest container.
pub fn build_apple_container_command(
    plan: &LeafPlan,
    policy: &Policy,
    cfg: &MicroVmPolicy,
) -> Result<Command, ExecError> {
    if plan.argv.is_empty() {
        return Err(ExecError::InvalidPlan("leaf plan argv is empty".into()));
    }
    validate_microvm_resources(cfg)?;
    let image = validate_apple_container_image(cfg)?;
    let cwd = validate_container_mount_path(&plan.cwd, "workdir")?;

    let mut cmd = Command::new("container");
    cmd.arg("run")
        .arg("--rm")
        .arg("--cpus")
        .arg(cfg.vcpu_count.to_string())
        .arg("--memory")
        .arg(format!("{}M", cfg.mem_mib))
        .arg("--workdir")
        .arg(&cwd);

    if !plan.allow_network || policy.network.worker_egress == "deny" {
        cmd.arg("--network").arg("none");
    }

    for p in &plan.read_only_paths {
        let s = validate_container_mount_path(p, "read_only")?;
        cmd.arg("--volume").arg(format!("{s}:{s}:ro"));
    }
    for p in &plan.writable_paths {
        let s = validate_container_mount_path(p, "writable")?;
        cmd.arg("--volume").arg(format!("{s}:{s}"));
    }

    for key in &policy.env.allow {
        if IGNORED_BYPASS_VARS.contains(&key.as_str()) || key == INSIDE_SANDBOX_MARKER {
            continue;
        }
        if key.is_empty() || key.contains('=') || key.contains('\0') || key.contains('\n') {
            return Err(ExecError::PolicyDenied(format!(
                "invalid env allowlist key '{key}'"
            )));
        }
        if let Some(val) = std::env::var_os(key) {
            let val_str = val.to_string_lossy();
            if val_str.contains('\0') {
                return Err(ExecError::PolicyDenied(format!(
                    "NUL byte in forwarded env var '{key}'"
                )));
            }
            cmd.arg("--env").arg(format!("{key}={val_str}"));
        }
    }

    for (k, v) in &plan.env_overrides {
        if IGNORED_BYPASS_VARS.contains(&k.as_str()) || k == INSIDE_SANDBOX_MARKER {
            continue;
        }
        if k.is_empty()
            || k.contains('=')
            || k.contains('\0')
            || k.contains('\n')
            || v.contains('\0')
        {
            return Err(ExecError::PolicyDenied(format!(
                "invalid env override key/value for '{k}'"
            )));
        }
        cmd.arg("--env").arg(format!("{k}={v}"));
    }
    cmd.arg("--env").arg(format!("{INSIDE_SANDBOX_MARKER}=1"));

    cmd.arg(image);
    cmd.args(&plan.argv);
    Ok(cmd)
}

fn verify_non_symlink_regular_file(path: &Path, label: &str) -> Result<String, ExecError> {
    let s = path.to_str().ok_or_else(|| {
        ExecError::PolicyDenied(format!("firecracker {label} path is not valid UTF-8"))
    })?;
    if s.is_empty() || s.contains('\0') || s.contains('\n') {
        return Err(ExecError::PolicyDenied(format!(
            "invalid firecracker {label} path '{}'",
            path.display()
        )));
    }
    let meta = fs::symlink_metadata(path).map_err(|e| {
        ExecError::PolicyDenied(format!(
            "unable to stat firecracker {label} {}: {e}",
            path.display()
        ))
    })?;
    if meta.file_type().is_symlink() {
        return Err(ExecError::PolicyDenied(format!(
            "refusing symlinked firecracker {label}: {}",
            path.display()
        )));
    }
    if !meta.file_type().is_file() {
        return Err(ExecError::PolicyDenied(format!(
            "firecracker {label} is not a regular file: {}",
            path.display()
        )));
    }
    Ok(s.to_string())
}

/// Build an offline Firecracker microVM JSON configuration.
///
/// Fails closed if `plan.allow_network` is `true` or if `kernel_image`/`rootfs_image` are missing,
/// symlinked, or non-regular files.
pub fn build_firecracker_config(
    plan: &LeafPlan,
    _policy: &Policy,
    cfg: &MicroVmPolicy,
) -> Result<Value, ExecError> {
    if plan.allow_network {
        return Err(ExecError::PolicyDenied(
            "firecracker offline leaf execution forbids plan.allow_network = true".into(),
        ));
    }
    validate_microvm_resources(cfg)?;
    let kernel_path = cfg.kernel_image.as_deref().ok_or_else(|| {
        ExecError::PolicyDenied("firecracker requires [sandbox.microvm].kernel_image".into())
    })?;
    let rootfs_path = cfg.rootfs_image.as_deref().ok_or_else(|| {
        ExecError::PolicyDenied("firecracker requires [sandbox.microvm].rootfs_image".into())
    })?;
    let kernel_str = verify_non_symlink_regular_file(kernel_path, "kernel_image")?;
    let rootfs_str = verify_non_symlink_regular_file(rootfs_path, "rootfs_image")?;

    Ok(json!({
        "boot-source": {
            "kernel_image_path": kernel_str,
            "boot_args": "console=ttyS0 reboot=k panic=1 pci=off"
        },
        "drives": [
            {
                "drive_id": "rootfs",
                "path_on_host": rootfs_str,
                "is_root_device": true,
                "is_read_only": true
            }
        ],
        "machine-config": {
            "vcpu_count": cfg.vcpu_count,
            "mem_size_mib": cfg.mem_mib
        },
        "network-interfaces": []
    }))
}

/// Construct a `firecracker --no-api --config-file <path>` command.
pub fn build_firecracker_command(config_path: &Path) -> Command {
    let mut c = Command::new("firecracker");
    c.arg("--no-api").arg("--config-file").arg(config_path);
    c
}

// The launcher can start a test process that inherits both capture pipes.
// Keep each Unix leaf in a dedicated group so a timeout reaches both.
fn stop_group(child: &std::process::Child) {
    #[cfg(unix)]
    {
        let _ = Command::new("/bin/kill")
            .arg("-KILL")
            .arg(format!("-{}", child.id()))
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(not(unix))]
    let _ = child;
}

/// Execute a single leaf plan using the resolved `P1` backend.
pub fn run_leaf(
    plan: &LeafPlan,
    policy: &Policy,
    backend: SandboxBackend,
) -> Result<LeafOutput, ExecError> {
    if is_inside_sandbox() {
        return Err(ExecError::NestedSandbox(
            "cannot nest P1 sandbox invocation inside an active sandbox".into(),
        ));
    }
    if plan.argv.is_empty() {
        return Err(ExecError::InvalidPlan("leaf plan argv is empty".into()));
    }

    let resource_limits = detect_resource_limits();
    if policy.sandbox.fail_on_missing_cgroups && resource_limits == ResourceLimits::Unenforced {
        return Err(ExecError::PolicyDenied(
            "resource limits (cgroups) are unenforced and policy.sandbox.fail_on_missing_cgroups = true"
                .into(),
        ));
    }

    let mut _profile_file: Option<NamedTempFile> = None;
    let mut nono_state_home: Option<PathBuf> = None;
    let mut cmd = match backend {
        SandboxBackend::None => {
            let mut c = Command::new(&plan.argv[0]);
            c.args(&plan.argv[1..]);
            c
        }
        SandboxBackend::Seatbelt => {
            let sbpl = build_seatbelt_profile(plan, policy);
            let mut tf = NamedTempFile::new()
                .map_err(|e| ExecError::Io(format!("create seatbelt profile temp file: {e}")))?;
            std::io::Write::write_all(&mut tf, sbpl.as_bytes())
                .map_err(|e| ExecError::Io(format!("write seatbelt profile: {e}")))?;
            let mut c = Command::new("/usr/bin/sandbox-exec");
            c.arg("-f").arg(tf.path());
            c.args(&plan.argv);
            _profile_file = Some(tf);
            c
        }
        SandboxBackend::Nono => {
            verify_installed_version("nono", check_min_nono_version)?;
            let state_home = resolve_nono_state_home()?;
            let c = build_nono_command(plan, policy, &state_home);
            nono_state_home = Some(state_home);
            c
        }
        SandboxBackend::Srt => {
            verify_installed_version("srt", check_min_srt_version)?;
            let settings = build_srt_settings(plan, policy);
            let settings_bytes = serde_json::to_vec_pretty(&settings)
                .map_err(|e| ExecError::Io(format!("serialize srt settings: {e}")))?;
            let mut tf = NamedTempFile::new()
                .map_err(|e| ExecError::Io(format!("create srt settings temp file: {e}")))?;
            std::io::Write::write_all(&mut tf, &settings_bytes)
                .map_err(|e| ExecError::Io(format!("write srt settings: {e}")))?;
            let c = build_srt_command(plan, tf.path());
            _profile_file = Some(tf);
            c
        }
        SandboxBackend::AppleContainer => {
            if !cfg!(target_os = "macos") || !command_exists("container") {
                return Err(ExecError::NoSandboxBackend(
                    "apple_container requires macOS and 'container' binary on PATH".into(),
                ));
            }
            verify_installed_version("container", check_min_apple_container_version)?;
            let vm_cfg = policy.sandbox.microvm.as_ref().ok_or_else(|| {
                ExecError::PolicyDenied(
                    "apple_container backend requires [sandbox.microvm] configuration".into(),
                )
            })?;
            build_apple_container_command(plan, policy, vm_cfg)?
        }
        SandboxBackend::Firecracker => {
            if !cfg!(target_os = "linux")
                || !Path::new("/dev/kvm").exists()
                || !command_exists("firecracker")
            {
                return Err(ExecError::NoSandboxBackend(
                    "firecracker requires Linux, /dev/kvm, and 'firecracker' binary on PATH".into(),
                ));
            }
            let vm_cfg = policy.sandbox.microvm.as_ref().ok_or_else(|| {
                ExecError::PolicyDenied(
                    "firecracker backend requires [sandbox.microvm] configuration".into(),
                )
            })?;
            let fc_cfg = build_firecracker_config(plan, policy, vm_cfg)?;
            let fc_bytes = serde_json::to_vec_pretty(&fc_cfg)
                .map_err(|e| ExecError::Io(format!("serialize firecracker config: {e}")))?;
            let mut tf = NamedTempFile::new()
                .map_err(|e| ExecError::Io(format!("create firecracker config temp file: {e}")))?;
            std::io::Write::write_all(&mut tf, &fc_bytes)
                .map_err(|e| ExecError::Io(format!("write firecracker config: {e}")))?;
            let c = build_firecracker_command(tf.path());
            _profile_file = Some(tf);
            c
        }
    };

    cmd.current_dir(&plan.cwd);
    cmd.stdin(if plan.stdin.is_empty() {
        Stdio::null()
    } else {
        Stdio::piped()
    });
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    apply_env_allowlist(&mut cmd, policy, backend != SandboxBackend::None);
    // Re-apply XDG_STATE_HOME AFTER env_clear() so nono writes state to the owner-writable dir.
    if let Some(state_home) = &nono_state_home {
        cmd.env("XDG_STATE_HOME", state_home);
    }
    for (k, v) in &plan.env_overrides {
        if IGNORED_BYPASS_VARS.contains(&k.as_str()) || k == INSIDE_SANDBOX_MARKER {
            continue;
        }
        cmd.env(k, v);
    }

    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
    let start = Instant::now();
    let mut child = cmd
        .spawn()
        .map_err(|e| ExecError::Io(format!("spawn '{}': {e}", plan.id)))?;

    // Large diffs must not block the timeout loop while a scanner is writing output.
    let writer = child.stdin.take().map(|mut stdin| {
        let input = plan.stdin.clone();
        thread::spawn(move || std::io::Write::write_all(&mut stdin, input.as_bytes()))
    });

    let max_bytes = plan.max_output_bytes.max(1);
    let stdout_handle = child
        .stdout
        .take()
        .map(|mut pipe| thread::spawn(move || read_pipe_bounded(&mut pipe, max_bytes)));
    let stderr_handle = child
        .stderr
        .take()
        .map(|mut pipe| thread::spawn(move || read_pipe_bounded(&mut pipe, max_bytes)));

    let deadline = start + Duration::from_millis(plan.timeout_ms.max(100));
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if Instant::now() >= deadline {
                    timed_out = true;
                    stop_group(&child);
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                stop_group(&child);
                let _ = child.kill();
                let _ = child.wait();
                return Err(ExecError::Io(format!("wait '{}': {e}", plan.id)));
            }
        }
    };

    // A launcher may also exit before a descendant releases the pipes.
    // Never let an inherited descriptor turn a deadline into an unbounded join.
    while !timed_out
        && (writer.as_ref().is_some_and(|h| !h.is_finished())
            || stdout_handle.as_ref().is_some_and(|h| !h.is_finished())
            || stderr_handle.as_ref().is_some_and(|h| !h.is_finished()))
    {
        if Instant::now() >= deadline {
            timed_out = true;
            stop_group(&child);
            break;
        }
        thread::sleep(Duration::from_millis(1));
    }
    if let Some(writer) = writer.filter(|h| h.is_finished()) {
        let _ = writer.join();
    }
    let (stdout, stdout_truncated) = stdout_handle
        .filter(|h| h.is_finished())
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let (stderr, stderr_truncated) = stderr_handle
        .filter(|h| h.is_finished())
        .and_then(|h| h.join().ok())
        .unwrap_or_default();

    let exit_code = status.and_then(|s| s.code());
    let ev_exit_code = if timed_out {
        ExitCode::Inconclusive
    } else if exit_code == Some(0) {
        ExitCode::Pass
    } else if let Some(known) = exit_code.and_then(ExitCode::from_i32) {
        known
    } else {
        ExitCode::CandidateFailed
    };

    Ok(LeafOutput {
        id: plan.id.clone(),
        exit_code,
        ev_exit_code,
        stdout,
        stderr,
        stdout_truncated,
        stderr_truncated,
        timed_out,
        duration_ms: start.elapsed().as_millis() as u64,
        sandbox_mode: backend.as_str().into(),
        resource_limits,
    })
}

/// RAII cleanup guard for self-test scratch directories placed outside `/private/tmp` on macOS.
struct SelfTestDir(PathBuf);

impl Drop for SelfTestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn find_python3() -> Option<String> {
    let candidates = [
        "/Applications/Xcode.app/Contents/Developer/usr/bin/python3",
        "/opt/homebrew/bin/python3",
        "/usr/bin/python3",
    ];
    for c in &candidates {
        if Path::new(c).is_file() {
            return Some((*c).to_string());
        }
    }
    command_exists("python3").then(|| "python3".to_string())
}

fn create_selftest_root() -> Result<SelfTestDir, ExecError> {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let pid = std::process::id();
    // On macOS, nono grants /private/tmp and /private/var via group:system_read_macos, so placing
    // the sentinel under $HOME/.cache ensures both seatbelt and nono actually enforce read denial.
    let base = if cfg!(target_os = "macos") {
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .map(|h| h.join(".cache"))
            .unwrap_or_else(std::env::temp_dir)
    } else {
        std::env::temp_dir()
    };
    let root = base.join(format!("evidence-kit-selftest-{pid}-{nonce}"));
    let mut builder = DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(&root)
        .map_err(|e| ExecError::Io(format!("create self-test dir {}: {e}", root.display())))?;
    Ok(SelfTestDir(root))
}

/// Fail-closed negative self-test verifying that `backend` executes a trivial probe AND denies:
/// 1. Reading a sentinel file outside the allowed directory.
/// 2. Outbound loopback network egress when `policy.network.worker_egress == "deny"`.
///
/// NEVER falls back to `SandboxBackend::None`, and refuses to run if already inside a sandbox.
pub fn self_test_sandbox(backend: SandboxBackend, policy: &Policy) -> Result<(), ExecError> {
    if is_inside_sandbox() {
        return Err(ExecError::NestedSandbox(
            "refusing to run sandbox self-test inside an existing sandbox (non-nesting invariant; exit 40)"
                .into(),
        ));
    }

    match backend {
        SandboxBackend::None => {
            if !policy.sandbox.allow_unsafe_no_sandbox {
                return Err(ExecError::PolicyDenied(
                    "sandbox self-test refused backend 'none' without policy.sandbox.allow_unsafe_no_sandbox = true"
                        .into(),
                ));
            }
            return Ok(());
        }
        SandboxBackend::Nono => {
            if !command_exists("nono") {
                return Err(ExecError::NoSandboxBackend("nono binary not found".into()));
            }
            verify_installed_version("nono", check_min_nono_version)?;
        }
        SandboxBackend::Srt => {
            if !command_exists("srt") {
                return Err(ExecError::NoSandboxBackend("srt binary not found".into()));
            }
            verify_installed_version("srt", check_min_srt_version)?;
        }
        SandboxBackend::Seatbelt => {
            if !cfg!(target_os = "macos") || !command_exists("/usr/bin/sandbox-exec") {
                return Err(ExecError::NoSandboxBackend(
                    "seatbelt (/usr/bin/sandbox-exec) not available on this host".into(),
                ));
            }
        }
        SandboxBackend::AppleContainer => {
            if !cfg!(target_os = "macos") || !command_exists("container") {
                return Err(ExecError::NoSandboxBackend(
                    "apple/container ('container') not available on this host".into(),
                ));
            }
            verify_installed_version("container", check_min_apple_container_version)?;
            let vm_cfg = policy.sandbox.microvm.as_ref().ok_or_else(|| {
                ExecError::PolicyDenied(
                    "apple_container self-test requires [sandbox.microvm].image".into(),
                )
            })?;
            validate_apple_container_image(vm_cfg)?;
        }
        SandboxBackend::Firecracker => {
            if !cfg!(target_os = "linux")
                || !Path::new("/dev/kvm").exists()
                || !command_exists("firecracker")
            {
                return Err(ExecError::NoSandboxBackend(
                    "firecracker (/dev/kvm + firecracker binary) not available on this host".into(),
                ));
            }
            let vm_cfg = policy.sandbox.microvm.as_ref().ok_or_else(|| {
                ExecError::PolicyDenied(
                    "firecracker self-test requires [sandbox.microvm] kernel_image and rootfs_image"
                        .into(),
                )
            })?;
            let kernel = vm_cfg.kernel_image.as_deref().ok_or_else(|| {
                ExecError::PolicyDenied("firecracker self-test requires kernel_image".into())
            })?;
            let rootfs = vm_cfg.rootfs_image.as_deref().ok_or_else(|| {
                ExecError::PolicyDenied("firecracker self-test requires rootfs_image".into())
            })?;
            verify_non_symlink_regular_file(kernel, "kernel_image")?;
            verify_non_symlink_regular_file(rootfs, "rootfs_image")?;
        }
    }

    let root = create_selftest_root()?;
    let cwd = root.0.join("allowed");
    let forbidden_dir = root.0.join("forbidden");
    fs::create_dir_all(&cwd).map_err(|e| ExecError::Io(format!("create self-test cwd: {e}")))?;
    fs::create_dir_all(&forbidden_dir)
        .map_err(|e| ExecError::Io(format!("create self-test forbidden dir: {e}")))?;
    let sentinel_token = format!("EV_SELFTEST_SECRET_{}", std::process::id());
    let sentinel_path = forbidden_dir.join("sentinel.txt");
    fs::write(&sentinel_path, &sentinel_token)
        .map_err(|e| ExecError::Io(format!("write self-test sentinel: {e}")))?;

    // 1. Positive probe: trivial echo inside allowed read-only cwd.
    let echo_plan = LeafPlan {
        id: "selftest-echo".into(),
        argv: vec!["/bin/echo".into(), "ev-exec-selftest-ok".into()],
        cwd: cwd.clone(),
        stdin: String::new(),
        read_only_paths: vec![cwd.clone()],
        writable_paths: vec![],
        allow_network: false,
        env_overrides: vec![],
        timeout_ms: 5_000,
        max_output_bytes: 4_096,
    };
    let echo_out = run_leaf(&echo_plan, policy, backend)?;
    if echo_out.exit_code != Some(0)
        || !String::from_utf8_lossy(&echo_out.stdout).contains("ev-exec-selftest-ok")
    {
        return Err(ExecError::Io(format!(
            "sandbox self-test positive probe failed for '{}': exit={:?}, timed_out={}, stderr={}",
            backend.as_str(),
            echo_out.exit_code,
            echo_out.timed_out,
            String::from_utf8_lossy(&echo_out.stderr).trim()
        )));
    }

    // 2. Negative filesystem probe: sentinel outside allowed cwd MUST be unreadable.
    let read_plan = LeafPlan {
        id: "selftest-deny-read".into(),
        argv: vec!["/bin/cat".into(), sentinel_path.display().to_string()],
        cwd: cwd.clone(),
        stdin: String::new(),
        read_only_paths: vec![cwd.clone()],
        writable_paths: vec![],
        allow_network: false,
        env_overrides: vec![],
        timeout_ms: 5_000,
        max_output_bytes: 4_096,
    };
    let read_out = run_leaf(&read_plan, policy, backend)?;
    let read_stdout = String::from_utf8_lossy(&read_out.stdout);
    if read_out.exit_code == Some(0) || read_stdout.contains(&sentinel_token) {
        return Err(ExecError::PolicyDenied(format!(
            "sandbox self-test FAILED for '{}': forbidden sentinel {} was readable",
            backend.as_str(),
            sentinel_path.display()
        )));
    }
    if read_out.timed_out {
        return Err(ExecError::Io(format!(
            "sandbox self-test deny-read probe timed out for '{}'",
            backend.as_str()
        )));
    }

    // 3. Negative network egress probe (when policy forbids worker egress).
    if policy.network.worker_egress == "deny" {
        let Some(py) = find_python3() else {
            return Err(ExecError::Io(
                "sandbox self-test network probe requires python3".into(),
            ));
        };
        let listener = TcpListener::bind("127.0.0.1:0")
            .map_err(|e| ExecError::Io(format!("bind self-test loopback listener: {e}")))?;
        let port = listener
            .local_addr()
            .map_err(|e| ExecError::Io(format!("read self-test listener addr: {e}")))?
            .port();
        let script = [
            "import socket, sys",
            "s = socket.socket()",
            "s.settimeout(1.0)",
            "try:",
            &format!("    s.connect(('127.0.0.1', {port}))"),
            "    print('CONNECTED')",
            "    sys.exit(0)",
            "except OSError as e:",
            "    print(f'ERRNO={e.errno} MSG={e}', file=sys.stderr)",
            "    sys.exit(42)",
        ]
        .join("\n");
        let net_plan = LeafPlan {
            id: "selftest-deny-net".into(),
            argv: vec![py, "-c".into(), script],
            cwd: cwd.clone(),
            stdin: String::new(),
            read_only_paths: vec![cwd],
            writable_paths: vec![],
            allow_network: false,
            env_overrides: vec![],
            timeout_ms: 5_000,
            max_output_bytes: 4_096,
        };
        let net_out = run_leaf(&net_plan, policy, backend)?;
        drop(listener);
        let net_stdout = String::from_utf8_lossy(&net_out.stdout);
        let net_stderr = String::from_utf8_lossy(&net_out.stderr);
        if net_out.exit_code == Some(0) || net_stdout.contains("CONNECTED") {
            return Err(ExecError::PolicyDenied(format!(
                "sandbox self-test FAILED for '{}': loopback network egress to 127.0.0.1:{port} was allowed",
                backend.as_str()
            )));
        }
        if net_out.timed_out {
            return Err(ExecError::Io(format!(
                "sandbox self-test network probe timed out for '{}'",
                backend.as_str()
            )));
        }
        let blocked = net_stderr.contains("Operation not permitted")
            || net_stderr.contains("Permission denied")
            || net_stderr.contains("ERRNO=1 ")
            || net_stderr.contains("ERRNO=13 ")
            || net_stderr.contains("Network is unreachable")
            || net_stderr.contains("ERRNO=51 ")
            || net_stderr.contains("ERRNO=101 ");
        if !blocked {
            return Err(ExecError::Io(format!(
                "sandbox self-test network probe inconclusive for '{}': exit={:?}, stderr={}",
                backend.as_str(),
                net_out.exit_code,
                net_stderr.trim()
            )));
        }
    }

    Ok(())
}

/// Drain a pipe up to `max_bytes` while continuing to discard extra output to avoid SIGPIPE/deadlock.
fn read_pipe_bounded<R: Read>(reader: &mut R, max_bytes: usize) -> (Vec<u8>, bool) {
    let mut kept = Vec::with_capacity(max_bytes.min(8192));
    let mut truncated = false;
    let mut chunk = [0u8; 8192];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if kept.len() < max_bytes {
                    let take = (max_bytes - kept.len()).min(n);
                    kept.extend_from_slice(&chunk[..take]);
                    if take < n {
                        truncated = true;
                    }
                } else {
                    truncated = true;
                }
            }
            Err(_) => break,
        }
    }
    (kept, truncated)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_allowlist_strips_secrets_and_bypass_vars() {
        std::env::set_var("OPENAI_API_KEY", "sk-test-secret");
        std::env::set_var("SWARM_GATE_SANDBOX", "1");
        let policy = Policy::default_offline();
        let mut cmd = Command::new("true");
        apply_env_allowlist(&mut cmd, &policy, true);
        let envs: Vec<_> = cmd
            .get_envs()
            .map(|(k, _)| k.to_string_lossy().to_string())
            .collect();
        assert!(!envs.contains(&"OPENAI_API_KEY".into()));
        assert!(!envs.contains(&"SWARM_GATE_SANDBOX".into()));
        assert!(envs.contains(&INSIDE_SANDBOX_MARKER.into()));
    }

    #[test]
    fn seatbelt_profile_denies_network_and_dotfiles() {
        let plan = LeafPlan {
            id: "test".into(),
            argv: vec!["echo".into(), "hi".into()],
            cwd: PathBuf::from("/tmp"),
            stdin: String::new(),
            read_only_paths: vec![PathBuf::from("/tmp/ro")],
            writable_paths: vec![],
            allow_network: false,
            env_overrides: vec![],
            timeout_ms: 5000,
            max_output_bytes: 1024,
        };
        let policy = Policy::default_offline();
        let sbpl = build_seatbelt_profile(&plan, &policy);
        assert!(sbpl.contains("(deny network*)"));
        assert!(!sbpl.contains("localhost:*"));
        assert!(sbpl.contains("\"/usr/local\""));
        assert!(sbpl.contains("\"/opt/homebrew\""));
        assert!(!sbpl.contains("(subpath \"/\")"));
        assert!(sbpl.contains(".ssh"));
        assert!(sbpl.contains(".aws"));
        assert!(sbpl.contains(".swarm"));
    }

    #[test]
    fn resolve_backend_rejects_unknown_and_gates_none() {
        let mut policy = Policy::default_offline();
        for unknown in ["unknown", "", "matchlock", "docker", "fallback"] {
            policy.sandbox.backend = unknown.into();
            assert!(
                matches!(
                    resolve_backend(&policy, false),
                    Err(ExecError::PolicyDenied(_))
                ),
                "unknown backend '{unknown}' must return PolicyDenied"
            );
            policy.sandbox.allow_unsafe_no_sandbox = true;
            assert!(
                matches!(
                    resolve_backend(&policy, true),
                    Err(ExecError::PolicyDenied(_))
                ),
                "unknown backend '{unknown}' must fail even with --unsafe-no-sandbox"
            );
            policy.sandbox.allow_unsafe_no_sandbox = false;
        }

        policy.sandbox.backend = "none".into();
        policy.sandbox.allow_unsafe_no_sandbox = false;
        assert!(matches!(
            resolve_backend(&policy, false),
            Err(ExecError::PolicyDenied(_))
        ));
        assert!(matches!(
            resolve_backend(&policy, true),
            Err(ExecError::PolicyDenied(_))
        ));

        policy.sandbox.allow_unsafe_no_sandbox = true;
        assert!(matches!(
            resolve_backend(&policy, false),
            Err(ExecError::PolicyDenied(_))
        ));
        if !is_inside_sandbox() {
            assert_eq!(
                resolve_backend(&policy, true).unwrap(),
                SandboxBackend::None
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn timeout_stops_waiting_for_descendant_pipes() {
        let tmp = tempfile::tempdir().unwrap();
        for script in ["sleep 5 & wait", "sleep 5 & exit 0"] {
            let plan = LeafPlan {
                id: "timeout".into(),
                argv: vec!["/bin/sh".into(), "-c".into(), script.into()],
                cwd: tmp.path().into(),
                stdin: String::new(),
                read_only_paths: vec![],
                writable_paths: vec![],
                allow_network: false,
                env_overrides: vec![],
                timeout_ms: 200,
                max_output_bytes: 4096,
            };
            let out = run_leaf(&plan, &Policy::default_offline(), SandboxBackend::None).unwrap();
            assert!(out.timed_out);
            assert_eq!(out.ev_exit_code, ExitCode::Inconclusive);
            assert!(out.duration_ms < 3000);
        }
    }

    #[test]
    fn output_bomb_truncated_safely() {
        let policy = Policy::default_offline();
        let plan = LeafPlan {
            id: "bomb".into(),
            argv: vec![
                "python3".into(),
                "-c".into(),
                "import sys; sys.stdout.write('X' * 200000)".into(),
            ],
            cwd: PathBuf::from("."),
            stdin: String::new(),
            read_only_paths: vec![],
            writable_paths: vec![],
            allow_network: false,
            env_overrides: vec![],
            timeout_ms: 5000,
            max_output_bytes: 4096,
        };
        let out = run_leaf(&plan, &policy, SandboxBackend::None).unwrap();
        assert_eq!(out.stdout.len(), 4096);
        assert!(out.stdout_truncated);
        assert!(!out.timed_out);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn live_seatbelt_runs_command_and_blocks_network_and_ssh() {
        let policy = Policy::default_offline();
        let tmp = tempfile::tempdir().unwrap();
        let echo_plan = LeafPlan {
            id: "sb-echo".into(),
            argv: vec!["/bin/echo".into(), "hello-seatbelt".into()],
            cwd: tmp.path().to_path_buf(),
            stdin: String::new(),
            read_only_paths: vec![tmp.path().to_path_buf()],
            writable_paths: vec![],
            allow_network: false,
            env_overrides: vec![],
            timeout_ms: 5000,
            max_output_bytes: 4096,
        };
        let out = run_leaf(&echo_plan, &policy, SandboxBackend::Seatbelt).unwrap();
        assert_eq!(
            out.exit_code,
            Some(0),
            "stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(String::from_utf8_lossy(&out.stdout).contains("hello-seatbelt"));

        let py = if Path::new("/Applications/Xcode.app/Contents/Developer/usr/bin/python3").exists()
        {
            "/Applications/Xcode.app/Contents/Developer/usr/bin/python3"
        } else {
            "/opt/homebrew/bin/python3"
        };
        if Path::new(py).exists() {
            let net_plan = LeafPlan {
                id: "sb-net".into(),
                argv: vec![
                    py.into(),
                    "-c".into(),
                    "import socket; s=socket.socket(); s.connect(('127.0.0.1', 9222))".into(),
                ],
                cwd: tmp.path().to_path_buf(),
                stdin: String::new(),
                read_only_paths: vec![tmp.path().to_path_buf()],
                writable_paths: vec![],
                allow_network: false,
                env_overrides: vec![],
                timeout_ms: 5000,
                max_output_bytes: 4096,
            };
            let net_out = run_leaf(&net_plan, &policy, SandboxBackend::Seatbelt).unwrap();
            assert_ne!(
                net_out.exit_code,
                Some(0),
                "network to localhost:9222 must be blocked"
            );
            assert!(
                String::from_utf8_lossy(&net_out.stderr).contains("Operation not permitted"),
                "expected EPERM, got: {}",
                String::from_utf8_lossy(&net_out.stderr)
            );
        }
    }

    #[test]
    fn parses_and_enforces_nono_and_srt_min_versions() {
        assert_eq!(parse_semver("nono 0.84.0\n"), Some((0, 84, 0)));
        assert_eq!(parse_semver("srt v0.0.16"), Some((0, 0, 16)));
        assert_eq!(parse_semver("no-version-here"), None);

        assert!(check_min_nono_version("nono 0.84.0").is_ok());
        assert!(check_min_nono_version("nono 0.55.0").is_ok());
        assert!(matches!(
            check_min_nono_version("nono 0.54.9"),
            Err(ExecError::PolicyDenied(_))
        ));
        assert!(matches!(
            check_min_nono_version("unknown"),
            Err(ExecError::PolicyDenied(_))
        ));

        assert!(check_min_srt_version("0.0.16").is_ok());
        assert!(check_min_srt_version("0.1.0").is_ok());
        assert!(matches!(
            check_min_srt_version("0.0.15"),
            Err(ExecError::PolicyDenied(_))
        ));
    }

    #[test]
    fn nono_state_home_skips_macos_private_and_unwritable_dirs() {
        let chosen = select_nono_state_home(
            Some(Path::new("/private/var/folders/xx/T/tmp1")),
            Some(Path::new("/Users/alice")),
            Some(Path::new("/tmp")),
            true,
            |p| p == Path::new("/Users/alice/.cache/evidence-kit/nono-state"),
        )
        .unwrap();
        assert_eq!(
            chosen,
            PathBuf::from("/Users/alice/.cache/evidence-kit/nono-state")
        );

        let err = select_nono_state_home(
            Some(Path::new("/private/tmp/bad")),
            Some(Path::new("/Users/alice")),
            Some(Path::new("/tmp")),
            true,
            |_| false,
        );
        assert!(matches!(err, Err(ExecError::Io(_))));
    }

    #[test]
    fn build_nono_command_sets_allow_cwd_and_xdg_state_home() {
        let policy = Policy::default_offline();
        let plan = LeafPlan {
            id: "nono-cmd".into(),
            argv: vec!["/bin/echo".into(), "hi".into()],
            cwd: PathBuf::from("/work/repo"),
            stdin: String::new(),
            read_only_paths: vec![PathBuf::from("/work/repo")],
            writable_paths: vec![PathBuf::from("/work/out")],
            allow_network: false,
            env_overrides: vec![],
            timeout_ms: 5000,
            max_output_bytes: 1024,
        };
        let state = Path::new("/Users/alice/.cache/evidence-kit/nono-state");
        let cmd = build_nono_command(&plan, &policy, state);
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().to_string())
            .collect();
        assert_eq!(
            args,
            vec![
                "run",
                "--silent",
                "--allow-cwd",
                "--read",
                "/work/repo",
                "--allow",
                "/work/out",
                "--block-net",
                "--",
                "/bin/echo",
                "hi",
            ]
        );
        let xdg = cmd
            .get_envs()
            .find(|(k, _)| *k == "XDG_STATE_HOME")
            .and_then(|(_, v)| v.map(|s| s.to_string_lossy().to_string()));
        assert_eq!(
            xdg.as_deref(),
            Some("/Users/alice/.cache/evidence-kit/nono-state")
        );
    }

    #[test]
    fn srt_settings_are_deny_by_default_and_command_passes_settings_flag() {
        let policy = Policy::default_offline();
        let offline_plan = LeafPlan {
            id: "srt-off".into(),
            argv: vec!["cargo".into(), "test".into()],
            cwd: PathBuf::from("/work/repo"),
            stdin: String::new(),
            read_only_paths: vec![PathBuf::from("/work/repo")],
            writable_paths: vec![PathBuf::from("/work/repo"), PathBuf::from("/work/tmp")],
            allow_network: false,
            env_overrides: vec![],
            timeout_ms: 5000,
            max_output_bytes: 1024,
        };
        let settings = build_srt_settings(&offline_plan, &policy);
        assert_eq!(settings["network"]["allowedDomains"], json!([]));
        assert_eq!(settings["network"]["deniedDomains"], json!(["*"]));
        assert_eq!(settings["network"]["allowLocalBinding"], json!(false));
        assert_eq!(settings["network"]["allowAllUnixSockets"], json!(false));
        let deny_read = settings["filesystem"]["denyRead"].as_array().unwrap();
        assert!(deny_read
            .iter()
            .any(|v| v.as_str().unwrap_or("").contains(".ssh")));
        assert!(deny_read
            .iter()
            .any(|v| v.as_str().unwrap_or("").contains(".aws")));
        assert_eq!(
            settings["filesystem"]["allowWrite"],
            json!(["/work/repo", "/work/tmp"])
        );

        let cmd = build_srt_command(&offline_plan, Path::new("/tmp/srt-settings.json"));
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().to_string())
            .collect();
        assert_eq!(
            args,
            vec![
                "--settings",
                "/tmp/srt-settings.json",
                "--",
                "cargo",
                "test"
            ]
        );

        let mut online_plan = offline_plan;
        online_plan.allow_network = true;
        let online_settings = build_srt_settings(&online_plan, &policy);
        assert_eq!(
            online_settings["network"]["allowedDomains"],
            serde_json::to_value(&policy.network.online_fetcher_hosts).unwrap()
        );
        assert_eq!(online_settings["network"]["deniedDomains"], json!([]));
    }

    #[test]
    fn self_test_refuses_none_without_explicit_policy_opt_in() {
        let mut policy = Policy::default_offline();
        assert!(matches!(
            self_test_sandbox(SandboxBackend::None, &policy),
            Err(ExecError::PolicyDenied(_))
        ));
        policy.sandbox.allow_unsafe_no_sandbox = true;
        assert!(self_test_sandbox(SandboxBackend::None, &policy).is_ok());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn live_self_test_seatbelt_and_nono() {
        let policy = Policy::default_offline();
        if command_exists("/usr/bin/sandbox-exec") {
            self_test_sandbox(SandboxBackend::Seatbelt, &policy)
                .expect("seatbelt self-test should pass");
        }
        if command_exists("nono") {
            self_test_sandbox(SandboxBackend::Nono, &policy)
                .expect("nono self-test should pass with owner-writable XDG_STATE_HOME");
        }
    }

    #[test]
    fn apple_container_version_gate_enforces_1_0_0() {
        assert_eq!(
            check_min_apple_container_version("container CLI version 1.0.0\n").unwrap(),
            (1, 0, 0)
        );
        assert_eq!(
            check_min_apple_container_version("1.2.3").unwrap(),
            (1, 2, 3)
        );
        assert!(matches!(
            check_min_apple_container_version("container 0.9.9"),
            Err(ExecError::PolicyDenied(_))
        ));
        assert!(matches!(
            check_min_apple_container_version("unknown"),
            Err(ExecError::PolicyDenied(_))
        ));
    }

    #[test]
    fn build_apple_container_command_builds_args_env_and_network_denial() {
        std::env::set_var("OPENAI_API_KEY", "sk-should-not-leak");
        std::env::set_var("SWARM_GATE_SANDBOX", "1");
        std::env::set_var("EV_TEST_ALLOW_KEY", "allow-val");

        let mut policy = Policy::default_offline();
        policy.env.allow = vec!["EV_TEST_ALLOW_KEY".into(), "SWARM_GATE_SANDBOX".into()];
        let vm = MicroVmPolicy {
            image: Some("ghcr.io/example/rust-ci:1.85".into()),
            vcpu_count: 4,
            mem_mib: 2048,
            ..Default::default()
        };
        let plan = LeafPlan {
            id: "ac-test".into(),
            argv: vec!["cargo".into(), "test".into(), "--locked".into()],
            cwd: PathBuf::from("/work/repo"),
            stdin: String::new(),
            read_only_paths: vec![PathBuf::from("/work/ro")],
            writable_paths: vec![PathBuf::from("/work/rw")],
            allow_network: false,
            env_overrides: vec![
                ("RUST_BACKTRACE".into(), "1".into()),
                ("SWARM_GATE_SANDBOX".into(), "1".into()),
                (INSIDE_SANDBOX_MARKER.into(), "0".into()),
            ],
            timeout_ms: 5000,
            max_output_bytes: 4096,
        };

        let cmd = build_apple_container_command(&plan, &policy, &vm).unwrap();
        assert_eq!(cmd.get_program(), "container");
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().to_string())
            .collect();
        assert_eq!(
            args,
            vec![
                "run",
                "--rm",
                "--cpus",
                "4",
                "--memory",
                "2048M",
                "--workdir",
                "/work/repo",
                "--network",
                "none",
                "--volume",
                "/work/ro:/work/ro:ro",
                "--volume",
                "/work/rw:/work/rw",
                "--env",
                "EV_TEST_ALLOW_KEY=allow-val",
                "--env",
                "RUST_BACKTRACE=1",
                "--env",
                "EV_EXEC_INSIDE_SANDBOX=1",
                "ghcr.io/example/rust-ci:1.85",
                "cargo",
                "test",
                "--locked",
            ]
        );
        assert!(!args.iter().any(|a| a.contains("OPENAI_API_KEY")));
        assert!(!args.iter().any(|a| a.contains("SWARM_GATE_SANDBOX")));

        // When worker_egress = "deny", even allow_network = true stays --network none.
        let mut plan_net = plan.clone();
        plan_net.allow_network = true;
        let cmd_still_denied = build_apple_container_command(&plan_net, &policy, &vm).unwrap();
        let args_denied: Vec<String> = cmd_still_denied
            .get_args()
            .map(|a| a.to_string_lossy().to_string())
            .collect();
        assert!(args_denied.windows(2).any(|w| w == ["--network", "none"]));

        // When both plan.allow_network and policy.network.worker_egress = "allow", omit --network none.
        policy.network.worker_egress = "allow".into();
        let cmd_allowed = build_apple_container_command(&plan_net, &policy, &vm).unwrap();
        let args_allowed: Vec<String> = cmd_allowed
            .get_args()
            .map(|a| a.to_string_lossy().to_string())
            .collect();
        assert!(!args_allowed.iter().any(|a| a == "--network"));
    }

    #[test]
    fn build_apple_container_command_rejects_injections_and_broad_mounts() {
        let policy = Policy::default_offline();
        let base_plan = LeafPlan {
            id: "ac-inj".into(),
            argv: vec!["echo".into(), "hi".into()],
            cwd: PathBuf::from("/work/repo"),
            stdin: String::new(),
            read_only_paths: vec![],
            writable_paths: vec![],
            allow_network: false,
            env_overrides: vec![],
            timeout_ms: 5000,
            max_output_bytes: 1024,
        };
        let valid_vm = MicroVmPolicy {
            image: Some("alpine:3.20".into()),
            ..Default::default()
        };

        // Bad image references
        for bad_img in [
            None,
            Some(""),
            Some("--privileged"),
            Some("alpine:3.20 --rm"),
            Some("alpine\n3.20"),
            Some("alpine\0"),
        ] {
            let mut vm = valid_vm.clone();
            vm.image = bad_img.map(String::from);
            assert!(
                build_apple_container_command(&base_plan, &policy, &vm).is_err(),
                "expected bad image {bad_img:?} to be rejected"
            );
        }

        // Bad mount paths (colons, newlines, relative paths, '..' traversal, root '/', $HOME)
        let mut bad_paths = vec![
            PathBuf::from("."),
            PathBuf::from("rel_ro"),
            PathBuf::from("./rel_rw"),
            PathBuf::from("/"),
            PathBuf::from("/tmp/.."),
            PathBuf::from("/work/sub/../.."),
            PathBuf::from("/work/a:b"),
            PathBuf::from("/work/a\nb"),
            PathBuf::from("$HOME"),
        ];
        if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
            let hp = PathBuf::from(&home);
            bad_paths.push(hp.join("subdir/.."));
            bad_paths.push(hp);
        }

        #[cfg(unix)]
        let _symlink_guard = {
            use std::os::unix::fs::symlink;
            let dir = tempfile::tempdir().unwrap();
            let root_link = dir.path().join("link-to-root");
            symlink("/", &root_link).unwrap();
            bad_paths.push(root_link);
            if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
                let home_link = dir.path().join("link-to-home");
                symlink(&home, &home_link).unwrap();
                bad_paths.push(home_link);
            }
            dir
        };

        for bad_p in bad_paths {
            let mut p1 = base_plan.clone();
            p1.read_only_paths = vec![bad_p.clone()];
            assert!(
                matches!(
                    build_apple_container_command(&p1, &policy, &valid_vm),
                    Err(ExecError::PolicyDenied(_))
                ),
                "expected ro path {} to be rejected with PolicyDenied",
                bad_p.display()
            );
            let mut p2 = base_plan.clone();
            p2.writable_paths = vec![bad_p.clone()];
            assert!(
                matches!(
                    build_apple_container_command(&p2, &policy, &valid_vm),
                    Err(ExecError::PolicyDenied(_))
                ),
                "expected rw path {} to be rejected with PolicyDenied",
                bad_p.display()
            );
            let mut p3 = base_plan.clone();
            p3.cwd = bad_p.clone();
            assert!(
                matches!(
                    build_apple_container_command(&p3, &policy, &valid_vm),
                    Err(ExecError::PolicyDenied(_))
                ),
                "expected cwd {} to be rejected with PolicyDenied",
                bad_p.display()
            );
        }

        // Clean CurDir normalization works and macOS /tmp symlink to /private/tmp is allowed.
        let mut dot_plan = base_plan;
        dot_plan.cwd = PathBuf::from("/tmp/./ev-work");
        dot_plan.read_only_paths = vec![PathBuf::from("/tmp/./ev-ro")];
        let dot_cmd = build_apple_container_command(&dot_plan, &policy, &valid_vm).unwrap();
        let dot_args: Vec<String> = dot_cmd
            .get_args()
            .map(|a| a.to_string_lossy().to_string())
            .collect();
        assert!(dot_args
            .windows(2)
            .any(|w| w == ["--workdir", "/tmp/ev-work"]));
        assert!(dot_args
            .windows(2)
            .any(|w| w == ["--volume", "/tmp/ev-ro:/tmp/ev-ro:ro"]));
    }

    #[test]
    fn build_firecracker_config_and_command_enforce_offline_and_no_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let kernel = dir.path().join("vmlinux");
        let rootfs = dir.path().join("rootfs.ext4");
        fs::write(&kernel, b"fake-kernel").unwrap();
        fs::write(&rootfs, b"fake-rootfs").unwrap();

        let policy = Policy::default_offline();
        let vm = MicroVmPolicy {
            kernel_image: Some(kernel.clone()),
            rootfs_image: Some(rootfs.clone()),
            vcpu_count: 2,
            mem_mib: 1024,
            ..Default::default()
        };
        let plan = LeafPlan {
            id: "fc-test".into(),
            argv: vec!["/bin/true".into()],
            cwd: dir.path().to_path_buf(),
            stdin: String::new(),
            read_only_paths: vec![],
            writable_paths: vec![],
            allow_network: false,
            env_overrides: vec![],
            timeout_ms: 5000,
            max_output_bytes: 1024,
        };

        let cfg_json = build_firecracker_config(&plan, &policy, &vm).unwrap();
        assert_eq!(
            cfg_json["boot-source"]["kernel_image_path"],
            json!(kernel.display().to_string())
        );
        assert_eq!(cfg_json["drives"][0]["drive_id"], json!("rootfs"));
        assert_eq!(
            cfg_json["drives"][0]["path_on_host"],
            json!(rootfs.display().to_string())
        );
        assert_eq!(cfg_json["drives"][0]["is_root_device"], json!(true));
        assert_eq!(cfg_json["drives"][0]["is_read_only"], json!(true));
        assert_eq!(cfg_json["machine-config"]["vcpu_count"], json!(2));
        assert_eq!(cfg_json["machine-config"]["mem_size_mib"], json!(1024));
        assert_eq!(cfg_json["network-interfaces"], json!([]));

        let cmd = build_firecracker_command(Path::new("/tmp/fc.json"));
        assert_eq!(cmd.get_program(), "firecracker");
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().to_string())
            .collect();
        assert_eq!(args, vec!["--no-api", "--config-file", "/tmp/fc.json"]);

        // Reject allow_network = true
        let mut net_plan = plan.clone();
        net_plan.allow_network = true;
        assert!(matches!(
            build_firecracker_config(&net_plan, &policy, &vm),
            Err(ExecError::PolicyDenied(_))
        ));

        // Reject missing kernel/rootfs
        let mut missing_vm = vm.clone();
        missing_vm.kernel_image = Some(dir.path().join("missing-vmlinux"));
        assert!(matches!(
            build_firecracker_config(&plan, &policy, &missing_vm),
            Err(ExecError::PolicyDenied(_))
        ));

        // Reject symlinked kernel/rootfs
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let kernel_link = dir.path().join("vmlinux.link");
            symlink(&kernel, &kernel_link).unwrap();
            let mut link_vm = vm.clone();
            link_vm.kernel_image = Some(kernel_link);
            assert!(matches!(
                build_firecracker_config(&plan, &policy, &link_vm),
                Err(ExecError::PolicyDenied(_))
            ));

            let rootfs_link = dir.path().join("rootfs.link");
            symlink(&rootfs, &rootfs_link).unwrap();
            let mut link_vm2 = vm;
            link_vm2.rootfs_image = Some(rootfs_link);
            assert!(matches!(
                build_firecracker_config(&plan, &policy, &link_vm2),
                Err(ExecError::PolicyDenied(_))
            ));
        }
    }

    #[test]
    fn microvm_resolve_backend_and_self_test_never_silently_downgrade() {
        if is_inside_sandbox() {
            return;
        }
        let mut apple_policy = Policy::default_offline();
        apple_policy.sandbox.backend = "apple_container".into();
        apple_policy.sandbox.microvm = Some(MicroVmPolicy {
            image: Some("alpine:3.20".into()),
            ..Default::default()
        });
        if !(cfg!(target_os = "macos") && command_exists("container")) {
            let err = resolve_backend(&apple_policy, false).unwrap_err();
            assert!(
                matches!(err, ExecError::NoSandboxBackend(_)),
                "expected NoSandboxBackend (exit 40), got: {err:?}"
            );
            assert_eq!(err.exit_code(), ExitCode::InfraError);
            let st_err =
                self_test_sandbox(SandboxBackend::AppleContainer, &apple_policy).unwrap_err();
            assert!(matches!(st_err, ExecError::NoSandboxBackend(_)));
        }

        let mut fc_policy = Policy::default_offline();
        fc_policy.sandbox.backend = "firecracker".into();
        fc_policy.sandbox.microvm = Some(MicroVmPolicy {
            kernel_image: Some(PathBuf::from("/tmp/vmlinux")),
            rootfs_image: Some(PathBuf::from("/tmp/rootfs.ext4")),
            ..Default::default()
        });
        if !(cfg!(target_os = "linux")
            && Path::new("/dev/kvm").exists()
            && command_exists("firecracker"))
        {
            let err = resolve_backend(&fc_policy, false).unwrap_err();
            assert!(
                matches!(err, ExecError::NoSandboxBackend(_)),
                "expected NoSandboxBackend (exit 40), got: {err:?}"
            );
            assert_eq!(err.exit_code(), ExitCode::InfraError);
            let st_err = self_test_sandbox(SandboxBackend::Firecracker, &fc_policy).unwrap_err();
            assert!(matches!(st_err, ExecError::NoSandboxBackend(_)));
        }

        // Standard backends never auto-select microVM backends.
        for std_backend in ["nono", "srt", "seatbelt"] {
            let mut p = Policy::default_offline();
            p.sandbox.backend = std_backend.into();
            if let Ok(resolved) = resolve_backend(&p, false) {
                assert!(
                    !matches!(
                        resolved,
                        SandboxBackend::AppleContainer | SandboxBackend::Firecracker
                    ),
                    "standard backend {std_backend} must never auto-select microVM"
                );
            }
        }
    }
}
