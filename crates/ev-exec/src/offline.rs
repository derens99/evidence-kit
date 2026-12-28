//! Private scratch space and offline ecosystem isolation for host runners.
use crate::{is_inside_sandbox, run_leaf, ExecError, LeafOutput, LeafPlan, SandboxBackend};
use ev_contract::Policy;
use std::{
    collections::BTreeSet,
    env, fs, io,
    path::{Path, PathBuf},
    process::Command,
};

/// Prepare one offline leaf and keep its private directories alive through
/// execution. The normal runner remains the only sandbox boundary.
pub fn run_offline_leaf(
    plan: &LeafPlan,
    policy: &Policy,
    backend: SandboxBackend,
) -> Result<LeafOutput, ExecError> {
    if is_inside_sandbox() {
        return Err(ExecError::NestedSandbox(
            "cannot prepare a nested offline leaf".into(),
        ));
    }
    if plan.allow_network {
        return Err(ExecError::InvalidPlan(
            "offline leaf requested network access".into(),
        ));
    }
    let mut plan = plan.clone();
    let _scratch =
        prepare(&mut plan).map_err(|err| ExecError::Io(format!("prepare offline leaf ({err})")))?;
    run_leaf(&plan, policy, backend)
}

fn set_env_default(overrides: &mut Vec<(String, String)>, key: &str, value: String) {
    if !overrides.iter().any(|(k, _)| k == key) {
        overrides.push((key.to_owned(), value));
    }
}

fn set_env_force(overrides: &mut Vec<(String, String)>, key: &str, value: String) {
    overrides.retain(|(k, _)| k != key);
    overrides.push((key.to_owned(), value));
}

fn is_broad_forbidden_root(path: &Path, home: Option<&Path>) -> bool {
    if path == Path::new("/") || path == Path::new("/Users") || path == Path::new("/home") {
        return true;
    }
    let Some(h) = home else {
        return false;
    };
    let canon_home = fs::canonicalize(h).unwrap_or_else(|_| h.to_path_buf());
    for base in [h, canon_home.as_path()] {
        if path == base
            || path == base.join(".local")
            || path == base.join(".local").join("share")
            || path == base.join("Library")
            || path == base.join("Library").join("Application Support")
            || path == base.join(".cache")
            || path == base.join(".config")
        {
            return true;
        }
    }
    false
}

fn is_covered_system_bin(dir: &Path) -> bool {
    matches!(
        dir.to_str(),
        Some("/usr/bin" | "/usr/sbin" | "/bin" | "/sbin")
    ) || dir.starts_with("/System")
        || dir.starts_with("/Library/Developer")
        || dir.starts_with("/Applications/Xcode.app/Contents/Developer")
}

/// Compute a minimal read-only root for a resolved executable without ever opening `$HOME` or `/`.
fn safe_toolchain_read_root(exe: &Path, home: Option<&Path>) -> Option<PathBuf> {
    let bin_dir = exe.parent()?;
    if is_covered_system_bin(bin_dir) {
        return None;
    }
    if matches!(
        bin_dir.file_name().and_then(|s| s.to_str()),
        Some("bin" | "libexec")
    ) {
        if let Some(prefix) = bin_dir.parent() {
            if !is_broad_forbidden_root(prefix, home) && !is_covered_system_bin(prefix) {
                return Some(prefix.to_path_buf());
            }
        }
    }
    if !is_broad_forbidden_root(bin_dir, home) {
        return Some(bin_dir.to_path_buf());
    }
    None
}

fn resolve_executable_paths(cmd: &str, cwd: &Path, search_path: Option<&str>) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let candidate = Path::new(cmd);
    if cmd.contains('/') || cmd.contains('\\') {
        let p = if candidate.is_absolute() {
            candidate.to_path_buf()
        } else {
            cwd.join(candidate)
        };
        if p.is_file() {
            found.push(p.clone());
            if let Ok(canon) = fs::canonicalize(&p) {
                if canon != p {
                    found.push(canon);
                }
            }
        }
        return found;
    }
    let path_var = search_path
        .map(std::ffi::OsString::from)
        .or_else(|| env::var_os("PATH"))
        .unwrap_or_default();
    for dir in env::split_paths(&path_var) {
        let cand = dir.join(cmd);
        if cand.is_file() {
            found.push(cand.clone());
            if let Ok(canon) = fs::canonicalize(&cand) {
                if canon != cand {
                    found.push(canon);
                }
            }
            break;
        }
    }
    found
}

fn shebang_interpreter(exe: &Path) -> Option<String> {
    let file = fs::File::open(exe).ok()?;
    let mut buf = [0u8; 256];
    let n = io::Read::read(&mut io::Read::take(file, 256), &mut buf).ok()?;
    let line = std::str::from_utf8(&buf[..n]).ok()?.lines().next()?;
    let rest = line.strip_prefix("#!")?.trim();
    let mut parts = rest.split_ascii_whitespace();
    let first = parts.next()?;
    if first == "/usr/bin/env" {
        for tok in parts {
            if !tok.starts_with('-') && !tok.contains('=') {
                return Some(tok.to_owned());
            }
        }
        None
    } else {
        Some(first.to_owned())
    }
}

fn add_executable_read_roots(
    cmd: &str,
    cwd: &Path,
    search_path: Option<&str>,
    home: Option<&Path>,
    out: &mut Vec<PathBuf>,
) {
    let resolved = resolve_executable_paths(cmd, cwd, search_path);
    for path in &resolved {
        if let Some(root) = safe_toolchain_read_root(path, home) {
            out.push(root);
        }
        if let Some(interp) = shebang_interpreter(path) {
            for interp_path in resolve_executable_paths(&interp, cwd, search_path) {
                if let Some(root) = safe_toolchain_read_root(&interp_path, home) {
                    out.push(root);
                }
            }
        }
    }
}

fn dedup_paths(paths: &mut Vec<PathBuf>) {
    let mut seen = BTreeSet::new();
    paths.retain(|p| seen.insert(p.clone()));
}

#[cfg(target_os = "macos")]
fn resolve_macos_xcrun(
    root: &Path,
    search: &mut Vec<PathBuf>,
    plan: &mut LeafPlan,
    missing_msg: &str,
) -> io::Result<()> {
    let xcrun = |args: &[&str]| -> io::Result<String> {
        let out = Command::new("/usr/bin/xcrun")
            .args(args)
            .current_dir(root)
            .output()?;
        if !out.status.success() {
            return Err(io::Error::other(missing_msg));
        }
        Ok(String::from_utf8(out.stdout)
            .map_err(io::Error::other)?
            .trim()
            .to_owned())
    };
    let compiler = PathBuf::from(xcrun(&["--find", "cc"])?);
    if let Some(dev_root) = compiler
        .ancestors()
        .find(|p| p.ends_with("Contents/Developer"))
    {
        if !dev_root.ends_with("Xcode.app/Contents/Developer") {
            plan.read_only_paths.push(dev_root.to_owned());
        }
    }
    let cc_dir = compiler
        .parent()
        .ok_or_else(|| io::Error::other("invalid compiler path"))?
        .to_owned();
    search.push(cc_dir.clone());
    if !is_covered_system_bin(&cc_dir) {
        plan.read_only_paths.push(cc_dir);
    }
    set_env_force(
        &mut plan.env_overrides,
        "SDKROOT",
        xcrun(&["--show-sdk-path"])?,
    );
    Ok(())
}

fn has_argv_flag(argv: &[String], flag: &str) -> bool {
    argv.iter()
        .any(|arg| arg == flag || arg.starts_with(&format!("{flag}=")))
}

fn prepare_swiftpm(plan: &mut LeafPlan, root: &Path) -> io::Result<()> {
    let subcmd = plan.argv.get(1).map(String::as_str).unwrap_or("");
    if !matches!(subcmd, "test" | "build" | "run") {
        return Ok(());
    }
    let cache_dir = root.join("swiftpm-cache");
    let config_dir = root.join("swiftpm-config");
    let security_dir = root.join("swiftpm-security");
    let scratch_dir = root.join("swiftpm-scratch");
    let module_cache_dir = root.join("clang-module-cache");
    for dir in [
        &cache_dir,
        &config_dir,
        &security_dir,
        &scratch_dir,
        &module_cache_dir,
    ] {
        fs::create_dir_all(dir)?;
    }
    set_env_default(
        &mut plan.env_overrides,
        "CLANG_MODULE_CACHE_PATH",
        module_cache_dir.display().to_string(),
    );
    set_env_default(
        &mut plan.env_overrides,
        "SWIFTPM_MODULECACHE_OVERRIDE",
        module_cache_dir.display().to_string(),
    );
    // Prevent git subprocesses launched by SwiftPM from reading ~/.gitconfig or prompting.
    set_env_force(&mut plan.env_overrides, "GIT_CONFIG_NOSYSTEM", "1".into());
    set_env_force(
        &mut plan.env_overrides,
        "GIT_CONFIG_GLOBAL",
        "/dev/null".into(),
    );
    set_env_force(&mut plan.env_overrides, "GIT_TERMINAL_PROMPT", "0".into());

    // Expose pre-populated host SwiftPM bare repositories/manifests read-only (mirrors Cargo cache).
    #[cfg(unix)]
    {
        let home = env::var_os("HOME").map(PathBuf::from);
        let host_cache = env::var_os("SWIFTPM_CACHE_PATH")
            .map(PathBuf::from)
            .filter(|p| !p.as_os_str().is_empty())
            .or_else(|| {
                if cfg!(target_os = "macos") {
                    home.as_deref()
                        .map(|h| h.join("Library").join("Caches").join("org.swift.swiftpm"))
                } else {
                    env::var_os("XDG_CACHE_HOME")
                        .map(PathBuf::from)
                        .filter(|p| !p.as_os_str().is_empty())
                        .map(|x| x.join("swiftpm"))
                        .or_else(|| home.as_deref().map(|h| h.join(".cache").join("swiftpm")))
                }
            });
        if let Some(cached) = host_cache {
            for part in ["repositories", "manifests"] {
                if let Ok(dir) = cached.join(part).canonicalize() {
                    if dir.is_dir() && !is_broad_forbidden_root(&dir, home.as_deref()) {
                        let link = cache_dir.join(part);
                        if !link.exists() {
                            std::os::unix::fs::symlink(&dir, &link)?;
                        }
                        plan.read_only_paths.push(dir);
                    }
                }
            }
        }
    }

    let mut extra = Vec::new();
    if !has_argv_flag(&plan.argv, "--disable-sandbox") {
        extra.push("--disable-sandbox".to_owned());
    }
    let pkg_dir = plan
        .argv
        .iter()
        .enumerate()
        .find_map(|(i, arg)| {
            if arg == "--package-path" {
                plan.argv.get(i + 1).map(String::as_str)
            } else {
                arg.strip_prefix("--package-path=")
            }
        })
        .filter(|s| !s.is_empty())
        .map(|raw| {
            let p = Path::new(raw);
            if p.is_absolute() {
                p.to_path_buf()
            } else {
                plan.cwd.join(p)
            }
        })
        .unwrap_or_else(|| plan.cwd.clone());
    if pkg_dir.join("Package.resolved").is_file()
        && !has_argv_flag(&plan.argv, "--only-use-versions-from-resolved-file")
        && !has_argv_flag(&plan.argv, "--force-resolved-versions")
        && !has_argv_flag(&plan.argv, "--disable-automatic-resolution")
    {
        extra.push("--only-use-versions-from-resolved-file".to_owned());
    }
    for (flag, dir) in [
        ("--cache-path", cache_dir),
        ("--config-path", config_dir),
        ("--security-path", security_dir),
        ("--scratch-path", scratch_dir),
    ] {
        if !has_argv_flag(&plan.argv, flag) {
            extra.push(flag.to_owned());
            extra.push(dir.display().to_string());
        }
    }
    if !extra.is_empty() {
        plan.argv.splice(2..2, extra);
    }
    Ok(())
}

fn prepare(plan: &mut LeafPlan) -> io::Result<tempfile::TempDir> {
    let scratch = tempfile::tempdir()?;
    let root = scratch.path().canonicalize()?;
    plan.writable_paths.push(root.clone());
    plan.read_only_paths.push(root.clone());

    let home = env::var_os("HOME").map(PathBuf::from);
    let override_path = plan
        .env_overrides
        .iter()
        .rfind(|(k, _)| k == "PATH")
        .map(|(_, v)| v.clone());

    // Isolate per-leaf writable ecosystem caches inside scratch TempDir.
    let cache_dirs = [
        ("GOCACHE", "go-cache"),
        ("GOTMPDIR", "go-tmp"),
        ("GOPATH", "go-path"),
        ("UV_CACHE_DIR", "uv-cache"),
        ("npm_config_cache", "npm-cache"),
        ("YARN_CACHE_FOLDER", "yarn-cache"),
        ("GRADLE_USER_HOME", "gradle-home"),
        ("DOTNET_CLI_HOME", "dotnet-home"),
        ("MIX_HOME", "mix-home"),
        ("HEX_HOME", "hex-home"),
        ("XDG_CONFIG_HOME", "xdg-config"),
    ];
    for (env_key, subdir) in cache_dirs {
        let dir = root.join(subdir);
        fs::create_dir_all(&dir)?;
        set_env_default(&mut plan.env_overrides, env_key, dir.display().to_string());
    }
    let pytest_cache = root.join("pytest-cache");
    fs::create_dir_all(&pytest_cache)?;
    let existing_pytest_addopts = plan
        .env_overrides
        .iter()
        .rfind(|(k, _)| k == "PYTEST_ADDOPTS")
        .map(|(_, v)| v.clone())
        .or_else(|| env::var("PYTEST_ADDOPTS").ok())
        .unwrap_or_default();
    let pytest_cache_flag = format!("-o cache_dir={}", pytest_cache.display());
    let pytest_addopts = if existing_pytest_addopts.trim().is_empty() {
        pytest_cache_flag
    } else {
        format!("{existing_pytest_addopts} {pytest_cache_flag}")
    };
    set_env_force(&mut plan.env_overrides, "PYTEST_ADDOPTS", pytest_addopts);

    set_env_force(
        &mut plan.env_overrides,
        "TMPDIR",
        root.display().to_string(),
    );
    set_env_force(&mut plan.env_overrides, "TEMP", root.display().to_string());
    set_env_force(&mut plan.env_overrides, "TMP", root.display().to_string());
    set_env_default(&mut plan.env_overrides, "HEX_OFFLINE", "1".into());
    set_env_default(&mut plan.env_overrides, "PIP_NO_INDEX", "1".into());
    set_env_default(&mut plan.env_overrides, "GOPROXY", "off".into());
    set_env_default(
        &mut plan.env_overrides,
        "PYTHONDONTWRITEBYTECODE",
        "1".into(),
    );
    set_env_default(
        &mut plan.env_overrides,
        "DOTNET_CLI_TELEMETRY_OPTOUT",
        "1".into(),
    );
    set_env_default(&mut plan.env_overrides, "DOTNET_NOLOGO", "1".into());
    set_env_default(&mut plan.env_overrides, "GIT_CONFIG_NOSYSTEM", "1".into());
    set_env_default(
        &mut plan.env_overrides,
        "GIT_CONFIG_GLOBAL",
        "/dev/null".into(),
    );
    set_env_default(&mut plan.env_overrides, "GIT_TERMINAL_PROMPT", "0".into());

    let cmd_first = plan.argv.first().cloned().unwrap_or_default();
    let cmd_name = Path::new(&cmd_first)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");

    if !cmd_first.is_empty() && cmd_name != "cargo" {
        add_executable_read_roots(
            &cmd_first,
            &plan.cwd,
            override_path.as_deref(),
            home.as_deref(),
            &mut plan.read_only_paths,
        );
    }

    // Resolve secondary runtime roots for multi-binary runners without opening $HOME.
    match cmd_name {
        "uv" => {
            add_executable_read_roots(
                "python3",
                &plan.cwd,
                override_path.as_deref(),
                home.as_deref(),
                &mut plan.read_only_paths,
            );
            for pair in plan.argv.windows(2) {
                if pair[0] == "--python" {
                    add_executable_read_roots(
                        &pair[1],
                        &plan.cwd,
                        override_path.as_deref(),
                        home.as_deref(),
                        &mut plan.read_only_paths,
                    );
                }
            }
            if let Some(dir) = env::var_os("UV_PYTHON_INSTALL_DIR").map(PathBuf::from) {
                if dir.is_dir() && !is_broad_forbidden_root(&dir, home.as_deref()) {
                    plan.read_only_paths
                        .push(fs::canonicalize(&dir).unwrap_or(dir));
                }
            }
            if let Some(h) = home.as_deref() {
                for cand in [
                    h.join("Library")
                        .join("Application Support")
                        .join("uv")
                        .join("python"),
                    h.join(".local").join("share").join("uv").join("python"),
                ] {
                    if cand.is_dir() {
                        plan.read_only_paths
                            .push(fs::canonicalize(&cand).unwrap_or(cand));
                    }
                }
            }
        }
        "pytest" => {
            add_executable_read_roots(
                "python3",
                &plan.cwd,
                override_path.as_deref(),
                home.as_deref(),
                &mut plan.read_only_paths,
            );
        }
        "npm" | "npx" | "pnpm" | "yarn" | "vitest" | "jest" => {
            add_executable_read_roots(
                "node",
                &plan.cwd,
                override_path.as_deref(),
                home.as_deref(),
                &mut plan.read_only_paths,
            );
        }
        "dotnet" => {
            if let Some(h) = home.as_deref() {
                let nuget = h.join(".nuget").join("packages");
                if nuget.is_dir() {
                    plan.read_only_paths
                        .push(fs::canonicalize(&nuget).unwrap_or(nuget));
                }
            }
        }
        "mvn" | "mvnw" | "gradle" | "gradlew" => {
            add_executable_read_roots(
                "java",
                &plan.cwd,
                override_path.as_deref(),
                home.as_deref(),
                &mut plan.read_only_paths,
            );
            if let Some(jh) = env::var_os("JAVA_HOME").map(PathBuf::from) {
                if jh.is_dir() && !is_broad_forbidden_root(&jh, home.as_deref()) {
                    let canon = fs::canonicalize(&jh).unwrap_or(jh);
                    set_env_default(
                        &mut plan.env_overrides,
                        "JAVA_HOME",
                        canon.display().to_string(),
                    );
                    plan.read_only_paths.push(canon);
                }
            }
        }
        _ => {}
    }

    if cmd_name == "cargo" {
        // Resolve the operator's toolchain, outside the candidate directory.
        let sysroot = Command::new("rustc")
            .current_dir(&root)
            .args(["--print", "sysroot"])
            .output()
            .map_err(|err| {
                io::Error::other(format!("install a Rust toolchain for cargo test ({err})"))
            })?;
        if !sysroot.status.success() {
            return Err(io::Error::other("cannot locate Rust toolchain"));
        }
        let rust = PathBuf::from(
            String::from_utf8(sysroot.stdout)
                .map_err(io::Error::other)?
                .trim(),
        )
        .canonicalize()?;
        let bin = rust.join("bin");
        let cargo_home = root.join("cargo");
        fs::create_dir_all(cargo_home.join("registry"))?;
        // The leaf can read cached crates but writes all build state privately.
        #[cfg(unix)]
        if let Some(cached) = env::var_os("CARGO_HOME")
            .map(PathBuf::from)
            .or_else(|| home.as_deref().map(|h| h.join(".cargo")))
        {
            for part in ["index", "cache"] {
                if let Ok(dir) = cached.join("registry").join(part).canonicalize() {
                    std::os::unix::fs::symlink(&dir, cargo_home.join("registry").join(part))?;
                    plan.read_only_paths.push(dir);
                }
            }
        }
        plan.read_only_paths.push(rust);
        plan.argv[0] = bin.join("cargo").display().to_string();
        let path = env::var_os("PATH").unwrap_or_default();
        let mut search = vec![bin];
        #[cfg(target_os = "macos")]
        resolve_macos_xcrun(
            &root,
            &mut search,
            plan,
            "install Xcode command line tools to run cargo test",
        )?;
        search.extend(env::split_paths(&path));
        let path = env::join_paths(search).map_err(io::Error::other)?;
        set_env_force(
            &mut plan.env_overrides,
            "PATH",
            path.to_string_lossy().into_owned(),
        );
        set_env_force(
            &mut plan.env_overrides,
            "CARGO_HOME",
            cargo_home.display().to_string(),
        );
        set_env_force(&mut plan.env_overrides, "CARGO_NET_OFFLINE", "true".into());
        set_env_force(
            &mut plan.env_overrides,
            "CARGO_TARGET_DIR",
            root.join("target").display().to_string(),
        );
    } else if matches!(cmd_name, "cmake" | "ctest" | "make" | "swift") {
        if cmd_name == "swift" {
            prepare_swiftpm(plan, &root)?;
        }
        #[cfg(target_os = "macos")]
        {
            let mut search = Vec::new();
            let res = resolve_macos_xcrun(
                &root,
                &mut search,
                plan,
                "install Xcode command line tools to run C/C++/Swift tests",
            );
            match res {
                Ok(()) => {
                    let path = override_path
                        .as_deref()
                        .map(std::ffi::OsString::from)
                        .or_else(|| env::var_os("PATH"))
                        .unwrap_or_default();
                    search.extend(env::split_paths(&path));
                    let joined = env::join_paths(search).map_err(io::Error::other)?;
                    set_env_force(
                        &mut plan.env_overrides,
                        "PATH",
                        joined.to_string_lossy().into_owned(),
                    );
                }
                Err(err) if cmd_name != "make" => return Err(err),
                Err(_) => {}
            }
        }
    }

    dedup_paths(&mut plan.read_only_paths);
    Ok(scratch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{build_seatbelt_profile, command_exists, resolve_backend};

    #[test]
    fn safe_toolchain_read_root_never_opens_home_or_broad_parents() {
        let home = Path::new("/Users/alice");
        assert_eq!(
            safe_toolchain_read_root(Path::new("/Users/alice/.local/bin/uv"), Some(home)),
            Some(PathBuf::from("/Users/alice/.local/bin"))
        );
        assert_eq!(
            safe_toolchain_read_root(
                Path::new("/Users/alice/Library/Application Support/reflex/bun/bin/bun"),
                Some(home),
            ),
            Some(PathBuf::from(
                "/Users/alice/Library/Application Support/reflex/bun"
            ))
        );
        assert_eq!(
            safe_toolchain_read_root(
                Path::new("/Users/alice/.nvm/versions/node/v20.11.0/bin/node"),
                Some(home),
            ),
            Some(PathBuf::from("/Users/alice/.nvm/versions/node/v20.11.0"))
        );
        assert_eq!(
            safe_toolchain_read_root(Path::new("/Users/alice/bin/mytool"), Some(home)),
            Some(PathBuf::from("/Users/alice/bin"))
        );
        assert_eq!(
            safe_toolchain_read_root(Path::new("/Users/alice/tool"), Some(home)),
            None
        );
        assert_eq!(
            safe_toolchain_read_root(Path::new("/usr/bin/make"), Some(home)),
            None
        );
        assert_eq!(
            safe_toolchain_read_root(Path::new("/usr/local/bin/go"), Some(home)),
            Some(PathBuf::from("/usr/local"))
        );
        assert_eq!(
            safe_toolchain_read_root(Path::new("/usr/bin/env"), Some(home)),
            None
        );
    }

    #[test]
    fn prepare_isolates_ecosystem_caches_in_scratch_tempdir() {
        let tmp = tempfile::tempdir().unwrap();
        let mut plan = LeafPlan {
            id: "eco".into(),
            argv: vec!["/bin/echo".into(), "ok".into()],
            cwd: tmp.path().to_path_buf(),
            stdin: String::new(),
            read_only_paths: vec![tmp.path().to_path_buf()],
            writable_paths: vec![tmp.path().to_path_buf()],
            allow_network: false,
            env_overrides: vec![],
            timeout_ms: 5000,
            max_output_bytes: 4096,
        };
        let scratch = prepare(&mut plan).unwrap();
        let root = scratch.path().canonicalize().unwrap();
        let env_map: std::collections::BTreeMap<_, _> =
            plan.env_overrides.iter().cloned().collect();
        for (key, subdir) in [
            ("GOCACHE", "go-cache"),
            ("GOTMPDIR", "go-tmp"),
            ("GOPATH", "go-path"),
            ("UV_CACHE_DIR", "uv-cache"),
            ("npm_config_cache", "npm-cache"),
            ("YARN_CACHE_FOLDER", "yarn-cache"),
            ("GRADLE_USER_HOME", "gradle-home"),
            ("DOTNET_CLI_HOME", "dotnet-home"),
            ("MIX_HOME", "mix-home"),
            ("XDG_CONFIG_HOME", "xdg-config"),
        ] {
            let val = PathBuf::from(&env_map[key]);
            assert_eq!(val, root.join(subdir));
            assert!(val.is_dir(), "{key} dir should exist");
        }
        assert_eq!(env_map["HEX_OFFLINE"], "1");
        assert_eq!(env_map["PIP_NO_INDEX"], "1");
        assert_eq!(env_map["GOPROXY"], "off");
        assert_eq!(env_map["PYTHONDONTWRITEBYTECODE"], "1");
        assert_eq!(env_map["GIT_CONFIG_NOSYSTEM"], "1");
        assert_eq!(env_map["GIT_CONFIG_GLOBAL"], "/dev/null");
        assert_eq!(env_map["GIT_TERMINAL_PROMPT"], "0");
        assert!(env_map["PYTEST_ADDOPTS"].contains(&format!(
            "-o cache_dir={}",
            root.join("pytest-cache").display()
        )));
    }

    #[test]
    fn prepare_isolates_swiftpm_caches_and_disables_nested_sandbox() {
        let _guard = swiftpm_env_lock();
        let tmp = tempfile::tempdir().unwrap();
        let mut plan = LeafPlan {
            id: "swift".into(),
            argv: vec![
                "swift".into(),
                "test".into(),
                "--package-path".into(),
                "ios/Packages/App".into(),
            ],
            cwd: tmp.path().to_path_buf(),
            stdin: String::new(),
            read_only_paths: vec![tmp.path().to_path_buf()],
            writable_paths: vec![tmp.path().to_path_buf()],
            allow_network: false,
            env_overrides: vec![],
            timeout_ms: 5000,
            max_output_bytes: 4096,
        };
        let scratch = prepare(&mut plan).unwrap();
        let root = scratch.path().canonicalize().unwrap();
        assert!(plan.argv.contains(&"--disable-sandbox".to_string()));
        assert!(plan.argv.contains(&"--cache-path".to_string()));
        assert!(plan.argv.contains(&"--config-path".to_string()));
        assert!(plan.argv.contains(&"--security-path".to_string()));
        assert!(plan.argv.contains(&"--scratch-path".to_string()));
        assert_eq!(
            plan.argv
                .iter()
                .filter(|a| a.as_str() == "--disable-sandbox")
                .count(),
            1
        );
        let env_map: std::collections::BTreeMap<_, _> =
            plan.env_overrides.iter().cloned().collect();
        assert_eq!(
            PathBuf::from(&env_map["CLANG_MODULE_CACHE_PATH"]),
            root.join("clang-module-cache")
        );
        assert_eq!(
            PathBuf::from(&env_map["SWIFTPM_MODULECACHE_OVERRIDE"]),
            root.join("clang-module-cache")
        );
        assert_eq!(env_map["GIT_CONFIG_NOSYSTEM"], "1");
        assert_eq!(env_map["GIT_CONFIG_GLOBAL"], "/dev/null");
        assert_eq!(env_map["GIT_TERMINAL_PROMPT"], "0");

        let mut custom = LeafPlan {
            argv: vec![
                "swift".into(),
                "test".into(),
                "--disable-sandbox".into(),
                "--scratch-path".into(),
                ".build-custom".into(),
            ],
            ..plan
        };
        let _scratch2 = prepare(&mut custom).unwrap();
        assert_eq!(
            custom
                .argv
                .iter()
                .filter(|a| a.as_str() == "--disable-sandbox")
                .count(),
            1
        );
        assert_eq!(
            custom
                .argv
                .iter()
                .filter(|a| a.as_str() == "--scratch-path")
                .count(),
            1
        );
    }

    static SWIFTPM_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn swiftpm_env_lock() -> std::sync::MutexGuard<'static, ()> {
        SWIFTPM_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    struct EnvVarGuard {
        key: &'static str,
        prev: Option<std::ffi::OsString>,
    }

    impl EnvVarGuard {
        fn set(key: &'static str, val: &Path) -> Self {
            let prev = env::var_os(key);
            env::set_var(key, val);
            Self { key, prev }
        }
    }

    impl Drop for EnvVarGuard {
        fn drop(&mut self) {
            match &self.prev {
                Some(v) => env::set_var(self.key, v),
                None => env::remove_var(self.key),
            }
        }
    }

    #[test]
    fn prepare_swiftpm_injects_resolved_flag_for_both_package_path_forms_and_respects_suppression()
    {
        let _guard = swiftpm_env_lock();
        let tmp = tempfile::tempdir().unwrap();
        let pkg_dir = tmp.path().join("ios/Packages/App");
        fs::create_dir_all(&pkg_dir).unwrap();
        fs::write(pkg_dir.join("Package.resolved"), "{}\n").unwrap();

        let mk_plan = |argv: Vec<String>| LeafPlan {
            id: "swift-resolved".into(),
            argv,
            cwd: tmp.path().to_path_buf(),
            stdin: String::new(),
            read_only_paths: vec![tmp.path().to_path_buf()],
            writable_paths: vec![],
            allow_network: false,
            env_overrides: vec![],
            timeout_ms: 5000,
            max_output_bytes: 4096,
        };

        // 1. `--package-path <dir>` injects `--only-use-versions-from-resolved-file`.
        let mut space_plan = mk_plan(vec![
            "swift".into(),
            "test".into(),
            "--package-path".into(),
            "ios/Packages/App".into(),
        ]);
        let _s1 = prepare(&mut space_plan).unwrap();
        assert!(space_plan
            .argv
            .contains(&"--only-use-versions-from-resolved-file".to_string()));

        // 2. `--package-path=<dir>` also injects `--only-use-versions-from-resolved-file`.
        let mut eq_plan = mk_plan(vec![
            "swift".into(),
            "build".into(),
            format!("--package-path={}", pkg_dir.display()),
        ]);
        let _s2 = prepare(&mut eq_plan).unwrap();
        assert!(eq_plan
            .argv
            .contains(&"--only-use-versions-from-resolved-file".to_string()));

        // 3. Suppressed when `--force-resolved-versions` or `--disable-automatic-resolution` is present.
        for suppress in [
            "--force-resolved-versions",
            "--disable-automatic-resolution",
        ] {
            let mut sup_plan = mk_plan(vec![
                "swift".into(),
                "test".into(),
                "--package-path=ios/Packages/App".into(),
                suppress.into(),
            ]);
            let _s3 = prepare(&mut sup_plan).unwrap();
            assert!(
                !sup_plan
                    .argv
                    .contains(&"--only-use-versions-from-resolved-file".to_string()),
                "{suppress} should suppress --only-use-versions-from-resolved-file"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn prepare_swiftpm_mounts_cache_symlinks_and_rejects_broad_roots() {
        let _guard = swiftpm_env_lock();
        let tmp = tempfile::tempdir().unwrap();
        let host_cache = tmp.path().join("swiftpm-host-cache");
        let repos = host_cache.join("repositories");
        let manifests = host_cache.join("manifests");
        fs::create_dir_all(&repos).unwrap();
        fs::create_dir_all(&manifests).unwrap();

        let _env = EnvVarGuard::set("SWIFTPM_CACHE_PATH", &host_cache);

        let mut plan = LeafPlan {
            id: "swift-cache".into(),
            argv: vec!["swift".into(), "test".into()],
            cwd: tmp.path().to_path_buf(),
            stdin: String::new(),
            read_only_paths: vec![],
            writable_paths: vec![],
            allow_network: false,
            env_overrides: vec![],
            timeout_ms: 5000,
            max_output_bytes: 4096,
        };
        let scratch = prepare(&mut plan).unwrap();
        let root = scratch.path().canonicalize().unwrap();
        let cache_dir = root.join("swiftpm-cache");

        for (part, expected_dir) in [("repositories", &repos), ("manifests", &manifests)] {
            let link = cache_dir.join(part);
            assert!(
                fs::symlink_metadata(&link)
                    .unwrap()
                    .file_type()
                    .is_symlink(),
                "{part} should be symlinked inside swiftpm-cache"
            );
            let expected_canon = expected_dir.canonicalize().unwrap();
            assert_eq!(fs::read_link(&link).unwrap(), expected_canon);
            assert!(plan.read_only_paths.contains(&expected_canon));
        }

        // Broad-root rejection: symlink pointing to `/Users` (macOS) or `/home` (Linux) is refused.
        let broad_cache = tmp.path().join("swiftpm-broad-cache");
        fs::create_dir_all(&broad_cache).unwrap();
        let broad_target = if Path::new("/Users").is_dir() {
            Path::new("/Users")
        } else {
            Path::new("/home")
        };
        std::os::unix::fs::symlink(broad_target, broad_cache.join("repositories")).unwrap();
        let _env2 = EnvVarGuard::set("SWIFTPM_CACHE_PATH", &broad_cache);

        let mut broad_plan = LeafPlan {
            id: "swift-broad".into(),
            argv: vec!["swift".into(), "test".into()],
            cwd: tmp.path().to_path_buf(),
            stdin: String::new(),
            read_only_paths: vec![],
            writable_paths: vec![],
            allow_network: false,
            env_overrides: vec![],
            timeout_ms: 5000,
            max_output_bytes: 4096,
        };
        let scratch2 = prepare(&mut broad_plan).unwrap();
        let broad_canon = broad_target.canonicalize().unwrap();
        assert!(!broad_plan.read_only_paths.contains(&broad_canon));
        assert!(!scratch2.path().join("swiftpm-cache/repositories").exists());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn live_offline_sandbox_executes_home_local_uv_and_bun_without_opening_home() {
        let policy = Policy::default_offline();
        let tmp = tempfile::tempdir().unwrap();
        for (tool, args) in [("uv", &["--version"][..]), ("bun", &["--version"][..])] {
            if !command_exists(tool) {
                continue;
            }
            let mut argv = vec![tool.to_string()];
            argv.extend(args.iter().map(|s| (*s).to_string()));
            let plan = LeafPlan {
                id: format!("offline-{tool}"),
                argv,
                cwd: tmp.path().to_path_buf(),
                stdin: String::new(),
                read_only_paths: vec![tmp.path().to_path_buf()],
                writable_paths: vec![],
                allow_network: false,
                env_overrides: vec![],
                timeout_ms: 5000,
                max_output_bytes: 8192,
            };
            let mut prepared = plan.clone();
            let _scratch = prepare(&mut prepared).unwrap();
            let sbpl = build_seatbelt_profile(&prepared, &policy);
            if let Some(home) = env::var_os("HOME") {
                let h = home.to_string_lossy();
                assert!(
                    !sbpl.contains(&format!("(subpath \"{h}\")")),
                    "Seatbelt profile must never open $HOME"
                );
            }
            for backend in [SandboxBackend::Seatbelt, SandboxBackend::Nono] {
                if backend == SandboxBackend::Nono && !command_exists("nono") {
                    continue;
                }
                if backend == SandboxBackend::Seatbelt && resolve_backend(&policy, false).is_err() {
                    continue;
                }
                let out = run_offline_leaf(&plan, &policy, backend).unwrap();
                assert_eq!(
                    out.exit_code,
                    Some(0),
                    "{tool} failed under {}: stderr={}",
                    backend.as_str(),
                    String::from_utf8_lossy(&out.stderr)
                );
            }
        }
    }
}
