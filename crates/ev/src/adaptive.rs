//! Host-side inventory and test observations. No project code is loaded here.
use anyhow::{Context, Result};
use ev_contract::{impact::Observation, redact::redact_text, SubReport};
use ev_exec::{LeafOutput, LeafPlan};
use ev_oracle::{
    impact::{self, Inventory, Plan},
    regression::Attempts,
    workflow::{evaluate_with_runner_and_cwd, OracleInput},
};
use ev_tier0::git_util as git;
use serde::Serialize;
use std::path::Path;

/// Read-only ecosystem and test runner probe summary returned by [`probe_repo_ecosystems`].
#[derive(Debug, Clone, Serialize)]
pub struct RepoProbe {
    /// Source inspected (`"git:<head>"` or `"working_tree"`).
    pub source: String,
    /// Detected programming languages.
    pub languages: Vec<String>,
    /// Detected test frameworks.
    pub frameworks: Vec<String>,
    /// Discovered manifest/package paths.
    pub packages: Vec<String>,
    /// Count of test files discovered in the inventory.
    pub available_test_files: usize,
    /// Suggested test command argv for `policy.toml`, if unambiguously discovered.
    pub suggested_test_argv: Option<Vec<String>>,
    /// Discovered runner identifier (`"cargo"`, `"pytest"`, `"custom"`, etc.).
    pub runner: String,
    /// Optional repository-relative subproject root for single-subproject layouts.
    pub subproject_root: Option<String>,
    /// Whether the suggested runner executable is installed on `PATH` or in the repo.
    pub command_installed: Option<bool>,
    /// Discovery mode (`"full"`, `"focused"`, `"fixed"`, or `"unavailable"`).
    pub mode: String,
    /// Explanation for the chosen discovery mode or why no runner was suggested.
    pub reason: String,
}

fn command_exists_for_plan(
    work_dir: &Path,
    subproject_root: Option<&str>,
    program: &str,
    base_paths: Option<&[String]>,
) -> bool {
    if program.contains('/') && !Path::new(program).is_absolute() {
        let rel = program.strip_prefix("./").unwrap_or(program);
        let rel = rel.trim_start_matches('/');
        if rel.is_empty()
            || !Path::new(rel)
                .components()
                .all(|c| matches!(c, std::path::Component::Normal(_)))
        {
            return false;
        }
        let repo_rel = match subproject_root.filter(|s| !s.is_empty()) {
            Some(sub) => format!("{sub}/{rel}"),
            None => rel.to_owned(),
        };
        if let Some(paths) = base_paths {
            if paths.iter().any(|p| p == &repo_rel) {
                return true;
            }
        }
        let target = work_dir.join(&repo_rel);
        return match std::fs::symlink_metadata(&target) {
            Ok(meta) if meta.file_type().is_file() => true,
            Ok(meta) if meta.file_type().is_symlink() => {
                if let (Ok(canon_root), Ok(canon_target)) =
                    (work_dir.canonicalize(), target.canonicalize())
                {
                    canon_target.starts_with(&canon_root) && canon_target.is_file()
                } else {
                    false
                }
            }
            _ => false,
        };
    }
    ev_exec::command_exists(program)
}

fn resolve_uv_command(plan: &mut Plan, args: &mut Vec<String>) {
    if args.first().map(String::as_str) != Some("uv") {
        return;
    }
    if ev_exec::command_exists("uv") {
        return;
    }
    #[cfg(target_os = "macos")]
    if ev_exec::command_exists("/opt/homebrew/bin/uv") {
        args[0] = "/opt/homebrew/bin/uv".into();
        if plan.runner == "unittest" && ev_exec::command_exists("/opt/homebrew/bin/python3") {
            args.splice(
                6..6,
                ["--python".into(), "/opt/homebrew/bin/python3".into()],
            );
        }
    }
}

/// Discover impacted or full test plans between `base` and `candidate` from base-pinned `root`.
pub fn discover(
    repo: &Path,
    base: &str,
    candidate: &str,
    root: &Path,
    scope: Vec<String>,
    full: bool,
    fixed: Option<Vec<String>>,
) -> Result<Plan> {
    let changed = git::git_changed_files(repo, base, candidate)?;
    let mut inv = Inventory::default();
    let mut remaining = 32 * 1024 * 1024;
    for path in git::git_stdout(repo, &["ls-tree", "-r", "-z", "--name-only", base])?
        .split_terminator('\0')
        .filter(|p| impact::relevant(p))
    {
        if inv.files.len() >= 10000 || remaining == 0 {
            inv.incomplete = true;
            break;
        }
        if impact::optional_source(path) && root.join(path).is_symlink() {
            continue;
        }
        let Ok((bytes, false)) =
            ev_exec::read_no_follow_bounded(root, Path::new(path), remaining.min(1_048_576))
        else {
            inv.incomplete = true;
            continue;
        };
        remaining -= bytes.len();
        let Ok(body) = String::from_utf8(bytes) else {
            inv.incomplete = true;
            continue;
        };
        inv.files.insert(path.into(), body);
    }
    if !full && fixed.is_none() && changed.len() == 1 && changed.iter().all(|p| p.ends_with(".py"))
    {
        for p in &changed {
            if !inv.files.contains_key(p) {
                continue;
            }
            let literal = format!(":(literal){p}");
            let diff = git::git_stdout(
                repo,
                &[
                    "diff",
                    "--no-ext-diff",
                    "--no-textconv",
                    "--unified=0",
                    base,
                    candidate,
                    "--",
                    &literal,
                ],
            )?;
            inv.record_python_diff(p, &diff);
        }
    }
    let mut plan = impact::plan(&inv, changed, scope, full, fixed);
    if let Some(mut args) = plan.argv.take() {
        if args[0] == "cargo" && args.get(1).is_some_and(|v| v == "test") {
            plan.runner = "cargo";
        }
        resolve_uv_command(&mut plan, &mut args);
        plan.report.command = args.iter().map(|s| redact_text(s)).collect();
        if plan.report.mode != "fixed"
            && !command_exists_for_plan(root, plan.subproject_root.as_deref(), &args[0], None)
        {
            let why = format!(
                "Install {} or supply a working offline --test-cmd.",
                args[0]
            );
            plan.decline(&why);
        } else {
            plan.argv = Some(args);
        }
    }
    Ok(plan)
}

/// Read-only ecosystem probe for `ev init` and `ev doctor`.
/// Reads strictly from `HEAD` when the repository has a committed `HEAD`, otherwise
/// safely inspects non-ignored working-tree files without following symlinks.
pub fn probe_repo_ecosystems(repo: &Path) -> Result<RepoProbe> {
    let mut inv = Inventory::default();
    let source;

    if let Ok(head) = git::resolve_commit(repo, "HEAD") {
        source = format!("git:{head}");
        let (files, incomplete) = git::read_base_tree_files(
            repo,
            &head,
            impact::relevant,
            10_000,
            32 * 1024 * 1024,
            1_048_576,
        )?;
        inv.files = files;
        inv.incomplete = incomplete;
    } else {
        source = "working_tree".into();
        let mut remaining = 32 * 1024 * 1024usize;
        let mut stack = vec![repo.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_symlink() {
                    continue;
                }
                let path = entry.path();
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if ft.is_dir() {
                    if !matches!(
                        name_str.as_ref(),
                        ".git" | "target" | "node_modules" | ".venv" | ".ev-state" | "out"
                    ) {
                        stack.push(path);
                    }
                    continue;
                }
                if !ft.is_file() {
                    continue;
                }
                let Ok(rel) = path.strip_prefix(repo) else {
                    continue;
                };
                let rel_str = rel.to_string_lossy().replace('\\', "/");
                if !impact::relevant(&rel_str) {
                    continue;
                }
                if inv.files.len() >= 10_000 || remaining == 0 {
                    inv.incomplete = true;
                    break;
                }
                let Ok((bytes, false)) =
                    ev_exec::read_no_follow_bounded(repo, rel, remaining.min(1_048_576))
                else {
                    inv.incomplete = true;
                    continue;
                };
                remaining -= bytes.len();
                let Ok(body) = String::from_utf8(bytes) else {
                    inv.incomplete = true;
                    continue;
                };
                inv.files.insert(rel_str, body);
            }
            if inv.incomplete {
                break;
            }
        }
    }

    let mut plan = impact::plan(&inv, vec![], vec![], true, None);
    let mut command_installed = None;
    let base_paths: Option<Vec<String>> = if source.starts_with("git:") {
        Some(inv.files.keys().cloned().collect())
    } else {
        None
    };
    if let Some(mut args) = plan.argv.take() {
        if args[0] == "cargo" && args.get(1).is_some_and(|v| v == "test") {
            plan.runner = "cargo";
        }
        resolve_uv_command(&mut plan, &mut args);
        command_installed = Some(command_exists_for_plan(
            repo,
            plan.subproject_root.as_deref(),
            &args[0],
            base_paths.as_deref(),
        ));
        plan.argv = Some(args);
    }

    Ok(RepoProbe {
        source,
        languages: plan.report.languages,
        frameworks: plan.report.frameworks,
        packages: plan.report.packages,
        available_test_files: plan.report.available_files,
        suggested_test_argv: plan.argv,
        runner: plan.runner.to_owned(),
        subproject_root: plan.subproject_root,
        command_installed,
        mode: plan.report.mode,
        reason: plan.report.reason,
    })
}

/// Execute paired oracle evaluation inside an isolated `checkout`, recording runner observations.
pub fn observe(
    mut input: OracleInput<'_>,
    checkout: &git::Checkout,
    runner: &str,
    subproject_root: Option<&str>,
    mut execute: impl FnMut(&LeafPlan) -> Result<LeafOutput>,
) -> Result<(SubReport, Option<Observation>)> {
    let mut attempts = Attempts::default();
    let discovered_non_cargo =
        !runner.trim().is_empty() && !runner.eq_ignore_ascii_case("cargo") && runner != "custom";
    let minimum = if discovered_non_cargo {
        input.expected_min_tests.take()
    } else {
        None
    };
    let mut report = evaluate_with_runner_and_cwd(
        input,
        Some(runner),
        subproject_root,
        checkout.isolate_writes(|plan| {
            let output = execute(plan)?;
            if plan.id == "tier1-affected-tests" {
                attempts.record(runner, &plan.cwd, &output);
            }
            Ok(output)
        }),
    )
    .context("paired oracle evaluation failed")?;
    let observation = report
        .checks
        .iter_mut()
        .find(|c| c.id == "tier1_affected_tests")
        .and_then(|c| attempts.finish_with_minimum(c, runner, minimum));
    Ok((report, observation))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn command_exists_for_plan_resolves_repo_and_subproject_wrappers_safely() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::create_dir_all(root.join("services/api")).unwrap();
        fs::write(root.join("services/api/mvnw"), "#!/bin/sh\n").unwrap();

        // Must resolve relative to (work_dir / subproject_root), not host cwd.
        assert!(command_exists_for_plan(
            root,
            Some("services/api"),
            "./mvnw",
            None
        ));
        assert!(!command_exists_for_plan(root, None, "./mvnw", None));
        assert!(!command_exists_for_plan(
            root,
            Some("services/api"),
            "./gradlew",
            None
        ));
        // Parent traversal is always rejected.
        assert!(!command_exists_for_plan(
            root,
            Some("services/api"),
            "../services/api/mvnw",
            None
        ));

        // Base-pinned inventory matches committed wrappers even when not checked out in work_dir.
        let base_paths = vec!["backend/gradlew".to_string()];
        assert!(command_exists_for_plan(
            root,
            Some("backend"),
            "./gradlew",
            Some(&base_paths)
        ));

        // Repo-internal symlinks (e.g. node_modules/.bin/vitest) are allowed; escaping symlinks are rejected.
        #[cfg(unix)]
        {
            fs::create_dir_all(root.join("node_modules/.bin")).unwrap();
            fs::create_dir_all(root.join("node_modules/vitest")).unwrap();
            fs::write(root.join("node_modules/vitest/vitest.mjs"), "").unwrap();
            std::os::unix::fs::symlink(
                "../vitest/vitest.mjs",
                root.join("node_modules/.bin/vitest"),
            )
            .unwrap();
            assert!(command_exists_for_plan(
                root,
                None,
                "./node_modules/.bin/vitest",
                None
            ));

            let outside = tempfile::NamedTempFile::new().unwrap();
            std::os::unix::fs::symlink(outside.path(), root.join("node_modules/.bin/jest"))
                .unwrap();
            assert!(!command_exists_for_plan(
                root,
                None,
                "./node_modules/.bin/jest",
                None
            ));
        }
    }
}
