//! Universal base-pinned ecosystem classification, subproject grouping, and offline commands.
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub(super) type Set = BTreeSet<String>;

pub(super) fn name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

pub(super) fn stem(path: &str) -> &str {
    name(path).rsplit_once('.').map_or(name(path), |v| v.0)
}

pub(super) fn dir_of(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(dir, _)| dir)
}

pub(super) fn strip_root<'a>(path: &'a str, root: &str) -> &'a str {
    if root.is_empty() {
        path
    } else {
        path.strip_prefix(root)
            .and_then(|s| s.strip_prefix('/'))
            .unwrap_or(path)
    }
}

pub(super) fn join_root(root: &str, file: &str) -> String {
    if root.is_empty() {
        file.to_owned()
    } else {
        format!("{root}/{file}")
    }
}

pub(super) fn language(path: &str) -> Option<&'static str> {
    match path.rsplit_once('.')?.1 {
        "py" => Some("Python"),
        "js" | "mjs" | "cjs" | "jsx" => Some("JavaScript"),
        "ts" | "mts" | "cts" | "tsx" => Some("TypeScript"),
        "rs" => Some("Rust"),
        "swift" => Some("Swift"),
        "go" => Some("Go"),
        "java" => Some("Java"),
        "kt" | "kts" => Some("Kotlin"),
        "c" | "h" => Some("C"),
        "cc" | "cpp" | "cxx" | "hh" | "hpp" | "hxx" => Some("C++"),
        "rb" => Some("Ruby"),
        "cs" => Some("C#"),
        "fs" | "fsx" => Some("F#"),
        "ex" | "exs" => Some("Elixir"),
        _ => None,
    }
}

pub(super) fn manifest(path: &str) -> bool {
    let base = name(path);
    matches!(
        base,
        "Cargo.toml"
            | "Cargo.lock"
            | "pyproject.toml"
            | "setup.py"
            | "setup.cfg"
            | "pytest.ini"
            | "tox.ini"
            | "noxfile.py"
            | "conftest.py"
            | "package.json"
            | "package-lock.json"
            | "pnpm-lock.yaml"
            | "yarn.lock"
            | "bun.lock"
            | "bunfig.toml"
            | "go.mod"
            | "go.sum"
            | "go.work"
            | "Package.swift"
            | "pom.xml"
            | "mvnw"
            | "build.gradle"
            | "build.gradle.kts"
            | "settings.gradle"
            | "settings.gradle.kts"
            | "gradlew"
            | "CMakeLists.txt"
            | "CTestConfig.cmake"
            | "Makefile"
            | "GNUmakefile"
            | "Gemfile"
            | "Gemfile.lock"
            | "Rakefile"
            | ".rspec"
            | "mix.exs"
            | "mix.lock"
    ) || base.starts_with("vitest.config.")
        || base.starts_with("jest.config.")
        || base.ends_with(".sln")
        || base.ends_with(".csproj")
        || base.ends_with(".fsproj")
}

pub(super) fn within(path: &str, scope: &[String]) -> bool {
    scope.is_empty() || scope.iter().any(|dir| Path::new(path).starts_with(dir))
}

fn common_dir_prefix<'a>(paths: impl Iterator<Item = &'a str>) -> String {
    let mut common: Option<Vec<&str>> = None;
    for p in paths {
        let dir = dir_of(p);
        let segs: Vec<&str> = if dir.is_empty() {
            Vec::new()
        } else {
            dir.split('/').collect()
        };
        match &mut common {
            None => common = Some(segs),
            Some(cur) => {
                let keep = cur
                    .iter()
                    .zip(segs.iter())
                    .take_while(|(a, b)| a == b)
                    .count();
                cur.truncate(keep);
            }
        }
    }
    common.map(|v| v.join("/")).unwrap_or_default()
}

fn nearest_manifest_dir(path: &str, manifest_dirs: &Set) -> Option<String> {
    let mut cur = dir_of(path);
    loop {
        if manifest_dirs.contains(cur) {
            return Some(cur.to_owned());
        }
        if cur.is_empty() {
            return None;
        }
        cur = cur.rsplit_once('/').map_or("", |(p, _)| p);
    }
}

pub(super) fn is_candidate_test_path(path: &str, body: &str) -> bool {
    let s = stem(path);
    match language(path) {
        Some("Rust") => {
            path.split('/').any(|seg| seg == "tests")
                || body.contains("#[test]")
                || body.contains("#[cfg(test)]")
        }
        Some("Python") => {
            s.starts_with("test_")
                || s.ends_with("_test")
                || s == "tests"
                || (path.split('/').any(|seg| seg == "tests")
                    && !matches!(s, "__init__" | "conftest")
                    && (body.contains("def test_")
                        || body.contains("unittest")
                        || body.contains("TestCase")
                        || body.contains("pytest")))
        }
        Some("JavaScript" | "TypeScript") => {
            s.ends_with(".test")
                || s.ends_with(".spec")
                || path.split('/').any(|seg| seg == "__tests__")
        }
        Some("Go") => s.ends_with("_test"),
        Some("Swift") => path.split('/').any(|seg| seg == "Tests"),
        Some("Java" | "Kotlin") => {
            s.ends_with("Test") || s.ends_with("Tests") || path.split('/').any(|seg| seg == "test")
        }
        Some("C" | "C++") => {
            s.ends_with("_test")
                || s.starts_with("test_")
                || path.split('/').any(|seg| seg == "tests")
        }
        Some("Ruby") => s.ends_with("_spec") || s.ends_with("_test"),
        Some("C#" | "F#") => {
            s.contains("Test")
                || body.contains("[Fact]")
                || body.contains("[Test]")
                || body.contains("[TestMethod]")
        }
        Some("Elixir") => s.ends_with("_test") && path.ends_with(".exs"),
        _ => false,
    }
}

fn has_make_test_target(body: &str) -> Option<&'static str> {
    let mut found_check = false;
    for line in body.lines() {
        if line.starts_with(['\t', ' ', '#']) {
            continue;
        }
        let Some((lhs, _)) = line.split_once(':') else {
            continue;
        };
        for target in lhs.split_ascii_whitespace() {
            if target == "test" {
                return Some("test");
            }
            if target == "check" {
                found_check = true;
            }
        }
    }
    found_check.then_some("check")
}

fn has_cmake_tests(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    lower.contains("enable_testing")
        || lower.contains("include(ctest)")
        || lower.contains("add_test(")
        || lower.contains("add_test ")
}

fn non_placeholder_package_test_script(body: &str) -> Option<String> {
    let parsed: Value = serde_json::from_str(body).ok()?;
    let script = parsed.get("scripts")?.get("test")?.as_str()?.trim();
    if script.is_empty() || script.contains("no test specified") {
        return None;
    }
    Some(script.to_owned())
}

pub(super) fn detect_frameworks(files: &BTreeMap<String, String>) -> Set {
    let mut frameworks = Set::new();
    for (path, body) in files {
        let base = name(path);
        let is_test = is_candidate_test_path(path, body);
        let is_man = manifest(path);
        for key in [
            "vitest",
            "jest",
            "pytest",
            "node:test",
            "unittest",
            "XCTest",
            "playwright",
        ] {
            if (is_man || is_test) && body.contains(key) {
                frameworks.insert(key.to_owned());
            }
        }
        if (is_man || is_test) && (body.contains("bun:test") || body.contains("bun test")) {
            frameworks.insert("bun".into());
        }
        match base {
            "Cargo.toml" => {
                frameworks.insert("Cargo".into());
            }
            "Package.swift" => {
                frameworks.insert("SwiftPM".into());
            }
            "go.mod" => {
                frameworks.insert("Go".into());
            }
            "pom.xml" => {
                frameworks.insert("Maven".into());
            }
            "build.gradle" | "build.gradle.kts" => {
                frameworks.insert("Gradle".into());
            }
            "CMakeLists.txt" if has_cmake_tests(body) => {
                frameworks.insert("CMake/CTest".into());
            }
            "Makefile" | "GNUmakefile" if has_make_test_target(body).is_some() => {
                frameworks.insert("Make".into());
            }
            "Gemfile" | ".rspec" => {
                frameworks.insert("Ruby".into());
            }
            "mix.exs" => {
                frameworks.insert("Mix".into());
            }
            "bun.lock" | "bunfig.toml" => {
                frameworks.insert("bun".into());
            }
            _ if base.ends_with(".csproj")
                || base.ends_with(".fsproj")
                || base.ends_with(".sln") =>
            {
                frameworks.insert(".NET".into());
            }
            _ => {}
        }
    }
    frameworks
}

pub(super) type SuiteKey = (&'static str, String);

pub(super) fn discover_suites(
    files: &BTreeMap<String, String>,
    scope: &[String],
) -> BTreeMap<SuiteKey, Set> {
    let mut suites: BTreeMap<SuiteKey, Set> = BTreeMap::new();

    // 1. Rust (Cargo)
    let cargo_dirs: Set = files
        .keys()
        .filter(|p| name(p) == "Cargo.toml")
        .map(|p| dir_of(p).to_owned())
        .collect();
    let workspace_root = files
        .iter()
        .find(|(p, b)| name(p) == "Cargo.toml" && b.contains("[workspace]"))
        .map(|(p, _)| dir_of(p).to_owned());
    let has_root_cargo = cargo_dirs.contains("");
    for (path, body) in files {
        if language(path) == Some("Rust")
            && is_candidate_test_path(path, body)
            && within(path, scope)
        {
            let root = if has_root_cargo {
                Some(String::new())
            } else if let Some(ws) = &workspace_root {
                if ws.is_empty() || path.starts_with(&format!("{ws}/")) {
                    Some(ws.clone())
                } else {
                    nearest_manifest_dir(path, &cargo_dirs)
                }
            } else {
                nearest_manifest_dir(path, &cargo_dirs)
            };
            if let Some(r) = root {
                suites.entry(("cargo", r)).or_default().insert(path.clone());
            }
        }
    }

    // 2. Python (pytest / unittest)
    let py_manifest_dirs: Set = files
        .keys()
        .filter(|p| {
            matches!(
                name(p),
                "pyproject.toml" | "pytest.ini" | "setup.py" | "setup.cfg"
            )
        })
        .map(|p| dir_of(p).to_owned())
        .collect();
    let py_unmanifested_root = common_dir_prefix(
        files
            .keys()
            .filter(|p| {
                language(p) == Some("Python")
                    && nearest_manifest_dir(p, &py_manifest_dirs).is_none()
            })
            .map(String::as_str),
    );
    let mut py_groups: BTreeMap<String, Set> = BTreeMap::new();
    for (path, body) in files {
        if language(path) == Some("Python")
            && is_candidate_test_path(path, body)
            && within(path, scope)
        {
            let root = nearest_manifest_dir(path, &py_manifest_dirs).unwrap_or_else(|| {
                scope
                    .iter()
                    .filter(|s| !files.contains_key(s.as_str()))
                    .map(|s| s.trim_end_matches('/'))
                    .filter(|s| !s.is_empty() && Path::new(path).starts_with(s))
                    .max_by_key(|s| s.len())
                    .map(str::to_owned)
                    .unwrap_or_else(|| py_unmanifested_root.clone())
            });
            py_groups.entry(root).or_default().insert(path.clone());
        }
    }
    for (py_root, py_tests) in py_groups {
        let prefix_match = |p: &str| py_root.is_empty() || p.starts_with(&format!("{py_root}/"));
        let has_pytest_manifest = files.iter().any(|(p, b)| {
            prefix_match(p)
                && match name(p) {
                    "pytest.ini" | "conftest.py" => true,
                    "pyproject.toml" => b.contains("[tool.pytest") || b.contains("\"pytest\""),
                    "tox.ini" | "setup.cfg" => {
                        b.contains("[pytest]") || b.contains("[tool:pytest]")
                    }
                    _ => false,
                }
        });
        let has_pytest_import = py_tests.iter().any(|p| {
            let b = &files[p];
            b.contains("import pytest") || b.contains("from pytest") || b.contains("@pytest.")
        });
        if has_pytest_manifest || has_pytest_import {
            suites.insert(("pytest", py_root), py_tests);
        } else if py_tests.iter().any(|p| {
            let b = &files[p];
            b.contains("unittest") || b.contains("TestCase")
        }) {
            suites.insert(("unittest", py_root), py_tests);
        }
    }

    // 3. JS/TS (bun / vitest / jest / node:test / pnpm / yarn / npm)
    let pkg_dirs: Set = files
        .keys()
        .filter(|p| name(p) == "package.json")
        .map(|p| dir_of(p).to_owned())
        .collect();
    let mut js_groups: BTreeMap<String, Set> = BTreeMap::new();
    for (path, body) in files {
        if matches!(language(path), Some("JavaScript" | "TypeScript"))
            && is_candidate_test_path(path, body)
            && within(path, scope)
        {
            let root = nearest_manifest_dir(path, &pkg_dirs).unwrap_or_default();
            js_groups.entry(root).or_default().insert(path.clone());
        }
    }
    // Also consider package.json directories with scripts.test even without *.test.* files.
    for dir in &pkg_dirs {
        let pkg_path = join_root(dir, "package.json");
        if let Some(body) = files.get(&pkg_path) {
            if non_placeholder_package_test_script(body).is_some()
                && within(&pkg_path, scope)
                && !js_groups.contains_key(dir)
            {
                js_groups.insert(dir.clone(), Set::from([pkg_path]));
            }
        }
    }
    for (js_root, js_tests) in js_groups {
        let pkg_path = join_root(&js_root, "package.json");
        let pkg_body = files.get(&pkg_path).map(String::as_str).unwrap_or("");
        let in_pkg = |f: &str| files.contains_key(&join_root(&js_root, f));
        let has_config_prefix = |prefix: &str| {
            files
                .keys()
                .any(|p| dir_of(p) == js_root && name(p).starts_with(prefix))
        };
        let test_files: Set = js_tests
            .iter()
            .filter(|p| name(p) != "package.json")
            .cloned()
            .collect();
        let any_body = |needle: &str| test_files.iter().any(|p| files[p].contains(needle));

        let is_bun = in_pkg("bun.lock")
            || in_pkg("bunfig.toml")
            || pkg_body.contains("bun test")
            || any_body("bun:test");
        let is_vitest = has_config_prefix("vitest.config.")
            || pkg_body.contains("\"vitest\"")
            || any_body("vitest");
        let is_jest = has_config_prefix("jest.config.")
            || pkg_body.contains("\"jest\"")
            || any_body("@jest/globals")
            || any_body("from 'jest'")
            || any_body("from \"jest\"");
        let is_node_test = !test_files.is_empty() && any_body("node:test");

        if is_bun && !test_files.is_empty() {
            suites.insert(("bun", js_root), test_files);
        } else if is_vitest && !test_files.is_empty() {
            suites.insert(("vitest", js_root), test_files);
        } else if is_jest && !test_files.is_empty() {
            suites.insert(("jest", js_root), test_files);
        } else if is_node_test {
            suites.insert(("node:test", js_root), test_files);
        } else if non_placeholder_package_test_script(pkg_body).is_some() {
            let mgr = if in_pkg("pnpm-lock.yaml") {
                "pnpm"
            } else if in_pkg("yarn.lock") {
                "yarn"
            } else {
                "npm"
            };
            suites.insert((mgr, js_root), js_tests);
        }
    }

    // 4. Go
    let go_dirs: Set = files
        .keys()
        .filter(|p| name(p) == "go.mod")
        .map(|p| dir_of(p).to_owned())
        .collect();
    for (path, body) in files {
        if language(path) == Some("Go") && is_candidate_test_path(path, body) && within(path, scope)
        {
            if let Some(root) = nearest_manifest_dir(path, &go_dirs) {
                suites.entry(("go", root)).or_default().insert(path.clone());
            }
        }
    }

    // 5. SwiftPM
    let swift_dirs: Set = files
        .keys()
        .filter(|p| name(p) == "Package.swift")
        .map(|p| dir_of(p).to_owned())
        .collect();
    for (path, body) in files {
        if language(path) == Some("Swift")
            && is_candidate_test_path(path, body)
            && within(path, scope)
        {
            if let Some(root) = nearest_manifest_dir(path, &swift_dirs) {
                suites
                    .entry(("SwiftPM", root))
                    .or_default()
                    .insert(path.clone());
            }
        }
    }

    // 6. Java / Kotlin (Maven & Gradle)
    let maven_dirs: Set = files
        .keys()
        .filter(|p| name(p) == "pom.xml")
        .map(|p| dir_of(p).to_owned())
        .collect();
    let gradle_dirs: Set = files
        .keys()
        .filter(|p| matches!(name(p), "build.gradle" | "build.gradle.kts"))
        .map(|p| dir_of(p).to_owned())
        .collect();
    for (path, body) in files {
        if matches!(language(path), Some("Java" | "Kotlin"))
            && is_candidate_test_path(path, body)
            && within(path, scope)
        {
            if let Some(root) = nearest_manifest_dir(path, &maven_dirs) {
                suites
                    .entry(("maven", root))
                    .or_default()
                    .insert(path.clone());
            } else if let Some(root) = nearest_manifest_dir(path, &gradle_dirs) {
                suites
                    .entry(("gradle", root))
                    .or_default()
                    .insert(path.clone());
            }
        }
    }

    // 7. C / C++ (CMake/CTest & Make)
    let mut ctest_dirs = Set::new();
    for (path, body) in files {
        if name(path) == "CMakeLists.txt" && has_cmake_tests(body) {
            let root = dir_of(path).to_owned();
            let c_tests: Set = files
                .iter()
                .filter(|(p, b)| {
                    (dir_of(p) == root || p.starts_with(&format!("{root}/")) || root.is_empty())
                        && matches!(language(p), Some("C" | "C++"))
                        && is_candidate_test_path(p, b)
                        && within(p, scope)
                })
                .map(|(p, _)| p.clone())
                .collect();
            if !c_tests.is_empty() {
                ctest_dirs.insert(root.clone());
                suites.insert(("ctest", root), c_tests);
            } else if within(path, scope) {
                ctest_dirs.insert(root.clone());
                suites.insert(("ctest", root), Set::from([path.clone()]));
            }
        }
    }
    for (path, body) in files {
        if matches!(name(path), "Makefile" | "GNUmakefile") && has_make_test_target(body).is_some()
        {
            let root = dir_of(path).to_owned();
            if ctest_dirs.contains(&root) {
                continue;
            }
            let c_tests: Set = files
                .iter()
                .filter(|(p, b)| {
                    (root.is_empty() || p.starts_with(&format!("{root}/")))
                        && is_candidate_test_path(p, b)
                        && within(p, scope)
                })
                .map(|(p, _)| p.clone())
                .collect();
            if !c_tests.is_empty() {
                suites.insert(("make", root), c_tests);
            } else if within(path, scope) {
                suites.insert(("make", root), Set::from([path.clone()]));
            }
        }
    }

    // 8. Ruby (RSpec & Rake)
    let ruby_dirs: Set = files
        .keys()
        .filter(|p| matches!(name(p), "Gemfile" | ".rspec" | "Rakefile"))
        .map(|p| dir_of(p).to_owned())
        .collect();
    let mut ruby_specs: BTreeMap<String, Set> = BTreeMap::new();
    let mut ruby_tests: BTreeMap<String, Set> = BTreeMap::new();
    for (path, body) in files {
        if language(path) == Some("Ruby")
            && is_candidate_test_path(path, body)
            && within(path, scope)
        {
            let root = nearest_manifest_dir(path, &ruby_dirs).unwrap_or_default();
            if stem(path).ends_with("_spec") {
                ruby_specs.entry(root).or_default().insert(path.clone());
            } else {
                ruby_tests.entry(root).or_default().insert(path.clone());
            }
        }
    }
    for (root, set) in ruby_specs {
        suites.insert(("rspec", root), set);
    }
    for (root, set) in ruby_tests {
        if !suites.contains_key(&("rspec", root.clone()))
            && files.contains_key(&join_root(&root, "Rakefile"))
        {
            suites.insert(("rake", root), set);
        }
    }

    // 9. .NET
    let sln_dirs: Set = files
        .keys()
        .filter(|p| name(p).ends_with(".sln"))
        .map(|p| dir_of(p).to_owned())
        .collect();
    let proj_dirs: Set = files
        .keys()
        .filter(|p| name(p).ends_with(".csproj") || name(p).ends_with(".fsproj"))
        .map(|p| dir_of(p).to_owned())
        .collect();
    for (path, body) in files {
        let base = name(path);
        if (base.ends_with(".csproj") || base.ends_with(".fsproj"))
            && (body.contains("Microsoft.NET.Test.Sdk")
                || body.contains("IsTestProject")
                || body.contains("xunit")
                || body.contains("nunit")
                || body.contains("MSTest"))
        {
            let dir = dir_of(path);
            let root = nearest_manifest_dir(path, &sln_dirs).unwrap_or_else(|| dir.to_owned());
            let mut cs_tests: Set = files
                .iter()
                .filter(|(p, b)| {
                    (dir.is_empty() || p.starts_with(&format!("{dir}/")))
                        && matches!(language(p), Some("C#" | "F#"))
                        && is_candidate_test_path(p, b)
                        && within(p, scope)
                })
                .map(|(p, _)| p.clone())
                .collect();
            if cs_tests.is_empty() && within(path, scope) {
                cs_tests.insert(path.clone());
            }
            if !cs_tests.is_empty() {
                suites.entry(("dotnet", root)).or_default().extend(cs_tests);
            }
        }
    }
    if !suites.keys().any(|(k, _)| *k == "dotnet") {
        for (path, body) in files {
            if matches!(language(path), Some("C#" | "F#"))
                && is_candidate_test_path(path, body)
                && within(path, scope)
            {
                if let Some(root) = nearest_manifest_dir(path, &sln_dirs)
                    .or_else(|| nearest_manifest_dir(path, &proj_dirs))
                {
                    suites
                        .entry(("dotnet", root))
                        .or_default()
                        .insert(path.clone());
                }
            }
        }
    }

    // 10. Elixir (Mix)
    let mix_dirs: Set = files
        .keys()
        .filter(|p| name(p) == "mix.exs")
        .map(|p| dir_of(p).to_owned())
        .collect();
    for (path, body) in files {
        if language(path) == Some("Elixir")
            && is_candidate_test_path(path, body)
            && path.split('/').any(|seg| seg == "test")
            && within(path, scope)
        {
            if let Some(root) = nearest_manifest_dir(path, &mix_dirs) {
                suites
                    .entry(("mix", root))
                    .or_default()
                    .insert(path.clone());
            }
        }
    }

    suites
}

pub(super) struct CommandContext<'a> {
    pub kind: &'a str,
    pub subroot: &'a str,
    pub inv_files: &'a BTreeMap<String, String>,
    pub selected: &'a Set,
    pub tests: &'a Set,
    pub full_mode: bool,
    pub expand: bool,
    pub patterns: &'a Set,
}

pub(super) fn build_command(ctx: &CommandContext<'_>) -> Result<Vec<String>, &'static str> {
    let CommandContext {
        kind,
        subroot,
        inv_files,
        selected,
        tests,
        full_mode,
        expand,
        patterns,
    } = *ctx;
    let rel_paths: Vec<String> = selected
        .iter()
        .map(|p| strip_root(p, subroot).to_owned())
        .collect();
    match kind {
        "cargo" => {
            let mut args = vec!["cargo".into(), "test".into()];
            let has_lock = inv_files.contains_key(&join_root(subroot, "Cargo.lock"));
            let root_toml = inv_files
                .get(&join_root(subroot, "Cargo.toml"))
                .map(String::as_str)
                .unwrap_or("");
            if root_toml.contains("[workspace]") {
                let mut crates = Set::new();
                if !full_mode && !expand {
                    for p in selected {
                        let mut cur = dir_of(p);
                        loop {
                            let toml_path = join_root(cur, "Cargo.toml");
                            if let Some(toml_body) = inv_files.get(&toml_path) {
                                if let Some(pkg) = parse_cargo_package_name(toml_body) {
                                    crates.insert(pkg);
                                    break;
                                }
                            }
                            if cur == subroot || cur.is_empty() {
                                break;
                            }
                            cur = cur.rsplit_once('/').map_or("", |(d, _)| d);
                        }
                    }
                }
                if !crates.is_empty() && !full_mode && !expand && selected != tests {
                    for c in crates {
                        args.push("-p".into());
                        args.push(c);
                    }
                } else {
                    args.push("--workspace".into());
                }
            }
            if has_lock {
                args.push("--locked".into());
            }
            Ok(args)
        }
        "pytest" => {
            let mut args = if ev_exec::command_exists("pytest") {
                vec!["pytest".into(), "-q".into()]
            } else if ev_exec::command_exists("uv") {
                vec![
                    "uv".into(),
                    "run".into(),
                    "--offline".into(),
                    "--no-project".into(),
                    "--no-cache".into(),
                    "--no-python-downloads".into(),
                    "pytest".into(),
                    "-q".into(),
                ]
            } else {
                vec![
                    "python3".into(),
                    "-B".into(),
                    "-m".into(),
                    "pytest".into(),
                    "-q".into(),
                ]
            };
            if !full_mode && !expand && selected != tests {
                args.extend(rel_paths);
            }
            Ok(args)
        }
        "vitest" => {
            let bin = if ev_exec::command_exists("vitest") {
                "vitest"
            } else {
                "./node_modules/.bin/vitest"
            };
            let mut args = vec![bin.into(), "run".into()];
            if !full_mode && !expand && selected != tests {
                args.extend(rel_paths);
            }
            Ok(args)
        }
        "jest" => {
            let bin = if ev_exec::command_exists("jest") {
                "jest"
            } else {
                "./node_modules/.bin/jest"
            };
            let mut args = vec![bin.into(), "--ci".into()];
            if !full_mode && !expand && selected != tests {
                args.extend(rel_paths);
            }
            Ok(args)
        }
        "bun" => {
            let mut args = vec!["bun".into(), "test".into()];
            if !full_mode && !expand && selected != tests {
                args.extend(rel_paths.iter().map(|p| format!("./{p}")));
            }
            Ok(args)
        }
        "node:test" => {
            if tests.iter().any(|t| {
                !inv_files[t].contains("node:test") || t.contains(['*', '[', '?', '{', '\\'])
            }) {
                return Err("Tests need a different JavaScript runner or unsupported pattern. Supply --test-cmd with offline dependencies.");
            }
            let mut args = vec!["node".into(), "--test".into(), "--test-reporter=tap".into()];
            if expand {
                args.extend(patterns.iter().map(|pat| {
                    if subroot.is_empty() {
                        pat.clone()
                    } else {
                        pat.replacen(&format!("./{subroot}/"), "./", 1)
                    }
                }));
            } else {
                args.extend(rel_paths.iter().map(|p| format!("./{p}")));
            }
            Ok(args)
        }
        "npm" | "pnpm" | "yarn" => Ok(vec![kind.into(), "test".into(), "--offline".into()]),
        "go" => {
            let mut args = vec!["go".into(), "test".into(), "-v".into()];
            if !full_mode && !expand && selected != tests {
                let mut pkgs = Set::new();
                for p in &rel_paths {
                    let d = dir_of(p);
                    if d.is_empty() {
                        pkgs.insert(".".into());
                    } else {
                        pkgs.insert(format!("./{d}"));
                    }
                }
                args.extend(pkgs);
            } else {
                args.push("./...".into());
            }
            Ok(args)
        }
        "SwiftPM" => {
            let subroot_prefix = format!("{subroot}/");
            let pkg_dirs: Set = inv_files
                .keys()
                .filter(|p| name(p) == "Package.swift")
                .map(|p| dir_of(p))
                .filter(|dir| {
                    subroot.is_empty() || *dir == subroot || dir.starts_with(&subroot_prefix)
                })
                .map(str::to_owned)
                .collect();
            if pkg_dirs.len() != 1 {
                return Err("Choose tests under a single Swift package or supply --test-cmd.");
            }
            let pkg_dir = pkg_dirs.iter().next().unwrap();
            let rel_pkg = if subroot.is_empty() {
                if pkg_dir.is_empty() {
                    "."
                } else {
                    pkg_dir.as_str()
                }
            } else if pkg_dir == subroot {
                "."
            } else {
                strip_root(pkg_dir, subroot)
            };
            Ok(vec![
                "swift".into(),
                "test".into(),
                "--disable-sandbox".into(),
                "--skip-update".into(),
                "--no-parallel".into(),
                "--package-path".into(),
                rel_pkg.into(),
            ])
        }
        "maven" => {
            let bin = if inv_files.contains_key(&join_root(subroot, "mvnw")) {
                "./mvnw"
            } else {
                "mvn"
            };
            Ok(vec![bin.into(), "test".into(), "-o".into()])
        }
        "gradle" => {
            let bin = if inv_files.contains_key(&join_root(subroot, "gradlew")) {
                "./gradlew"
            } else {
                "gradle"
            };
            Ok(vec![bin.into(), "test".into(), "--offline".into()])
        }
        "ctest" => Ok(vec![
            "ctest".into(),
            "--build-and-test".into(),
            ".".into(),
            "_ev_cmake_build".into(),
            "--build-generator".into(),
            "Unix Makefiles".into(),
            "--test-command".into(),
            "ctest".into(),
            "--output-on-failure".into(),
        ]),
        "make" => {
            let mk_body = inv_files
                .get(&join_root(subroot, "Makefile"))
                .or_else(|| inv_files.get(&join_root(subroot, "GNUmakefile")))
                .map(String::as_str)
                .unwrap_or("");
            let target = has_make_test_target(mk_body).unwrap_or("test");
            Ok(vec!["make".into(), target.into()])
        }
        "rspec" => {
            if inv_files.contains_key(&join_root(subroot, "Gemfile.lock"))
                || inv_files.contains_key(&join_root(subroot, "Gemfile"))
            {
                let mut args = vec!["bundle".into(), "exec".into(), "rspec".into()];
                if !full_mode && !expand && selected != tests {
                    args.extend(rel_paths);
                }
                Ok(args)
            } else {
                let mut args = vec!["rspec".into()];
                if !full_mode && !expand && selected != tests {
                    args.extend(rel_paths);
                }
                Ok(args)
            }
        }
        "rake" => {
            if inv_files.contains_key(&join_root(subroot, "Gemfile.lock"))
                || inv_files.contains_key(&join_root(subroot, "Gemfile"))
            {
                Ok(vec![
                    "bundle".into(),
                    "exec".into(),
                    "rake".into(),
                    "test".into(),
                ])
            } else {
                Ok(vec!["rake".into(), "test".into()])
            }
        }
        "dotnet" => Ok(vec!["dotnet".into(), "test".into(), "--no-restore".into()]),
        "mix" => {
            let mut args = vec!["mix".into(), "test".into(), "--no-deps-check".into()];
            if !full_mode && !expand && selected != tests {
                args.extend(rel_paths);
            }
            Ok(args)
        }
        _ => Err("Unsupported test suite. Supply an offline --test-cmd."),
    }
}

fn parse_cargo_package_name(toml_body: &str) -> Option<String> {
    let mut in_package = false;
    for line in toml_body.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_package = trimmed == "[package]";
            continue;
        }
        if in_package {
            if let Some(rest) = trimmed.strip_prefix("name") {
                if let Some(rhs) = rest.trim_start().strip_prefix('=') {
                    let val = rhs.trim().trim_matches(['"', '\'']);
                    if !val.is_empty() {
                        return Some(val.to_owned());
                    }
                }
            }
        }
    }
    None
}
