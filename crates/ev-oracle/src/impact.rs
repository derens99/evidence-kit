//! Deterministic base-only discovery. No imports, shell evaluation or filesystem access.
mod ecosystems;
mod python;

use ecosystems::{
    build_command, detect_frameworks, dir_of, discover_suites, join_root, language, manifest, name,
    stem, strip_root, within, CommandContext, Set,
};
use ev_contract::impact::Impact;
use regex::Regex;
use std::collections::BTreeMap;
use std::path::Path;

/// Base-pinned repository file inventory and parsed diff metadata for adaptive test selection.
#[derive(Default)]
pub struct Inventory {
    /// UTF-8 file contents read strictly from `base_sha`.
    pub files: BTreeMap<String, String>,
    /// `true` if any base tree read hit file-count or byte-size caps.
    pub incomplete: bool,
    /// Old-side, one-based inclusive line ranges modified per file (empty disables symbol selection).
    pub edits: BTreeMap<String, Vec<(usize, usize)>>,
    /// Symmetric-difference import symbol changes per `(file, line)`.
    pub import_changes: BTreeMap<(String, usize), Set>,
}

/// Return `true` if `path` is a non-manifest, non-test source file.
pub fn optional_source(path: &str) -> bool {
    !manifest(path) && !is_test_filename(path)
}

/// Return `true` if `path` is a recognized source file or ecosystem manifest.
pub fn relevant(path: &str) -> bool {
    language(path).is_some() || manifest(path)
}

fn is_test_filename(path: &str) -> bool {
    let s = stem(path);
    match language(path) {
        Some("Python") => s.starts_with("test_") || s.ends_with("_test") || s == "tests",
        Some("JavaScript" | "TypeScript") => {
            s.ends_with(".test")
                || s.ends_with(".spec")
                || path.split('/').any(|seg| seg == "__tests__")
        }
        Some("Swift") => path.split('/').any(|x| x == "Tests"),
        Some("Go") => s.ends_with("_test"),
        Some("Rust") => path.split('/').any(|seg| seg == "tests") || s.ends_with("_test"),
        Some("Java" | "Kotlin") => s.ends_with("Test") || s.ends_with("Tests"),
        Some("C" | "C++") => {
            s.ends_with("_test")
                || s.starts_with("test_")
                || path.split('/').any(|seg| seg == "tests")
        }
        Some("Ruby") => s.ends_with("_spec") || s.ends_with("_test"),
        Some("C#" | "F#") => s.contains("Test"),
        Some("Elixir") => s.ends_with("_test") && path.ends_with(".exs"),
        _ => false,
    }
}

fn suite(path: &str) -> Option<&'static str> {
    let s = stem(path);
    match language(path)? {
        "Python" if s.starts_with("test_") || s.ends_with("_test") || s == "tests" => {
            Some("unittest")
        }
        "TypeScript" | "JavaScript" if s.ends_with(".test") || s.ends_with(".spec") => {
            Some("node:test")
        }
        "Swift" if path.split('/').any(|x| x == "Tests") => Some("SwiftPM"),
        _ => None,
    }
}

fn add_key(keys: &mut BTreeMap<String, Set>, key: &str, path: &str) {
    if !key.is_empty() {
        keys.entry(key.to_owned())
            .or_default()
            .insert(path.to_owned());
    }
}

fn to_snake_case(ident: &str) -> String {
    let mut out = String::with_capacity(ident.len());
    for (i, ch) in ident.chars().enumerate() {
        if ch.is_ascii_uppercase() {
            if i > 0 {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}

fn edges(files: &BTreeMap<String, String>) -> BTreeMap<String, Set> {
    // Keep all ambiguous matches. A shared basename can widen the plan.
    let mut keys: BTreeMap<String, Set> = BTreeMap::new();
    let mut go_pkg_files: BTreeMap<String, Set> = BTreeMap::new();
    let mut java_pkg_files: BTreeMap<String, Set> = BTreeMap::new();

    for (path, body) in files {
        let mut key = stem(path);
        if matches!(key, "__init__" | "index" | "mod" | "lib") {
            if let Some((dir, _)) = path.rsplit_once('/') {
                key = name(dir);
            }
        }
        add_key(&mut keys, key, path);
        if let Some((_, rest)) = path.split_once("Sources/") {
            if let Some(module) = rest.split('/').next() {
                add_key(&mut keys, module, path);
            }
        }
        if language(path) == Some("Go") {
            let pkg_dir = dir_of(path);
            add_key(&mut keys, name(pkg_dir), path);
            go_pkg_files
                .entry(pkg_dir.to_owned())
                .or_default()
                .insert(path.clone());
        }
        if matches!(language(path), Some("Java" | "Kotlin")) {
            if let Some(pkg) = body
                .lines()
                .find_map(|l| l.trim().strip_prefix("package "))
                .map(|l| l.trim_end_matches(';').trim())
            {
                java_pkg_files
                    .entry(pkg.to_owned())
                    .or_default()
                    .insert(path.clone());
            }
        }
        if language(path) == Some("Elixir") {
            for line in body.lines() {
                if let Some(rest) = line.trim().strip_prefix("defmodule ") {
                    let module = rest.split_ascii_whitespace().next().unwrap_or("");
                    if let Some(last) = module.rsplit('.').next() {
                        add_key(&mut keys, last, path);
                        add_key(&mut keys, &to_snake_case(last), path);
                    }
                }
            }
        }
    }

    let token = Regex::new(r"[a-zA-Z_][\w-]*").unwrap();
    let mut reverse: BTreeMap<String, Set> = BTreeMap::new();

    // Link files within the same Go package directory or Java/Kotlin package.
    for group in go_pkg_files.values().chain(java_pkg_files.values()) {
        for a in group {
            for b in group {
                if a != b {
                    reverse.entry(a.clone()).or_default().insert(b.clone());
                }
            }
        }
    }

    for (path, body) in files {
        let mut in_go_import_block = false;
        for raw_line in body.lines() {
            let l = raw_line.trim();
            if language(path) == Some("Go") {
                if l.starts_with("import (") || l == "import(" {
                    in_go_import_block = true;
                    continue;
                }
                if in_go_import_block && l.starts_with(')') {
                    in_go_import_block = false;
                    continue;
                }
            }
            let relevant_line = in_go_import_block
                || l.contains("import")
                || l.contains("from ")
                || l.contains("require(")
                || l.contains("require ")
                || l.contains("require_relative")
                || l.starts_with("use ")
                || l.starts_with("mod ")
                || l.starts_with("alias ")
                || l.starts_with("using ")
                || l.starts_with("#include")
                || l.contains("crate::")
                || l.contains("super::")
                || l.contains(".py\"")
                || l.contains(".py'")
                || l.contains("path =");
            if !relevant_line {
                continue;
            }
            for word in token.find_iter(raw_line) {
                if let Some(deps) = keys.get(word.as_str()) {
                    for dep in deps {
                        if path != dep {
                            reverse.entry(dep.clone()).or_default().insert(path.clone());
                        }
                    }
                }
            }
        }
    }
    reverse
}

fn reachable(start: &str, reverse: &BTreeMap<String, Set>) -> Set {
    let mut todo = vec![start.to_owned()];
    let mut seen = Set::new();
    while let Some(p) = todo.pop() {
        if seen.insert(p.clone()) {
            if let Some(next) = reverse.get(&p) {
                todo.extend(next.iter().filter(|s| !seen.contains(*s)).cloned());
            }
        }
    }
    seen
}

/// Adaptive test selection plan built from a base-pinned [`Inventory`].
pub struct Plan {
    /// Digest-bound [`Impact`] metadata recording discovered languages, scope, and rationale.
    pub report: Impact,
    /// Selected test runner command argv, or `None` if adaptive selection declined.
    pub argv: Option<Vec<String>>,
    /// Discovered runner identifier (e.g., `"cargo"`, `"pytest"`, `"unittest"`, `"custom"`).
    pub runner: &'static str,
    /// Optional repo-relative subproject directory to execute the command in (`cwd`).
    pub subproject_root: Option<String>,
}

impl Plan {
    /// Mark this adaptive plan as unavailable with `why` and clear `argv`/`subproject_root`.
    pub fn decline(&mut self, why: &str) {
        self.argv = None;
        self.subproject_root = None;
        self.report.mode = "unavailable".into();
        self.report.reason = why.into();
    }
}

/// Compute an adaptive test selection [`Plan`] from base-pinned `inv`, `changed` paths, and `scope`.
pub fn plan(
    inv: &Inventory,
    changed: Vec<String>,
    scope: Vec<String>,
    full: bool,
    fixed: Option<Vec<String>>,
) -> Plan {
    let mut languages = Set::new();
    let mut packages = Vec::new();
    for path in inv.files.keys() {
        if let Some(lang) = language(path) {
            languages.insert(lang.to_owned());
        }
        if manifest(path) {
            packages.push(path.clone());
        }
    }
    let frameworks = detect_frameworks(&inv.files);
    let suites = discover_suites(&inv.files, &scope);

    let reverse = edges(&inv.files);
    let tests: Set = suites.values().flatten().cloned().collect();
    let mut selected = Set::new();
    let mut downstream = Set::new();
    let mut unmapped = vec![];
    for path in &changed {
        let mut reach = reachable(path, &reverse);
        let mut linked: Set = reach.intersection(&tests).cloned().collect();
        reach.remove(path);
        downstream.extend(reach);
        if inv.files.contains_key(path) {
            for test in &tests {
                let s = stem(test);
                let module = s
                    .strip_prefix("test_")
                    .or_else(|| s.strip_suffix("_test"))
                    .or_else(|| s.strip_suffix(".test"))
                    .or_else(|| s.strip_suffix(".spec"))
                    .or_else(|| s.strip_suffix("_spec"))
                    .or_else(|| s.strip_suffix("Tests"))
                    .or_else(|| s.strip_suffix("Test"));
                if module == Some(stem(path)) {
                    linked.insert(test.clone());
                }
            }
        }
        if linked.is_empty() {
            unmapped.push(path.clone());
        }
        selected.extend(linked);
    }

    let mut plan = Plan {
        report: Impact {
            languages: languages.into_iter().collect(),
            frameworks: frameworks.into_iter().collect(),
            packages,
            changed,
            scope,
            downstream: downstream.into_iter().collect(),
            unmapped,
            available_files: tests.len(),
            classification: "deferred".into(),
            ..Impact::default()
        },
        argv: fixed,
        runner: "custom",
        subproject_root: None,
    };
    let r = &mut plan.report;
    if plan.argv.is_some() {
        r.mode = "fixed".into();
        r.reason = "Preserved the configured command or required Cargo workspace suite.".into();
        return plan;
    }
    if inv.incomplete {
        plan.decline(
            "Base inventory exceeds limits or contains unreadable sources. Provide --test-cmd.",
        );
        return plan;
    }
    if suites.len() != 1
        || r.scope
            .iter()
            .any(|d| !tests.iter().any(|t| Path::new(t).starts_with(d)))
    {
        plan.decline("No unique supported suite in the base. Choose --test-root for each desired file or directory, or supply --test-cmd.");
        return plan;
    }

    let ((kind, subroot), suite_tests) = suites.iter().next().unwrap();
    let kind = *kind;
    let subroot = subroot.clone();
    plan.runner = kind;

    // A new test file outside the base inventory can only run automatically when
    // base-derived pattern or root discovery safely covers it.
    let new_tests: Vec<_> = r
        .changed
        .iter()
        .filter(|p| is_test_filename(p) && within(p, &r.scope) && !tests.contains(*p))
        .collect();
    let patterns: Set = suite_tests.iter().filter_map(|p| node_pattern(p)).collect();
    let expand = !new_tests.is_empty();
    let safe_root_discovery = matches!(
        kind,
        "cargo"
            | "pytest"
            | "vitest"
            | "jest"
            | "bun"
            | "go"
            | "SwiftPM"
            | "maven"
            | "gradle"
            | "ctest"
            | "make"
            | "rspec"
            | "rake"
            | "dotnet"
            | "mix"
    );
    if expand
        && !safe_root_discovery
        && (kind != "node:test"
            || new_tests
                .iter()
                .any(|p| node_pattern(p).is_none_or(|pat| !patterns.contains(&pat))))
    {
        plan.decline("New test file outside the frozen inventory. Supply a discovery command via --test-cmd.");
        return plan;
    }

    let opaque_runner = matches!(
        kind,
        "SwiftPM"
            | "maven"
            | "gradle"
            | "ctest"
            | "make"
            | "dotnet"
            | "npm"
            | "pnpm"
            | "yarn"
            | "rake"
    );
    let uncertain = !r.unmapped.is_empty()
        || selected.is_empty()
        || expand
        || r.changed.iter().any(|p| {
            is_test_filename(p)
                || manifest(p)
                || matches!(stem(p), "__init__" | "index" | "conftest")
        });
    if full || uncertain || opaque_runner {
        selected.clone_from(suite_tests);
        r.mode = "full".into();
        r.reason = if full {
            "Requested the complete scoped suite."
        } else {
            "Uncertain mapping, shared code or suite edit. Running the complete scoped suite."
        }
        .into();
    } else {
        r.mode = "focused".into();
        r.reason = "Selected via module names, imports and downstream dependencies.".into();
    }
    r.selected_files = selected.iter().cloned().collect();

    let mut narrowed = false;
    let args: Vec<String>;
    if kind == "unittest" {
        let can_run_from_repo_root = subroot.is_empty() || has_package_inits(&inv.files, &subroot);
        if !can_run_from_repo_root {
            plan.subproject_root = Some(subroot.clone());
        }
        if suite_tests.iter().any(|t| {
            let rel = if plan.subproject_root.is_some() {
                strip_root(t, &subroot)
            } else {
                t.as_str()
            };
            (!inv.files[t].contains("unittest") && !inv.files[t].contains("TestCase"))
                || !rel.trim_end_matches(".py").split('/').all(identifier)
        }) {
            plan.decline("Unsupported Python tests or module names. Supply an offline --test-cmd with the required dependencies.");
            return plan;
        }
        let mut u_args = if ev_exec::command_exists("uv") {
            vec![
                "uv".into(),
                "run".into(),
                "--offline".into(),
                "--no-project".into(),
                "--no-cache".into(),
                "--no-python-downloads".into(),
                "python".into(),
                "-B".into(),
                "-m".into(),
                "unittest".into(),
            ]
        } else {
            vec![
                "python3".into(),
                "-B".into(),
                "-m".into(),
                "unittest".into(),
            ]
        };
        let symbols = if r.mode == "focused" && r.changed.len() == 1 {
            python::affected_symbols(inv, &r.changed)
        } else {
            None
        };
        let matches: BTreeMap<_, _> = selected
            .iter()
            .filter_map(|p| Some((p, python::classes(&inv.files[p], symbols.as_ref()?)?)))
            .collect();
        if matches.values().any(|s| !s.is_empty()) {
            r.selected_files
                .retain(|p| matches.get(p).is_none_or(|v| !v.is_empty()));
        }
        for path in &r.selected_files {
            let rel = if plan.subproject_root.is_some() {
                strip_root(path, &subroot)
            } else {
                path.as_str()
            };
            let module = rel.trim_end_matches(".py").replace('/', ".");
            if let Some(classes) = matches.get(path).filter(|s| !s.is_empty()) {
                narrowed = true;
                u_args.extend(classes.iter().map(|c| format!("{module}.{c}")));
                r.reason =
                    "Selected unittest classes referencing changed definitions and their callers."
                        .into();
            } else {
                u_args.push(module);
            }
        }
        args = u_args;
    } else if kind == "node:test" {
        // node:test paths work cleanly from repo root (preserving ./<scope>/*.test.js).
        match build_command(&CommandContext {
            kind,
            subroot: "",
            inv_files: &inv.files,
            selected: &selected,
            tests: suite_tests,
            full_mode: r.mode == "full",
            expand,
            patterns: &patterns,
        }) {
            Ok(built) => args = built,
            Err(why) => {
                plan.decline(why);
                return plan;
            }
        }
    } else {
        if !subroot.is_empty() {
            plan.subproject_root = Some(subroot.clone());
        }
        match build_command(&CommandContext {
            kind,
            subroot: &subroot,
            inv_files: &inv.files,
            selected: &selected,
            tests: suite_tests,
            full_mode: r.mode == "full",
            expand,
            patterns: &patterns,
        }) {
            Ok(built) => args = built,
            Err(why) => {
                plan.decline(why);
                return plan;
            }
        }
    }

    if r.mode == "focused" && !narrowed && selected == *suite_tests {
        r.mode = "full".into();
        r.reason = "All discovered test files are potentially affected.".into();
    }
    if args.iter().map(|a| a.len() + 1).sum::<usize>() > 65536 {
        plan.decline("Too many selectors. Supply a full discovery command with --test-cmd.");
    } else {
        plan.argv = Some(args);
    }
    let _ = join_root; // used by ecosystems submodule
    plan
}

fn node_pattern(path: &str) -> Option<String> {
    let ext = path.rsplit_once('.')?.1;
    let (_, suffix) = stem(path).rsplit_once('.')?;
    let dir = path.strip_suffix(name(path))?;
    Some(format!("./{dir}*.{suffix}.{ext}"))
}

fn identifier(s: &str) -> bool {
    !s.is_empty()
        && !s.as_bytes()[0].is_ascii_digit()
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn has_package_inits(files: &BTreeMap<String, String>, subroot: &str) -> bool {
    let mut prefix = String::new();
    for seg in subroot.split('/') {
        if !identifier(seg) {
            return false;
        }
        if !prefix.is_empty() {
            prefix.push('/');
        }
        prefix.push_str(seg);
        if !files.contains_key(&join_root(&prefix, "__init__.py")) {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inventory(entries: &[(&str, &str)]) -> Inventory {
        Inventory {
            files: entries
                .iter()
                .map(|(a, b)| (a.to_string(), b.to_string()))
                .collect(),
            ..Inventory::default()
        }
    }

    #[test]
    fn reverse_graph_includes_transitive_tests_and_cycles_terminate() {
        let inv = inventory(&[
            ("a.py", "import b"),
            ("b.py", "from a import value"),
            ("test_ui.py", "import b\nimport unittest"),
            ("test_other.py", "import unittest"),
        ]);
        let p = plan(&inv, vec!["a.py".into()], vec![], false, None);
        assert_eq!(p.report.downstream, ["b.py", "test_ui.py"]);
        assert_eq!(p.report.selected_files, ["test_ui.py"]);
        for changes in [
            vec!["a.py".into(), "new.py".into()],
            vec!["test_ui.py".into()],
        ] {
            let p = plan(&inv, changes, vec![], false, None);
            assert_eq!(p.report.mode, "full");
            assert_eq!(p.report.selected_files.len(), 2);
        }
    }

    #[test]
    fn symbol_selection_covers_callers_and_falls_back_on_unknown_edits() {
        let mut inv = inventory(&[
            (
                "calc.py",
                "def base():\n    return 1\ndef total():\n    return base()",
            ),
            (
                "test_calc.py",
                "import unittest\nimport calc\nclass A(unittest.TestCase):\n    def test_one(self): calc.total()\nclass B(unittest.TestCase):\n    def test_two(self): pass",
            ),
        ]);
        inv.edits.insert("calc.py".into(), vec![(2, 2)]);
        let pick = |full| {
            plan(&inv, vec!["calc.py".into()], vec![], full, None)
                .argv
                .unwrap()
                .pop()
                .unwrap()
        };
        assert_eq!(pick(false), "test_calc.A");
        assert_eq!(pick(true), "test_calc");
        inv.edits.clear();
        let p = plan(&inv, vec!["calc.py".into()], vec![], false, None);
        assert_eq!(p.argv.unwrap().last().unwrap(), "test_calc");
    }

    #[test]
    fn mixed_suites_need_a_scope_and_new_tests_use_base_patterns() {
        let inv = inventory(&[
            ("test_x.py", "import unittest"),
            ("web/a.test.js", "import test from 'node:test'"),
            ("web/package.json", "{}"),
        ]);
        let changes = vec!["web/b.test.js".to_string()];
        assert!(plan(&inv, changes.clone(), vec![], false, None)
            .argv
            .is_none());
        let p = plan(&inv, changes, vec!["web".into()], false, None);
        assert_eq!(p.report.mode, "full");
        assert_eq!(p.argv.unwrap().last().unwrap(), "./web/*.test.js");
        assert_eq!(p.report.packages, ["web/package.json"]);
        assert!(plan(
            &inv,
            vec!["web/b.test.ts".into()],
            vec!["web".into()],
            false,
            None
        )
        .argv
        .is_none());
    }

    #[test]
    fn missing_tools_and_incomplete_inventories_cannot_silently_shrink_a_suite() {
        let mut inv = inventory(&[
            ("test_x.py", "def test_unknown(): pass"),
            ("bad-name.py", ""),
        ]);
        assert!(plan(&inv, vec![], vec![], false, None).argv.is_none());
        inv.incomplete = true;
        assert!(plan(&inv, vec![], vec![], false, None).argv.is_none());
        let args = vec!["cargo".into(), "test".into(), "--workspace".into()];
        assert_eq!(
            plan(&inv, vec![], vec![], false, Some(args.clone())).argv,
            Some(args)
        );
    }

    #[test]
    fn discovers_universal_ecosystems_and_single_subproject_without_root_manifests() {
        // 1. Single subproject Go module (without root go.mod)
        let go_inv = inventory(&[
            ("backend/go.mod", "module example.com/backend\n"),
            (
                "backend/pkg/calc.go",
                "package pkg\nfunc Add(a, b int) int { return a + b }\n",
            ),
            (
                "backend/pkg/calc_test.go",
                "package pkg\nimport \"testing\"\nfunc TestAdd(t *testing.T) {}\n",
            ),
            ("backend/other/other_test.go", "package other\n"),
        ]);
        let go_plan = plan(
            &go_inv,
            vec!["backend/pkg/calc.go".into()],
            vec![],
            false,
            None,
        );
        assert_eq!(go_plan.runner, "go");
        assert_eq!(go_plan.subproject_root.as_deref(), Some("backend"));
        assert_eq!(go_plan.report.mode, "focused");
        assert_eq!(go_plan.argv.unwrap(), vec!["go", "test", "-v", "./pkg"]);

        // Unmapped path widens valid suite to full
        let go_unmapped = plan(&go_inv, vec!["README.md".into()], vec![], false, None);
        assert_eq!(go_unmapped.report.mode, "full");
        assert_eq!(go_unmapped.report.unmapped, vec!["README.md"]);
        assert_eq!(go_unmapped.argv.unwrap(), vec!["go", "test", "-v", "./..."]);

        // 2. Python pytest
        let py_inv = inventory(&[
            ("pytest.ini", "[pytest]\n"),
            ("app.py", "def f(): return 1\n"),
            (
                "tests/test_app.py",
                "import pytest\nimport app\ndef test_f(): assert app.f() == 1\n",
            ),
        ]);
        let py_plan = plan(&py_inv, vec!["app.py".into()], vec![], false, None);
        assert_eq!(py_plan.runner, "pytest");
        assert!(py_plan.argv.is_some());

        // 3. Vitest, Jest, Bun, and npm script fallback
        let vitest_inv = inventory(&[
            ("package.json", r#"{"devDependencies":{"vitest":"^1.0.0"}}"#),
            ("math.ts", "export const add = (a:number,b:number)=>a+b;"),
            (
                "math.test.ts",
                "import { expect, test } from 'vitest';\nimport { add } from './math';",
            ),
            ("other.test.ts", "import { test } from 'vitest';"),
        ]);
        let vp = plan(&vitest_inv, vec!["math.ts".into()], vec![], false, None);
        assert_eq!(vp.runner, "vitest");
        assert_eq!(vp.report.mode, "focused");
        assert_eq!(vp.report.selected_files, vec!["math.test.ts"]);

        let jest_inv = inventory(&[
            ("jest.config.js", "module.exports = {};"),
            ("sum.js", "module.exports = (a,b)=>a+b;"),
            (
                "sum.test.js",
                "const sum = require('./sum'); test('sum', ()=>{});",
            ),
        ]);
        assert_eq!(
            plan(&jest_inv, vec!["sum.js".into()], vec![], false, None).runner,
            "jest"
        );

        let bun_inv = inventory(&[
            ("bun.lock", ""),
            ("calc.ts", "export const x = 1;"),
            (
                "calc.test.ts",
                "import { test } from 'bun:test';\nimport { x } from './calc';",
            ),
            ("other.test.ts", "import { test } from 'bun:test';"),
        ]);
        let bp = plan(&bun_inv, vec!["calc.ts".into()], vec![], false, None);
        assert_eq!(bp.runner, "bun");
        assert_eq!(bp.report.mode, "focused");
        assert_eq!(bp.argv.unwrap(), vec!["bun", "test", "./calc.test.ts"]);

        let npm_inv = inventory(&[
            ("package.json", r#"{"scripts":{"test":"node runner.mjs"}}"#),
            ("runner.mjs", "console.log('ok');"),
        ]);
        let np = plan(&npm_inv, vec!["runner.mjs".into()], vec![], false, None);
        assert_eq!(np.runner, "npm");
        assert_eq!(np.argv.unwrap(), vec!["npm", "test", "--offline"]);

        // 4. Java Maven / Gradle
        let mvn_inv = inventory(&[
            ("pom.xml", "<project/>"),
            ("mvnw", "#!/bin/sh\n"),
            ("src/test/java/AppTest.java", "class AppTest {}"),
        ]);
        assert_eq!(
            plan(&mvn_inv, vec![], vec![], false, None).argv.unwrap(),
            vec!["./mvnw", "test", "-o"]
        );
        let gradle_inv = inventory(&[
            ("build.gradle.kts", "plugins { java }"),
            ("src/test/kotlin/AppTest.kt", "class AppTest {}"),
        ]);
        assert_eq!(
            plan(&gradle_inv, vec![], vec![], false, None).argv.unwrap(),
            vec!["gradle", "test", "--offline"]
        );

        // 5. C/C++ CMake/CTest and Make
        let cmake_inv = inventory(&[
            ("CMakeLists.txt", "cmake_minimum_required(VERSION 3.16)\nenable_testing()\nadd_test(NAME ok COMMAND true)\n"),
            ("tests/test_core.c", "int main(void) { return 0; }"),
        ]);
        let cp = plan(&cmake_inv, vec![], vec![], false, None);
        assert_eq!(cp.runner, "ctest");
        assert_eq!(cp.argv.unwrap()[0], "ctest");

        let make_inv = inventory(&[
            ("Makefile", "all:\n\techo build\ncheck:\n\techo ok\n"),
            ("tests/core_test.c", "int main(void) { return 0; }"),
        ]);
        let mp = plan(&make_inv, vec![], vec![], false, None);
        assert_eq!(mp.runner, "make");
        assert_eq!(mp.argv.unwrap(), vec!["make", "check"]);

        // 6. Ruby, .NET, Elixir, Rust subproject
        let rb_inv = inventory(&[
            ("Gemfile", "gem 'rspec'"),
            ("Gemfile.lock", ""),
            ("lib/calc.rb", "class Calc; end"),
            ("spec/calc_spec.rb", "require_relative '../lib/calc'"),
            ("spec/other_spec.rb", "describe 'other' do end"),
        ]);
        let rbp = plan(&rb_inv, vec!["lib/calc.rb".into()], vec![], false, None);
        assert_eq!(rbp.runner, "rspec");
        assert_eq!(
            rbp.argv.unwrap(),
            vec!["bundle", "exec", "rspec", "spec/calc_spec.rb"]
        );

        let net_inv = inventory(&[
            (
                "App.csproj",
                "<Project><PackageReference Include=\"xunit\" /></Project>",
            ),
            ("AppTests.cs", "[Fact] public void Works() {}"),
        ]);
        let netp = plan(&net_inv, vec![], vec![], false, None);
        assert_eq!(netp.runner, "dotnet");
        assert_eq!(netp.argv.unwrap(), vec!["dotnet", "test", "--no-restore"]);

        let ex_inv = inventory(&[
            ("mix.exs", "defmodule App.MixProject do end"),
            ("lib/calc.ex", "defmodule App.Calc do end"),
            (
                "test/calc_test.exs",
                "defmodule App.CalcTest do\n  alias App.Calc\nend",
            ),
            ("test/other_test.exs", "defmodule App.OtherTest do\nend"),
        ]);
        let exp = plan(&ex_inv, vec!["lib/calc.ex".into()], vec![], false, None);
        assert_eq!(exp.runner, "mix");
        assert_eq!(
            exp.argv.unwrap(),
            vec!["mix", "test", "--no-deps-check", "test/calc_test.exs"]
        );

        let rs_sub_inv = inventory(&[
            (
                "rust_svc/Cargo.toml",
                "[package]\nname='svc'\nversion='0.1.0'\n",
            ),
            ("rust_svc/Cargo.lock", ""),
            ("rust_svc/src/lib.rs", "#[test] fn ok() {}"),
        ]);
        let rsp = plan(&rs_sub_inv, vec![], vec![], false, None);
        assert_eq!(rsp.runner, "cargo");
        assert_eq!(rsp.subproject_root.as_deref(), Some("rust_svc"));
        assert_eq!(rsp.argv.unwrap(), vec!["cargo", "test", "--locked"]);
    }

    #[test]
    fn broadened_import_edges_link_go_cpp_rust_ruby_elixir_js() {
        let inv = inventory(&[
            ("include/math.h", "int add(int a, int b);"),
            (
                "src/math.c",
                "#include \"math.h\"\nint add(int a, int b) { return a + b; }",
            ),
            (
                "tests/test_math.c",
                "#include \"math.h\"\nint main(void) { return 0; }",
            ),
            (
                "CMakeLists.txt",
                "enable_testing()\nadd_test(NAME m COMMAND test_math)",
            ),
        ]);
        let p = plan(&inv, vec!["include/math.h".into()], vec![], false, None);
        assert!(p.report.downstream.contains(&"src/math.c".to_string()));
        assert!(p
            .report
            .downstream
            .contains(&"tests/test_math.c".to_string()));

        let go_inv = inventory(&[
            ("go.mod", "module example.com/app\n"),
            ("internal/math/math.go", "package math\n"),
            (
                "api/handler_test.go",
                "package api\nimport (\n\t\"testing\"\n\t\"example.com/app/internal/math\"\n)\n",
            ),
        ]);
        let gp = plan(
            &go_inv,
            vec!["internal/math/math.go".into()],
            vec![],
            false,
            None,
        );
        assert_eq!(gp.report.selected_files, vec!["api/handler_test.go"]);
    }

    #[test]
    fn python_unittest_subproject_without_init_sets_subproject_root_and_strips_prefix() {
        // Standalone py_svc/ without __init__.py -> subproject_root = Some("py_svc"), module = "test_app"
        let standalone = inventory(&[
            ("py_svc/app.py", "def f(): return 1\n"),
            (
                "py_svc/test_app.py",
                "import unittest\nfrom app import f\nclass T(unittest.TestCase):\n    def test_f(self): self.assertEqual(f(), 1)\n",
            ),
            (
                "web/a.test.js",
                "import test from 'node:test';",
            ),
        ]);
        let scoped = plan(
            &standalone,
            vec!["py_svc/app.py".into()],
            vec!["py_svc".into()],
            false,
            None,
        );
        assert_eq!(scoped.runner, "unittest");
        assert_eq!(scoped.subproject_root.as_deref(), Some("py_svc"));
        assert_eq!(scoped.argv.as_ref().unwrap().last().unwrap(), "test_app");

        // Single standalone py_svc/ without scope also resolves subproject_root = Some("py_svc")
        let py_only = inventory(&[
            ("py_svc/app.py", "def f(): return 1\n"),
            (
                "py_svc/test_app.py",
                "import unittest\nfrom app import f\nclass T(unittest.TestCase):\n    def test_f(self): self.assertEqual(f(), 1)\n",
            ),
        ]);
        let auto_py = plan(&py_only, vec!["py_svc/app.py".into()], vec![], false, None);
        assert_eq!(auto_py.runner, "unittest");
        assert_eq!(auto_py.subproject_root.as_deref(), Some("py_svc"));
        assert_eq!(auto_py.argv.as_ref().unwrap().last().unwrap(), "test_app");

        // Package pkg/ WITH pkg/__init__.py runs from repo root as pkg.test_app
        let pkg = inventory(&[
            ("pkg/__init__.py", ""),
            ("pkg/app.py", "def f(): return 1\n"),
            (
                "pkg/test_app.py",
                "import unittest\nfrom pkg.app import f\nclass T(unittest.TestCase):\n    def test_f(self): self.assertEqual(f(), 1)\n",
            ),
        ]);
        let pkg_plan = plan(
            &pkg,
            vec!["pkg/app.py".into()],
            vec!["pkg".into()],
            false,
            None,
        );
        assert_eq!(pkg_plan.runner, "unittest");
        assert_eq!(pkg_plan.subproject_root, None);
        assert_eq!(
            pkg_plan.argv.as_ref().unwrap().last().unwrap(),
            "pkg.test_app"
        );

        // Nested a/b/ missing a/__init__.py cannot run from repo root
        let partial_pkg = inventory(&[
            ("a/b/__init__.py", ""),
            ("a/b/app.py", "def f(): return 1\n"),
            (
                "a/b/test_app.py",
                "import unittest\nfrom app import f\nclass T(unittest.TestCase):\n    def test_f(self): self.assertEqual(f(), 1)\n",
            ),
        ]);
        let partial_plan = plan(&partial_pkg, vec!["a/b/app.py".into()], vec![], false, None);
        assert_eq!(partial_plan.subproject_root.as_deref(), Some("a/b"));
        assert_eq!(
            partial_plan.argv.as_ref().unwrap().last().unwrap(),
            "test_app"
        );

        // Nested a/b/ WITH both a/__init__.py and a/b/__init__.py runs from repo root
        let full_pkg = inventory(&[
            ("a/__init__.py", ""),
            ("a/b/__init__.py", ""),
            ("a/b/app.py", "def f(): return 1\n"),
            (
                "a/b/test_app.py",
                "import unittest\nclass T(unittest.TestCase):\n    def test_f(self): pass\n",
            ),
        ]);
        let full_plan = plan(&full_pkg, vec!["a/b/app.py".into()], vec![], false, None);
        assert_eq!(full_plan.subproject_root, None);
        assert_eq!(
            full_plan.argv.as_ref().unwrap().last().unwrap(),
            "a.b.test_app"
        );
    }

    #[test]
    fn swiftpm_scopes_package_lookup_to_test_root_in_multirepo() {
        let inv = inventory(&[
            (
                "ios/Packages/Audit/Package.swift",
                "// swift-tools-version: 5.9\n",
            ),
            (
                "ios/Packages/Audit/Sources/Audit/A.swift",
                "public func a() {}\n",
            ),
            (
                "ios/Packages/Audit/Tests/AuditTests/ATests.swift",
                "import XCTest\nfinal class ATests: XCTestCase { func testA() {} }\n",
            ),
            (
                "ios/Packages/App/Package.swift",
                "// swift-tools-version: 5.9\n",
            ),
            (
                "ios/Packages/App/Sources/App/B.swift",
                "public func b() {}\n",
            ),
            (
                "ios/Packages/App/Tests/AppTests/BTests.swift",
                "import XCTest\nfinal class BTests: XCTestCase { func testB() {} }\n",
            ),
        ]);

        let scoped = plan(
            &inv,
            vec!["ios/Packages/Audit/Sources/Audit/A.swift".into()],
            vec!["ios/Packages/Audit".into()],
            true,
            None,
        );
        assert_eq!(scoped.runner, "SwiftPM");
        assert_eq!(
            scoped.subproject_root.as_deref(),
            Some("ios/Packages/Audit")
        );
        assert_eq!(
            scoped.argv.as_deref(),
            Some(
                [
                    "swift",
                    "test",
                    "--disable-sandbox",
                    "--skip-update",
                    "--no-parallel",
                    "--package-path",
                    ".",
                ]
                .map(String::from)
                .as_slice()
            )
        );
    }
}
