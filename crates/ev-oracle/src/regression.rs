//! Compare the same test selection on independently checked out trees and parse runner counts.
use crate::{check_test_count_integrity, TestCounts};
use ev_contract::{
    diagnostics::TestCountHint,
    impact::{Impact, Observation},
    redact, CheckResult, CheckStatus, ExitCode,
};
use ev_exec::LeafOutput;
use regex::Regex;
use std::path::Path;

/// Recorded baseline or candidate test execution attempts for regression classification.
#[derive(Default)]
pub struct Attempts(Vec<Observation>);

fn number(text: &str, re: &str) -> Option<u64> {
    Regex::new(re)
        .unwrap()
        .captures(text)?
        .get(1)?
        .as_str()
        .parse()
        .ok()
}

fn number_all_sum(text: &str, re: &str) -> Option<u64> {
    let rx = Regex::new(re).unwrap();
    let mut found = false;
    let mut total = 0u64;
    for cap in rx.captures_iter(text) {
        found = true;
        total = total.checked_add(cap[1].parse::<u64>().ok()?)?;
    }
    found.then_some(total)
}

fn parse_pytest_counts(text: &str) -> Option<TestCounts> {
    // Match pytest summary lines like "=== 3 passed, 1 failed, 2 skipped in 0.12s ===" or "3 passed in 0.02s"
    static LINE_RE: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
        Regex::new(r"(?m)(?:^=+.*?\s)?((?:\d+\s+(?:passed|failed|errors?|skipped|xfailed|xpassed|warnings?|deselected)(?:,\s*)?)+|no tests ran)\s+in\s+[0-9.]+s").unwrap()
    });
    static PART_RE: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
        Regex::new(r"(\d+)\s+(passed|failed|errors?|skipped|xfailed|xpassed)").unwrap()
    });
    let mut totals = TestCounts::default();
    let mut found = false;
    for cap in LINE_RE.captures_iter(text) {
        found = true;
        let segment = &cap[1];
        if segment == "no tests ran" {
            continue;
        }
        for part in PART_RE.captures_iter(segment) {
            let n: u64 = part[1].parse().ok()?;
            match &part[2] {
                "passed" | "xfailed" => totals.passed = totals.passed.checked_add(n)?,
                "failed" | "error" | "errors" | "xpassed" => {
                    totals.failed = totals.failed.checked_add(n)?
                }
                "skipped" => totals.ignored = totals.ignored.checked_add(n)?,
                _ => {}
            }
        }
    }
    found.then_some(totals)
}

fn parse_vitest_or_jest_counts(text: &str, prefix_re: &str) -> Option<TestCounts> {
    let line_rx = Regex::new(prefix_re).unwrap();
    static PART_RE: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
        Regex::new(r"(\d+)\s+(passed|failed|skipped|todo|pending)").unwrap()
    });
    let mut totals = TestCounts::default();
    let mut found = false;
    for cap in line_rx.captures_iter(text) {
        found = true;
        for part in PART_RE.captures_iter(&cap[1]) {
            let n: u64 = part[1].parse().ok()?;
            match &part[2] {
                "passed" => totals.passed = totals.passed.checked_add(n)?,
                "failed" => totals.failed = totals.failed.checked_add(n)?,
                "skipped" | "todo" | "pending" => totals.ignored = totals.ignored.checked_add(n)?,
                _ => {}
            }
        }
    }
    found.then_some(totals)
}

fn parse_go_counts(text: &str) -> Option<TestCounts> {
    let pass_v = Regex::new(r"(?m)^--- PASS:\s+\S+")
        .unwrap()
        .find_iter(text)
        .count() as u64;
    let fail_v = Regex::new(r"(?m)^--- FAIL:\s+\S+")
        .unwrap()
        .find_iter(text)
        .count() as u64;
    let skip_v = Regex::new(r"(?m)^--- SKIP:\s+\S+")
        .unwrap()
        .find_iter(text)
        .count() as u64;
    if pass_v + fail_v + skip_v > 0 {
        return Some(TestCounts {
            passed: pass_v,
            failed: fail_v,
            ignored: skip_v,
        });
    }
    let pkg_ok = Regex::new(r"(?m)^ok\s+\S+")
        .unwrap()
        .find_iter(text)
        .count() as u64;
    let pkg_fail = Regex::new(r"(?m)^FAIL\s+\S+")
        .unwrap()
        .find_iter(text)
        .count() as u64;
    if pkg_ok + pkg_fail > 0 {
        return Some(TestCounts {
            passed: pkg_ok,
            failed: pkg_fail,
            ignored: 0,
        });
    }
    None
}

fn parse_maven_counts(text: &str) -> Option<TestCounts> {
    static SUMMARY: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
        Regex::new(
            r"Tests run:\s*(\d+),\s*Failures:\s*(\d+),\s*Errors:\s*(\d+),\s*Skipped:\s*(\d+)(.*)$",
        )
        .unwrap()
    });
    let mut totals = TestCounts::default();
    let mut found_summary = false;
    let mut fallback = TestCounts::default();
    let mut found_any = false;
    for line in text.lines() {
        if let Some(cap) = SUMMARY.captures(line) {
            let run: u64 = cap[1].parse().ok()?;
            let failures: u64 = cap[2].parse().ok()?;
            let errors: u64 = cap[3].parse().ok()?;
            let skipped: u64 = cap[4].parse().ok()?;
            let failed = failures.checked_add(errors)?;
            let effective = run.checked_sub(skipped)?;
            let passed = effective.checked_sub(failed)?;
            let tail = &cap[5];
            // Per-class lines include "Time elapsed:"; module/final Results lines omit it.
            if !tail.contains("Time elapsed:") {
                found_summary = true;
                totals.passed = totals.passed.checked_add(passed)?;
                totals.failed = totals.failed.checked_add(failed)?;
                totals.ignored = totals.ignored.checked_add(skipped)?;
            } else if !found_summary {
                found_any = true;
                fallback.passed = fallback.passed.checked_add(passed)?;
                fallback.failed = fallback.failed.checked_add(failed)?;
                fallback.ignored = fallback.ignored.checked_add(skipped)?;
            }
        }
    }
    if found_summary {
        Some(totals)
    } else if found_any {
        Some(fallback)
    } else {
        None
    }
}

/// Parse runner-specific test counts (`passed`, `failed`, `ignored`).
pub fn parse_runner_counts(runner: &str, text: &str) -> Option<TestCounts> {
    match runner {
        "cargo" => crate::cargo_summary(text).ok().map(|(c, _)| c),
        "unittest" => {
            let ran = number(text, r"(?m)^Ran (\d+) tests? in ")?;
            let skipped = number(text, r"skipped=(\d+)").unwrap_or(0);
            let failures = number(text, r"failures=(\d+)").unwrap_or(0);
            let errors = number(text, r"errors=(\d+)").unwrap_or(0);
            let failed = failures.checked_add(errors)?;
            let effective = ran.checked_sub(skipped)?;
            let passed = effective.saturating_sub(failed);
            Some(TestCounts {
                passed,
                failed,
                ignored: skipped,
            })
        }
        "pytest" => parse_pytest_counts(text),
        "node:test" => {
            let passed = number_all_sum(text, r"(?m)^# pass (\d+)")?;
            let failed = number_all_sum(text, r"(?m)^# fail (\d+)")?;
            let skipped = number_all_sum(text, r"(?m)^# (?:skipped|todo) (\d+)").unwrap_or(0);
            Some(TestCounts {
                passed,
                failed,
                ignored: skipped,
            })
        }
        "vitest" => parse_vitest_or_jest_counts(text, r"(?m)^\s*Tests\s+([^\r\n]+)$"),
        "jest" => parse_vitest_or_jest_counts(text, r"(?m)^\s*Tests:\s+([^\r\n]+)$"),
        "bun" => {
            let passed = number_all_sum(text, r"(?m)^\s*(\d+)\s+pass\b")?;
            let failed = number_all_sum(text, r"(?m)^\s*(\d+)\s+fail\b")?;
            let skipped = number_all_sum(text, r"(?m)^\s*(\d+)\s+skip\b").unwrap_or(0);
            Some(TestCounts {
                passed,
                failed,
                ignored: skipped,
            })
        }
        "go" => parse_go_counts(text),
        "SwiftPM" => {
            // XCTest may report zero before Swift Testing prints its own total.
            let legacy_rx = Regex::new(r"Executed (\d+) tests?, with (\d+) failures?").unwrap();
            let mut legacy_passed = 0u64;
            let mut legacy_failed = 0u64;
            let mut found_legacy = false;
            for cap in legacy_rx.captures_iter(text) {
                found_legacy = true;
                let total: u64 = cap[1].parse().ok()?;
                let fail: u64 = cap[2].parse().ok()?;
                if total >= legacy_passed + legacy_failed {
                    legacy_failed = fail;
                    legacy_passed = total.saturating_sub(fail);
                }
            }
            let swift_testing_total = number(text, r"Test run with (\d+) tests?");
            let swift_testing_failed =
                number(text, r"failed after [^\r\n]+ with (\d+) issues?").unwrap_or(0);
            if !found_legacy && swift_testing_total.is_none() {
                return None;
            }
            let st_total = swift_testing_total.unwrap_or(0);
            let st_fail = swift_testing_failed.min(st_total);
            Some(TestCounts {
                passed: legacy_passed.checked_add(st_total.saturating_sub(st_fail))?,
                failed: legacy_failed.checked_add(st_fail)?,
                ignored: 0,
            })
        }
        "maven" => parse_maven_counts(text),
        "gradle" => {
            let rx =
                Regex::new(r"(\d+)\s+tests? completed,\s*(\d+)\s+failed(?:,\s*(\d+)\s+skipped)?")
                    .unwrap();
            let mut totals = TestCounts::default();
            let mut found = false;
            for cap in rx.captures_iter(text) {
                found = true;
                let total: u64 = cap[1].parse().ok()?;
                let fail: u64 = cap[2].parse().ok()?;
                let skip: u64 = cap
                    .get(3)
                    .and_then(|m| m.as_str().parse().ok())
                    .unwrap_or(0);
                totals.failed = totals.failed.checked_add(fail)?;
                totals.ignored = totals.ignored.checked_add(skip)?;
                totals.passed = totals
                    .passed
                    .checked_add(total.saturating_sub(fail).saturating_sub(skip))?;
            }
            found.then_some(totals)
        }
        "ctest" => {
            static CTEST_RE: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
                Regex::new(r"(\d+)% tests passed,\s*(\d+) tests? failed out of (\d+)").unwrap()
            });
            let mut totals = TestCounts::default();
            let mut found = false;
            for cap in CTEST_RE.captures_iter(text) {
                found = true;
                let failed: u64 = cap[2].parse().ok()?;
                let total: u64 = cap[3].parse().ok()?;
                let passed = total.checked_sub(failed)?;
                totals.passed = totals.passed.checked_add(passed)?;
                totals.failed = totals.failed.checked_add(failed)?;
            }
            found.then_some(totals)
        }
        "rspec" => {
            static RSPEC_RE: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
                Regex::new(r"(\d+)\s+examples?,\s*(\d+)\s+failures?(?:,\s*(\d+)\s+pending)?")
                    .unwrap()
            });
            let mut totals = TestCounts::default();
            let mut found = false;
            for cap in RSPEC_RE.captures_iter(text) {
                found = true;
                let total: u64 = cap[1].parse().ok()?;
                let failed: u64 = cap[2].parse().ok()?;
                let pending: u64 = cap
                    .get(3)
                    .and_then(|m| m.as_str().parse().ok())
                    .unwrap_or(0);
                let passed = total.saturating_sub(failed).saturating_sub(pending);
                totals.passed = totals.passed.checked_add(passed)?;
                totals.failed = totals.failed.checked_add(failed)?;
                totals.ignored = totals.ignored.checked_add(pending)?;
            }
            found.then_some(totals)
        }
        "rake" => {
            static MINITEST_RE: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
                Regex::new(
                    r"(\d+)\s+runs,\s*\d+\s+assertions,\s*(\d+)\s+failures,\s*(\d+)\s+errors,\s*(\d+)\s+skips",
                )
                .unwrap()
            });
            let cap = MINITEST_RE.captures(text)?;
            let runs: u64 = cap[1].parse().ok()?;
            let failures: u64 = cap[2].parse().ok()?;
            let errors: u64 = cap[3].parse().ok()?;
            let skips: u64 = cap[4].parse().ok()?;
            let failed = failures.checked_add(errors)?;
            let passed = runs.saturating_sub(failed).saturating_sub(skips);
            Some(TestCounts {
                passed,
                failed,
                ignored: skips,
            })
        }
        "dotnet" => {
            static DOTNET_RE: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
                Regex::new(r"(?:Passed|Failed)!\s*-\s*Failed:\s*(\d+),\s*Passed:\s*(\d+),\s*Skipped:\s*(\d+),\s*Total:\s*(\d+)").unwrap()
            });
            let mut totals = TestCounts::default();
            let mut found = false;
            for cap in DOTNET_RE.captures_iter(text) {
                found = true;
                totals.failed = totals.failed.checked_add(cap[1].parse().ok()?)?;
                totals.passed = totals.passed.checked_add(cap[2].parse().ok()?)?;
                totals.ignored = totals.ignored.checked_add(cap[3].parse().ok()?)?;
            }
            if found {
                return Some(totals);
            }
            static DOTNET_SHORT_RE: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
                Regex::new(r"Passed:\s*(\d+),\s*Failed:\s*(\d+)").unwrap()
            });
            let cap = DOTNET_SHORT_RE.captures(text)?;
            Some(TestCounts {
                passed: cap[1].parse().ok()?,
                failed: cap[2].parse().ok()?,
                ignored: 0,
            })
        }
        "mix" => {
            static MIX_RE: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
                Regex::new(
                    r"(\d+)\s+tests?,\s*(\d+)\s+failures?(?:,\s*(\d+)\s+(?:skipped|excluded))?",
                )
                .unwrap()
            });
            let mut totals = TestCounts::default();
            let mut found = false;
            for cap in MIX_RE.captures_iter(text) {
                found = true;
                let total: u64 = cap[1].parse().ok()?;
                let failed: u64 = cap[2].parse().ok()?;
                let skipped: u64 = cap
                    .get(3)
                    .and_then(|m| m.as_str().parse().ok())
                    .unwrap_or(0);
                let passed = total.saturating_sub(failed).saturating_sub(skipped);
                totals.passed = totals.passed.checked_add(passed)?;
                totals.failed = totals.failed.checked_add(failed)?;
                totals.ignored = totals.ignored.checked_add(skipped)?;
            }
            found.then_some(totals)
        }
        "make" | "npm" | "pnpm" | "yarn" => {
            // Try common embedded test summaries if printed by the underlying script.
            parse_runner_counts("ctest", text)
                .or_else(|| parse_runner_counts("node:test", text))
                .or_else(|| parse_runner_counts("vitest", text))
                .or_else(|| parse_runner_counts("jest", text))
                .or_else(|| parse_runner_counts("bun", text))
                .or_else(|| parse_runner_counts("pytest", text))
        }
        _ => None,
    }
}

fn count(runner: &str, text: &str) -> Option<u64> {
    parse_runner_counts(runner, text).map(|c| c.total_effective())
}

/// Single-source-of-truth runner-aware `--expected-min-tests` grading for discovered non-Cargo runners.
pub fn grade_runner_summary(runner: &str, text: &str, minimum: u64) -> Result<String, String> {
    let Some(counts) = parse_runner_counts(runner, text) else {
        return Err(TestCountHint::MissingTestSummary.detail_for_runner(Some(runner), minimum));
    };
    let reported = format!(
        "{} passed, {} failed, {} ignored",
        counts.passed, counts.failed, counts.ignored
    );
    let required = TestCounts {
        passed: minimum,
        ..TestCounts::default()
    };
    let hint = if counts.failed > 0 {
        TestCountHint::FailedTestSummary
    } else if check_test_count_integrity(&required, &counts).is_ok() {
        return Ok(reported);
    } else if counts.ignored > 0 {
        TestCountHint::IgnoredTests
    } else {
        TestCountHint::BelowTestMinimum
    };
    Err(format!(
        "{} Reported [untrusted_data] {reported}.",
        hint.detail_for_runner(Some(runner), minimum)
    ))
}

impl Attempts {
    /// Record one [`LeafOutput`] observation for `runner`, extracting test counts, failures, and relative locations.
    pub fn record(&mut self, runner: &str, root: &Path, out: &LeafOutput) {
        let text = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let mut obs = Observation {
            exit_code: out.ev_exit_code,
            duration_ms: out.duration_ms,
            tests: count(runner, &text),
            failures: vec![],
            locations: vec![],
            issue: None,
        };
        if out.timed_out {
            obs.issue = Some("Test timed out".into());
        } else if out.stdout_truncated || out.stderr_truncated {
            obs.issue = Some("Incomplete test output".into());
        }
        if !out.timed_out && out.exit_code != Some(0) {
            if [
                "ModuleNotFoundError:",
                "ERR_MODULE_NOT_FOUND",
                "No module named",
                "no matching package named",
                "failed to clone repository",
                "Failed to clone repository",
                "Could not resolve host",
                "Permission denied",
                "Operation not permitted",
                "No interpreter found",
            ]
            .iter()
            .any(|s| text.contains(s))
            {
                obs.issue =
                    Some("Check offline dependencies, interpreter and sandbox access".into());
            }
            let names = Regex::new(
                r"(?m)^(?:FAIL: |ERROR: |FAILED |--- FAIL: |not ok \d+ - |test ([\w:]+) \.\.\. FAILED$)([^\r\n]{0,180})",
            )
            .unwrap();
            for m in names.captures_iter(&text) {
                let id = m
                    .get(1)
                    .unwrap_or_else(|| m.get(2).unwrap())
                    .as_str()
                    .trim();
                if !id.is_empty() && !obs.failures.iter().any(|x| x == id) {
                    if obs.failures.len() >= 16 {
                        obs.issue
                            .get_or_insert_with(|| "Failure list exceeded comparison limit".into());
                        break;
                    }
                    obs.failures.push(redact::redact_text(id));
                }
            }
            if runner == "SwiftPM" {
                let swift =
                    Regex::new(r"Test ([a-zA-Z_]\w*)\(.*?\) (?:recorded an issue|failed)").unwrap();
                for item in swift.captures_iter(&text).take(16) {
                    obs.failures.push(redact::redact_text(&item[1]));
                }
            }
            obs.failures.sort();
            obs.failures.dedup();
            let local = text.replace(&format!("{}/", root.display()), "");
            let location = Regex::new(
                r#"([\w./-]{1,180}\.(?:py|rs|swift|go|java|kt|rb|cs|fs|exs?|[ch](?:pp|xx)?|[mc]?[jt]sx?))(?::|", line )(\d{1,9})"#,
            )
            .unwrap();
            for m in location.captures_iter(&local) {
                let path = &m[1];
                if path.starts_with('/') || path.contains("../") || path.contains("file//") {
                    continue;
                }
                let loc = redact::redact_text(&format!("{}:{}", &m[1], &m[2]));
                if !obs.locations.contains(&loc) {
                    obs.locations.push(loc);
                }
                if obs.locations.len() == 6 {
                    break;
                }
            }
        }
        self.0.push(obs);
    }

    /// Finalize recorded attempts into an [`Observation`], enforcing an optional minimum effective test count.
    pub fn finish_with_minimum(
        self,
        check: &mut CheckResult,
        runner: &str,
        minimum: Option<u64>,
    ) -> Option<Observation> {
        let mut observation = self.finish(check, runner)?;
        if let (Some(required), Some(actual)) = (minimum, observation.tests) {
            if check.status == CheckStatus::Pass && actual < required {
                check.exit_code = ExitCode::CandidateFailed;
                check.status = CheckStatus::Failed;
                check.detail = Some(format!(
                    "{actual} effective tests fell below the required minimum of {required}."
                ));
                observation.exit_code = check.exit_code;
            }
        }
        Some(observation)
    }

    fn finish(self, check: &CheckResult, runner: &str) -> Option<Observation> {
        let mut iter = self.0.into_iter();
        let mut obs = iter.next()?;
        obs.exit_code = check.exit_code;
        obs.duration_ms = check.duration_ms.unwrap_or_default();
        if let Some(second) = iter.next() {
            if check
                .detail
                .as_deref()
                .is_some_and(|s| s.starts_with("flaky:"))
                || second.failures != obs.failures
            {
                obs.issue = Some(format!(
                    "Unstable results on a clean retry. Retry failures [{}]",
                    second.failures.join(", ")
                ));
            } else if second.issue.is_some() {
                obs.issue = second.issue;
            }
        }
        if runner != "custom"
            && check.exit_code == ExitCode::Pass
            && obs.tests.unwrap_or_default() == 0
        {
            obs.issue = Some("No effective tests reported".into());
        }
        Some(obs)
    }
}

/// Compare baseline and candidate [`Observation`]s on `r` and classify regressions, recoveries, or flakes.
pub fn compare(r: &mut Impact, check: &mut CheckResult) {
    use ExitCode::*;
    let (Some(base), Some(candidate)) = (&r.baseline, &r.candidate) else {
        r.classification = "unavailable".into();
        return;
    };
    let issue = [base, candidate].iter().find_map(|o| o.issue.as_deref());
    let label = match (base.exit_code, candidate.exit_code) {
        _ if issue.is_some_and(|s| s.starts_with("Unstable")) => "flaky",
        // A clipped list cannot establish equality between two failing suites.
        // An observed failure against a clean baseline still blocks the change.
        (Pass, CandidateFailed)
            if base.issue.is_none()
                && !candidate.failures.is_empty()
                && matches!(
                    issue,
                    Some("Failure list exceeded comparison limit" | "Incomplete test output")
                ) =>
        {
            "regression"
        }
        _ if issue.is_some() => "inconclusive",
        (Pass | CandidateFailed, Pass) if candidate.tests < base.tests => "fewer_tests",
        (Pass, Pass) => "passed",
        (Pass, CandidateFailed) => "regression",
        (CandidateFailed, Pass) => "recovered",
        (CandidateFailed, CandidateFailed)
            if !base.failures.is_empty() && base.failures == candidate.failures =>
        {
            "pre_existing"
        }
        (CandidateFailed, CandidateFailed)
            if !base.failures.is_empty()
                && candidate
                    .failures
                    .iter()
                    .any(|f| !base.failures.contains(f)) =>
        {
            "new_failure"
        }
        _ => "inconclusive",
    };
    r.classification = label.into();
    if !matches!(label, "passed" | "recovered" | "regression" | "new_failure")
        && matches!(check.exit_code, Pass | CandidateFailed)
    {
        check.status = CheckStatus::Inconclusive;
        check.exit_code = Inconclusive;
        check.detail = Some(format!(
            "Paired test result {label}. {}",
            issue.unwrap_or("Inspect both revisions before accepting the change.")
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ev_contract::{Assurance, ResourceLimits};

    fn result(code: ExitCode) -> CheckResult {
        CheckResult {
            id: "tier1_affected_tests".into(),
            tier: 1,
            required: true,
            status: if code == ExitCode::Pass {
                CheckStatus::Pass
            } else {
                CheckStatus::Failed
            },
            exit_code: code,
            assurance: Assurance::BlackBoxSeparateProcess,
            detail: None,
            duration_ms: Some(5),
        }
    }

    fn run(text: &str, code: ExitCode) -> Observation {
        let mut data = Attempts::default();
        data.record(
            "unittest",
            Path::new("/tmp/run"),
            &LeafOutput {
                id: "example".into(),
                exit_code: Some(if code == ExitCode::Pass { 0 } else { 1 }),
                ev_exit_code: code,
                stdout: vec![],
                stderr: text.as_bytes().to_vec(),
                stdout_truncated: false,
                stderr_truncated: false,
                timed_out: false,
                duration_ms: 1,
                sandbox_mode: "fixture".into(),
                resource_limits: ResourceLimits::Unenforced,
            },
        );
        data.finish(&result(code), "unittest").unwrap()
    }

    #[test]
    fn native_summaries_count_only_effective_tests() {
        assert_eq!(
            count(
                "SwiftPM",
                "Executed 0 tests, with 0 failures\nTest run with 7 tests passed"
            ),
            Some(7)
        );
        assert_eq!(
            count("node:test", "# tests 10\n# pass 4\n# fail 1\n# skipped 5"),
            Some(5)
        );
        assert_eq!(
            count("unittest", "Ran 5 tests in 0.2s\nOK (skipped=2)"),
            Some(3)
        );
        assert!(run("Ran 1 test in 0.1s\nOK (skipped=1)", ExitCode::Pass)
            .issue
            .is_some());
        assert!(
            run("ModuleNotFoundError: missing", ExitCode::CandidateFailed)
                .issue
                .is_some()
        );
    }

    #[test]
    fn universal_runner_summaries_parse_and_grade_accurately() {
        assert_eq!(
            count("pytest", "=== 3 passed, 1 skipped in 0.05s ==="),
            Some(3)
        );
        assert_eq!(count("pytest", "2 passed, 1 failed in 0.02s"), Some(3));
        assert_eq!(count("vitest", " Tests  4 passed | 1 skipped (5)"), Some(4));
        assert_eq!(
            count(
                "jest",
                "Tests:       1 failed, 2 skipped, 3 passed, 6 total"
            ),
            Some(4)
        );
        assert_eq!(count("bun", " 5 pass\n 1 fail\n 2 skip\n"), Some(6));
        assert_eq!(
            count("go", "=== RUN   TestA\n--- PASS: TestA (0.00s)\n=== RUN   TestB\n--- FAIL: TestB (0.00s)\n"),
            Some(2)
        );
        assert_eq!(count("go", "ok  \texample.com/pkg\t0.01s\n"), Some(1));
        assert_eq!(
            count(
                "maven",
                "Results:\n\nTests run: 5, Failures: 1, Errors: 0, Skipped: 1\n"
            ),
            Some(4)
        );
        assert_eq!(
            count("ctest", "100% tests passed, 0 tests failed out of 3\n"),
            Some(3)
        );
        assert_eq!(
            count("rspec", "4 examples, 1 failure, 1 pending\n"),
            Some(3)
        );
        assert_eq!(
            count(
                "dotnet",
                "Passed!  - Failed:     0, Passed:     4, Skipped:     1, Total:     5, Duration: 10 ms"
            ),
            Some(4)
        );
        assert_eq!(count("mix", "6 tests, 1 failure, 2 skipped\n"), Some(4));
        assert_eq!(
            count("cargo", "test result: ok. 7 passed; 0 failed; 1 ignored\n"),
            Some(7)
        );

        // Runner-aware grading uses TestCountHint::detail_for_runner
        assert_eq!(
            grade_runner_summary("pytest", "=== 3 passed in 0.02s ===", 3).unwrap(),
            "3 passed, 0 failed, 0 ignored"
        );
        let missing = grade_runner_summary("pytest", "nothing", 2).unwrap_err();
        assert!(missing.contains("No pytest-compatible test summary found on stdout."));
        let skipped =
            grade_runner_summary("pytest", "2 passed, 1 skipped in 0.02s", 2).unwrap_err();
        assert!(skipped.contains("ignored or skipped"));
        let low = grade_runner_summary("bun", " 1 pass\n 0 fail\n", 2).unwrap_err();
        assert!(low.contains("Too few tests ran."));
    }

    #[test]
    fn failed_names_and_locations_are_bounded_and_relative() {
        let obs = run(
            "FAIL: math (test_math.C.math)\n  File \"/tmp/run/tests/test_math.py\", line 42\n  File \"/home/user/local.py\", line 87\nAssertionError: private",
            ExitCode::CandidateFailed,
        );
        assert_eq!(obs.failures, ["math (test_math.C.math)"]);
        assert_eq!(obs.locations, ["tests/test_math.py:42"]);
    }

    #[test]
    fn distinguish_new_shared_unknown_and_flaky_failures() {
        use ExitCode::*;
        let failed = run("FAIL: math", CandidateFailed);
        let pass = run("Ran 5 tests in 1s", Pass);
        let mut flaky = failed.clone();
        flaky.issue = Some("Unstable results on a clean retry".into());
        for (base, candidate, label, expected) in [
            (failed.clone(), failed.clone(), "pre_existing", Inconclusive),
            (
                failed.clone(),
                run("FAIL: math\nFAIL: order", CandidateFailed),
                "new_failure",
                CandidateFailed,
            ),
            (failed.clone(), pass.clone(), "recovered", Pass),
            (pass.clone(), failed.clone(), "regression", CandidateFailed),
            (
                pass.clone(),
                run("Ran 2 tests in 1s", Pass),
                "fewer_tests",
                Inconclusive,
            ),
            (pass.clone(), flaky, "flaky", Inconclusive),
            (
                run("failed", CandidateFailed),
                run("failed", CandidateFailed),
                "inconclusive",
                Inconclusive,
            ),
            (
                pass,
                run("missing summary", Pass),
                "inconclusive",
                Inconclusive,
            ),
        ] {
            let mut check = result(candidate.exit_code);
            let mut report = Impact {
                baseline: Some(base),
                candidate: Some(candidate),
                ..Impact::default()
            };
            compare(&mut report, &mut check);
            assert_eq!(report.classification, label);
            assert_eq!(check.exit_code, expected);
        }
    }
}
