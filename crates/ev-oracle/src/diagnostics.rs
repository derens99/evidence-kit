//! Extract bounded hints from a failed Cargo run. These are never used for grading.
use ev_contract::{diagnostics::CargoSetupHint, redact};
use regex::Regex;
use std::sync::LazyLock;

const MAX_FAILURES: usize = 3;

static TEST: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^test ([A-Za-z_][A-Za-z0-9_:]{0,119}) \.\.\. FAILED$").unwrap());
static PANIC: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^thread '([^']+)' (?:\([0-9]+\) )?panicked at (.+):$").unwrap());
static LOCATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z0-9_./-]{1,140}\.rs:[1-9][0-9]{0,8}:[1-9][0-9]{0,8}$").unwrap()
});
static COMPILER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^error(?:\[(E[0-9]{4})\])?:").unwrap());

fn safe_location(value: &str) -> bool {
    LOCATION.is_match(value)
        && value
            .split('/')
            .all(|part| !matches!(part, "" | "." | ".."))
        && redact::scan_line(value).is_empty()
}

/// Match libtest's failure list with panic locations. Never include assertion
/// values, source snippets, panic messages, absolute paths or executable text.
pub(super) fn cargo_failure(stdout: &[u8], stderr: &[u8]) -> Option<String> {
    let output = String::from_utf8_lossy(stdout);
    let mut failures: Vec<(&str, Option<&str>)> = Vec::new();
    for line in output.lines() {
        if let Some(m) = TEST.captures(line) {
            let name = m.get(1)?.as_str();
            if failures.len() < MAX_FAILURES
                && failures.iter().all(|(n, _)| *n != name)
                && redact::scan_line(name).is_empty()
            {
                failures.push((name, None));
            }
        } else if !failures.is_empty() {
            if let Some(m) = PANIC.captures(line) {
                if let Some((_, location)) = failures.iter_mut().find(|(name, _)| *name == &m[1]) {
                    let value = m.get(2)?.as_str();
                    if location.is_none() && safe_location(value) {
                        *location = Some(value);
                    }
                }
            }
        }
    }
    if !failures.is_empty() {
        let labels = failures
            .into_iter()
            .map(|(name, location)| match location {
                Some(loc) => format!("{name} at {loc}"),
                None => name.to_owned(),
            })
            .collect::<Vec<_>>();
        return Some(format!(
            "Failed tests (up to {MAX_FAILURES}) — {}",
            labels.join(", ")
        ));
    }

    // Only accept the source marker immediately following a compiler error.
    let errors = String::from_utf8_lossy(stderr);
    let mut lines = errors.lines().peekable();
    while let Some(line) = lines.next() {
        if let Some(m) = COMPILER.captures(line) {
            if let Some(loc) = lines
                .peek()
                .and_then(|next| next.trim_start().strip_prefix("--> "))
            {
                if safe_location(loc) {
                    let code = m.get(1).map_or("error", |code| code.as_str());
                    return Some(format!("Compiler {code} at {loc}"));
                }
            }
        }
    }
    if !output.trim().is_empty() {
        return None;
    }
    cargo_setup_hint(&errors).map(|hint| hint.message().to_owned())
}

// Match Cargo's diagnostic structure, not a single word such as "offline".
// Never copy an error line or Cargo's suggested command to a report.
fn cargo_setup_hint(errors: &str) -> Option<CargoSetupHint> {
    let first = errors
        .lines()
        .find_map(|line| line.strip_prefix("error: "))?;
    if (first.starts_with("the lock file ") && first.contains(" needs to be updated but --locked"))
        || (first.starts_with("cannot update the lock file ") && first.contains("because --locked"))
    {
        return Some(CargoSetupHint::LockfileMismatch);
    }
    if (first.starts_with("failed to load manifest for ") || first.starts_with("failed to get "))
        && errors.lines().any(|line| {
            let line = line.trim_start();
            line.starts_with("failed to read `") && line.ends_with("/Cargo.toml`")
        })
        && errors
            .lines()
            .any(|line| line.trim_start().starts_with("No such file or directory"))
    {
        return Some(CargoSetupHint::MissingManifest);
    }
    let offline = errors.lines().any(|line| {
        let line = line.trim_start();
        line.starts_with("As a reminder, you're using offline mode")
            || line.starts_with("attempting to make an HTTP request, but --offline")
    });
    if offline
        && [
            "no matching package named ",
            "failed to select a version for ",
            "failed to download ",
            "failed to get ",
        ]
        .iter()
        .any(|prefix| first.starts_with(prefix))
    {
        return Some(CargoSetupHint::OfflineResolution);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_reports_bounded_names_and_relative_locations() {
        let output = b"test a ... FAILED\ntest a ... FAILED\ntest b ... FAILED\ntest c ... FAILED\ntest d ... FAILED\nthread 'a' panicked at src/lib.rs:3:4:\nprivate assertion text\nthread 'b' (321) panicked at /private/tmp/b.rs:1:2:\nthread 'c' panicked at ../c.rs:1:1:";
        assert_eq!(
            cargo_failure(output, b"").unwrap(),
            "Failed tests (up to 3) — a at src/lib.rs:3:4, b, c"
        );
    }

    #[test]
    fn filters_secret_like_identifiers_and_unsafe_characters() {
        let fake = ["AKIA", "IOSFODNN7EXAMPLE"].concat();
        let output = format!("test <bad> ... FAILED\ntest {fake} ... FAILED\ntest \u{1b}[31mred ... FAILED\ntest {} ... FAILED", "x".repeat(130));
        assert_eq!(
            cargo_failure(output.as_bytes(), b"unrecognized output"),
            None
        );
    }

    #[test]
    fn offline_hints_require_specific_cargo_errors_without_test_output() {
        let offline = b"error: failed to download `private-package v1.0`\nCaused by:\n  attempting to make an HTTP request, but --offline was specified";
        assert_eq!(
            cargo_failure(b"", offline).as_deref(),
            Some(CargoSetupHint::OfflineResolution.message())
        );
        assert_eq!(cargo_failure(b"running 1 test", offline), None);
        assert_eq!(
            cargo_failure(b"test pricing ... FAILED", offline).as_deref(),
            Some("Failed tests (up to 3) — pricing")
        );
        for stderr in [
            "error: no matching package named `private-offline` found",
            "error: tests failed\nAs a reminder, you're using offline mode (--offline)",
            "error: failed to load manifest for dependency `foo`\n  failed to read `/private/foo/Cargo.toml`\n  Permission denied",
            "error: the lock file /tmp/Cargo.lock needs to be updated",
        ] {
            assert_eq!(cargo_failure(b"", stderr.as_bytes()), None);
        }
    }

    #[test]
    fn compiler_diagnostics_omit_source_lines_and_messages() {
        let stderr = b"warning: unused\n --> old.rs:1:2\nerror[E0308]: private input\n  --> src/main.rs:8:14\n | private output";
        assert_eq!(
            cargo_failure(b"", stderr).unwrap(),
            "Compiler E0308 at src/main.rs:8:14"
        );
    }
}
