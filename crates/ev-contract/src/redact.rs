//! Secret detection & redaction patterns shared across Tier 0, review, and telemetry.

use regex::Regex;
use std::sync::OnceLock;

/// Compiled secret detection rule.
pub struct SecretRule {
    /// Stable rule identifier (e.g., `"aws-access-key"`).
    pub id: &'static str,
    /// Human-readable description of the secret class.
    pub description: &'static str,
    /// Regular expression matching the secret pattern.
    pub regex: Regex,
}

/// Redacted secret detection finding (never includes the raw secret).
#[derive(Debug, Clone)]
pub struct SecretFinding {
    /// Identifier of the rule that matched.
    pub rule_id: &'static str,
    /// Human-readable description of the matched secret class.
    pub description: &'static str,
    /// Heavily redacted preview safe for diagnostic logs.
    pub redacted_preview: String,
}

fn rules() -> &'static [SecretRule] {
    static RULES: OnceLock<Vec<SecretRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        vec![
            rule(
                "aws-access-key",
                "AWS access key ID",
                r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
            ),
            rule(
                "github-token",
                "GitHub personal/OAuth token",
                r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b",
            ),
            rule(
                "github-fine-grained-pat",
                "GitHub fine-grained PAT",
                r"\bgithub_pat_[A-Za-z0-9_]{22,}\b",
            ),
            rule(
                "openai-api-key",
                "OpenAI API key",
                r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b",
            ),
            rule(
                "anthropic-api-key",
                "Anthropic API key",
                r"\bsk-ant-[A-Za-z0-9_-]{20,}\b",
            ),
            rule(
                "slack-token",
                "Slack API token",
                r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b",
            ),
            rule(
                "stripe-live-key",
                "Stripe secret key",
                r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b",
            ),
            rule(
                "google-api-key",
                "Google API key",
                r"\bAIza[0-9A-Za-z_-]{35}\b",
            ),
            rule(
                "private-key-pem",
                "PEM private key block",
                r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----",
            ),
            rule(
                "generic-hardcoded-secret",
                "Generic hardcoded secret assignment",
                r#"(?i)\b(?:api_key|apikey|secret_key|access_token|auth_token|password)\s*[:=]\s*["'][A-Za-z0-9_/+=-]{16,}["']"#,
            ),
        ]
    })
}

fn rule(id: &'static str, description: &'static str, pat: &str) -> SecretRule {
    SecretRule {
        id,
        description,
        regex: Regex::new(pat).expect("valid built-in secret regex"),
    }
}

/// Scan a single line for potential secrets, returning redacted previews only.
pub fn scan_line(line: &str) -> Vec<SecretFinding> {
    let mut hits = Vec::new();
    for r in rules() {
        if let Some(m) = r.regex.find(line) {
            let matched = m.as_str();
            let preview = if matched.len() <= 8 {
                "[REDACTED]".into()
            } else {
                format!("{}…[REDACTED]", &matched[..4])
            };
            hits.push(SecretFinding {
                rule_id: r.id,
                description: r.description,
                redacted_preview: preview,
            });
        }
    }
    hits
}

/// Replace all matched secrets in `text` with `[REDACTED:<rule_id>]`.
pub fn redact_text(text: &str) -> String {
    let mut out = text.to_string();
    for r in rules() {
        let replacement = format!("[REDACTED:{}]", r.id);
        out = r.regex.replace_all(&out, replacement.as_str()).into_owned();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_and_redacts_secrets() {
        let fake_aws = ["AKIA", "IOSFODNN7EXAMPLE"].concat();
        let line = format!("const KEY = \"{fake_aws}\";");
        let hits = scan_line(&line);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule_id, "aws-access-key");
        let redacted = redact_text(&line);
        assert!(!redacted.contains(&fake_aws));
        assert!(redacted.contains("[REDACTED:aws-access-key]"));
    }
}
