//! MCP001: secrets written inline in a server definition.

use super::util::{is_placeholder, parse_url};
use super::{Finding, server_loc};
use crate::config::Server;
use crate::finding::{Severity, redact};
use regex::Regex;
use std::sync::LazyLock;

const ID: &str = "MCP001";

/// Token formats that are recognisable regardless of where they appear.
static KNOWN_TOKENS: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
    [
        ("AWS access key ID", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        ("GitHub token", r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
        (
            "GitHub fine-grained token",
            r"\bgithub_pat_[A-Za-z0-9_]{22,}\b",
        ),
        ("GitLab token", r"\bglpat-[A-Za-z0-9_\-]{20,}\b"),
        ("Slack token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
        ("Stripe live key", r"\b[sr]k_live_[A-Za-z0-9]{20,}\b"),
        ("Google API key", r"\bAIza[0-9A-Za-z_\-]{35}\b"),
        ("npm token", r"\bnpm_[A-Za-z0-9]{36}\b"),
        ("Hugging Face token", r"\bhf_[A-Za-z0-9]{30,}\b"),
        ("LLM provider API key", r"\bsk-[A-Za-z0-9_\-]{20,}"),
        ("private key", r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
        (
            "JSON Web Token",
            r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
        ),
    ]
    .into_iter()
    .map(|(label, re)| (label, Regex::new(re).expect("valid secret regex")))
    .collect()
});

/// Names that suggest the value is a credential.
static SECRET_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(secret|token|passw(?:or)?d|passwd|api[_-]?key|apikey|access[_-]?key|private[_-]?key|credential|auth|cookie)",
    )
    .expect("valid regex")
});

/// `--token value` / `--api-key=value` style arguments.
static SECRET_FLAG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^--?(?:[a-z0-9-]*-)?(token|secret|password|passwd|api-?key|access-?key|auth)$")
        .expect("valid regex")
});

static SECRET_QUERY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:^|&)(api[_-]?key|apikey|token|access_token|auth|key|secret|password|sig)=([^&]+)",
    )
    .expect("valid regex")
});

fn known_token(value: &str) -> Option<(&'static str, String)> {
    KNOWN_TOKENS
        .iter()
        .find_map(|(label, re)| re.find(value).map(|m| (*label, m.as_str().to_string())))
}

/// A literal (non-placeholder) value that is long enough to be a real secret.
fn literal_secret(value: &str) -> bool {
    let v = value.trim();
    !is_placeholder(v)
        && v.chars().count() >= 8
        && !matches!(
            v.to_ascii_lowercase().as_str(),
            "true" | "false" | "null" | "none"
        )
        && !v.starts_with('/')
        && !v.starts_with('~')
        && !v.starts_with("./")
        && !v.contains("://")
        && !v.chars().all(|c| c.is_ascii_digit())
        && !v.contains(char::is_whitespace)
        && (v.chars().count() >= 16
            || (v.chars().any(|c| c.is_ascii_digit())
                && v.chars().any(|c| c.is_ascii_alphabetic())))
}

pub fn check(server: &Server, out: &mut Vec<Finding>) {
    let loc = || server_loc(server);

    for (key, value) in &server.env {
        if let Some((label, m)) = known_token(value) {
            out.push(
                Finding::new(
                    ID,
                    Severity::High,
                    format!("{label} hard-coded in env var `{key}`"),
                    loc(),
                )
                .with_evidence(format!("{key}={}", redact(&m)))
                .with_needle(value.clone()),
            );
        } else if SECRET_NAME.is_match(key) && literal_secret(value) {
            out.push(
                Finding::new(
                    ID,
                    Severity::Medium,
                    format!("env var `{key}` looks like a credential and holds a literal value"),
                    loc(),
                )
                .with_evidence(format!("{key}={}", redact(value)))
                .with_needle(value.clone()),
            );
        }
        if let Some(f) = url_credentials(value, &format!("env var `{key}`"), loc()) {
            out.push(f);
        }
    }

    let mut flagged_next = false;
    for (i, arg) in server.args.iter().enumerate() {
        if flagged_next {
            flagged_next = false;
            continue;
        }
        if let Some((label, m)) = known_token(arg) {
            out.push(
                Finding::new(
                    ID,
                    Severity::High,
                    format!("{label} passed as a command-line argument"),
                    loc(),
                )
                .with_evidence(redact(&m))
                .with_needle(arg.clone()),
            );
            continue;
        }
        let (flag, inline_value) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with('-') => (f, Some(v.to_string())),
            _ => (arg.as_str(), None),
        };
        if SECRET_FLAG.is_match(flag) {
            let value = inline_value.or_else(|| server.args.get(i + 1).cloned());
            if let Some(value) = value
                && literal_secret(&value)
            {
                flagged_next = true;
                out.push(
                    Finding::new(
                        ID,
                        Severity::Medium,
                        format!("credential passed via `{flag}` on the command line (visible in process listings)"),
                        loc(),
                    )
                    .with_evidence(format!("{flag} {}", redact(&value)))
                    .with_needle(value),
                );
                continue;
            }
        }
        if let Some(f) = url_credentials(arg, "argument", loc()) {
            out.push(f);
        }
    }

    for (key, value) in &server.headers {
        let lower = key.to_ascii_lowercase();
        if let Some((label, m)) = known_token(value) {
            out.push(
                Finding::new(
                    ID,
                    Severity::High,
                    format!("{label} hard-coded in header `{key}`"),
                    loc(),
                )
                .with_evidence(format!("{key}: {}", redact(&m)))
                .with_needle(value.clone()),
            );
        } else if (lower == "authorization"
            || SECRET_NAME.is_match(key)
            || lower.starts_with("x-api"))
            && literal_secret(
                value
                    .trim_start_matches("Bearer ")
                    .trim_start_matches("Basic "),
            )
        {
            out.push(
                Finding::new(
                    ID,
                    Severity::High,
                    format!("literal credential in header `{key}`"),
                    loc(),
                )
                .with_evidence(format!("{key}: {}", redact(value)))
                .with_needle(value.clone()),
            );
        }
    }

    if let Some(url) = &server.url {
        if let Some((label, m)) = known_token(url) {
            out.push(
                Finding::new(
                    ID,
                    Severity::High,
                    format!("{label} embedded in server URL"),
                    loc(),
                )
                .with_evidence(redact(&m))
                .with_needle(url.clone()),
            );
        } else if let Some(f) = url_credentials(url, "server", loc()) {
            out.push(f);
        }
    }
}

/// Credentials in URL userinfo or in well-known query parameters.
fn url_credentials(value: &str, what: &str, loc: crate::finding::Location) -> Option<Finding> {
    let url = parse_url(value)?;
    if let Some(userinfo) = url.userinfo
        && let Some((_, password)) = userinfo.split_once(':')
        && !is_placeholder(password)
    {
        return Some(
            Finding::new(
                ID,
                Severity::High,
                format!("password embedded in {what} URL"),
                loc,
            )
            .with_evidence(redact(password))
            .with_needle(value.to_string()),
        );
    }
    let query = url.query?;
    let caps = SECRET_QUERY.captures(query)?;
    let secret = caps.get(2)?.as_str();
    if !literal_secret(secret) {
        return None;
    }
    Some(
        Finding::new(
            ID,
            Severity::Medium,
            format!("credential in query parameter `{}` of {what} URL", &caps[1]),
            loc,
        )
        .with_evidence(redact(secret))
        .with_needle(value.to_string()),
    )
}

#[cfg(test)]
mod tests {
    use super::literal_secret;

    #[test]
    fn literal_secret_requires_secret_like_values() {
        assert!(literal_secret("s3cr3t-hunter2-value"));
        assert!(literal_secret("abcdefghijklmnopqrstuvwxyz"));
        assert!(!literal_secret("oauth-device"));
        assert!(!literal_secret("${input:token}"));
        assert!(!literal_secret("/path/to/key.json"));
        assert!(!literal_secret("12345678"));
        assert!(!literal_secret("two words here and more"));
    }
}
