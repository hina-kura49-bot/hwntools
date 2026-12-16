//! Removal of credentials from text that is about to be reported.
//!
//! Rules quote the values they complain about: a URL, a package spec, an inline shell
//! script. Those values come from the scanned configuration and regularly carry tokens.
//! [`scrub`] is the single pass every finding message, evidence string and `list` row goes
//! through, so a report can be pasted into a ticket or a CI log.

use regex::{Captures, Regex};
use std::sync::LazyLock;

/// What a removed value is replaced with.
pub const MASK: &str = "<redacted>";

/// Token formats that are recognisable regardless of where they appear.
pub static KNOWN_TOKENS: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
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

fn re(s: &str) -> Regex {
    Regex::new(s).expect("valid scrub regex")
}

static URL: LazyLock<Regex> = LazyLock::new(|| re(r#"[A-Za-z][A-Za-z0-9+.\-]*://[^\s'"`<>]+"#));

/// `Bearer <token>` / `Basic <token>`.
static AUTH_SCHEME: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?i)\b(bearer|basic)(\s+)([A-Za-z0-9._~+/=\-]{8,})"));

/// `Authorization: value`, `X-Api-Key: value`, ...
static HEADER: LazyLock<Regex> = LazyLock::new(|| {
    re(r#"(?i)\b((?:proxy-)?authorization|(?:x-)?api-?key|x-auth-token|cookie)(\s*:\s*)([^\s'"]+)"#)
});

/// `--token value`, `--api-key=value`, `-password value`.
static FLAG: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r#"(?i)(--?[a-z0-9-]*(?:token|secret|password|passwd|api-?key|access-?key|auth|credential)[a-z0-9-]*)(=|\s+)([^\s'"]+)"#,
    )
});

/// `NAME=value` as found in env assignments and inline scripts.
static ASSIGN: LazyLock<Regex> =
    LazyLock::new(|| re(r#"([A-Za-z_][A-Za-z0-9_.\-]*)(=)([^\s'"&;|]+)"#));

/// Names that suggest the value is a credential.
static SECRET_NAME: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r"(?i)(secret|token|passw(?:or)?d|passwd|api[_-]?key|apikey|access[_-]?key|private[_-]?key|credential|auth|cookie|session)",
    )
});

/// True for values that only point at a secret (`${input:x}`, `$TOKEN`, `%TOKEN%`,
/// `<token>`) and for text this module or [`crate::finding::redact`] already produced.
/// Deliberately stricter than the rules' placeholder heuristic: anything else is hidden.
fn keep(value: &str) -> bool {
    let v = value.trim_matches(|c: char| ",.)]}".contains(c));
    if v.is_empty() || v.starts_with("${") || v.starts_with("{{") {
        return true;
    }
    if v.len() > 2 && v.starts_with('<') && v.ends_with('>') {
        return true;
    }
    if let Some(rest) = v.strip_prefix('$')
        && !rest.is_empty()
        && rest.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return true;
    }
    if v.len() > 2 && v.starts_with('%') && v.ends_with('%') {
        return true;
    }
    // Output of `redact`: at most four characters and an ellipsis.
    v.ends_with('…') && v.chars().count() <= 5
}

/// A value that looks like key material even though its name says nothing.
fn looks_random(v: &str) -> bool {
    let is_path = v.starts_with('/')
        || v.starts_with("./")
        || v.starts_with("../")
        || v.starts_with('~')
        || v.as_bytes().get(1) == Some(&b':');
    !is_path
        && v.chars().count() >= 20
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || "+/=_-.~".contains(c))
        && v.chars().any(|c| c.is_ascii_digit())
        && v.chars().any(|c| c.is_ascii_alphabetic())
}

fn mask_pairs(part: &str) -> String {
    part.split('&')
        .map(|pair| match pair.split_once('=') {
            Some((k, v)) if !keep(v) => format!("{k}={MASK}"),
            _ => pair.to_string(),
        })
        .collect::<Vec<_>>()
        .join("&")
}

/// Hide the password (or a token used as the user name) and every query or fragment value
/// of one URL. Scheme, host and path stay readable.
fn scrub_url(url: &str) -> String {
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_string();
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(authority_end);
    let mut out = String::with_capacity(url.len());
    out.push_str(scheme);
    out.push_str("://");
    match authority.rsplit_once('@') {
        Some((userinfo, host)) => {
            match userinfo.split_once(':') {
                Some((user, password)) if !keep(password) => {
                    out.push_str(user);
                    out.push(':');
                    out.push_str(MASK);
                }
                None if !keep(userinfo) && userinfo.chars().count() >= 12 => out.push_str(MASK),
                _ => out.push_str(userinfo),
            }
            out.push('@');
            out.push_str(host);
        }
        None => out.push_str(authority),
    }
    let (before_fragment, fragment) = match tail.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (tail, None),
    };
    match before_fragment.split_once('?') {
        Some((path, query)) => {
            out.push_str(path);
            out.push('?');
            out.push_str(&mask_pairs(query));
        }
        None => out.push_str(before_fragment),
    }
    if let Some(fragment) = fragment {
        out.push('#');
        out.push_str(&mask_pairs(fragment));
    }
    out
}

/// Return `text` with everything that looks like a credential replaced by [`MASK`]:
///
/// - passwords and long user names in URL userinfo, and all URL query and fragment values;
/// - known token formats (GitHub, AWS, Slack, JWT, ...) anywhere;
/// - `Bearer`/`Basic` credentials and the values of `Authorization`-style headers;
/// - values of `--token`-style flags;
/// - `NAME=value` where the name looks like a credential or the value looks like key
///   material.
///
/// References such as `${input:token}` or `$TOKEN` are kept. The function is idempotent, and
/// text without credentials comes back unchanged.
pub fn scrub(text: &str) -> String {
    let mut out = URL
        .replace_all(text, |c: &Captures<'_>| scrub_url(&c[0]))
        .into_owned();
    for (_, token) in KNOWN_TOKENS.iter() {
        if token.is_match(&out) {
            out = token.replace_all(&out, MASK).into_owned();
        }
    }
    out = AUTH_SCHEME
        .replace_all(&out, |c: &Captures<'_>| format!("{}{}{MASK}", &c[1], &c[2]))
        .into_owned();
    let hide_value = |c: &Captures<'_>| {
        let value = &c[3];
        if keep(value)
            || value.eq_ignore_ascii_case("bearer")
            || value.eq_ignore_ascii_case("basic")
        {
            c[0].to_string()
        } else {
            format!("{}{}{MASK}", &c[1], &c[2])
        }
    };
    out = HEADER.replace_all(&out, hide_value).into_owned();
    out = FLAG.replace_all(&out, hide_value).into_owned();
    ASSIGN
        .replace_all(&out, |c: &Captures<'_>| {
            let (name, value) = (&c[1], &c[3]);
            if !keep(value) && (SECRET_NAME.is_match(name) || looks_random(value)) {
                format!("{name}={MASK}")
            } else {
                c[0].to_string()
            }
        })
        .into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::redact;

    #[test]
    fn urls_lose_passwords_and_query_values() {
        assert_eq!(
            scrub("git+https://bot:s3cretpassw0rd@git.example/x/y.git"),
            "git+https://bot:<redacted>@git.example/x/y.git"
        );
        assert_eq!(
            scrub("http://h.example/sse?session=abc123&mode=${input:mode}#t=zzz"),
            "http://h.example/sse?session=<redacted>&mode=${input:mode}#t=<redacted>"
        );
        assert_eq!(
            scrub("https://ghp_abcdefghijklmnop@github.com/o/r"),
            "https://<redacted>@github.com/o/r"
        );
        assert_eq!(
            scrub("ssh://git@github.com/o/r"),
            "ssh://git@github.com/o/r"
        );
    }

    #[test]
    fn inline_assignments_flags_and_headers() {
        assert_eq!(
            scrub("FOO=A1b2C3d4E5f6G7h8I9j0K1 node server.js"),
            "FOO=<redacted> node server.js"
        );
        assert_eq!(
            scrub("DB_PASSWORD=hunter2 ./run"),
            "DB_PASSWORD=<redacted> ./run"
        );
        assert_eq!(
            scrub("srv --api-key abc123 -v"),
            "srv --api-key <redacted> -v"
        );
        assert_eq!(scrub("srv --token=abc123"), "srv --token=<redacted>");
        assert_eq!(
            scrub("curl -H 'Authorization: Bearer abcdefgh1234' x"),
            "curl -H 'Authorization: Bearer <redacted>' x"
        );
        assert_eq!(scrub("X-Api-Key: abc123"), "X-Api-Key: <redacted>");
        assert_eq!(
            scrub("docker run -e K=ghp_abcdefghijklmnopqrstuvwxyz0123456789"),
            "docker run -e K=<redacted>"
        );
    }

    #[test]
    fn ordinary_text_is_unchanged() {
        for s in [
            "npx -y @scope/pkg@1.2.3",
            "uvx --from git+https://github.com/o/r@0123abc tool",
            "NODE_ENV=production PORT=8080 node server.js",
            "--mount type=bind,source=/Users/alice/projects/app1,target=/data",
            "PYTHONPATH=/usr/local/lib/python3.12/site-packages python -m srv",
            "GITHUB_TOKEN=${input:github_token}",
            "TOKEN=$GITHUB_TOKEN --token <your-token>",
            "remote MCP endpoint `mcp.example.com` is reached over plaintext http",
            "all tools of this server are auto-approved by wildcard",
            "ghcr.io/org/image:latest",
            "trust: true",
        ] {
            assert_eq!(scrub(s), s);
        }
    }

    #[test]
    fn redacted_evidence_survives_and_scrub_is_idempotent() {
        for s in [
            format!(
                "GITHUB_TOKEN={}",
                redact("ghp_abcdefghijklmnopqrstuvwxyz0123456789")
            ),
            format!("API_KEY={}", redact("short")),
            format!("Authorization: {}", redact("Bearer abcdefgh12345678")),
            format!("--token {}", redact("abcdefgh12345678")),
        ] {
            assert_eq!(scrub(&s), s);
        }
        let once = scrub("http://u:pw@h/?a=b K=ghp_abcdefghijklmnopqrstuvwxyz0123456789 --token x");
        assert_eq!(scrub(&once), once);
    }
}
