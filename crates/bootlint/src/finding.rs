//! Core finding and severity types shared by all analyzers.

use serde::Serialize;
use std::fmt;
use std::str::FromStr;

/// Severity of a finding, ordered from least to most severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    /// One step less severe (saturating at `Info`).
    pub fn lower(self) -> Severity {
        match self {
            Severity::Critical => Severity::High,
            Severity::High => Severity::Medium,
            Severity::Medium => Severity::Low,
            Severity::Low | Severity::Info => Severity::Info,
        }
    }

    /// SARIF result level for this severity.
    pub fn sarif_level(self) -> &'static str {
        match self {
            Severity::Critical | Severity::High => "error",
            Severity::Medium => "warning",
            Severity::Low | Severity::Info => "note",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Severity {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "info" => Ok(Severity::Info),
            "low" => Ok(Severity::Low),
            "medium" | "med" => Ok(Severity::Medium),
            "high" => Ok(Severity::High),
            "critical" | "crit" => Ok(Severity::Critical),
            other => Err(format!(
                "unknown severity '{other}' (expected info, low, medium, high, critical)"
            )),
        }
    }
}

/// A single issue found in an input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    /// Stable rule identifier, e.g. `BL-ENV-001`.
    pub rule_id: String,
    pub severity: Severity,
    /// Short rule title.
    pub title: String,
    /// Finding-specific explanation.
    pub message: String,
    /// Where in the input the issue was found (variable name, node path, option).
    pub location: String,
    /// The offending value, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
}

impl Finding {
    /// Create a finding using the catalog title and default severity of `rule_id`.
    pub fn new(rule_id: &str, location: impl Into<String>, message: impl Into<String>) -> Self {
        let (title, severity) = match crate::rules::lookup(rule_id) {
            Some(r) => (r.title.to_string(), r.severity),
            None => (rule_id.to_string(), Severity::Info),
        };
        Finding {
            rule_id: rule_id.to_string(),
            severity,
            title,
            message: message.into(),
            location: location.into(),
            evidence: None,
        }
    }

    pub fn severity(mut self, severity: Severity) -> Self {
        self.severity = severity;
        self
    }

    pub fn evidence(mut self, evidence: impl Into<String>) -> Self {
        let e: String = evidence.into();
        let mut e = redact_secrets(&e).into_owned();
        if e.len() > 300 {
            let mut cut = 300;
            while !e.is_char_boundary(cut) {
                cut -= 1;
            }
            e.truncate(cut);
            e.push_str("...");
        }
        self.evidence = Some(e);
        self
    }
}

/// Words in a variable or option name that mark its value as a credential.
const SECRET_WORDS: &[&str] = &["pass", "pwd", "psk", "secret", "token", "key"];

fn is_secret_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    SECRET_WORDS.iter().any(|w| n.contains(w))
}

/// Values that are references or already redacted, not secrets themselves.
fn is_plain_value(v: &str) -> bool {
    v.is_empty() || v.starts_with('$') || v.contains("***")
}

/// `scheme://user:password@host/...` -> `scheme://***@host/...` within one word.
fn redact_userinfo(word: &str) -> Option<String> {
    let at = word.find("://")? + 3;
    let authority_end = word[at..]
        .find(['/', '?', '#', '"', '\''])
        .map_or(word.len(), |e| at + e);
    let userinfo_end = at + word[at..authority_end].rfind('@')?;
    Some(format!("{}***{}", &word[..at], &word[userinfo_end..]))
}

/// Remove credentials from text that is about to be reported (evidence, boot commands,
/// kernel command lines), keeping the rest so the place can still be found: URL userinfo,
/// `-u user:pass`, `--password value` and `*pass*/psk/key/token/secret=value` assignments.
pub fn redact_secrets(text: &str) -> std::borrow::Cow<'_, str> {
    use std::borrow::Cow;
    if !(text.contains('=') || text.contains("://") || text.contains('-')) {
        return Cow::Borrowed(text);
    }
    #[derive(PartialEq)]
    enum Expect {
        Nothing,
        /// The next word is `user:password`.
        UserPass,
        /// The next word is a secret value.
        Secret,
    }
    let mut out = String::with_capacity(text.len());
    let mut changed = false;
    let mut expect = Expect::Nothing;
    let mut rest = text;
    while !rest.is_empty() {
        // Copy the separators, then take one word.
        let start = rest
            .find(|c: char| !c.is_whitespace())
            .unwrap_or(rest.len());
        out.push_str(&rest[..start]);
        rest = &rest[start..];
        let mut end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        // A quoted value with spaces belongs to the word that opens the quote.
        if let Some(q) = rest[..end].chars().find(|c| matches!(c, '"' | '\''))
            && rest[..end].matches(q).count() % 2 == 1
            && let Some(close) = rest[end..].find(q)
        {
            let after = end + close + 1;
            end = rest[after..]
                .find(char::is_whitespace)
                .map_or(rest.len(), |e| after + e);
        }
        let (word, tail) = rest.split_at(end);
        rest = tail;
        if word.is_empty() {
            break;
        }
        // Quotes and command separators around the word are kept.
        let open = word.len() - word.trim_start_matches(['"', '\'']).len();
        let close = word.trim_end_matches(['"', '\'', ';', ',']).len().max(open);
        let (prefix, core, suffix) = (&word[..open], &word[open..close], &word[close..]);

        let previous = std::mem::replace(&mut expect, Expect::Nothing);
        let replaced: Option<String> = if previous == Expect::Secret && !core.starts_with('-') {
            (!is_plain_value(core)).then(|| "***".to_string())
        } else if previous == Expect::UserPass && !core.starts_with('-') {
            core.split_once(':')
                .filter(|(_, p)| !is_plain_value(p))
                .map(|(user, _)| format!("{user}:***"))
        } else if let Some((name, value)) = core.split_once('=') {
            let value_core = value.trim_start_matches(['"', '\'']);
            let quote = &value[..value.len() - value_core.len()];
            if matches!(name, "--user" | "--proxy-user") {
                value_core
                    .split_once(':')
                    .filter(|(_, p)| !is_plain_value(p))
                    .map(|(user, _)| format!("{name}={quote}{user}:***"))
            } else if is_secret_name(name) && !is_plain_value(value_core) {
                Some(format!("{name}={quote}***"))
            } else {
                redact_userinfo(core)
            }
        } else if matches!(core, "-u" | "--user" | "--proxy-user") {
            expect = Expect::UserPass;
            None
        } else if core.starts_with("--") && is_secret_name(core) {
            expect = Expect::Secret;
            None
        } else {
            redact_userinfo(core)
        };
        match replaced {
            Some(r) => {
                changed = true;
                out.push_str(prefix);
                out.push_str(&r);
                out.push_str(suffix);
            }
            None => out.push_str(word),
        }
    }
    if changed {
        Cow::Owned(out)
    } else {
        Cow::Borrowed(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_secrets_keeps_context() {
        let r = |s: &str| redact_secrets(s).into_owned();
        assert_eq!(
            r("console=ttyS0,115200 wifi_psk=abcd1234  root=/dev/nfs"),
            "console=ttyS0,115200 wifi_psk=***  root=/dev/nfs"
        );
        assert_eq!(
            r("wget http://bob:pw123456@host.example/fw.itb; bootm"),
            "wget http://***@host.example/fw.itb; bootm"
        );
        assert_eq!(
            r("setenv serverurl=ftp://u:p@h/x?y=1@2"),
            "setenv serverurl=ftp://***@h/x?y=1@2"
        );
        assert_eq!(
            r("curl -u admin:pw https://h/x"),
            "curl -u admin:*** https://h/x"
        );
        assert_eq!(r("x --user=admin:pw y"), "x --user=admin:*** y");
        assert_eq!(r("x --password 'pw 1' y"), "x --password '***' y");
        assert_eq!(r("psk=\"a b c\" z=1"), "psk=\"***\" z=1");
        assert_eq!(r("api_token=\"abc\"; next"), "api_token=\"***\"; next");
        assert_eq!(r("bootstopkey=s3cret"), "bootstopkey=***");
        // References, redacted values and ordinary parameters are left alone.
        for keep in [
            "password=${pw}",
            "password=",
            "bootdelay=3",
            "console=ttyS0,115200 root=/dev/mmcblk0p2 rootwait",
            "tftp 0x1000 fw.itb; bootm 0x1000#conf-1",
            "algo = \"sha256,rsa2048\"",
            "http://host/path@x",
            "CONFIG_KEXEC=y",
            "stdout-path = \"serial0:115200n8\"",
        ] {
            assert_eq!(r(keep), keep);
        }
        // Evidence is redacted when it is attached.
        let f = Finding::new("BL-CMD-001", "bootargs", "m").evidence("console=ttyS0 psk=abc");
        assert_eq!(f.evidence.as_deref(), Some("console=ttyS0 psk=***"));
    }
}
