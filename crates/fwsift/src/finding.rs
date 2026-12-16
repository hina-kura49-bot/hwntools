//! Core data model: severities and findings.

use regex::{Captures, Regex};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;
use std::sync::LazyLock;

/// Finding severity, ordered from least to most severe.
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
    pub const ALL: [Severity; 5] = [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Info,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    /// SARIF result level.
    pub fn sarif_level(self) -> &'static str {
        match self {
            Severity::Critical | Severity::High => "error",
            Severity::Medium => "warning",
            Severity::Low | Severity::Info => "note",
        }
    }

    /// Numeric score used by GitHub code scanning (`security-severity`).
    pub fn security_score(self) -> &'static str {
        match self {
            Severity::Critical => "9.5",
            Severity::High => "8.0",
            Severity::Medium => "5.5",
            Severity::Low => "3.0",
            Severity::Info => "0.0",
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

/// A single issue found in the firmware.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub rule_id: &'static str,
    pub severity: Severity,
    pub title: &'static str,
    /// Path inside the firmware root, always starting with `/`.
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    /// Human-readable explanation specific to this occurrence.
    pub message: String,
    /// Short, redacted evidence snippet (never a full secret).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
}

impl Finding {
    /// Create a finding using the rule's default severity and title.
    pub fn new(rule_id: &'static str, path: impl Into<String>, message: impl Into<String>) -> Self {
        let rule = crate::rules::rule(rule_id);
        Finding {
            rule_id,
            severity: rule.severity,
            title: rule.title,
            path: path.into(),
            line: None,
            message: message.into(),
            evidence: None,
        }
    }

    pub fn line(mut self, line: usize) -> Self {
        self.line = Some(line);
        self
    }

    pub fn evidence(mut self, ev: impl Into<String>) -> Self {
        let ev: String = ev.into();
        self.evidence = Some(truncate(redact_secrets(ev.trim()).as_ref(), 160));
        self
    }

    pub fn severity(mut self, sev: Severity) -> Self {
        self.severity = sev;
        self
    }
}

/// Truncate a string to at most `max` characters, appending an ellipsis.
pub fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max).collect();
        out.push_str("...");
        out
    }
}

/// Redact a secret, keeping at most a short prefix so the reader can recognise it.
///
/// Short values reveal nothing but their length: two characters of a four character
/// password is half the secret. Mid-sized values keep one character, long tokens four.
pub fn redact(secret: &str) -> String {
    let len = secret.chars().count();
    let keep = match len {
        0..=7 => 0,
        8..=15 => 1,
        _ => 4,
    };
    let prefix: String = secret.chars().take(keep).collect();
    format!("{prefix}***[{len} chars]")
}

/// `scheme://user:password@host` -> `scheme://***@host`.
static URL_USERINFO: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b([a-z][a-z0-9+.-]*://)[^\s/@\x22']+@").unwrap());

/// `curl -u user:password`, `--user=user:password`, `--proxy-user user:password`.
static USER_OPTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(^|\s)(-u|--user|--proxy-user)(\s+|=)(["']?)([^\s"':]+):([^\s"']+)"#).unwrap()
});

/// `--password VALUE`, `--http-password=VALUE`, `--token VALUE` and similar long options.
static SECRET_OPTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(--[a-z0-9-]*(?:pass(?:word|wd|phrase)?|secret|token|psk|key))(\s+|=)(["']?)([^\s"']+)"#,
    )
    .unwrap()
});

/// `name=value` / `"name": "value"` where the name says the value is a secret.
static SECRET_ASSIGN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)([a-z0-9_.-]*(?:pass|pwd|psk|secret|token|key)[a-z0-9_.-]*["']?\s*(?:=|:)\s*["']?)([^\s"';,&]+)"#,
    )
    .unwrap()
});

/// Values that are references or already redacted, not secrets themselves.
fn is_plain_value(v: &str) -> bool {
    v.contains("***")
        || v.starts_with('$')
        || v.starts_with('%')
        || v.starts_with('/')
        || v.starts_with('<')
        || v.starts_with('{')
        || v.starts_with('[')
}

/// Remove credentials from a line that is about to be shown as evidence, keeping the
/// rest of the line so it can still be located: URL userinfo, `-u user:pass`,
/// `--password ...` and `*pass*/psk/key/token/secret = value` assignments.
pub fn redact_secrets(line: &str) -> std::borrow::Cow<'_, str> {
    use std::borrow::Cow;
    let mut out = Cow::Borrowed(line);
    if out.contains("://") {
        if let Cow::Owned(s) = URL_USERINFO.replace_all(&out, "${1}***@") {
            out = Cow::Owned(s);
        }
    }
    if out.contains("-u") || out.contains("-user") {
        if let Cow::Owned(s) = USER_OPTION.replace_all(&out, "${1}${2}${3}${4}${5}:***") {
            out = Cow::Owned(s);
        }
    }
    if out.contains("--") {
        let r = SECRET_OPTION.replace_all(&out, |c: &Captures| {
            if is_plain_value(&c[4]) && !c[4].starts_with('/') {
                c[0].to_string()
            } else {
                format!("{}{}{}***", &c[1], &c[2], &c[3])
            }
        });
        if let Cow::Owned(s) = r {
            out = Cow::Owned(s);
        }
    }
    let r = SECRET_ASSIGN.replace_all(&out, |c: &Captures| {
        if is_plain_value(&c[2]) {
            c[0].to_string()
        } else {
            format!("{}***", &c[1])
        }
    });
    if let Cow::Owned(s) = r {
        out = Cow::Owned(s);
    }
    out
}

/// Findings kept per rule for one file; further occurrences are only counted.
pub const MAX_FINDINGS_PER_RULE_AND_FILE: usize = 100;
/// Notes kept per file.
pub const MAX_NOTES_PER_FILE: usize = 16;

/// Collects the findings of one file and bounds how many are kept, so that a crafted file
/// (millions of matching lines) cannot exhaust memory or drown the report.
#[derive(Debug, Default)]
pub struct Sink {
    items: Vec<Finding>,
    /// Per rule: occurrences seen and the path of the first suppressed one.
    seen: BTreeMap<&'static str, (usize, Option<String>)>,
    notes: Vec<String>,
}

impl Sink {
    pub fn new() -> Self {
        Sink::default()
    }

    pub fn push(&mut self, f: Finding) {
        let e = self.seen.entry(f.rule_id).or_default();
        e.0 += 1;
        if e.0 <= MAX_FINDINGS_PER_RULE_AND_FILE {
            self.items.push(f);
        } else if e.1.is_none() {
            e.1 = Some(f.path);
        }
    }

    /// Record a remark about the scan itself (skipped checks, exhausted budgets).
    pub fn note(&mut self, note: impl Into<String>) {
        if self.notes.len() < MAX_NOTES_PER_FILE {
            self.notes.push(note.into());
        }
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// The kept findings plus one summary per rule that hit the limit, and the notes.
    pub fn finish(mut self) -> (Vec<Finding>, Vec<String>) {
        for (rule_id, (count, path)) in std::mem::take(&mut self.seen) {
            if let Some(path) = path {
                let more = count - MAX_FINDINGS_PER_RULE_AND_FILE;
                self.items.push(Finding::new(
                    rule_id,
                    path,
                    format!(
                        "{more} more occurrence(s) of this rule in this file suppressed \
                         (limit {MAX_FINDINGS_PER_RULE_AND_FILE} per rule and file)"
                    ),
                ));
            }
        }
        (self.items, self.notes)
    }

    /// Only the findings (convenience for tests and callers that ignore notes).
    pub fn into_findings(self) -> Vec<Finding> {
        self.finish().0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_parses_and_orders() {
        assert_eq!("HIGH".parse::<Severity>().unwrap(), Severity::High);
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::Info < Severity::Low);
        assert!("bogus".parse::<Severity>().is_err());
    }

    #[test]
    fn redact_hides_most_of_the_secret() {
        let r = redact("AKIAABCDEFGHIJKLMNOP");
        assert!(r.starts_with("AKIA***"));
        assert!(!r.contains("MNOP"));
        assert_eq!(redact("hunter2"), "***[7 chars]");
        assert_eq!(redact("1234"), "***[4 chars]");
        assert_eq!(redact("hunter2hunter"), "h***[13 chars]");
    }

    #[test]
    fn truncate_adds_ellipsis() {
        assert_eq!(truncate("abcdef", 3), "abc...");
        assert_eq!(truncate("abc", 3), "abc");
    }

    #[test]
    fn redact_secrets_keeps_context() {
        let r = |s: &str| redact_secrets(s).into_owned();
        assert_eq!(
            r("wget http://bob:pw123456@host.example/fw.bin"),
            "wget http://***@host.example/fw.bin"
        );
        assert_eq!(
            r("curl -k -u admin:pw123456 https://h/x"),
            "curl -k -u admin:*** https://h/x"
        );
        assert_eq!(r("wget --password=abc123 x"), "wget --password=*** x");
        assert_eq!(
            r("mosquitto_pub --psk-key 'abcd' -t x"),
            "mosquitto_pub --psk-key '***' -t x"
        );
        assert_eq!(
            r("console=ttyS0 wifi_psk=abcd1234"),
            "console=ttyS0 wifi_psk=***"
        );
        assert_eq!(r(r#"{"api_token": "abc"}"#), r#"{"api_token": "***"}"#);
        // References, paths and already redacted values are left alone.
        for keep in [
            "PASSWORD=${PASS}",
            "dropbear -r /etc/dropbear/key",
            "ssl_key=/etc/ssl/server.key",
            "password=S3***[11 chars]",
            "telnetd -l /bin/sh",
            "curl -k https://host/fw.bin",
        ] {
            assert_eq!(r(keep), keep);
        }
    }

    #[test]
    fn sink_caps_per_rule_and_summarises() {
        let mut s = Sink::new();
        for i in 0..(MAX_FINDINGS_PER_RULE_AND_FILE + 7) {
            s.push(Finding::new("CRED-001", "/etc/shadow", format!("n{i}")).line(i + 1));
        }
        s.push(Finding::new("CRED-005", "/etc/shadow", "other rule"));
        let f = s.into_findings();
        assert_eq!(f.len(), MAX_FINDINGS_PER_RULE_AND_FILE + 2);
        let last = f.last().unwrap();
        assert_eq!(last.rule_id, "CRED-001");
        assert!(
            last.message.starts_with("7 more occurrence(s)"),
            "{}",
            last.message
        );
    }
}
