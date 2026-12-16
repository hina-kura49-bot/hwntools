//! Core data types shared by every rule and reporter.

use crate::scrub::scrub;
use serde::Serialize;
use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;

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
        Severity::Info,
        Severity::Low,
        Severity::Medium,
        Severity::High,
        Severity::Critical,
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

    /// SARIF `level` for this severity.
    pub fn sarif_level(self) -> &'static str {
        match self {
            Severity::Critical | Severity::High => "error",
            Severity::Medium => "warning",
            Severity::Low | Severity::Info => "note",
        }
    }

    /// Numeric score understood by GitHub code scanning (`security-severity`).
    pub fn security_score(self) -> &'static str {
        match self {
            Severity::Critical => "9.5",
            Severity::High => "8.0",
            Severity::Medium => "5.5",
            Severity::Low => "3.0",
            Severity::Info => "1.0",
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
            other => Err(format!("unknown severity `{other}`")),
        }
    }
}

/// Where a finding was observed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Location {
    pub path: PathBuf,
    /// 1-based line number, if it could be resolved.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
}

impl Location {
    pub fn file(path: impl Into<PathBuf>) -> Self {
        Location {
            path: path.into(),
            line: None,
            server: None,
            tool: None,
        }
    }
}

/// A single result produced by a rule.
///
/// `message` and `evidence` end up in every report format, so both constructors pass them
/// through [`scrub`]: a rule cannot leak a credential by quoting the value it complains about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub rule_id: &'static str,
    pub severity: Severity,
    pub message: String,
    /// Short, already-redacted excerpt of the offending value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence: Option<String>,
    pub location: Location,
    /// Raw text used to resolve the line number inside `location.path`.
    #[serde(skip)]
    pub needle: Option<String>,
}

impl Finding {
    pub fn new(
        rule_id: &'static str,
        severity: Severity,
        message: impl Into<String>,
        location: Location,
    ) -> Self {
        Finding {
            rule_id,
            severity,
            message: scrub(&message.into()),
            evidence: None,
            location,
            needle: None,
        }
    }

    pub fn with_evidence(mut self, evidence: impl Into<String>) -> Self {
        self.evidence = Some(scrub(&evidence.into()));
        self
    }

    pub fn with_needle(mut self, needle: impl Into<String>) -> Self {
        self.needle = Some(needle.into());
        self
    }

    pub fn at_line(mut self, line: usize) -> Self {
        self.location.line = Some(line);
        self
    }
}

/// Class of an invisible character.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Invisible {
    /// Unicode tag characters (U+E0000-U+E007F), which mirror ASCII.
    Tag,
    ZeroWidth,
    Bidi,
}

/// Classify characters that render as nothing (or reorder text) in most UIs.
pub fn invisible_kind(c: char) -> Option<Invisible> {
    match c as u32 {
        0xE0000..=0xE007F => Some(Invisible::Tag),
        0x200B..=0x200D
        | 0x2060..=0x2064
        | 0xFEFF
        | 0x180E
        | 0x00AD
        | 0x034F
        | 0x115F
        | 0x1160
        | 0x3164 => Some(Invisible::ZeroWidth),
        0x200E | 0x200F | 0x202A..=0x202E | 0x2066..=0x2069 | 0x061C => Some(Invisible::Bidi),
        _ => None,
    }
}

/// Shorten a string for display, keeping it on one line and making
/// invisible characters visible as `<U+XXXX>`.
pub fn excerpt(s: &str, max: usize) -> String {
    let mut flat = String::with_capacity(s.len());
    for c in s.chars() {
        if invisible_kind(c).is_some() {
            flat.push_str(&format!("<U+{:04X}>", c as u32));
        } else if c.is_control() {
            flat.push(' ');
        } else {
            flat.push(c);
        }
    }
    if flat.chars().count() <= max {
        flat
    } else {
        let mut out: String = flat.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

/// Values shorter than this are hidden completely by [`redact`]: four visible characters
/// would be a third or more of the secret.
pub const REDACT_PREFIX_MIN_CHARS: usize = 12;

/// Redact a secret, keeping only its length and, for long values, a short prefix that
/// shows the token type (`ghp_`, `sk-`, ...).
pub fn redact(secret: &str) -> String {
    let n = secret.chars().count();
    let prefix: String = if n >= REDACT_PREFIX_MIN_CHARS {
        secret.chars().take(4).collect()
    } else {
        String::new()
    };
    format!("{prefix}… ({n} chars, redacted)")
}

/// Make an untrusted string safe to print on a terminal: control characters (ESC, BEL,
/// CR, C1 controls, newlines, ...) become `\xNN` and invisible or bidirectional
/// characters `<U+XXXX>`. Everything else is kept, so ordinary text is unchanged.
///
/// The text reporter passes every string that comes from a scanned file or its path through
/// this right before printing. JSON and SARIF do not need it, their encoders escape.
pub fn printable(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if invisible_kind(c).is_some() {
            out.push_str(&format!("<U+{:04X}>", c as u32));
        } else if c.is_control() {
            out.push_str(&format!("\\x{:02x}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_parses_and_orders() {
        assert_eq!("HIGH".parse::<Severity>(), Ok(Severity::High));
        assert!(Severity::Critical > Severity::Low);
        assert!("bogus".parse::<Severity>().is_err());
    }

    #[test]
    fn redact_hides_most_of_the_secret() {
        let r = redact("ghp_abcdefghijklmnopqrstuvwxyz0123456789");
        assert!(r.starts_with("ghp_…"));
        assert!(!r.contains("abcdef"));
    }

    #[test]
    fn redact_hides_short_secrets_entirely() {
        assert_eq!(redact("pw12"), "… (4 chars, redacted)");
        assert_eq!(redact("abcdefghijk"), "… (11 chars, redacted)");
        assert_eq!(redact("abcdefghijkl"), "abcd… (12 chars, redacted)");
    }

    #[test]
    fn printable_escapes_controls_and_keeps_text() {
        assert_eq!(printable("a\u{1b}[31mb\u{7}"), "a\\x1b[31mb\\x07");
        assert_eq!(printable("l1\nl2\r"), "l1\\x0al2\\x0d");
        assert_eq!(printable("c1\u{9b}x"), "c1\\x9bx");
        assert_eq!(printable("a\u{202e}b"), "a<U+202E>b");
        assert_eq!(printable("日本語 ok — é"), "日本語 ok — é");
    }

    #[test]
    fn findings_scrub_message_and_evidence() {
        let f = Finding::new(
            "MCP005",
            Severity::Medium,
            "runs `https://u:hunter2secret@h.example/x`",
            Location::file("x.json"),
        )
        .with_evidence("http://h.example/?token=abcdef0123456789");
        assert!(!f.message.contains("hunter2secret"));
        assert!(!f.evidence.as_deref().unwrap_or_default().contains("abcdef"));
    }

    #[test]
    fn excerpt_truncates_and_flattens() {
        assert_eq!(excerpt("a\nb", 10), "a b");
        assert_eq!(excerpt("abcdefgh", 4), "abc…");
        assert_eq!(excerpt("a\u{200B}b", 20), "a<U+200B>b");
    }
}
