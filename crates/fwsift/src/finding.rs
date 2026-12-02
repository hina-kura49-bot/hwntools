//! Core data model: severities and findings.

use serde::Serialize;
use std::fmt;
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
        self.evidence = Some(truncate(ev.trim(), 160));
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

/// Redact a secret, keeping only a short prefix so the reader can recognise it.
pub fn redact(secret: &str) -> String {
    let keep = if secret.chars().count() > 12 { 4 } else { 2 };
    let prefix: String = secret.chars().take(keep).collect();
    format!("{prefix}***[{} chars]", secret.chars().count())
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
        assert_eq!(redact("hunter2"), "hu***[7 chars]");
    }

    #[test]
    fn truncate_adds_ellipsis() {
        assert_eq!(truncate("abcdef", 3), "abc...");
        assert_eq!(truncate("abc", 3), "abc");
    }
}
