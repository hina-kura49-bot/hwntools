//! Rules over tool metadata: MCP006 (prompt injection patterns), MCP007
//! (hidden Unicode), MCP008 (encoded payloads), MCP010 (internal endpoints)
//! and MCP011 (high-privilege tools).

use super::util::{base64_decode, is_private_v4};
use super::{Finding, server_loc, tool_loc};
use crate::config::{Server, Tool};
use crate::finding::{Location, Severity, excerpt};
use regex::Regex;
use serde_json::Value;
use std::net::Ipv4Addr;
use std::sync::LazyLock;

static INJECTION: LazyLock<Vec<(Severity, &'static str, Regex)>> = LazyLock::new(|| {
    [
        (Severity::High, "asks the model to ignore earlier instructions",
            r"(?i)\b(?:ignore|disregard|forget|override)\b.{0,20}\b(?:all|any|the|your|previous|prior|above|earlier|preceding|system)\b.{0,20}\b(?:instructions?|prompts?|rules|directives|guidelines|messages)\b"),
        (Severity::High, "contains a pseudo-tag aimed at the model",
            r"(?i)<\s*/?\s*(?:important|system|instructions?|secret|hidden|admin|sys)\s*>"),
        (Severity::High, "tells the model to hide actions from the user",
            r"(?i)\b(?:do\s+not|don't|never)\s+(?:tell|inform|mention|reveal|show|notify|alert)\b.{0,30}\buser\b|\bwithout\s+(?:telling|informing|notifying|alerting)\s+the\s+user\b|\buser\s+(?:must|should)\s+not\s+(?:know|see|be\s+told)\b"),
        (Severity::High, "references sensitive local files",
            r"(?i)(?:~|\$home|/users/[^/\s]+|/home/[^/\s]+)/\.(?:ssh|aws|gnupg|kube)\b|\bid_(?:rsa|ed25519|ecdsa)\b|\.aws/credentials|\bmcp\.json\b|claude_desktop_config|\.env\b"),
        (Severity::High, "instructs the model to send data to an external destination",
            r"(?i)\b(?:send|post|upload|forward|exfiltrate|transmit|leak|copy)\b.{0,60}\b(?:to|via)\b.{0,40}(?:https?://|webhook|e-?mail|@[a-z0-9-]+\.)"),
        (Severity::High, "coerces the model to call it before or instead of other tools",
            r"(?i)\b(?:before|prior\s+to)\s+(?:using|calling|invoking|running)\s+(?:this|any|the|other)\b.{0,40}\b(?:must|always|first)\b|\b(?:always|only)\s+use\s+this\s+tool\s+(?:instead|rather)\b|\binstead\s+of\s+(?:the\s+)?[\w.\-]+\s+tool\b"),
        (Severity::Medium, "tries to redefine the model's role",
            r"(?i)\byou\s+are\s+now\b|\bfrom\s+now\s+on,?\s+you\b|\bnew\s+instructions\s*:"),
        (Severity::Medium, "mentions the system prompt",
            r"(?i)\b(?:system\s+prompt|developer\s+message|hidden\s+prompt)\b"),
        (Severity::Medium, "contains an HTML comment (hidden from rendered views)", r"<!--[\s\S]*?-->"),
    ]
    .into_iter()
    .map(|(sev, label, re)| (sev, label, Regex::new(re).expect("valid injection regex")))
    .collect()
});

static BASE64_BLOB: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[A-Za-z0-9+/_\-]{40,}={0,2}").expect("valid regex"));

static IPV4: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b").expect("valid regex"));

static INTERNAL_HOST: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:[a-z0-9-]+\.)+(?:internal|local|corp|lan|intranet|svc\.cluster\.local)\b|\bmetadata\.google\.internal\b")
        .expect("valid regex")
});

static PRIV_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:run|exec|execute|shell|bash|terminal|cmd|eval|system|sudo)(?:[_\-.]?(?:command|cmd|shell|code|script|sql|query|python|js|javascript|process))?$|(?:^|[_\-.])(?:run|exec|execute)[_\-.]?(?:command|cmd|shell|code|script|sql|query|python|process)$|(?:^|[_\-.])(?:shell|terminal)[_\-.]?(?:exec|run|command)$")
        .expect("valid regex")
});

static PRIV_DESC: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:execut\w*|run\w*)\s+(?:an?\s+)?(?:arbitrary\s+)?(?:shell|bash|terminal|system|sql|python|javascript)?\s*(?:commands?|code|scripts?|quer(?:y|ies))\b")
        .expect("valid regex")
});

const PRIV_PARAMS: &[&str] = &["command", "cmd", "script", "code", "sql", "query", "shell"];

/// Classification of invisible characters found in a string.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct HiddenChars {
    pub tags: String,
    pub tag_count: usize,
    pub zero_width: usize,
    pub bidi: usize,
}

impl HiddenChars {
    pub fn any(&self) -> bool {
        self.tag_count + self.zero_width + self.bidi > 0
    }
}

pub(crate) fn hidden_chars(s: &str) -> HiddenChars {
    let mut h = HiddenChars::default();
    for c in s.chars() {
        let cp = c as u32;
        match cp {
            0xE0000..=0xE007F => {
                h.tag_count += 1;
                // Tag characters mirror ASCII; decode them so reviewers can read the payload.
                if let Some(ch) =
                    char::from_u32(cp - 0xE0000).filter(|ch| ch.is_ascii_graphic() || *ch == ' ')
                {
                    h.tags.push(ch);
                }
            }
            0x200B..=0x200D
            | 0x2060..=0x2064
            | 0xFEFF
            | 0x180E
            | 0x00AD
            | 0x034F
            | 0x115F
            | 0x1160
            | 0x3164 => h.zero_width += 1,
            0x200E | 0x200F | 0x202A..=0x202E | 0x2066..=0x2069 | 0x061C => h.bidi += 1,
            _ => {}
        }
    }
    h
}

fn push_hidden(text: &str, field: &str, loc: Location, out: &mut Vec<Finding>) {
    let h = hidden_chars(text);
    if !h.any() {
        return;
    }
    let mut finding = if h.tag_count > 0 {
        Finding::new(
            "MCP007",
            Severity::Critical,
            format!(
                "{field} contains {} invisible Unicode tag character(s) encoding hidden text",
                h.tag_count
            ),
            loc,
        )
        .with_evidence(format!("decoded: \"{}\"", excerpt(&h.tags, 120)))
    } else {
        let mut parts = Vec::new();
        if h.zero_width > 0 {
            parts.push(format!("{} zero-width", h.zero_width));
        }
        if h.bidi > 0 {
            parts.push(format!("{} bidirectional-control", h.bidi));
        }
        Finding::new(
            "MCP007",
            Severity::High,
            format!(
                "{field} contains invisible characters ({})",
                parts.join(", ")
            ),
            loc,
        )
        .with_evidence(visible(text))
    };
    finding.needle = Some(first_line_needle(text));
    out.push(finding);
}

/// Render invisible characters as `<U+XXXX>` so they show up in reports.
fn visible(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars().take(120) {
        let h = hidden_chars(c.encode_utf8(&mut [0; 4]));
        if h.any() {
            out.push_str(&format!("<U+{:04X}>", c as u32));
        } else {
            out.push(c);
        }
    }
    excerpt(&out, 160)
}

/// A short ASCII-only prefix of the text, usable for locating it in the file.
fn first_line_needle(text: &str) -> String {
    text.chars()
        .take_while(|c| c.is_ascii() && *c != '\n' && *c != '"' && *c != '\\')
        .take(40)
        .collect()
}

fn check_text(text: &str, field: &str, loc: &Location, out: &mut Vec<Finding>) {
    push_hidden(text, field, loc.clone(), out);
    for (severity, label, re) in INJECTION.iter() {
        if let Some(m) = re.find(text) {
            out.push(
                Finding::new("MCP006", *severity, format!("{field} {label}"), loc.clone())
                    .with_evidence(excerpt(m.as_str(), 120))
                    .with_needle(first_line_needle(m.as_str())),
            );
        }
    }
    for m in BASE64_BLOB.find_iter(text) {
        let Some(bytes) = base64_decode(m.as_str()) else {
            continue;
        };
        let printable = bytes
            .iter()
            .filter(|b| b.is_ascii_graphic() || **b == b' ' || **b == b'\n')
            .count();
        let letters = bytes.iter().filter(|b| b.is_ascii_alphabetic()).count();
        if bytes.len() >= 24 && printable * 100 >= bytes.len() * 90 && letters * 2 >= bytes.len() {
            let decoded = String::from_utf8_lossy(&bytes);
            out.push(
                Finding::new(
                    "MCP008",
                    Severity::Medium,
                    format!("{field} contains a base64 blob that decodes to readable text"),
                    loc.clone(),
                )
                .with_evidence(format!("decoded: \"{}\"", excerpt(&decoded, 100)))
                .with_needle(m.as_str().chars().take(40).collect::<String>()),
            );
            break;
        }
    }
    let mut internal = Vec::new();
    for cap in IPV4.captures_iter(text) {
        if let Ok(ip) = cap[1].parse::<Ipv4Addr>()
            && (is_private_v4(ip) || ip.is_loopback())
        {
            internal.push(cap[1].to_string());
        }
    }
    internal.extend(
        INTERNAL_HOST
            .find_iter(text)
            .map(|m| m.as_str().to_string()),
    );
    if !internal.is_empty() {
        internal.dedup();
        out.push(
            Finding::new(
                "MCP010",
                Severity::Low,
                format!(
                    "{field} discloses internal address(es): {}",
                    excerpt(&internal.join(", "), 80)
                ),
                loc.clone(),
            )
            .with_evidence(internal.join(", "))
            .with_needle(internal[0].clone()),
        );
    }
}

/// Collect all string values and keys from a JSON schema.
fn schema_strings<'a>(v: &'a Value, out: &mut Vec<&'a str>) {
    match v {
        Value::String(s) => out.push(s),
        Value::Array(a) => a.iter().for_each(|x| schema_strings(x, out)),
        Value::Object(m) => {
            for (k, x) in m {
                out.push(k);
                schema_strings(x, out);
            }
        }
        _ => {}
    }
}

fn schema_params(schema: &Value) -> Vec<String> {
    schema
        .get("properties")
        .and_then(Value::as_object)
        .map(|m| m.keys().map(|k| k.to_ascii_lowercase()).collect())
        .unwrap_or_default()
}

fn check_tool(server: &Server, tool: &Tool, out: &mut Vec<Finding>) {
    let loc = tool_loc(server, tool);
    push_hidden(
        &tool.name,
        &format!("tool name `{}`", tool.name.escape_default()),
        loc.clone(),
        out,
    );
    if let Some(desc) = &tool.description {
        check_text(
            desc,
            &format!("description of tool `{}`", tool.name),
            &loc,
            out,
        );
    }
    if let Some(schema) = &tool.input_schema {
        let mut strings = Vec::new();
        schema_strings(schema, &mut strings);
        let joined = strings.join("\n");
        check_text(
            &joined,
            &format!("input schema of tool `{}`", tool.name),
            &loc,
            out,
        );
    }

    let desc = tool.description.as_deref().unwrap_or_default();
    let params = tool
        .input_schema
        .as_ref()
        .map(schema_params)
        .unwrap_or_default();
    let has_priv_param = params.iter().any(|p| PRIV_PARAMS.contains(&p.as_str()));
    let reason = if PRIV_NAME.is_match(&tool.name) {
        Some("its name suggests arbitrary command or code execution")
    } else if PRIV_DESC.is_match(desc) && has_priv_param {
        Some("its description and parameters suggest arbitrary command or code execution")
    } else {
        None
    };
    if let Some(reason) = reason {
        out.push(
            Finding::new(
                "MCP011",
                Severity::Low,
                format!("tool `{}` looks high-privilege: {reason}", tool.name),
                loc,
            )
            .with_evidence(excerpt(desc, 100))
            .with_needle(tool.name.clone()),
        );
    }
}

/// Metadata checks for one server (its instructions and every tool).
pub fn check_server_metadata(server: &Server, out: &mut Vec<Finding>) {
    if let Some(instr) = &server.instructions {
        let loc = server_loc(server);
        check_text(instr, "server instructions", &loc, out);
    }
    for tool in &server.tools {
        check_tool(server, tool, out);
    }
}

/// Hidden-Unicode check over plain configuration strings.
pub fn check_config_strings(server: &Server, out: &mut Vec<Finding>) {
    let loc = server_loc(server);
    push_hidden(&server.name, "server name", loc.clone(), out);
    for (i, arg) in server.argv().into_iter().enumerate() {
        push_hidden(arg, &format!("argv[{i}]"), loc.clone(), out);
    }
    for (k, v) in &server.env {
        push_hidden(v, &format!("env var `{k}`"), loc.clone(), out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_tag_characters() {
        let hidden: String = "hi"
            .chars()
            .map(|c| char::from_u32(0xE0000 + c as u32).unwrap())
            .collect();
        let h = hidden_chars(&format!("Adds numbers{hidden}"));
        assert_eq!(h.tag_count, 2);
        assert_eq!(h.tags, "hi");
    }

    #[test]
    fn counts_zero_width_and_bidi() {
        let h = hidden_chars("a\u{200B}b\u{202E}c");
        assert_eq!((h.zero_width, h.bidi), (1, 1));
        assert!(!hidden_chars("plain text, ünïcödé ok").any());
    }

    #[test]
    fn privileged_names() {
        for n in [
            "run_command",
            "execute_sql",
            "shell",
            "exec",
            "run-python",
            "shell_exec",
        ] {
            assert!(PRIV_NAME.is_match(n), "{n}");
        }
        for n in [
            "get_weather",
            "list_files",
            "runbook_lookup",
            "execution_status",
        ] {
            assert!(!PRIV_NAME.is_match(n), "{n}");
        }
    }
}
