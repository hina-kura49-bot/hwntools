//! Small helpers shared by several rules.

use std::net::{IpAddr, Ipv4Addr};

/// True if `value` is a reference to a secret rather than the secret itself
/// (`${VAR}`, `${env:VAR}`, `${input:id}`, `$VAR`, `%VAR%`, `<your-token>`, ...).
pub fn is_placeholder(value: &str) -> bool {
    let v = value.trim();
    if v.is_empty() {
        return true;
    }
    let lower = v.to_ascii_lowercase();
    if v.starts_with("${") || v.starts_with("{{") || (v.starts_with('<') && v.ends_with('>')) {
        return true;
    }
    if let Some(rest) = v.strip_prefix('$')
        && rest.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return true;
    }
    if v.len() > 2 && v.starts_with('%') && v.ends_with('%') {
        return true;
    }
    if let Some(rest) = lower.strip_prefix("bearer ") {
        return is_placeholder(rest);
    }
    [
        "your",
        "xxxx",
        "changeme",
        "change-me",
        "replace",
        "example",
        "placeholder",
        "dummy",
        "<",
        "todo",
        "...",
    ]
    .iter()
    .any(|p| lower.contains(p))
}

/// Parsed pieces of a URL that rules care about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UrlParts<'a> {
    pub scheme: String,
    pub userinfo: Option<&'a str>,
    /// Host without brackets or port, lower-cased.
    pub host: String,
    pub query: Option<&'a str>,
}

/// Very small URL splitter (no dependency on a full URL parser).
pub fn parse_url(url: &str) -> Option<UrlParts<'_>> {
    let (scheme, rest) = url.trim().split_once("://")?;
    if scheme.is_empty()
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
    {
        return None;
    }
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, authority),
    };
    let host = if let Some(stripped) = hostport.strip_prefix('[') {
        stripped.split(']').next().unwrap_or_default()
    } else {
        hostport.split(':').next().unwrap_or_default()
    };
    let query = rest
        .split_once('?')
        .map(|(_, q)| q.split('#').next().unwrap_or_default());
    Some(UrlParts {
        scheme: scheme.to_ascii_lowercase(),
        userinfo,
        host: host.to_ascii_lowercase(),
        query,
    })
}

/// True for loopback or unspecified hosts.
pub fn is_loopback_host(host: &str) -> bool {
    if host == "localhost" || host.ends_with(".localhost") {
        return true;
    }
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.is_loopback() || v4.is_unspecified(),
        Ok(IpAddr::V6(v6)) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
        Err(_) => false,
    }
}

/// True for RFC 1918, link-local and CGNAT IPv4 addresses.
pub fn is_private_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_private() || ip.is_link_local() || (o[0] == 100 && (64..128).contains(&o[1]))
}

/// Kind of overly broad path, if any.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BroadPath {
    Root,
    Home,
    Sensitive(&'static str),
}

const SENSITIVE_SEGMENTS: &[(&str, &str)] = &[
    (".ssh", "SSH keys"),
    (".aws", "AWS credentials"),
    (".gnupg", "GPG keys"),
    (".kube", "Kubernetes credentials"),
    (".docker", "Docker credentials"),
    (".azure", "Azure credentials"),
    (".config/gcloud", "Google Cloud credentials"),
    (".password-store", "password store"),
    ("Library/Keychains", "macOS keychains"),
];

/// Classify a single argument that may be a filesystem path.
pub fn classify_path(arg: &str) -> Option<BroadPath> {
    let p = arg.trim().trim_matches(|c| c == '"' || c == '\'');
    if !looks_like_path(p) {
        return None;
    }
    let unified = p.replace('\\', "/");
    let trimmed = if unified.len() > 1 {
        unified.trim_end_matches('/')
    } else {
        unified.as_str()
    };
    if trimmed.is_empty() || trimmed == "/" || is_drive_root(trimmed) {
        return Some(BroadPath::Root);
    }
    for (seg, label) in SENSITIVE_SEGMENTS {
        if trimmed.ends_with(&format!("/{seg}"))
            || trimmed.contains(&format!("/{seg}/"))
            || trimmed == *seg
        {
            return Some(BroadPath::Sensitive(label));
        }
    }
    if trimmed == "/etc" || trimmed.starts_with("/etc/") {
        return Some(BroadPath::Sensitive("system configuration"));
    }
    if is_home(trimmed) {
        return Some(BroadPath::Home);
    }
    None
}

fn looks_like_path(p: &str) -> bool {
    p.starts_with('/')
        || p.starts_with('~')
        || p.starts_with("$HOME")
        || p.starts_with("${HOME}")
        || p.starts_with("${env:HOME}")
        || p.starts_with("${userHome}")
        || p.to_ascii_uppercase().starts_with("%USERPROFILE%")
        || is_drive_path(p)
}

fn is_drive_path(p: &str) -> bool {
    let b = p.as_bytes();
    b.len() >= 2
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && (b.len() == 2 || b[2] == b'\\' || b[2] == b'/')
}

fn is_drive_root(p: &str) -> bool {
    is_drive_path(p) && p.len() <= 3
}

fn is_home(p: &str) -> bool {
    let home_tokens = ["~", "$HOME", "${HOME}", "${env:HOME}", "${userHome}"];
    if home_tokens.contains(&p) || p.eq_ignore_ascii_case("%USERPROFILE%") {
        return true;
    }
    let parts: Vec<&str> = p.split('/').filter(|s| !s.is_empty()).collect();
    match parts.as_slice() {
        ["Users", _] | ["home", _] | ["root"] => true,
        [drive, users, _] => is_drive_root(drive) && users.eq_ignore_ascii_case("users"),
        _ => false,
    }
}

/// Decode standard or URL-safe base64. Returns `None` on invalid input.
pub fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let mut buf = 0u32;
    let mut bits = 0u32;
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    for c in input.trim_end_matches('=').bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        buf = (buf << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholders_are_recognised() {
        for p in [
            "${input:token}",
            "${env:GH}",
            "$TOKEN",
            "%TOKEN%",
            "<token>",
            "your-api-key",
            "",
            "Bearer ${input:x}",
        ] {
            assert!(is_placeholder(p), "{p}");
        }
        for s in ["ghp_realvalue123", "hunter2hunter2"] {
            assert!(!is_placeholder(s), "{s}");
        }
    }

    #[test]
    fn url_parts() {
        let u = parse_url("http://user:pw@[::1]:8080/sse?token=a").unwrap();
        assert_eq!(u.scheme, "http");
        assert_eq!(u.userinfo, Some("user:pw"));
        assert_eq!(u.host, "::1");
        assert_eq!(u.query, Some("token=a"));
        assert!(parse_url("not a url").is_none());
    }

    #[test]
    fn loopback_detection() {
        assert!(is_loopback_host("localhost"));
        assert!(is_loopback_host("127.0.0.2"));
        assert!(is_loopback_host("::ffff:127.0.0.1"));
        assert!(!is_loopback_host("10.0.0.1"));
        assert!(!is_loopback_host("example.com"));
    }

    #[test]
    fn path_classification() {
        assert_eq!(classify_path("/"), Some(BroadPath::Root));
        assert_eq!(classify_path("C:\\"), Some(BroadPath::Root));
        assert_eq!(classify_path("~"), Some(BroadPath::Home));
        assert_eq!(classify_path("/Users/alice/"), Some(BroadPath::Home));
        assert_eq!(classify_path("C:\\Users\\alice"), Some(BroadPath::Home));
        assert!(matches!(
            classify_path("~/.ssh"),
            Some(BroadPath::Sensitive(_))
        ));
        assert_eq!(classify_path("/Users/alice/projects/app"), None);
        assert_eq!(classify_path("--verbose"), None);
    }

    #[test]
    fn base64_roundtrip() {
        assert_eq!(base64_decode("aGVsbG8gd29ybGQ=").unwrap(), b"hello world");
        assert!(base64_decode("not*base64").is_none());
    }
}
