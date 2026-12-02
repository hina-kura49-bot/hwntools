//! CRED-*: password databases and hardcoded passwords.

use super::FileCtx;
use crate::finding::{redact, Finding, Severity};
use crate::util::{extension, file_name, numbered_lines, strip_shell_comment};
use regex::Regex;
use std::sync::LazyLock;

/// Passwords commonly shipped by IoT/embedded vendors (includes the Mirai list).
pub const DEFAULT_PASSWORDS: &[&str] = &[
    "root",
    "admin",
    "password",
    "1234",
    "12345",
    "123456",
    "12345678",
    "default",
    "toor",
    "pass",
    "admin123",
    "admin1234",
    "support",
    "user",
    "guest",
    "ubnt",
    "vizxv",
    "xc3511",
    "888888",
    "666666",
    "54321",
    "00000000",
    "1111",
    "1111111",
    "juantech",
    "dreambox",
    "hi3518",
    "7ujMko0admin",
    "7ujMko0vizxv",
    "anko",
    "xmhdipc",
    "klv123",
    "klv1234",
    "Zte521",
    "zlxx.",
    "jvbzd",
    "ikwb",
    "system",
    "realtek",
    "changeme",
    "oelinux123",
    "raspberry",
    "openwrt",
    "smcadmin",
    "meinsm",
    "service",
    "tech",
    "fucker",
    "cat1029",
    "GM8182",
    "hslwificam",
    "5up",
    "20080826",
    "ipcam",
    "camera",
    "letmein",
    "qwerty",
    "abc123",
    "linux",
    "alpine",
    "rootpass",
    "huigu309",
    "taZz@23495859",
    "grouter",
    "Fireitup",
    "1001chin",
    "vhd1206",
];

/// Is this one of the files that hold account databases?
fn is_account_db(rel: &str) -> Option<&'static str> {
    let name = file_name(rel);
    let base = name
        .trim_end_matches('-')
        .trim_end_matches(".bak")
        .trim_end_matches(".orig")
        .trim_end_matches(".sample");
    match base {
        "shadow" => Some("shadow"),
        "passwd" => Some("passwd"),
        _ => None,
    }
}

#[derive(Debug, PartialEq, Eq)]
enum HashKind {
    Empty,
    Locked,
    Des,
    Md5,
    Strong,
    Unknown,
}

fn classify_hash(h: &str) -> HashKind {
    if h.is_empty() {
        return HashKind::Empty;
    }
    if h.starts_with('!') || h.starts_with('*') || h == "x" || h == "LK" || h == "NP" {
        return HashKind::Locked;
    }
    if h.starts_with("$1$") {
        return HashKind::Md5;
    }
    if h.starts_with("$5$")
        || h.starts_with("$6$")
        || h.starts_with("$2")
        || h.starts_with("$y$")
        || h.starts_with("$gy$")
        || h.starts_with("$7$")
    {
        return HashKind::Strong;
    }
    if h.len() == 13
        && h.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '/')
    {
        return HashKind::Des;
    }
    HashKind::Unknown
}

/// Avoid spending seconds on deliberately expensive hashes.
fn affordable(hash: &str) -> bool {
    if let Some(rest) = hash.strip_prefix("$2") {
        // $2b$NN$...
        let cost: u32 = rest
            .split('$')
            .nth(1)
            .and_then(|c| c.parse().ok())
            .unwrap_or(99);
        return cost <= 8;
    }
    if let Some(r) = hash.find("rounds=") {
        let n: u64 = hash[r + 7..]
            .split('$')
            .next()
            .and_then(|c| c.parse().ok())
            .unwrap_or(u64::MAX);
        return n <= 20_000;
    }
    !hash.starts_with("$y$") && !hash.starts_with("$gy$") && !hash.starts_with("$7$")
}

/// Try the built-in default password list (plus the user name) against a crypt hash.
pub fn crack_default(user: &str, hash: &str) -> Option<String> {
    if !affordable(hash) {
        return None;
    }
    std::iter::once(user)
        .chain(DEFAULT_PASSWORDS.iter().copied())
        .find(|p| pwhash::unix::verify(p, hash))
        .map(str::to_string)
}

fn check_hash(
    rel: &str,
    line_no: usize,
    user: &str,
    hash: &str,
    in_passwd: bool,
    nologin: bool,
    out: &mut Vec<Finding>,
) {
    let kind = classify_hash(hash);
    match kind {
        HashKind::Locked => return,
        HashKind::Empty => {
            let mut f = Finding::new(
                "CRED-001",
                rel,
                format!("account '{user}' has an empty password field"),
            )
            .line(line_no)
            .evidence(format!("{user}::..."));
            if nologin {
                f = f.severity(Severity::Medium);
                f.message
                    .push_str(" (shell is nologin/false, so impact is reduced)");
            }
            out.push(f);
            return;
        }
        _ => {}
    }
    if in_passwd {
        out.push(
            Finding::new(
                "CRED-002",
                rel,
                format!("password hash for '{user}' is stored in world-readable /etc/passwd"),
            )
            .line(line_no)
            .evidence(format!("{user}:{}", redact(hash))),
        );
    }
    if matches!(kind, HashKind::Des | HashKind::Md5) {
        let algo = if kind == HashKind::Des {
            "DES crypt (max 8 chars)"
        } else {
            "MD5 crypt ($1$)"
        };
        out.push(
            Finding::new(
                "CRED-003",
                rel,
                format!("account '{user}' uses weak hash algorithm {algo}"),
            )
            .line(line_no)
            .evidence(format!("{user}:{}", redact(hash))),
        );
    }
    if let Some(pw) = crack_default(user, hash) {
        let mut f = Finding::new(
            "CRED-004",
            rel,
            format!(
                "password for '{user}' is a known default (recovered: '{}')",
                redact(&pw)
            ),
        )
        .line(line_no)
        .evidence(format!("{user}:{}", redact(hash)));
        if nologin {
            f = f.severity(Severity::Medium);
        }
        out.push(f);
    }
}

fn check_account_db(ctx: &FileCtx, kind: &str, out: &mut Vec<Finding>) {
    let text = ctx.text();
    for (no, line) in numbered_lines(&text) {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split(':').collect();
        if fields.len() < 2 {
            continue;
        }
        let user = fields[0];
        let hash = fields[1];
        if kind == "passwd" {
            if fields.len() < 4 {
                continue;
            }
            let shell = fields.get(6).copied().unwrap_or("");
            let nologin = shell.ends_with("nologin") || shell.ends_with("false");
            if fields[2] == "0" && user != "root" {
                out.push(
                    Finding::new(
                        "CRED-005",
                        ctx.rel,
                        format!("account '{user}' has UID 0 (root privileges)"),
                    )
                    .line(no)
                    .evidence(format!("{user}:x:0:...")),
                );
            }
            check_hash(ctx.rel, no, user, hash, true, nologin, out);
        } else {
            check_hash(ctx.rel, no, user, hash, false, false, out);
        }
    }
}

static PASSWORD_ASSIGN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\b([a-z0-9_]*(?:passwd|password|passphrase|passwort|pwd|pass|secret))["']?\s*(?::|=|==)\s*(["']?)([^\s"';,<>]{4,})"#,
    )
    .unwrap()
});

static CHPASSWD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"echo\s+(?:-e\s+)?["']?([A-Za-z0-9_.-]+):([^"'\s|]+)["']?\s*\|\s*chpasswd"#)
        .unwrap()
});

const PLACEHOLDERS: &[&str] = &[
    "none",
    "null",
    "true",
    "false",
    "yes",
    "no",
    "empty",
    "xxxx",
    "xxxxxx",
    "xxxxxxxx",
    "****",
    "******",
    "********",
    "your_password",
    "yourpassword",
    "<password>",
    "undefined",
    "required",
    "optional",
    "string",
    "required>",
    "disabled",
    "enabled",
];

static IDENT_PATH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$").unwrap());

fn is_placeholder(key: &str, value: &str) -> bool {
    let v = value.to_ascii_lowercase();
    let k = key.to_ascii_lowercase();
    k.ends_with("bypass")
        || k.ends_with("compass")
        || value.contains('$')
        || value.contains('%')
        || value.contains('{')
        || value.contains('(')
        || value.contains('[')
        || value.starts_with('/')
        || value.starts_with('&')
        || value.starts_with('`')
        || value.starts_with('@')
        || value.starts_with('-')
        || PLACEHOLDERS.contains(&v.as_str())
        || v.chars().all(|c| c == '*' || c == 'x')
        || IDENT_PATH.is_match(value)
}

/// Source files where an unquoted right-hand side is almost always an identifier.
fn is_code_file(rel: &str) -> bool {
    matches!(
        extension(rel).as_deref(),
        Some("js" | "php" | "py" | "lua" | "asp")
    )
}

/// Files in which we look for literal password assignments.
fn wants_password_scan(rel: &str, data: &[u8]) -> bool {
    if rel.starts_with("/usr/share/doc")
        || rel.starts_with("/usr/share/man")
        || rel.starts_with("/usr/share/locale")
        || rel.starts_with("/usr/include")
        || rel.contains("/node_modules/")
    {
        return false;
    }
    if crate::util::is_script_like(rel, data) {
        return true;
    }
    matches!(
        extension(rel).as_deref(),
        Some(
            "ini"
                | "json"
                | "xml"
                | "yaml"
                | "yml"
                | "php"
                | "py"
                | "js"
                | "asp"
                | "cgi"
                | "env"
                | "properties"
                | "txt"
                | "config"
        )
    ) || rel.starts_with("/etc/")
}

fn check_hardcoded(ctx: &FileCtx, out: &mut Vec<Finding>) {
    if !wants_password_scan(ctx.rel, ctx.data) {
        return;
    }
    let code_file = is_code_file(ctx.rel);
    let text = ctx.text();
    for (no, raw) in numbered_lines(&text) {
        if raw.len() > 2000 {
            continue; // minified blobs
        }
        let line = strip_shell_comment(raw);
        if line.trim_start().starts_with("//") || line.trim_start().starts_with(';') {
            continue;
        }
        if let Some(c) = CHPASSWD.captures(line) {
            out.push(
                Finding::new(
                    "CRED-006",
                    ctx.rel,
                    format!(
                        "password for '{}' set via chpasswd with a literal value",
                        &c[1]
                    ),
                )
                .line(no)
                .evidence(format!("{}:{} | chpasswd", &c[1], redact(&c[2]))),
            );
            continue;
        }
        if let Some(c) = PASSWORD_ASSIGN.captures(line) {
            let (key, quoted, value) = (&c[1], !c[2].is_empty(), &c[3]);
            if is_placeholder(key, value) || (code_file && !quoted) {
                continue;
            }
            out.push(
                Finding::new(
                    "CRED-006",
                    ctx.rel,
                    format!("literal value assigned to '{key}'"),
                )
                .line(no)
                .evidence(format!("{key}={}", redact(value))),
            );
        }
    }
}

pub fn check(ctx: &FileCtx, out: &mut Vec<Finding>) {
    if !ctx.is_text {
        return;
    }
    if let Some(kind) = is_account_db(ctx.rel) {
        check_account_db(ctx, kind, out);
        return;
    }
    check_hardcoded(ctx, out);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(rel: &str, content: &str) -> Vec<Finding> {
        let ctx = FileCtx::new(rel, content.as_bytes());
        let mut out = Vec::new();
        check(&ctx, &mut out);
        out
    }

    fn ids(f: &[Finding]) -> Vec<&str> {
        f.iter().map(|f| f.rule_id).collect()
    }

    #[test]
    fn empty_shadow_password_is_critical() {
        let f = run(
            "/etc/shadow",
            "root::18000:0:99999:7:::\nnobody:*:18000::::::\n",
        );
        assert_eq!(ids(&f), vec!["CRED-001"]);
        assert_eq!(f[0].severity, Severity::Critical);
        assert_eq!(f[0].line, Some(1));
    }

    #[test]
    fn locked_accounts_are_ignored() {
        let f = run(
            "/etc/shadow",
            "daemon:!:1::::::\nbin:*:1::::::\nftp:!$1$x$y:1::::::\n",
        );
        assert!(f.is_empty(), "{f:?}");
    }

    #[test]
    #[allow(deprecated)] // generating legacy hashes is the point of the fixture
    fn md5_hash_of_default_password_is_cracked() {
        let hash = pwhash::md5_crypt::hash_with("$1$abcdefgh$", "admin").unwrap();
        let f = run("/etc/shadow", &format!("root:{hash}:18000:0:99999:7:::\n"));
        assert_eq!(ids(&f), vec!["CRED-003", "CRED-004"]);
        assert!(
            !f[1].message.contains("admin'"),
            "password must be redacted"
        );
    }

    #[test]
    #[allow(deprecated)]
    fn des_hash_in_passwd_flags_exposure_and_weakness() {
        let hash = pwhash::unix_crypt::hash_with("ab", "xc3511").unwrap();
        let f = run(
            "/etc/passwd",
            &format!("root:{hash}:0:0:root:/root:/bin/sh\n"),
        );
        assert_eq!(ids(&f), vec!["CRED-002", "CRED-003", "CRED-004"]);
    }

    #[test]
    fn strong_unknown_password_is_not_reported() {
        let hash =
            pwhash::sha512_crypt::hash_with("$6$saltsalt$", "a-long-unique-passphrase").unwrap();
        let f = run("/etc/shadow", &format!("root:{hash}:1:0:99999:7:::\n"));
        assert!(f.is_empty(), "{f:?}");
    }

    #[test]
    fn passwordless_passwd_entry_and_uid0_alias() {
        let f = run(
            "/etc/passwd",
            "root:x:0:0:root:/root:/bin/sh\nadmin::0:0::/:/bin/sh\nftp::21:21::/:/bin/false\n",
        );
        assert_eq!(ids(&f), vec!["CRED-005", "CRED-001", "CRED-001"]);
        assert_eq!(f[1].severity, Severity::Critical);
        assert_eq!(f[2].severity, Severity::Medium);
    }

    #[test]
    fn hardcoded_password_in_script() {
        let f = run(
            "/usr/bin/cloud.sh",
            "#!/bin/sh\nPASSWORD=\"S3cretValue\"\n# password=commented\nUSER_PASS=$1\n",
        );
        assert_eq!(ids(&f), vec!["CRED-006"]);
        assert_eq!(f[0].line, Some(2));
        assert!(!f[0].evidence.as_ref().unwrap().contains("S3cretValue"));
    }

    #[test]
    fn hardcoded_password_in_json_and_chpasswd() {
        let f = run("/etc/app/config.json", r#"{"mqtt_password": "hunter22"}"#);
        assert_eq!(ids(&f), vec!["CRED-006"]);
        let f = run(
            "/etc/init.d/S99setpw",
            "#!/bin/sh\necho \"root:pa55w0rd\" | chpasswd\n",
        );
        assert_eq!(ids(&f), vec!["CRED-006"]);
        assert!(f[0].message.contains("root"));
    }

    #[test]
    fn placeholders_are_skipped() {
        let f = run(
            "/etc/app.conf",
            "password=none\npassword=${PASS}\nbypass=enabled\npassword=********\n",
        );
        assert!(f.is_empty(), "{f:?}");
    }

    #[test]
    fn code_requires_quoted_literals() {
        let f = run(
            "/www/js/login.js",
            "var password = form.password;\nlet pass = newPass;\nconst password = 'Sup3rSecret';\n",
        );
        assert_eq!(ids(&f), vec!["CRED-006"]);
        assert_eq!(f[0].line, Some(3));
    }

    #[test]
    fn docs_are_not_scanned() {
        let f = run("/usr/share/doc/x/README.txt", "password=secret123\n");
        assert!(f.is_empty());
    }
}
