//! CRED-*: password databases and hardcoded passwords.

use super::FileCtx;
use crate::finding::{redact, Finding, Severity, Sink};
use crate::util::{extension, file_name, numbered_lines, strip_shell_comment};
use regex::Regex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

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

/// Highest cost parameters still tried against the default list. Anything above is a
/// deliberate work factor: one crafted line could otherwise keep the scan busy for days.
pub const MAX_SHA_CRYPT_ROUNDS: u64 = 20_000;
pub const MAX_BCRYPT_COST: u32 = 8;
pub const MAX_BSDI_COUNT: u32 = 20_000;
pub const MAX_SHA1_CRYPT_ROUNDS: u64 = 30_000;

/// Hash lines tried per account database / in one run, and the time spent on them.
pub const FILE_CRACK_HASHES: usize = 32;
pub const FILE_CRACK_TIME: Duration = Duration::from_secs(5);
pub const GLOBAL_CRACK_HASHES: usize = 1024;
pub const GLOBAL_CRACK_TIME: Duration = Duration::from_secs(30);

/// Why a hash is not tried against the default password list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Skip {
    /// Not a scheme on the allow-list (yescrypt, scrypt, Sun MD5, junk...).
    Scheme,
    /// A known scheme with a work factor above the limits.
    Cost,
}

fn is_crypt64(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '.' || c == '/'
}

fn crypt64_value(c: char) -> u32 {
    match c {
        '.' => 0,
        '/' => 1,
        '0'..='9' => c as u32 - '0' as u32 + 2,
        'A'..='Z' => c as u32 - 'A' as u32 + 12,
        _ => c as u32 - 'a' as u32 + 38,
    }
}

/// Only schemes with a known, bounded cost are tried: an allow-list, because every
/// scheme the hash library understands is otherwise reachable from one crafted line.
pub fn affordable(hash: &str) -> Result<(), Skip> {
    let within = |n: Option<u64>, max: u64| match n {
        Some(n) if n <= max => Ok(()),
        _ => Err(Skip::Cost),
    };
    if hash.starts_with("$1$") {
        return Ok(());
    }
    if let Some(rest) = hash
        .strip_prefix("$5$")
        .or_else(|| hash.strip_prefix("$6$"))
    {
        return match rest.strip_prefix("rounds=") {
            Some(r) => within(
                r.split('$').next().and_then(|n| n.parse().ok()),
                MAX_SHA_CRYPT_ROUNDS,
            ),
            None => Ok(()), // default 5000 rounds
        };
    }
    if let Some(rest) = hash.strip_prefix("$2") {
        // $2$NN$, $2a$NN$, $2b$NN$, $2x$NN$, $2y$NN$
        let rest = rest.trim_start_matches(|c: char| c.is_ascii_lowercase());
        let cost = rest
            .strip_prefix('$')
            .and_then(|r| r.split('$').next())
            .and_then(|c| c.parse::<u64>().ok());
        return within(cost, MAX_BCRYPT_COST as u64);
    }
    if let Some(rest) = hash.strip_prefix("$sha1$") {
        let rounds = rest.split('$').next().and_then(|n| n.parse().ok());
        return within(rounds, MAX_SHA1_CRYPT_ROUNDS);
    }
    if let Some(rest) = hash.strip_prefix('_') {
        // BSDi extended DES: _CCCCSSSS + 11 hash characters, 24-bit iteration count.
        if rest.len() != 19 || !rest.chars().all(is_crypt64) {
            return Err(Skip::Scheme);
        }
        let count = rest
            .chars()
            .take(4)
            .enumerate()
            .fold(0u32, |acc, (i, c)| acc | (crypt64_value(c) << (6 * i)));
        return within(Some(count as u64), MAX_BSDI_COUNT as u64);
    }
    if hash.len() == 13 && hash.chars().all(is_crypt64) {
        return Ok(()); // traditional DES crypt
    }
    Err(Skip::Scheme)
}

/// Try the built-in default password list (plus the user name) against a crypt hash.
/// Hashes outside the allow-list (see [`affordable`]) are never tried.
pub fn crack_default(user: &str, hash: &str) -> Option<String> {
    affordable(hash).ok()?;
    std::iter::once(user)
        .chain(DEFAULT_PASSWORDS.iter().copied())
        .find(|p| pwhash::unix::verify(p, hash))
        .map(str::to_string)
}

/// A budget of hash lines and time for default-password trials.
#[derive(Debug)]
pub struct CrackBudget {
    hashes: AtomicUsize,
    micros: AtomicUsize,
}

impl CrackBudget {
    pub const fn new(hashes: usize, time: Duration) -> Self {
        let micros = time.as_micros();
        CrackBudget {
            hashes: AtomicUsize::new(hashes),
            micros: AtomicUsize::new(if micros > usize::MAX as u128 {
                usize::MAX
            } else {
                micros as usize
            }),
        }
    }

    /// Reserve one hash line; false once the budget is used up.
    fn take(&self) -> bool {
        if self.micros.load(Ordering::Relaxed) == 0 {
            return false;
        }
        let mut left = self.hashes.load(Ordering::Relaxed);
        while left > 0 {
            match self.hashes.compare_exchange_weak(
                left,
                left - 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return true,
                Err(now) => left = now,
            }
        }
        false
    }

    fn spend(&self, d: Duration) {
        let used = usize::try_from(d.as_micros()).unwrap_or(usize::MAX).max(1);
        let mut left = self.micros.load(Ordering::Relaxed);
        while let Err(now) = self.micros.compare_exchange_weak(
            left,
            left.saturating_sub(used),
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            left = now;
        }
    }
}

/// Shared by every account database of one run.
static GLOBAL_CRACK_BUDGET: CrackBudget = CrackBudget::new(GLOBAL_CRACK_HASHES, GLOBAL_CRACK_TIME);

/// Per-file state of the default-password check.
struct Cracker<'a> {
    rel: &'a str,
    file: &'a CrackBudget,
    global: &'a CrackBudget,
    skipped_scheme: usize,
    skipped_cost: usize,
    skipped_budget: usize,
    first_skipped: Option<String>,
}

impl Cracker<'_> {
    fn try_defaults(&mut self, user: &str, hash: &str) -> Option<String> {
        match affordable(hash) {
            Ok(()) => {}
            Err(skip) => {
                // Junk in the password field is not worth a note; a real-looking hash is.
                if hash.starts_with('$') || hash.starts_with('_') {
                    match skip {
                        Skip::Scheme => self.skipped_scheme += 1,
                        Skip::Cost => self.skipped_cost += 1,
                    }
                    self.first_skipped.get_or_insert_with(|| user.to_string());
                }
                return None;
            }
        }
        if !self.file.take() || !self.global.take() {
            self.skipped_budget += 1;
            return None;
        }
        let start = Instant::now();
        let found = crack_default(user, hash);
        let spent = start.elapsed();
        self.file.spend(spent);
        self.global.spend(spent);
        found
    }

    fn notes(&self, out: &mut Sink) {
        let rel = self.rel;
        let first = self.first_skipped.as_deref().unwrap_or("");
        if self.skipped_cost > 0 {
            out.note(format!(
                "{rel}: default-password check skipped for {} account(s): hash work factor \
                 above the limit (first: '{first}')",
                self.skipped_cost
            ));
        }
        if self.skipped_scheme > 0 {
            out.note(format!(
                "{rel}: default-password check skipped for {} account(s): hash scheme is \
                 not on the allow-list (first: '{first}')",
                self.skipped_scheme
            ));
        }
        if self.skipped_budget > 0 {
            out.note(format!(
                "{rel}: default-password check skipped for {} account(s): attempt/time \
                 budget exhausted ({FILE_CRACK_HASHES} hashes per file, \
                 {GLOBAL_CRACK_HASHES} per run)",
                self.skipped_budget
            ));
        }
    }
}

fn check_hash(
    line_no: usize,
    user: &str,
    hash: &str,
    in_passwd: bool,
    nologin: bool,
    cracker: &mut Cracker,
    out: &mut Sink,
) {
    let rel = cracker.rel;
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
    if let Some(pw) = cracker.try_defaults(user, hash) {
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

fn check_account_db(ctx: &FileCtx, kind: &str, out: &mut Sink) {
    let file = CrackBudget::new(FILE_CRACK_HASHES, FILE_CRACK_TIME);
    check_account_db_with(ctx, kind, out, &file, &GLOBAL_CRACK_BUDGET);
}

fn check_account_db_with(
    ctx: &FileCtx,
    kind: &str,
    out: &mut Sink,
    file: &CrackBudget,
    global: &CrackBudget,
) {
    let mut cracker = Cracker {
        rel: ctx.rel,
        file,
        global,
        skipped_scheme: 0,
        skipped_cost: 0,
        skipped_budget: 0,
        first_skipped: None,
    };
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
            check_hash(no, user, hash, true, nologin, &mut cracker, out);
        } else {
            check_hash(no, user, hash, false, false, &mut cracker, out);
        }
    }
    cracker.notes(out);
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

fn check_hardcoded(ctx: &FileCtx, out: &mut Sink) {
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

pub fn check(ctx: &FileCtx, out: &mut Sink) {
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
        let mut out = Sink::new();
        check(&ctx, &mut out);
        out.into_findings()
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

    #[test]
    fn only_bounded_hash_schemes_are_affordable() {
        for ok in [
            "$1$abcdefgh$0123456789012345678901",
            "$6$saltsalt$abc",
            "$5$rounds=5000$saltsalt$abc",
            "$2b$08$abcdefghijklmnopqrstuuabcdefghijklmnopqrstuvwxyz01234",
            "$sha1$24680$saltsalt$abcdefghijklmnopqrstuvwxyz01",
            "_J9..saltabcdefghijk",
            "abJnggxhB/yzI",
        ] {
            assert_eq!(affordable(ok), Ok(()), "{ok}");
        }
        for costly in [
            "$6$rounds=999999999$saltsalt$abc",
            "$5$rounds=x$saltsalt$abc",
            "$2b$31$abcdefghijklmnopqrstuuabcdefghijklmnopqrstuvwxyz01234",
            "$2a$$x",
            "$sha1$4000000000$saltsalt$abcdefghijklmnopqrstuvwxyz01",
            "$sha1$$x",
            "_zzzzsaltabcdefghijk",
        ] {
            assert_eq!(affordable(costly), Err(Skip::Cost), "{costly}");
        }
        for other in [
            "$y$j9T$salt$hash",
            "$7$x",
            "$md5,rounds=9$x$y",
            "_short",
            "junk",
            "",
        ] {
            assert_eq!(affordable(other), Err(Skip::Scheme), "{other}");
        }
        assert_eq!(crack_default("root", "_zzzzsaltabcdefghijk"), None);
    }

    #[test]
    fn skipped_hashes_are_reported_as_notes() {
        let ctx = FileCtx::new(
            "/etc/shadow",
            b"root:$sha1$4000000000$saltsalt$abcdefghijklmnopqrstuvwxyz01:1::::::\n\
              op:$y$j9T$salt$hash:1::::::\nbin:*:1::::::\njunk:zz:1::::::\n",
        );
        let mut out = Sink::new();
        check(&ctx, &mut out);
        let (findings, notes) = out.finish();
        assert!(findings.is_empty(), "{findings:?}");
        assert_eq!(notes.len(), 2, "{notes:?}");
        assert!(notes[0].contains("work factor above the limit (first: 'root')"));
        assert!(notes[1].contains("not on the allow-list"));
    }

    #[test]
    #[allow(deprecated)]
    fn crack_budgets_limit_the_number_of_hashes_tried() {
        let hash = pwhash::unix_crypt::hash_with("ab", "admin").unwrap();
        let shadow: String = (0..5).map(|i| format!("u{i}:{hash}:1::::::\n")).collect();
        let ctx = FileCtx::new("/etc/shadow", shadow.as_bytes());
        let count = |file: &CrackBudget, global: &CrackBudget| {
            let mut out = Sink::new();
            check_account_db_with(&ctx, "shadow", &mut out, file, global);
            let (f, notes) = out.finish();
            (
                f.iter().filter(|f| f.rule_id == "CRED-004").count(),
                notes.join("\n"),
            )
        };
        let big = || CrackBudget::new(100, Duration::from_secs(60));
        assert_eq!(count(&big(), &big()).0, 5);
        // Per-file limit.
        let (n, notes) = count(&CrackBudget::new(2, Duration::from_secs(60)), &big());
        assert_eq!(n, 2);
        assert!(
            notes.contains("skipped for 3 account(s): attempt/time budget"),
            "{notes}"
        );
        // Run-wide limit, shared by several files.
        let global = CrackBudget::new(7, Duration::from_secs(60));
        assert_eq!(count(&big(), &global).0, 5);
        assert_eq!(count(&big(), &global).0, 2);
        // Time budget.
        assert_eq!(count(&CrackBudget::new(100, Duration::ZERO), &big()).0, 0);
    }
}
