//! UPD-*: insecure firmware/package update mechanisms (heuristic).

use super::FileCtx;
use crate::finding::{redact_secrets, truncate, Finding, Sink};
use crate::util::{extension, numbered_lines, strip_shell_comment};
use regex::Regex;
use std::sync::LazyLock;

static INSECURE_TLS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:curl\b[^|;&]*\s(?:-[a-zA-Z]*k[a-zA-Z]*\b|--insecure\b)|(?:wget|uclient-fetch)\b[^|;&]*--no-check-certificate)",
    )
    .unwrap()
});

static CLEARTEXT_FETCH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"\b(?:wget|curl|uclient-fetch|fetch|ftpget|lftp)\b[^|;&]*?\b((?:http|ftp)://[^\s"'|;&)]+)|\btftp\b[^|;&]*\s-[a-z]*g\b"#,
    )
    .unwrap()
});

static FLASH_WRITE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:mtd\s+(?:-\S+\s+)*write|flashcp|nandwrite|sysupgrade|flash_erase|mtd_write|ubiupdatevol|fw_upgrade|dd\b[^|;&]*\bof=/dev/(?:mtd|mmcblk|nand|ubi))",
    )
    .unwrap()
});

static SIGNATURE_CHECK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)openssl\s+(?:dgst|pkeyutl|rsautl|smime|cms)\b[^\n]*-verify|\busign\b|\bsignify\b|\bgpgv?\b[^\n]*--verify|\bgpgv\b|verify_?sig|check_?sig|signature|\becdsa|\bed25519|rsa_?verify|fwtool\s+-[a-z]*s|\bminisign\b|\bcosign\b",
    )
    .unwrap()
});

static UPDATE_HINT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)upgrade|update|firmware|fwup|\bota\b|flash").unwrap());

fn is_local_url(url: &str) -> bool {
    let host = url.split("://").nth(1).unwrap_or("");
    host.starts_with("localhost") || host.starts_with("127.") || host.starts_with("[::1]")
}

fn wants_scan(ctx: &FileCtx) -> bool {
    ctx.is_text
        && !ctx.rel.starts_with("/usr/share/doc")
        && !ctx.rel.starts_with("/usr/share/man")
        && (crate::util::is_script_like(ctx.rel, ctx.data)
            || matches!(
                extension(ctx.rel).as_deref(),
                Some("cgi" | "php" | "py" | "lua" | "pl" | "js" | "asp")
            ))
}

pub fn check(ctx: &FileCtx, out: &mut Sink) {
    if !wants_scan(ctx) {
        return;
    }
    let text = ctx.text();
    let mut first_flash: Option<(usize, String)> = None;
    let mut has_sig = false;
    for (no, raw) in numbered_lines(&text) {
        let line = strip_shell_comment(raw).trim();
        if line.is_empty() {
            continue;
        }
        if SIGNATURE_CHECK.is_match(line) {
            has_sig = true;
        }
        if INSECURE_TLS.is_match(line) {
            out.push(
                Finding::new("UPD-002", ctx.rel, "TLS certificate verification disabled")
                    .line(no)
                    .evidence(line),
            );
        }
        if let Some(c) = CLEARTEXT_FETCH.captures(line) {
            let url = c.get(1).map(|m| m.as_str()).unwrap_or("tftp");
            if !is_local_url(url) {
                out.push(
                    Finding::new(
                        "UPD-001",
                        ctx.rel,
                        format!(
                            "download over cleartext protocol ({})",
                            truncate(&redact_secrets(url), 160)
                        ),
                    )
                    .line(no)
                    .evidence(line),
                );
            }
        }
        if first_flash.is_none() && FLASH_WRITE.is_match(line) {
            first_flash = Some((no, line.to_string()));
        }
    }
    if let Some((no, line)) = first_flash {
        let update_context = UPDATE_HINT.is_match(ctx.rel) || UPDATE_HINT.is_match(&text);
        if update_context && !has_sig {
            out.push(
                Finding::new(
                    "UPD-003",
                    ctx.rel,
                    "script writes to flash but contains no recognisable signature verification (checksums such as md5sum do not count)",
                )
                .line(no)
                .evidence(line),
            );
        }
    }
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
    fn http_download_and_unsigned_flash() {
        let f = run(
            "/usr/sbin/fw_update.sh",
            "#!/bin/sh\nwget -O /tmp/fw.bin http://update.vendor.example/fw.bin\nmd5sum /tmp/fw.bin\nmtd -r write /tmp/fw.bin firmware\n",
        );
        assert_eq!(ids(&f), vec!["UPD-001", "UPD-003"]);
        assert_eq!(f[0].line, Some(2));
        assert_eq!(f[1].line, Some(4));
    }

    #[test]
    fn insecure_tls_flags() {
        let f = run(
            "/usr/bin/ota.sh",
            "#!/bin/sh\ncurl -fsSLk https://ota.example/fw -o /tmp/fw\nwget --no-check-certificate https://x.example/a\ncurl --insecure https://y.example/b\n",
        );
        assert_eq!(ids(&f), vec!["UPD-002", "UPD-002", "UPD-002"]);
    }

    #[test]
    fn signed_update_is_not_flagged() {
        let f = run(
            "/usr/sbin/upgrade.sh",
            "#!/bin/sh\ncurl -o /tmp/fw https://ota.example/fw\nopenssl dgst -sha256 -verify /etc/pub.pem -signature /tmp/fw.sig /tmp/fw || exit 1\nflashcp /tmp/fw /dev/mtd3\n",
        );
        assert!(f.is_empty(), "{f:?}");
    }

    #[test]
    fn localhost_and_https_are_fine() {
        let f = run(
            "/etc/init.d/S90check",
            "#!/bin/sh\nwget -q -O- http://127.0.0.1/status\ncurl -s https://api.example/ping\n",
        );
        assert!(f.is_empty(), "{f:?}");
    }

    #[test]
    fn tftp_get_is_cleartext() {
        let f = run(
            "/sbin/netboot.sh",
            "#!/bin/sh\ntftp -g -r fw.bin 192.168.1.2\n",
        );
        assert_eq!(ids(&f), vec!["UPD-001"]);
    }

    #[test]
    fn dd_to_mtd_in_update_script() {
        let f = run(
            "/usr/sbin/do_upgrade",
            "#!/bin/sh\n# firmware upgrade\ndd if=/tmp/up.img of=/dev/mtdblock4 bs=64k\n",
        );
        assert_eq!(ids(&f), vec!["UPD-003"]);
    }
}
