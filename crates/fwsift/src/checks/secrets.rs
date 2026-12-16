//! KEY-*: embedded private keys, SSH host keys, certificates and API tokens.

use super::FileCtx;
use crate::finding::{redact, Finding, Severity, Sink};
use crate::util::{extension, file_name, sha256_hex};
use regex::bytes::Regex;
use std::sync::LazyLock;

static PEM_PRIVATE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"-----BEGIN ((?:RSA |EC |DSA |OPENSSH |ENCRYPTED |ED25519 )?PRIVATE KEY)-----")
        .unwrap()
});
static PEM_CERT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"-----BEGIN (?:X509 |TRUSTED )?CERTIFICATE-----").unwrap());

struct TokenPattern {
    name: &'static str,
    re: Regex,
    severity: Severity,
}

static TOKENS: LazyLock<Vec<TokenPattern>> = LazyLock::new(|| {
    let t = |name, re: &str, severity| TokenPattern {
        name,
        re: Regex::new(re).unwrap(),
        severity,
    };
    vec![
        t(
            "AWS access key id",
            r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
            Severity::High,
        ),
        t(
            "AWS secret access key",
            r"(?i)aws_secret_access_key\s*[=:]\s*[A-Za-z0-9/+=]{40}",
            Severity::High,
        ),
        t(
            "GitHub token",
            r"\bgh[pousr]_[A-Za-z0-9]{36}\b",
            Severity::High,
        ),
        t(
            "GitHub fine-grained token",
            r"\bgithub_pat_[A-Za-z0-9_]{22,}",
            Severity::High,
        ),
        t(
            "GitLab token",
            r"\bglpat-[A-Za-z0-9_-]{20}\b",
            Severity::High,
        ),
        t(
            "Slack token",
            r"\bxox[baprs]-[0-9A-Za-z-]{10,}",
            Severity::High,
        ),
        t(
            "Slack webhook",
            r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+",
            Severity::Medium,
        ),
        t(
            "Google API key",
            r"\bAIza[0-9A-Za-z_-]{35}",
            Severity::Medium,
        ),
        t(
            "Stripe live key",
            r"\b[sr]k_live_[0-9a-zA-Z]{24,}",
            Severity::High,
        ),
        t(
            "OpenAI API key",
            r"\bsk-(?:proj-)?[A-Za-z0-9_-]{40,}",
            Severity::High,
        ),
        t(
            "Azure storage account key",
            r"AccountKey=[A-Za-z0-9+/]{86}==",
            Severity::High,
        ),
        t(
            "JSON Web Token",
            r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
            Severity::Medium,
        ),
    ]
});

/// 1-based line number for text files, otherwise None (offset is reported instead).
fn locate(ctx: &FileCtx, offset: usize) -> (Option<usize>, String) {
    if ctx.is_text {
        let line = ctx.data[..offset].iter().filter(|&&b| b == b'\n').count() + 1;
        (Some(line), String::new())
    } else {
        (None, format!(" at offset 0x{offset:x}"))
    }
}

fn is_host_key_path(rel: &str) -> bool {
    let name = file_name(rel);
    if name.ends_with(".pub") {
        return false;
    }
    (name.starts_with("ssh_host_") && name.ends_with("_key"))
        || (name.starts_with("dropbear_") && name.contains("host_key"))
        || (rel.contains("/dropbear/") && name.contains("host_key"))
}

fn is_ca_bundle_path(rel: &str) -> bool {
    rel.starts_with("/etc/ssl/certs/")
        || rel.contains("/ca-certificates/")
        || rel.contains("ca-bundle")
        || file_name(rel).starts_with("ca-certificates")
        || rel.contains("/certifi/")
}

/// Very small DER sniffing for unencrypted private keys at the start of a file.
fn der_private_key_kind(data: &[u8]) -> Option<&'static str> {
    if data.len() < 16 || data.len() > 16 * 1024 || data[0] != 0x30 {
        return None;
    }
    // Parse the outer SEQUENCE length and require it to cover the whole file.
    let (len, hdr) = match data[1] {
        n if n < 0x80 => (n as usize, 2),
        0x81 => (data[2] as usize, 3),
        0x82 => (((data[2] as usize) << 8) | data[3] as usize, 4),
        _ => return None,
    };
    if hdr + len != data.len() {
        return None;
    }
    let body = &data[hdr..];
    if body.starts_with(&[0x02, 0x01, 0x00, 0x02]) {
        return Some("RSA (PKCS#1, DER)");
    }
    if body.starts_with(&[0x02, 0x01, 0x00, 0x30]) {
        return Some("PKCS#8 (DER)");
    }
    if body.starts_with(&[0x02, 0x01, 0x01, 0x04]) {
        return Some("EC (SEC1, DER)");
    }
    None
}

pub fn check(ctx: &FileCtx, out: &mut Sink) {
    let host_key = is_host_key_path(ctx.rel);
    if host_key && !ctx.data.is_empty() {
        let fp = sha256_hex(ctx.data);
        out.push(
            Finding::new(
                "KEY-002",
                ctx.rel,
                "SSH host private key is pre-generated in the image; all units share it",
            )
            .evidence(format!("sha256(file)={}", &fp[..32])),
        );
    }

    if !host_key {
        // PEM private keys (text or embedded in binaries).
        let mut seen = 0usize;
        let mut first = None;
        for m in PEM_PRIVATE.captures_iter(ctx.data) {
            seen += 1;
            if first.is_none() {
                first = Some((
                    m.get(0).unwrap().start(),
                    String::from_utf8_lossy(&m[1]).to_string(),
                ));
            }
        }
        if let Some((off, kind)) = first {
            let (line, at) = locate(ctx, off);
            let encrypted = kind.starts_with("ENCRYPTED")
                || ctx
                    .data
                    .windows(b"Proc-Type: 4,ENCRYPTED".len())
                    .any(|w| w == b"Proc-Type: 4,ENCRYPTED");
            let mut msg = format!("{kind} found{at}");
            if seen > 1 {
                msg.push_str(&format!(" ({seen} private keys in this file)"));
            }
            let mut f =
                Finding::new("KEY-001", ctx.rel, msg).evidence(format!("-----BEGIN {kind}-----"));
            if let Some(l) = line {
                f = f.line(l);
            }
            if encrypted {
                f = f.severity(Severity::Medium);
                f.message.push_str(
                    "; key is passphrase-encrypted (passphrase is often in the firmware too)",
                );
            }
            out.push(f);
        } else if matches!(
            extension(ctx.rel).as_deref(),
            Some("der" | "key" | "pk8" | "p8" | "priv" | "bin")
        ) || !ctx.is_text
        {
            if let Some(kind) = der_private_key_kind(ctx.data) {
                out.push(
                    Finding::new("KEY-001", ctx.rel, format!("{kind} private key"))
                        .evidence(format!("sha256(file)={}", &sha256_hex(ctx.data)[..32])),
                );
            }
        }
    }

    // Certificates: one info finding per file, skipping system CA bundles.
    if !is_ca_bundle_path(ctx.rel) {
        let certs: Vec<_> = PEM_CERT.find_iter(ctx.data).collect();
        if let Some(first) = certs.first() {
            let (line, at) = locate(ctx, first.start());
            let mut f = Finding::new(
                "KEY-004",
                ctx.rel,
                format!("{} PEM certificate(s){at}", certs.len()),
            );
            if let Some(l) = line {
                f = f.line(l);
            }
            out.push(f);
        }
    }

    // API tokens.
    for tp in TOKENS.iter() {
        if let Some(m) = tp.re.find(ctx.data) {
            let (line, at) = locate(ctx, m.start());
            let value = String::from_utf8_lossy(m.as_bytes());
            let mut f = Finding::new("KEY-003", ctx.rel, format!("{}{at}", tp.name))
                .severity(tp.severity)
                .evidence(redact(&value));
            if let Some(l) = line {
                f = f.line(l);
            }
            out.push(f);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(rel: &str, data: &[u8]) -> Vec<Finding> {
        let ctx = FileCtx::new(rel, data);
        let mut out = Sink::new();
        check(&ctx, &mut out);
        out.into_findings()
    }

    const FAKE_PEM: &str = "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu\n-----END RSA PRIVATE KEY-----\n";

    #[test]
    fn pem_private_key_in_text_file() {
        let data = format!("# server key\n{FAKE_PEM}");
        let f = run("/etc/lighttpd/server.pem", data.as_bytes());
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "KEY-001");
        assert_eq!(f[0].line, Some(2));
        assert_eq!(f[0].severity, Severity::High);
    }

    #[test]
    fn pem_private_key_embedded_in_binary_reports_offset() {
        let mut data = b"\x7fELF\x00\x00\x00\x00junk".to_vec();
        data.extend_from_slice(FAKE_PEM.as_bytes());
        let f = run("/usr/bin/cloudd", &data);
        assert_eq!(f[0].rule_id, "KEY-001");
        assert!(f[0].message.contains("offset 0xc"), "{}", f[0].message);
        assert_eq!(f[0].line, None);
    }

    #[test]
    fn encrypted_key_is_medium() {
        let data =
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n";
        let f = run("/etc/key.pem", data.as_bytes());
        assert_eq!(f[0].severity, Severity::Medium);
    }

    #[test]
    fn ssh_host_keys_are_flagged_once_with_fingerprint() {
        let data =
            "-----BEGIN OPENSSH PRIVATE KEY-----\nb3Blbn\n-----END OPENSSH PRIVATE KEY-----\n";
        let f = run("/etc/ssh/ssh_host_ed25519_key", data.as_bytes());
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "KEY-002");
        assert!(f[0].evidence.as_ref().unwrap().starts_with("sha256(file)="));
        let f = run(
            "/etc/dropbear/dropbear_rsa_host_key",
            b"\x00\x00\x00\x07ssh-rsa\x00\x01",
        );
        assert_eq!(f[0].rule_id, "KEY-002");
        assert!(run("/etc/ssh/ssh_host_rsa_key.pub", b"ssh-rsa AAAA").is_empty());
    }

    #[test]
    fn der_rsa_key_is_detected() {
        // SEQUENCE(len 14) { INTEGER 0, INTEGER ... } padded to declared length
        let mut der = vec![0x30, 0x0e, 0x02, 0x01, 0x00, 0x02, 0x09];
        der.extend_from_slice(&[0x55; 9]);
        let f = run("/etc/device.key", &der);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "KEY-001");
        assert!(f[0].message.contains("PKCS#1"));
    }

    #[test]
    fn certificates_are_info_and_ca_bundles_skipped() {
        let cert = b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
        let f = run("/etc/cloud/ca.crt", cert);
        assert_eq!(f[0].rule_id, "KEY-004");
        assert_eq!(f[0].severity, Severity::Info);
        assert!(run("/etc/ssl/certs/ca-certificates.crt", cert).is_empty());
    }

    #[test]
    fn api_tokens_are_redacted() {
        let data =
            b"aws_key=AKIAIOSFODNN7EXAMPLE\ntoken=ghp_abcdefghijklmnopqrstuvwxyz0123456789\n";
        let f = run("/etc/cloud.conf", data);
        let tokens: Vec<_> = f.iter().filter(|f| f.rule_id == "KEY-003").collect();
        assert_eq!(tokens.len(), 2);
        assert_eq!(tokens[0].line, Some(1));
        assert_eq!(tokens[1].line, Some(2));
        for t in tokens {
            let ev = t.evidence.as_ref().unwrap();
            assert!(!ev.contains("EXAMPLE") && !ev.contains("6789"), "{ev}");
        }
    }

    #[test]
    fn plain_files_are_clean() {
        assert!(run("/etc/hostname", b"camera\n").is_empty());
    }
}
