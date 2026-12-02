//! Static registry of every rule fwsift can emit.

use crate::finding::Severity;
use serde::Serialize;

#[derive(Debug, Clone, Copy, Serialize)]
pub struct Rule {
    pub id: &'static str,
    pub category: &'static str,
    pub severity: Severity,
    pub title: &'static str,
    pub description: &'static str,
}

const fn r(
    id: &'static str,
    category: &'static str,
    severity: Severity,
    title: &'static str,
    description: &'static str,
) -> Rule {
    Rule {
        id,
        category,
        severity,
        title,
        description,
    }
}

use Severity::*;

pub static RULES: &[Rule] = &[
    // Credentials
    r("CRED-001", "credentials", Critical, "Account without password",
      "An account in /etc/shadow or /etc/passwd has an empty password field, so anyone can log in as that user."),
    r("CRED-002", "credentials", High, "Password hash stored in /etc/passwd",
      "/etc/passwd is world-readable; a hash stored there instead of /etc/shadow can be cracked offline by any local user."),
    r("CRED-003", "credentials", Medium, "Weak password hash algorithm",
      "The hash uses DES crypt or MD5 crypt, both of which are fast to brute-force."),
    r("CRED-004", "credentials", Critical, "Known default password",
      "The password hash matches an entry from fwsift's built-in list of vendor/IoT default passwords (e.g. Mirai's list)."),
    r("CRED-005", "credentials", High, "Non-root account with UID 0",
      "An account other than root has UID 0 and therefore full root privileges."),
    r("CRED-006", "credentials", Medium, "Hardcoded password in script or config",
      "A script or configuration file assigns a literal password value (heuristic, may include false positives)."),
    // Keys and secrets
    r("KEY-001", "secrets", High, "Private key embedded in firmware",
      "A PEM or DER private key is shipped in the image; every unit running this firmware shares it."),
    r("KEY-002", "secrets", High, "SSH host key baked into image",
      "SSH host keys are pre-generated in the image instead of on first boot, so all units share one identity (enables MITM). Compare the fingerprint across images/units."),
    r("KEY-003", "secrets", High, "API token or cloud credential",
      "A string matches a well-known token format (AWS, GitHub, Slack, Google, Stripe, ...)."),
    r("KEY-004", "secrets", Info, "Certificate embedded",
      "An X.509 certificate is present. Usually benign (CA bundles), listed for review of pinned or self-signed certificates."),
    // Debug / remote access
    r("SVC-001", "services", High, "Telnet daemon started at boot",
      "telnetd/utelnetd is launched from an init script, inittab, inetd or systemd unit; telnet is unauthenticated or cleartext."),
    r("SVC-002", "services", Low, "SSH daemon started at boot",
      "dropbear or sshd is launched at boot. Often intentional; verify it is needed and that credentials/keys are per-unit."),
    r("SVC-003", "services", High, "Android debug bridge (adbd) started",
      "adbd is launched at boot, typically giving a root shell over USB or TCP."),
    r("SVC-004", "services", High, "gdbserver started",
      "gdbserver is launched at boot, allowing remote debugging and code execution."),
    r("SVC-005", "services", Critical, "Network shell listener (bind shell)",
      "A netcat/socat listener executes a shell, i.e. an unauthenticated backdoor."),
    r("SVC-006", "services", High, "Serial console shell without authentication",
      "A getty/shell on a UART console is configured with autologin or spawns /bin/sh directly, giving a root shell to anyone with physical access."),
    r("SVC-007", "services", Low, "Kernel console on serial port",
      "Boot arguments contain console=ttyS*/ttyAMA*/..., so the UART exposes kernel logs and often a login prompt. Raised to high when init=/bin/sh or single-user mode is set."),
    // Insecure update
    r("UPD-001", "update", Medium, "Download over cleartext protocol",
      "A script downloads data with wget/curl/tftp over http://, ftp:// or tftp, allowing tampering on the network path."),
    r("UPD-002", "update", High, "TLS certificate verification disabled",
      "curl -k/--insecure or wget --no-check-certificate disables server authentication."),
    r("UPD-003", "update", Medium, "Firmware flashed without apparent signature check",
      "A script writes to flash (mtd, flashcp, nandwrite, sysupgrade, dd to /dev/mtd*) and contains no recognisable signature verification (heuristic)."),
    // Components
    r("COMP-001", "components", Medium, "Component older than baseline",
      "A detected component version is older than fwsift's offline baseline of maintained releases (see README for the table and its date)."),
    r("COMP-002", "components", High, "Known vulnerabilities (OSV)",
      "api.osv.dev reports published vulnerabilities for this component version (only with --osv)."),
    // ELF hardening
    r("ELF-001", "hardening", Medium, "Executable stack (no NX)",
      "The ELF has no PT_GNU_STACK header or marks the stack executable."),
    r("ELF-002", "hardening", Low, "Executable not position independent (no PIE)",
      "The executable is ET_EXEC, so ASLR cannot randomise its base address."),
    r("ELF-003", "hardening", Low, "No RELRO",
      "No PT_GNU_RELRO segment: the GOT stays writable for the whole process lifetime."),
    r("ELF-004", "hardening", Low, "No stack canary",
      "No __stack_chk_fail/__stack_chk_guard import; the binary was likely built without -fstack-protector. Unknown for static binaries."),
    r("ELF-005", "hardening", Info, "Binary not stripped",
      "The ELF still has a .symtab section, which eases reverse engineering."),
    r("ELF-006", "hardening", Low, "RPATH/RUNPATH set",
      "The binary embeds a library search path. Raised to medium if it points at a writable or relative location."),
    // Filesystem
    r("PERM-001", "filesystem", Medium, "World-writable file",
      "A regular file or non-sticky directory is writable by every user. Depends on the extractor preserving modes."),
    r("PERM-002", "filesystem", Medium, "Setuid/setgid binary",
      "The file has the setuid (medium) or setgid (low) bit. Review whether elevated privileges are required."),
    // AI models
    r("AI-001", "ai-models", Medium, "Plaintext AI model file",
      "An on-device ML model (.tflite, .onnx, .rknn, .kmodel, .engine, .pt, ...) is stored unencrypted and can be extracted and reused."),
    r("AI-002", "ai-models", Info, "AI model appears encrypted or compressed",
      "A model file has near-maximal entropy and no known header, suggesting encryption (heuristic)."),
];

/// Look up a rule by id. Panics on unknown ids, which is a programming error.
pub fn rule(id: &str) -> &'static Rule {
    RULES
        .iter()
        .find(|r| r.id == id)
        .unwrap_or_else(|| panic!("unknown rule id {id}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn rule_ids_are_unique() {
        let mut seen = HashSet::new();
        for r in RULES {
            assert!(seen.insert(r.id), "duplicate rule id {}", r.id);
        }
    }

    #[test]
    fn lookup_works() {
        assert_eq!(rule("CRED-001").severity, Severity::Critical);
    }
}
