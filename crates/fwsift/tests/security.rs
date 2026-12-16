//! Regression tests for hostile firmware content: the scanned tree is untrusted, so it
//! must not be able to hang the scan, exhaust memory, forge report lines or leak secrets.

use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_fwsift"))
}

fn write(root: &Path, rel: &str, content: &[u8]) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, content).unwrap();
}

/// Run a command, killing it (and failing the test) if it is still running at the deadline.
fn run_within(mut cmd: Command, limit: Duration) -> Output {
    let out_file = tempfile::NamedTempFile::new().unwrap();
    let mut child = cmd
        .stdout(Stdio::from(out_file.reopen().unwrap()))
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let start = Instant::now();
    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        if start.elapsed() > limit {
            let _ = child.kill();
            let _ = child.wait();
            panic!("command still running after {limit:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let mut out = child.wait_with_output().unwrap();
    out.stdout = fs::read(out_file.path()).unwrap();
    out
}

fn json_of(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON ({e}); stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn all_formats(root: &Path) -> Vec<String> {
    [
        vec!["--no-color", "--all", "--min-severity", "info"],
        vec!["--json"],
        vec!["--sarif"],
    ]
    .iter()
    .map(|args| {
        let out = bin().arg(root).args(args).output().unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stdout).unwrap()
    })
    .collect()
}

#[test]
fn expensive_password_hashes_are_skipped_and_reported() {
    let fx = tempfile::tempdir().unwrap();
    write(
        fx.path(),
        "etc/shadow",
        b"root:$sha1$4000000000$saltsalt$abcdefghijklmnopqrstuvwxyz01:1::::::\n\
          admin:_zzzzsaltabcdefghijk:1::::::\n\
          svc:$6$rounds=999999999$saltsalt$abc:1::::::\n\
          op:$2b$31$abcdefghijklmnopqrstuuabcdefghijklmnopqrstuvwxyz01234:1::::::\n",
    );
    let mut cmd = bin();
    cmd.arg(fx.path()).arg("--json");
    let out = run_within(cmd, Duration::from_secs(20));
    assert!(out.status.success());
    let v = json_of(&out);
    let notes = v["notes"].to_string();
    assert!(
        notes.contains("/etc/shadow") && notes.contains("default-password check skipped"),
        "{notes}"
    );
}

#[test]
fn findings_are_capped_per_rule_and_file() {
    let fx = tempfile::tempdir().unwrap();
    let shadow: String = (0..5000).map(|i| format!("u{i}::1::::::\n")).collect();
    write(fx.path(), "etc/shadow", shadow.as_bytes());
    for fmt in ["--json", "--sarif"] {
        let out = bin().arg(fx.path()).arg(fmt).output().unwrap();
        assert!(out.status.success());
        let v = json_of(&out);
        let items = if fmt == "--json" {
            v["findings"].as_array().unwrap().clone()
        } else {
            v["runs"][0]["results"].as_array().unwrap().clone()
        };
        assert!(items.len() <= 101, "{fmt}: {} findings", items.len());
        let text = v.to_string();
        assert!(text.contains("4900 more"), "{fmt}: no suppression summary");
    }
}

#[test]
fn human_report_escapes_control_characters() {
    let fx = tempfile::tempdir().unwrap();
    write(
        fx.path(),
        "etc/passwd",
        b"ro\x1b]0;TITLE\x07\x1b[2Jot::0:0::/:/bin/sh\n\xc2\x9bx::0:0::/:/bin/sh\n",
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let name = "etc/x\x1b[2A\nCRITICAL CRED-001  forged line";
        write(fx.path(), name, b"x");
        fs::set_permissions(fx.path().join(name), fs::Permissions::from_mode(0o666)).unwrap();
    }
    let out = bin()
        .arg(fx.path())
        .args(["--no-color", "--all"])
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(!text.contains('\x1b') && !text.contains('\x07') && !text.contains('\u{9b}'));
    assert!(text.contains("ro\\x1b]0;TITLE\\x07\\x1b[2Jot"), "{text}");
    assert!(text.contains("\\x9b"), "{text}");
    assert!(
        !text
            .lines()
            .any(|l| l.starts_with("CRITICAL CRED-001  forged")),
        "{text}"
    );
    #[cfg(unix)]
    assert!(text.contains("/etc/x\\x1b[2A\\x0aCRITICAL"), "{text}");
}

#[test]
fn secrets_in_evidence_are_redacted_in_every_format() {
    let fx = tempfile::tempdir().unwrap();
    write(
        fx.path(),
        "etc/init.d/S99fetch",
        b"#!/bin/sh\n\
          curl -k -u admin:SuperSecretPw99 https://u.example/fw.bin\n\
          wget http://bob:Hunter2Hunter2@u.example/fw.bin\n\
          wget --no-check-certificate --password=WgetPassw0rdX https://u.example/a\n\
          curl --insecure -H x https://u.example/b?api_token=Tok3nValue123456\n\
          telnetd -l /bin/sh -p 2323 & mqtt_psk=PskValue987654\n",
    );
    write(
        fx.path(),
        "boot/cmdline.txt",
        b"console=ttyS0,115200 wifi_psk=CmdlinePsk4242 root=/dev/mtdblock2\n",
    );
    for text in all_formats(fx.path()) {
        for secret in [
            "SuperSecretPw99",
            "Hunter2Hunter2",
            "WgetPassw0rdX",
            "Tok3nValue123456",
            "PskValue987654",
            "CmdlinePsk4242",
        ] {
            assert!(!text.contains(secret), "{secret} leaked:\n{text}");
        }
        // Enough context is kept to find the line.
        assert!(text.contains("u.example/fw.bin"), "{text}");
        assert!(text.contains("curl -k -u admin:***"), "{text}");
        assert!(text.contains("console=ttyS0,115200"), "{text}");
    }
}

#[cfg(unix)]
#[test]
fn sarif_uris_are_percent_encoded() {
    let fx = tempfile::tempdir().unwrap();
    let cert = b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
    write(fx.path(), "etc/a%2e%2e b#c?d\n\u{e9}.crt", cert);
    let out = bin().arg(fx.path()).arg("--sarif").output().unwrap();
    let v = json_of(&out);
    let uris: Vec<&str> = v["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].as_str())
        .collect();
    assert_eq!(uris, vec!["etc/a%252e%252e%20b%23c%3Fd%0A%C3%A9.crt"]);
}

#[test]
fn reports_do_not_contain_the_absolute_scan_path_by_default() {
    let parent = tempfile::tempdir().unwrap();
    write(parent.path(), "fw/etc/shadow", b"root::1::::::\n");
    let abs = parent.path().canonicalize().unwrap();
    let abs = abs.to_string_lossy();
    let leaf = parent.path().file_name().unwrap().to_string_lossy();
    for fmt in ["--json", "--sarif", "--no-color"] {
        let out = bin()
            .current_dir(parent.path())
            .arg("fw")
            .arg(fmt)
            .output()
            .unwrap();
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(
            !text.contains(leaf.as_ref()),
            "{fmt} leaks the path:\n{text}"
        );
        assert!(!text.contains("originalUriBaseIds"), "{text}");
    }
    let out = bin()
        .current_dir(parent.path())
        .args(["fw", "--json"])
        .output()
        .unwrap();
    assert_eq!(json_of(&out)["rootfs"], "fw");

    // Opt back in for consumers that need to resolve the artifact URIs.
    let out = bin()
        .current_dir(parent.path())
        .args(["fw", "--sarif", "--absolute-paths"])
        .output()
        .unwrap();
    assert!(out.status.success(), "--absolute-paths is not accepted");
    let v = json_of(&out);
    let base = v["runs"][0]["originalUriBaseIds"]["ROOTFS"]["uri"]
        .as_str()
        .unwrap();
    assert!(
        base.starts_with("file://") && base.ends_with("/fw/"),
        "{base}"
    );
    if cfg!(unix) {
        assert!(base.contains(abs.as_ref()), "{base}");
    }
}
