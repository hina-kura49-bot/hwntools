//! End-to-end tests: build a small synthetic firmware tree, run the binary.

use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::Command;

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_fwsift"))
}

fn write(root: &Path, rel: &str, content: &[u8]) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, content).unwrap();
}

/// A tiny "vulnerable router" rootfs. Everything is synthetic.
fn fixture() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let r = dir.path();
    write(
        r,
        "etc/shadow",
        b"root::18000:0:99999:7:::\nnobody:*:18000:::::::\n",
    );
    write(r, "etc/passwd", b"root:x:0:0:root:/root:/bin/sh\n");
    write(
        r,
        "etc/inittab",
        b"::sysinit:/etc/init.d/rcS\nttyS0::respawn:-/bin/sh\n",
    );
    write(
        r,
        "etc/init.d/rcS",
        b"#!/bin/sh\nmount -a\n/usr/sbin/telnetd &\n",
    );
    write(
        r,
        "usr/sbin/fw_update.sh",
        b"#!/bin/sh\nwget -O /tmp/fw http://fw.example.invalid/latest.bin\nmtd write /tmp/fw firmware\n",
    );
    write(
        r,
        "etc/lighttpd/server.pem",
        b"-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEA\n-----END PRIVATE KEY-----\n",
    );
    write(
        r,
        "etc/cloud.conf",
        b"aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n",
    );
    let mut busybox = b"\x7fELF\x01\x01\x01\x00".to_vec();
    busybox.extend_from_slice(b"BusyBox v1.24.1 (2017-01-01 00:00:00 UTC) multi-call binary");
    write(r, "bin/busybox", &busybox);
    fs::create_dir_all(r.join("lib/modules/4.4.60")).unwrap();
    dir
}

fn rule_ids(json: &Value) -> Vec<String> {
    json["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule_id"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn json_report_contains_expected_rules() {
    let fx = fixture();
    let out = bin().arg(fx.path()).arg("--json").output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    let ids = rule_ids(&v);
    for want in [
        "CRED-001", "SVC-001", "SVC-006", "UPD-001", "UPD-003", "KEY-001", "KEY-003", "COMP-001",
    ] {
        assert!(ids.iter().any(|i| i == want), "missing {want} in {ids:?}");
    }
    let comps: Vec<String> = v["components"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            format!(
                "{}@{}",
                c["name"].as_str().unwrap(),
                c["version"].as_str().unwrap()
            )
        })
        .collect();
    assert_eq!(comps, vec!["busybox@1.24.1", "linux@4.4.60"]);
    // Secrets never appear in full in the report.
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(!text.contains("AKIAIOSFODNN7EXAMPLE"));
}

#[test]
fn fail_on_controls_exit_code() {
    let fx = fixture();
    let st = bin()
        .arg(fx.path())
        .args(["--fail-on", "critical", "-o"])
        .arg(fx.path().join("r.txt"))
        .status()
        .unwrap();
    assert_eq!(st.code(), Some(1));
    let clean = tempfile::tempdir().unwrap();
    write(clean.path(), "etc/hostname", b"cam\n");
    let st = bin()
        .arg(clean.path())
        .args(["--fail-on", "low"])
        .output()
        .unwrap();
    assert_eq!(st.status.code(), Some(0));
}

#[test]
fn sarif_and_sbom_outputs() {
    let fx = fixture();
    let outdir = tempfile::tempdir().unwrap();
    let sbom = outdir.path().join("sbom.cdx.json");
    let out = bin()
        .arg(fx.path())
        .arg("--sarif")
        .arg("--sbom")
        .arg(&sbom)
        .output()
        .unwrap();
    assert!(out.status.success());
    let sarif: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    assert!(!sarif["runs"][0]["results"].as_array().unwrap().is_empty());
    let bom: Value = serde_json::from_slice(&fs::read(&sbom).unwrap()).unwrap();
    assert_eq!(bom["bomFormat"], "CycloneDX");
    assert_eq!(bom["components"].as_array().unwrap().len(), 2);
}

#[test]
fn human_report_mentions_findings() {
    let fx = fixture();
    let out = bin().arg(fx.path()).arg("--no-color").output().unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("CRITICAL CRED-001"));
    assert!(text.contains("/etc/inittab:2"));
    assert!(text.contains("Components (SBOM)"));
}

#[cfg(unix)]
#[test]
fn symlinks_are_not_followed_outside_the_root() {
    let outside = tempfile::tempdir().unwrap();
    write(
        outside.path(),
        "secret.pem",
        b"-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n",
    );
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("etc")).unwrap();
    std::os::unix::fs::symlink(
        outside.path().join("secret.pem"),
        root.path().join("etc/key.pem"),
    )
    .unwrap();
    std::os::unix::fs::symlink(outside.path(), root.path().join("escape")).unwrap();
    let out = bin().arg(root.path()).arg("--json").output().unwrap();
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(rule_ids(&v).is_empty(), "{:?}", rule_ids(&v));
    assert_eq!(v["stats"]["symlinks"], 2);
}

#[cfg(unix)]
#[test]
fn permission_checks() {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir().unwrap();
    write(root.path(), "bin/su", b"x");
    write(root.path(), "etc/config", b"x");
    fs::set_permissions(
        root.path().join("bin/su"),
        fs::Permissions::from_mode(0o4755),
    )
    .unwrap();
    fs::set_permissions(
        root.path().join("etc/config"),
        fs::Permissions::from_mode(0o666),
    )
    .unwrap();
    let out = bin().arg(root.path()).arg("--json").output().unwrap();
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    let ids = rule_ids(&v);
    assert!(ids.contains(&"PERM-001".to_string()));
    assert!(ids.contains(&"PERM-002".to_string()));
}

#[test]
fn raw_image_mode_reports_signatures() {
    let dir = tempfile::tempdir().unwrap();
    let mut img = vec![0xffu8; 0x200];
    img.extend_from_slice(b"bootargs=console=ttyS1,115200 root=/dev/mtdblock5\0");
    img.resize(0x1000, 0xff);
    img.extend_from_slice(&[0xfd, b'7', b'z', b'X', b'Z', 0, 0, 4]);
    img.extend(vec![0u8; 64]);
    let path = dir.path().join("fw.bin");
    fs::write(&path, &img).unwrap();
    let out = bin().arg(&path).arg("--json").output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["signatures"][0]["kind"], "xz");
    assert_eq!(v["signatures"][0]["offset"], 0x1000);
    assert!(rule_ids(&v).contains(&"SVC-007".to_string()));
}

#[test]
fn rootfs_plus_image() {
    let fx = fixture();
    let outdir = tempfile::tempdir().unwrap();
    let img = outdir.path().join("fw-with-uboot.bin");
    fs::write(&img, b"\0\0U-Boot 2014.07 (Jan 01 2019 - 00:00:00)\0").unwrap();
    let out = bin()
        .arg(fx.path())
        .arg("--image")
        .arg(&img)
        .arg("--json")
        .output()
        .unwrap();
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    let names: Vec<&str> = v["components"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["name"].as_str().unwrap())
        .collect();
    assert!(
        names.contains(&"u-boot") && names.contains(&"busybox"),
        "{names:?}"
    );
}

#[test]
fn list_rules_and_bad_input() {
    let out = bin().arg("--list-rules").output().unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("CRED-001") && text.contains("AI-002"));
    let out = bin().arg("/definitely/not/here").output().unwrap();
    assert_eq!(out.status.code(), Some(2));
}
