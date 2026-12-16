//! Regression tests for hostile inputs: files taken from an untrusted device must not be
//! able to hang the audit, exhaust memory, forge report lines or leak secrets.

use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!("bootlint-sec-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
    fn write(&self, name: &str, data: &[u8]) -> PathBuf {
        let p = self.0.join(name);
        std::fs::write(&p, data).unwrap();
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_bootlint"))
}

/// Run a command, killing it (and failing the test) if it is still running at the deadline.
fn run_within(dir: &TempDir, mut cmd: Command, limit: Duration) -> Output {
    let out_path = dir.0.join("stdout.capture");
    let out_file = std::fs::File::create(&out_path).unwrap();
    let mut child = cmd
        .stdout(Stdio::from(out_file))
        .stderr(Stdio::null())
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
    out.stdout = std::fs::read(&out_path).unwrap();
    let _ = std::fs::remove_file(&out_path);
    out
}

#[test]
fn variable_expansion_is_bounded() {
    // v0 -> 6 x v1 -> 6 x v2 ... eight levels deep: 6^8 copies of the leaf without a cap.
    let mut vars = std::collections::BTreeMap::new();
    for i in 0..8 {
        vars.insert(format!("v{i}"), format!("${{v{}}}", i + 1).repeat(6));
    }
    vars.insert("v8".to_string(), "A".repeat(64));
    let out = bootlint::env::expand("${v0}", &vars, 8);
    assert!(out.len() <= 70_000, "expanded to {} bytes", out.len());

    // Expansions that produce no output still count as work.
    vars.insert("v8".to_string(), String::new());
    let start = Instant::now();
    let _ = bootlint::env::expand("${v0}", &vars, 8);
    assert!(start.elapsed() < Duration::from_secs(2));
}

#[test]
fn expansion_bomb_is_reported_as_a_note() {
    let dir = TempDir::new("bomb");
    let mut text = String::from("bootdelay=3\nbootcmd=run v0\n");
    for i in 0..8 {
        text.push_str(&format!("v{i}={}\n", format!("${{v{}}}", i + 1).repeat(5)));
    }
    text.push_str(&format!("v8={}\n", "A".repeat(64)));
    let p = dir.write("bomb.env", text.as_bytes());
    let mut cmd = bin();
    cmd.arg(&p).arg("--json");
    let out = run_within(&dir, cmd, Duration::from_secs(20));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let details = v["files"][0]["details"].to_string();
    assert!(details.contains("expansion"), "{details}");
}

#[cfg(unix)]
#[test]
fn directory_scan_does_not_open_fifos() {
    let dir = TempDir::new("fifo");
    dir.write("uEnv.txt", b"bootdelay=3\nbootcmd=bootz 0\n");
    for name in ["notes.txt", "board.dtb"] {
        let st = Command::new("mkfifo")
            .arg(dir.0.join(name))
            .status()
            .unwrap();
        assert!(st.success());
    }
    let mut cmd = bin();
    cmd.arg(&dir.0).arg("--json");
    let out = run_within(&dir, cmd, Duration::from_secs(10));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["files"].as_array().unwrap().len(), 1);

    // A FIFO named explicitly is rejected instead of read.
    let mut cmd = bin();
    cmd.arg(dir.0.join("board.dtb")).arg("--json");
    let out = run_within(&dir, cmd, Duration::from_secs(10));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(
        v["files"][0]["error"]
            .as_str()
            .unwrap()
            .contains("not a regular file")
    );
}

#[test]
fn dts_with_many_properties_parses_in_linear_time() {
    let dir = TempDir::new("quad-dts");
    let mut text = String::from("/dts-v1/;\n/ { compatible = \"x\"; n { ");
    for i in 0..150_000 {
        text.push_str(&format!("p{i:x};"));
    }
    text.push_str(" }; m { ");
    for i in 0..40_000 {
        text.push_str(&format!("c{i:x} {{ }};"));
    }
    text.push_str(" }; };\n");
    let p = dir.write("big.dts", text.as_bytes());
    let mut cmd = bin();
    cmd.arg(&p).arg("--json");
    let out = run_within(&dir, cmd, Duration::from_secs(20));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["files"][0]["kind"], "dts");
}

#[test]
fn hush_keyword_runs_are_handled_in_linear_time() {
    let dir = TempDir::new("quad-if");
    let text = format!("bootdelay=3\nbootcmd={}bootz 0\n", "if ".repeat(300_000));
    let p = dir.write("if.env", text.as_bytes());
    let mut cmd = bin();
    cmd.arg(&p).arg("--json");
    let out = run_within(&dir, cmd, Duration::from_secs(20));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let ids = v["files"][0]["findings"].to_string();
    assert!(ids.contains("BL-ENV-007"), "{ids}");
}

#[test]
fn fit_with_many_images_and_references_is_handled_in_linear_time() {
    let dir = TempDir::new("quad-fit");
    let n = 100_000;
    let mut images = bootlint::fdt::Node::new("images");
    for i in 0..n {
        images
            .children
            .push(bootlint::fdt::Node::new(format!("i{i:x}")));
    }
    let missing: Vec<String> = (0..n).map(|i| format!("m{i:x}")).collect();
    let refs: Vec<&str> = missing.iter().map(String::as_str).collect();
    let conf = bootlint::fdt::Node::new("conf-1")
        .prop_strs("loadables", &refs)
        .child(bootlint::fdt::Node::new("signature-1").prop_strs("hashed-nodes", &refs));
    let root = bootlint::fdt::Node::new("/")
        .child(images)
        .child(bootlint::fdt::Node::new("configurations").child(conf));
    let p = dir.write("big.itb", &bootlint::fdt::write(&root));
    let mut cmd = bin();
    cmd.arg(&p).arg("--json");
    let out = run_within(&dir, cmd, Duration::from_secs(30));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["files"][0]["kind"], "fit");
}

#[test]
fn fdt_node_count_is_capped() {
    let mut root = bootlint::fdt::Node::new("/");
    for i in 0..300_000 {
        root.children
            .push(bootlint::fdt::Node::new(format!("n{i:x}")));
    }
    let blob = bootlint::fdt::write(&root);
    let err = bootlint::fdt::parse(&blob).unwrap_err().to_string();
    assert!(err.contains("too many nodes"), "{err}");
}

#[test]
fn human_report_escapes_control_characters() {
    let dir = TempDir::new("esc");
    let env = dir.write(
        "esc.env",
        b"bootdelay=3\nbootcmd=echo \x1b]0;TITLE\x07\x1b[2J\x1b[1;31mFAKE; bootz 0\n",
    );
    let out = bin()
        .arg(&env)
        .args(["--no-color", "--type", "env"])
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(!text.contains('\x1b') && !text.contains('\x07'), "{text:?}");
    assert!(text.contains("echo \\x1b]0;TITLE\\x07\\x1b[2J"), "{text}");

    let dtb = bootlint::fdt::write(
        &bootlint::fdt::Node::new("/")
            .prop_str("model", "Board\x1b[2J\n  CRITICAL forged line")
            .prop_str("compatible", "x,y")
            .child(
                bootlint::fdt::Node::new("serial\x1b[31m@0\u{9b}")
                    .prop_str("compatible", "ns16550a")
                    .prop_str("status", "okay"),
            ),
    );
    let p = dir.write("esc.dtb", &dtb);
    let out = bin().arg(&p).arg("--no-color").output().unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        !text.contains('\x1b') && !text.contains('\u{9b}'),
        "{text:?}"
    );
    assert!(text.contains("model: Board\\x1b[2J\\x0a  CRITICAL forged line"));
    assert!(text.contains("/serial\\x1b[31m@0\\x9b"), "{text}");

    // Machine-readable output keeps the original bytes (JSON-escaped by the serializer).
    let out = bin().arg(&p).arg("--json").output().unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(v["files"][0]["details"].to_string().contains("\\u001b[2J"));
}

#[test]
fn secrets_are_redacted_in_every_format() {
    let dir = TempDir::new("secrets");
    let env = dir.write(
        "uEnv.txt",
        b"bootdelay=3\n\
          bootargs=console=ttyS0,115200 wifi_psk=CmdlinePsk4242 root=/dev/nfs nfsroot=10.0.0.1:/srv ip=dhcp\n\
          bootcmd=wget http://bob:Hunter2Hunter2@u.example/fw.itb; tftp 0x1000 fw password=TftpPassw0rd; bootm 0x1000\n",
    );
    for (i, text) in all_formats(&env).iter().enumerate() {
        for secret in ["CmdlinePsk4242", "Hunter2Hunter2", "TftpPassw0rd"] {
            assert!(!text.contains(secret), "{secret} leaked:\n{text}");
        }
        assert!(text.contains("u.example/fw.itb"), "{text}");
        assert!(text.contains("console=ttyS0,115200"), "{text}");
        assert!(text.contains("password=***"), "{text}");
        // The full bootargs line is part of the details (human and JSON only).
        if i < 2 {
            assert!(text.contains("wifi_psk=***"), "{text}");
        }
    }

    let dtb = bootlint::fdt::write(
        &bootlint::fdt::Node::new("/")
            .prop_str("compatible", "x,y")
            .child(bootlint::fdt::Node::new("chosen").prop_str(
                "bootargs",
                "console=ttyS0 loglevel=8 api_token=DtbTokenValue99",
            )),
    );
    let p = dir.write("chosen.dtb", &dtb);
    for text in all_formats(&p) {
        assert!(!text.contains("DtbTokenValue99"), "{text}");
    }
}

fn all_formats(path: &std::path::Path) -> Vec<String> {
    [vec!["--no-color"], vec!["--json"], vec!["--sarif"]]
        .iter()
        .map(|args| {
            let out = bin().arg(path).args(args).output().unwrap();
            String::from_utf8(out.stdout).unwrap()
        })
        .collect()
}
