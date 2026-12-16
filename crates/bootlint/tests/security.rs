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
