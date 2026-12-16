//! Regression tests for hostile captures: files written by someone who wants the analysis
//! to crash, hang, exhaust memory or paint on the terminal.

use std::io::{Cursor, Write};
use std::path::PathBuf;
use std::process::{Command, Output};

use baudhound::baud::estimate_bit_ticks;
use baudhound::highlight::find_interesting;
use baudhound::input::csv::read_csv;

fn tmp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("baudhound-sec-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join(name)
}

fn scan(name: &str, contents: &[u8], extra: &[&str]) -> Output {
    let path = tmp(name);
    std::fs::write(&path, contents).unwrap();
    Command::new(env!("CARGO_BIN_EXE_baudhound"))
        .arg(&path)
        .args(extra)
        .args(["--color", "never"])
        .output()
        .expect("binary runs")
}

fn has_control(bytes: &[u8]) -> bool {
    String::from_utf8_lossy(bytes)
        .chars()
        .any(|c| c.is_control() && c != '\n')
}

fn sr_with_metadata(metadata: &str) -> Vec<u8> {
    let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let o = zip::write::SimpleFileOptions::default();
    w.start_file("version", o).unwrap();
    w.write_all(b"2").unwrap();
    w.start_file("metadata", o).unwrap();
    w.write_all(metadata.as_bytes()).unwrap();
    w.start_file("logic-1-1", o).unwrap();
    w.write_all(&[1, 0, 1, 0, 1, 1, 0, 0]).unwrap();
    w.finish().unwrap().into_inner()
}

#[test]
fn very_long_channel_name_does_not_panic_or_bloat_the_report() {
    // A name longer than 65535 bytes used to overflow the format width (panic); shorter
    // ones padded every row to the longest name.
    for len in [200_000, 60_000] {
        let mut csv = format!("; Samplerate: 1 MHz\n{}", "N".repeat(len));
        for i in 0..100 {
            csv.push_str(&format!(",c{i}"));
        }
        csv.push_str("\n1\n0\n");
        let out = scan("long-name.csv", csv.as_bytes(), &[]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.stdout.len() < 100_000, "{} bytes", out.stdout.len());
    }
}

#[test]
fn long_sr_probe_names_are_shortened() {
    let md = format!(
        "[device 1]\ncapturefile=logic-1\nsamplerate=1 MHz\nunitsize=1\nprobe1={}\nprobe2=RX\n",
        "P".repeat(100_000)
    );
    let out = scan("long-probe.sr", &sr_with_metadata(&md), &[]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stdout.len() < 10_000, "{} bytes", out.stdout.len());
}

#[test]
fn csv_with_too_many_columns_is_rejected() {
    let mut csv = String::from("; Samplerate: 1 MHz\n");
    csv.push_str(&vec!["a"; 5000].join(","));
    csv.push_str("\n1\n0\n1\n");
    let out = scan("wide.csv", csv.as_bytes(), &[]);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("too many channels"), "{stderr}");
}

#[test]
fn channel_names_cannot_inject_terminal_escapes() {
    let header = "D0\u{1b}]0;pwned\u{7}\u{1b}[2J\u{1b}[31mFAKE,D1\u{9b}31m";
    let csv = format!("; Samplerate: 1 MHz\n{header}\n{}", "1,1\n0,1\n".repeat(20));
    let out = scan("esc.csv", csv.as_bytes(), &[]);
    assert!(out.status.success());
    assert!(!has_control(&out.stdout), "{:?}", out.stdout);
    assert!(String::from_utf8_lossy(&out.stdout).contains("\\x1b"));

    let md = "[device 1]\ncapturefile=logic-1\nsamplerate=1 MHz\nunitsize=1\nprobe1=TX\u{1b}[2J\n";
    let out = scan("esc.sr", &sr_with_metadata(md), &[]);
    assert!(out.status.success());
    assert!(!has_control(&out.stdout), "{:?}", out.stdout);
}

#[test]
fn error_messages_cannot_inject_terminal_escapes() {
    let csv = "; Samplerate: 1 MHz\n1,1\n0,\u{1b}[2J\u{1b}[31mowned\n";
    let out = scan("esc-err.csv", csv.as_bytes(), &[]);
    assert_eq!(out.status.code(), Some(2));
    assert!(!has_control(&out.stderr), "{:?}", out.stderr);
}

#[test]
fn absurd_timestamps_do_not_overflow() {
    let csv = "Time [s],ch0\n0,1\n1e300,0\n2e300,1\n3e300,0\n";
    let cap = read_csv(csv.as_bytes(), None).expect("loads");
    assert!(cap.num_samples > 0);
    assert!(cap.duration() > 0.0);
    for csv in [
        "Time [s],ch0\nnan,1\ninf,0\n-inf,1\n",
        "Time [s],ch0\n-1e300,1\n1e300,0\n",
    ] {
        let cap = read_csv(csv.as_bytes(), None).expect("loads");
        assert!(cap.num_samples > 0);
    }
}

#[test]
fn huge_pulse_widths_do_not_overflow_the_estimator() {
    let _ = estimate_bit_ticks(&[u64::MAX / 2; 8]);
    let _ = estimate_bit_ticks(&[u64::MAX, u64::MAX - 1, 1, 2, 3]);
}

#[test]
fn interesting_lines_are_capped() {
    let text = "=>\nlogin: \n".repeat(50_000);
    let found = find_interesting(&text);
    assert!(found.len() <= 1000, "{} findings", found.len());
    assert!(!found.is_empty());
}
