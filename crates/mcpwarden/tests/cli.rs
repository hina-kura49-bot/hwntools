//! End-to-end tests of the `mcpwarden` binary.

mod common;

use common::fixture;
use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_mcpwarden"))
        .args(args)
        .env("NO_COLOR", "1")
        .output()
        .expect("binary runs")
}

fn path(rel: &str) -> String {
    fixture(rel).to_string_lossy().into_owned()
}

#[test]
fn exits_zero_on_clean_config() {
    let out = run(&["scan", &path("config/clean.json")]);
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("no findings"));
}

#[test]
fn exits_one_when_findings_reach_fail_on() {
    let out = run(&["scan", &path("config/secrets.json")]);
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn fail_on_threshold_is_respected() {
    // supply_chain.json only yields medium findings.
    let cfg = path("config/supply_chain.json");
    assert_eq!(run(&["scan", &cfg]).status.code(), Some(0));
    assert_eq!(
        run(&["scan", &cfg, "--fail-on", "medium"]).status.code(),
        Some(1)
    );
    let secrets = path("config/secrets.json");
    assert_eq!(
        run(&["scan", &secrets, "--fail-on", "none"]).status.code(),
        Some(0)
    );
}

#[test]
fn exits_two_on_errors() {
    assert_eq!(
        run(&["scan", &path("config/broken.json")]).status.code(),
        Some(2)
    );
    let out = run(&["scan", &path("config/clean.json"), "--ignore", "MCP999"]);
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn json_output_is_valid() {
    let out = run(&["scan", "--json", &path("config/secrets.json")]);
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
    assert_eq!(v["tool"], "mcpwarden");
    let findings = v["findings"].as_array().unwrap();
    assert!(!findings.is_empty());
    assert_eq!(
        v["summary"]["total"].as_u64().unwrap() as usize,
        findings.len()
    );
    assert!(findings.iter().all(|f| f["rule_id"] == "MCP001"));
    assert_eq!(findings[0]["rule_name"], "inline-secret");
}

#[test]
fn sarif_output_has_rules_and_results() {
    let out = run(&["scan", "--sarif", &path("tools/../config/filesystem.json")]);
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid SARIF JSON");
    assert_eq!(v["version"], "2.1.0");
    let run0 = &v["runs"][0];
    let rules = run0["tool"]["driver"]["rules"].as_array().unwrap();
    assert_eq!(rules.len(), mcpwarden::rules::RULES.len());
    let results = run0["results"].as_array().unwrap();
    assert!(!results.is_empty());
    for r in results {
        let idx = r["ruleIndex"].as_u64().unwrap() as usize;
        assert_eq!(rules[idx]["id"], r["ruleId"]);
        assert!(
            r["locations"][0]["physicalLocation"]["region"]["startLine"]
                .as_u64()
                .unwrap()
                >= 1
        );
        assert!(["error", "warning", "note"].contains(&r["level"].as_str().unwrap()));
    }
}

#[test]
fn ignore_and_min_severity_filter_results() {
    let cfg = path("config/shell.json");
    let out = run(&["scan", "--json", &cfg, "--ignore", "mcp003"]);
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["summary"]["total"], 0);
    let out = run(&["scan", "--json", &cfg, "--min-severity", "high"]);
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["summary"]["total"], 1);
}

#[test]
fn output_file_is_written() {
    let dir = std::env::temp_dir().join(format!("mcpwarden-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let target = dir.join("out.sarif");
    let out = run(&[
        "scan",
        "--sarif",
        "--fail-on",
        "none",
        "-o",
        target.to_str().unwrap(),
        &path("config/secrets.json"),
    ]);
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stdout.is_empty());
    let text = std::fs::read_to_string(&target).unwrap();
    assert!(text.contains("\"2.1.0\""));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn list_shows_servers() {
    let out = run(&["list", &path("config/transport.json")]);
    assert_eq!(out.status.code(), Some(0));
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("plain-remote"));
    assert!(text.contains("http://mcp.example.com/sse"));
}

#[test]
fn rules_command_lists_every_rule() {
    let out = run(&["rules", "--json"]);
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v.as_array().unwrap().len(), mcpwarden::rules::RULES.len());
}

#[test]
fn directory_argument_finds_project_configs() {
    let dir = std::env::temp_dir().join(format!("mcpwarden-proj-{}", std::process::id()));
    std::fs::create_dir_all(dir.join(".cursor")).unwrap();
    std::fs::copy(
        fixture("config/approval.json"),
        dir.join(".cursor/mcp.json"),
    )
    .unwrap();
    let out = run(&["scan", "--json", dir.to_str().unwrap()]);
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["summary"]["configs"][0]["kind"], "cursor");
    assert!(v["summary"]["total"].as_u64().unwrap() > 0);
    std::fs::remove_dir_all(&dir).ok();
}
