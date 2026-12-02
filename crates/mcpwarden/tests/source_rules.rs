//! Fixture-based tests for the source heuristics (MCP101-MCP105).

mod common;

use common::*;
use mcpwarden::finding::Severity;

#[test]
fn safe_sources_produce_no_findings() {
    for rel in ["source/ts/safe.ts", "source/py/safe.py"] {
        let f = scan_source(rel);
        assert!(f.is_empty(), "{rel}: {f:#?}");
    }
}

#[test]
fn mcp101_command_injection_ts() {
    let f = scan_source("source/ts/vuln.ts");
    assert_eq!(lines_of(&f, "MCP101"), [11, 16]);
}

#[test]
fn mcp101_command_injection_py() {
    let f = scan_source("source/py/vuln.py");
    assert_eq!(lines_of(&f, "MCP101"), [13, 23]);
}

#[test]
fn mcp102_path_traversal() {
    assert_eq!(lines_of(&scan_source("source/ts/vuln.ts"), "MCP102"), [21]);
    assert_eq!(lines_of(&scan_source("source/py/vuln.py"), "MCP102"), [28]);
}

#[test]
fn mcp103_ssrf_without_guard() {
    assert_eq!(lines_of(&scan_source("source/ts/vuln.ts"), "MCP103"), [26]);
    assert_eq!(lines_of(&scan_source("source/py/vuln.py"), "MCP103"), [34]);
}

#[test]
fn mcp104_dns_rebinding_window() {
    for rel in ["source/ts/ssrf_dns_guard.ts", "source/py/ssrf_guard.py"] {
        let f = scan_source(rel);
        let hits: Vec<_> = f.iter().filter(|x| x.rule_id == "MCP104").collect();
        assert_eq!(hits.len(), 1, "{rel}: {f:#?}");
        assert_eq!(hits[0].severity, Severity::Medium);
        assert!(hits[0].message.contains("DNS rebinding"));
        assert!(!f.iter().any(|x| x.rule_id == "MCP103"), "{rel}");
    }
}

#[test]
fn mcp104_string_only_guard() {
    let f = scan_source("source/ts/ssrf_string_guard.ts");
    let hits: Vec<_> = f.iter().filter(|x| x.rule_id == "MCP104").collect();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].severity, Severity::Low);
    assert!(hits[0].message.contains("IPv4-mapped"));
}

#[test]
fn mcp105_dynamic_eval_skips_comments() {
    assert_eq!(lines_of(&scan_source("source/ts/vuln.ts"), "MCP105"), [32]);
    assert_eq!(lines_of(&scan_source("source/py/vuln.py"), "MCP105"), [39]);
}

#[test]
fn directory_scan_walks_all_files() {
    let f = scan_source("source");
    for rule in ["MCP101", "MCP102", "MCP103", "MCP104", "MCP105"] {
        assert!(f.iter().any(|x| x.rule_id == rule), "missing {rule}");
    }
}
