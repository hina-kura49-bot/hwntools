#![allow(dead_code)]

use mcpwarden::finding::{Finding, Severity};
use mcpwarden::{ScanOptions, scan};
use std::path::PathBuf;

pub fn fixture(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(rel)
}

pub fn scan_with(configs: &[&str], tools: &[&str], sources: &[&str]) -> Vec<Finding> {
    let opts = ScanOptions {
        configs: configs.iter().map(|c| fixture(c)).collect(),
        tools: tools.iter().map(|c| fixture(c)).collect(),
        sources: sources.iter().map(|c| fixture(c)).collect(),
        ..ScanOptions::default()
    };
    scan(&opts).expect("scan succeeds").findings
}

pub fn scan_config(rel: &str) -> Vec<Finding> {
    scan_with(&[rel], &[], &[])
}

pub fn scan_tools(rel: &str) -> Vec<Finding> {
    scan_with(&[], &[rel], &[])
}

pub fn scan_source(rel: &str) -> Vec<Finding> {
    scan_with(&[], &[], &[rel])
}

/// Findings of one rule for one server, as `(severity, message)` pairs.
pub fn for_server<'a>(findings: &'a [Finding], rule: &str, server: &str) -> Vec<&'a Finding> {
    findings
        .iter()
        .filter(|f| f.rule_id == rule && f.location.server.as_deref() == Some(server))
        .collect()
}

pub fn has(findings: &[Finding], rule: &str, server: &str) -> bool {
    !for_server(findings, rule, server).is_empty()
}

pub fn severity_of(findings: &[Finding], rule: &str, server: &str) -> Option<Severity> {
    for_server(findings, rule, server)
        .iter()
        .map(|f| f.severity)
        .max()
}

pub fn lines_of(findings: &[Finding], rule: &str) -> Vec<usize> {
    findings
        .iter()
        .filter(|f| f.rule_id == rule)
        .filter_map(|f| f.location.line)
        .collect()
}
