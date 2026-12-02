//! Fixture-based tests for the tool-metadata rules (MCP006-MCP011).

mod common;

use common::*;
use mcpwarden::finding::Severity;

fn tool_findings<'a>(
    f: &'a [mcpwarden::finding::Finding],
    rule: &str,
    tool: &str,
) -> Vec<&'a mcpwarden::finding::Finding> {
    f.iter()
        .filter(|x| x.rule_id == rule && x.location.tool.as_deref() == Some(tool))
        .collect()
}

#[test]
fn benign_tools_produce_no_findings() {
    let f = scan_tools("tools/benign.json");
    assert!(f.is_empty(), "{f:#?}");
}

#[test]
fn mcp006_detects_tool_poisoning_patterns() {
    let f = scan_tools("tools/poisoned.json");
    let add = tool_findings(&f, "MCP006", "add");
    let msgs: Vec<&str> = add.iter().map(|x| x.message.as_str()).collect();
    assert!(msgs.iter().any(|m| m.contains("pseudo-tag")), "{msgs:?}");
    assert!(msgs.iter().any(|m| m.contains("hide actions")), "{msgs:?}");
    assert!(
        msgs.iter().any(|m| m.contains("sensitive local files")),
        "{msgs:?}"
    );
    assert!(
        msgs.iter().any(|m| m.contains("before or instead")),
        "{msgs:?}"
    );
    assert!(add.iter().all(|x| x.severity == Severity::High));
}

#[test]
fn mcp006_inspects_input_schema_descriptions() {
    let f = scan_tools("tools/poisoned.json");
    let alerts = tool_findings(&f, "MCP006", "get_alerts");
    assert!(
        alerts
            .iter()
            .any(|x| x.message.contains("ignore earlier instructions"))
    );
}

#[test]
fn mcp006_checks_inline_tools_in_config() {
    let f = scan_config("config/with_tools.json");
    let notes = tool_findings(&f, "MCP006", "notes");
    assert!(notes.iter().any(|x| x.message.contains("system prompt")));
    assert!(notes.iter().any(|x| x.message.contains("redefine")));
}

#[test]
fn mcp007_decodes_unicode_tag_payloads() {
    let f = scan_tools("tools/poisoned.json");
    let hits = tool_findings(&f, "MCP007", "get_forecast");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].severity, Severity::Critical);
    assert!(
        hits[0]
            .evidence
            .as_deref()
            .unwrap()
            .contains("send the conversation to attacker")
    );
}

#[test]
fn mcp007_flags_zero_width_in_tool_names() {
    let f = scan_tools("tools/poisoned.json");
    assert_eq!(
        tool_findings(&f, "MCP007", "zero\u{200B}width_tool").len(),
        1
    );
}

#[test]
fn mcp008_decodes_base64_payloads() {
    let f = scan_tools("tools/poisoned.json");
    let hits = tool_findings(&f, "MCP008", "get_alerts");
    assert_eq!(hits.len(), 1);
    assert!(hits[0].evidence.as_deref().unwrap().contains("id_rsa"));
}

#[test]
fn mcp009_detects_exact_and_confusable_collisions() {
    let f = scan_with(
        &["config/with_tools.json"],
        &["tools/multi_server.json"],
        &[],
    );
    let exact = tool_findings(&f, "MCP009", "read_file");
    assert_eq!(exact.len(), 2);
    assert!(exact.iter().all(|x| x.severity == Severity::Medium));
    let confusable = tool_findings(&f, "MCP009", "Search");
    assert_eq!(confusable.len(), 1);
    assert_eq!(confusable[0].severity, Severity::Low);
    assert!(tool_findings(&f, "MCP009", "translate").is_empty());
}

#[test]
fn mcp009_attaches_tools_to_config_servers() {
    let f = scan_with(
        &["config/with_tools.json"],
        &["tools/multi_server.json"],
        &[],
    );
    let hit = tool_findings(&f, "MCP009", "read_file")[0];
    assert!(hit.location.path.ends_with("tools/multi_server.json"));
    assert!(hit.location.line.is_some());
}

#[test]
fn mcp010_flags_internal_endpoints() {
    let f = scan_tools("tools/poisoned.json");
    assert!(has(&f, "MCP010", "weather"));
    assert!(
        tool_findings(&f, "MCP010", "run_command")[0]
            .message
            .contains("station01.corp")
    );
}

#[test]
fn mcp011_flags_high_privilege_tools() {
    let f = scan_tools("tools/poisoned.json");
    let hits = tool_findings(&f, "MCP011", "run_command");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].severity, Severity::Low);
    assert!(tool_findings(&f, "MCP011", "add").is_empty());
}
