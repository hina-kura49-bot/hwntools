use super::display_path;
use crate::ScanReport;
use serde_json::{Value, json};

/// Machine-readable JSON report.
pub fn render(report: &ScanReport) -> String {
    let findings: Vec<Value> = report
        .findings
        .iter()
        .map(|f| {
            let mut v = serde_json::to_value(f).unwrap_or(Value::Null);
            v["location"]["path"] = Value::String(display_path(&f.location.path));
            if let Some(rule) = crate::rules::rule(f.rule_id) {
                v["rule_name"] = Value::String(rule.name.to_string());
            }
            v
        })
        .collect();
    let counts: serde_json::Map<String, Value> = report
        .counts()
        .into_iter()
        .map(|(s, n)| (s.as_str().to_string(), json!(n)))
        .collect();
    let doc = json!({
        "tool": "mcpwarden",
        "version": env!("CARGO_PKG_VERSION"),
        "summary": {
            "total": report.findings.len(),
            "by_severity": counts,
            "configs": report.configs.iter().map(|c| json!({
                "path": display_path(&c.path),
                "kind": c.kind.as_str(),
                "servers": c.servers.iter().map(|s| s.name.clone()).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
            "source_files": report.source_files,
        },
        "warnings": report.warnings,
        "findings": findings,
    });
    serde_json::to_string_pretty(&doc).unwrap_or_default()
}
