use super::display_path;
use crate::ScanReport;
use crate::rules::RULES;
use serde_json::{Value, json};

/// SARIF 2.1.0 log suitable for GitHub code scanning.
pub fn render(report: &ScanReport) -> String {
    let rules: Vec<Value> = RULES
        .iter()
        .map(|r| {
            json!({
                "id": r.id,
                "name": r.name,
                "shortDescription": { "text": r.summary },
                "fullDescription": { "text": r.summary },
                "help": { "text": r.help, "markdown": r.help },
                "defaultConfiguration": { "level": r.severity.sarif_level() },
                "properties": {
                    "tags": ["security", "mcp", r.scope.as_str()],
                    "security-severity": r.severity.security_score(),
                    "precision": if r.scope == crate::rules::Scope::Source { "low" } else { "medium" },
                },
            })
        })
        .collect();
    let results: Vec<Value> = report
        .findings
        .iter()
        .map(|f| {
            let rule_index = RULES.iter().position(|r| r.id == f.rule_id).unwrap_or(0);
            let mut text = f.message.clone();
            if let Some(e) = &f.evidence {
                text.push_str(&format!(" (evidence: {e})"));
            }
            let mut region = json!({ "startLine": f.location.line.unwrap_or(1) });
            if let Some(e) = &f.evidence {
                region["snippet"] = json!({ "text": e });
            }
            let mut logical = Vec::new();
            if let Some(s) = &f.location.server {
                logical.push(json!({ "name": s, "kind": "module" }));
            }
            if let Some(t) = &f.location.tool {
                logical.push(json!({ "name": t, "kind": "function" }));
            }
            let mut location = json!({
                "physicalLocation": {
                    "artifactLocation": { "uri": display_path(&f.location.path) },
                    "region": region,
                }
            });
            if !logical.is_empty() {
                location["logicalLocations"] = Value::Array(logical);
            }
            json!({
                "ruleId": f.rule_id,
                "ruleIndex": rule_index,
                "level": f.severity.sarif_level(),
                "message": { "text": text },
                "locations": [location],
                "properties": { "severity": f.severity.as_str() },
            })
        })
        .collect();
    let doc = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "mcpwarden",
                    "version": env!("CARGO_PKG_VERSION"),
                    "semanticVersion": env!("CARGO_PKG_VERSION"),
                    "informationUri": env!("CARGO_PKG_REPOSITORY"),
                    "rules": rules,
                }
            },
            "results": results,
        }]
    });
    serde_json::to_string_pretty(&doc).unwrap_or_default()
}
