//! MCP012: tool calls that bypass user confirmation.

use super::{Finding, server_loc};
use crate::config::Server;
use crate::finding::{Severity, excerpt};

const ID: &str = "MCP012";

pub fn check(server: &Server, out: &mut Vec<Finding>) {
    if !server.auto_approve.is_empty() {
        let wildcard = server
            .auto_approve
            .iter()
            .any(|t| t == "*" || t.ends_with('*'));
        let list = server.auto_approve.join(", ");
        let (severity, msg) = if wildcard {
            (
                Severity::High,
                "all tools of this server are auto-approved by wildcard".to_string(),
            )
        } else {
            (
                Severity::Medium,
                format!(
                    "{} tool(s) run without confirmation: {}",
                    server.auto_approve.len(),
                    excerpt(&list, 80)
                ),
            )
        };
        out.push(
            Finding::new(ID, severity, msg, server_loc(server))
                .with_evidence(excerpt(&list, 120))
                .with_needle(server.auto_approve[0].clone()),
        );
    }
    if server.trust {
        out.push(
            Finding::new(
                ID,
                Severity::High,
                "`trust: true` skips confirmation for every tool call of this server",
                server_loc(server),
            )
            .with_evidence("trust: true")
            .with_needle("\"trust\""),
        );
    }
}
