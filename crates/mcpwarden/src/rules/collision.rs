//! MCP009: tool names shared (or nearly shared) across servers.

use super::{Finding, tool_loc};
use crate::config::{Server, Tool};
use crate::finding::Severity;
use std::collections::BTreeMap;

const ID: &str = "MCP009";

/// Lower-case and drop separators so `read_file`, `readFile` and `Read-File` compare equal.
fn normalize(name: &str) -> String {
    name.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

pub fn check(servers: &[&Server], out: &mut Vec<Finding>) {
    let mut by_norm: BTreeMap<String, Vec<(&Server, &Tool)>> = BTreeMap::new();
    for server in servers.iter().filter(|s| !s.disabled) {
        for tool in &server.tools {
            by_norm
                .entry(normalize(&tool.name))
                .or_default()
                .push((server, tool));
        }
    }
    for entries in by_norm.values() {
        // The first entry, and the first entry of a different server than that one. Every
        // other lookup reduces to these two, which keeps a long list of same-named tools
        // linear instead of comparing each tool with all the others.
        let Some((first_server, _)) = entries.first() else {
            continue;
        };
        let first_foreign = entries.iter().find(|(s, _)| s.name != first_server.name);
        for (server, tool) in entries {
            // Report each tool once against the first other server it collides with.
            let other = if server.name == first_server.name {
                first_foreign
            } else {
                entries.first()
            };
            let Some((other_server, other_tool)) = other else {
                continue;
            };
            let (severity, msg) = if other_tool.name == tool.name {
                (
                    Severity::Medium,
                    format!(
                        "tool `{}` is also exposed by server `{}`; one may shadow the other",
                        tool.name, other_server.name
                    ),
                )
            } else {
                (
                    Severity::Low,
                    format!(
                        "tool `{}` is confusable with `{}` from server `{}`",
                        tool.name, other_tool.name, other_server.name
                    ),
                )
            };
            out.push(
                Finding::new(ID, severity, msg, tool_loc(server, tool))
                    .with_evidence(format!(
                        "{}/{} vs {}/{}",
                        server.name, tool.name, other_server.name, other_tool.name
                    ))
                    .with_needle(tool.name.clone()),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::normalize;

    #[test]
    fn normalization() {
        assert_eq!(normalize("read_file"), normalize("readFile"));
        assert_eq!(normalize("Read-File"), "readfile");
    }
}
