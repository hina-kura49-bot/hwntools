//! MCP005: plaintext transport to remote MCP endpoints.

use super::util::{is_loopback_host, parse_url};
use super::{Finding, server_loc};
use crate::config::Server;
use crate::finding::Severity;

const ID: &str = "MCP005";

fn plaintext_remote(url: &str) -> Option<String> {
    let parts = parse_url(url)?;
    if !(parts.scheme == "http" || parts.scheme == "ws") || parts.host.is_empty() {
        return None;
    }
    if is_loopback_host(&parts.host) {
        return None;
    }
    Some(parts.host)
}

pub fn check(server: &Server, out: &mut Vec<Finding>) {
    let carries_credentials = !server.headers.is_empty() || !server.env.is_empty();
    if let Some(url) = &server.url
        && let Some(host) = plaintext_remote(url)
    {
        let severity = if carries_credentials || url.contains('@') || url.contains('?') {
            Severity::High
        } else {
            Severity::Medium
        };
        out.push(
            Finding::new(
                ID,
                severity,
                format!(
                    "remote MCP endpoint `{host}` is reached over plaintext {}",
                    url.split(':').next().unwrap_or("http")
                ),
                server_loc(server),
            )
            .with_evidence(url.clone())
            .with_needle(url.clone()),
        );
    }
    // Local proxies such as `npx mcp-remote http://...` forward to a remote URL.
    for arg in &server.args {
        if let Some(host) = plaintext_remote(arg) {
            out.push(
                Finding::new(
                    ID,
                    Severity::Medium,
                    format!("server argument points at plaintext remote endpoint `{host}`"),
                    server_loc(server),
                )
                .with_evidence(arg.clone())
                .with_needle(arg.clone()),
            );
        }
        if arg == "--allow-http" {
            out.push(
                Finding::new(
                    ID,
                    Severity::Medium,
                    "`--allow-http` disables the TLS requirement of the remote proxy",
                    server_loc(server),
                )
                .with_evidence(arg.clone())
                .with_needle(arg.clone()),
            );
        }
    }
}
