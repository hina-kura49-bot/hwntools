//! Rule registry and dispatch.

use crate::config::{Server, Tool};
use crate::finding::{Location, Severity};

mod approval;
mod collision;
mod container;
mod filesystem;
mod metadata;
mod secrets;
mod shell;
mod supply_chain;
mod transport;
pub(crate) mod util;

pub use crate::finding::Finding;

/// Static description of a rule.
#[derive(Debug, Clone, Copy)]
pub struct RuleInfo {
    pub id: &'static str,
    pub name: &'static str,
    /// Highest severity the rule can emit.
    pub severity: Severity,
    pub scope: Scope,
    pub summary: &'static str,
    pub help: &'static str,
}

/// What kind of input a rule inspects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Config,
    Metadata,
    Source,
}

impl Scope {
    pub fn as_str(self) -> &'static str {
        match self {
            Scope::Config => "config",
            Scope::Metadata => "metadata",
            Scope::Source => "source",
        }
    }
}

/// Every rule known to mcpwarden.
pub static RULES: &[RuleInfo] = &[
    RuleInfo {
        id: "MCP001",
        name: "inline-secret",
        severity: Severity::High,
        scope: Scope::Config,
        summary: "Secret or credential written inline in env, args, headers or URL",
        help: "Reference secrets through the client's input/env indirection (for example `${input:token}` or `${env:TOKEN}`) or a secret manager instead of committing literal values.",
    },
    RuleInfo {
        id: "MCP002",
        name: "unpinned-package",
        severity: Severity::Medium,
        scope: Scope::Config,
        summary: "Package runner (npx, uvx, pipx, docker, ...) fetches an unpinned or remote package",
        help: "Pin an exact version (`pkg@1.2.3`, `pkg==1.2.3`, `image@sha256:...`) so a compromised or hijacked release is not pulled automatically on the next launch.",
    },
    RuleInfo {
        id: "MCP003",
        name: "shell-wrapper",
        severity: Severity::High,
        scope: Scope::Config,
        summary: "Server is launched through a shell (`sh -c`, `cmd /c`, ...) or pipes a download into a shell",
        help: "Launch the server binary directly with an argument list. Shell wrappers hide what actually runs and make injection through expanded variables possible.",
    },
    RuleInfo {
        id: "MCP004",
        name: "broad-filesystem-access",
        severity: Severity::High,
        scope: Scope::Config,
        summary: "Server is given the filesystem root, a whole home directory or a credential directory",
        help: "Grant only the project directories the server needs. A prompt-injected agent can read or write anything under the roots you hand it.",
    },
    RuleInfo {
        id: "MCP005",
        name: "insecure-transport",
        severity: Severity::High,
        scope: Scope::Config,
        summary: "Remote MCP endpoint uses plaintext http:// or ws:// to a non-loopback host",
        help: "Use https:// / wss:// for every remote server. Plaintext transport exposes tool traffic and bearer tokens to anyone on the network path.",
    },
    RuleInfo {
        id: "MCP006",
        name: "prompt-injection-pattern",
        severity: Severity::High,
        scope: Scope::Metadata,
        summary: "Tool or server metadata contains instruction-like text aimed at the model",
        help: "Tool descriptions are read by the model as trusted context. Review the text; remove hidden directives, references to unrelated sensitive files and exfiltration instructions.",
    },
    RuleInfo {
        id: "MCP007",
        name: "hidden-unicode",
        severity: Severity::Critical,
        scope: Scope::Metadata,
        summary: "Invisible Unicode (tag characters, zero-width, bidi controls) in metadata or config",
        help: "Invisible characters let text reach the model that humans reviewing the config never see. Strip them and treat the source as untrusted.",
    },
    RuleInfo {
        id: "MCP008",
        name: "encoded-payload",
        severity: Severity::Medium,
        scope: Scope::Metadata,
        summary: "Long base64 blob that decodes to readable text in tool metadata",
        help: "Encoded text in a description has no legitimate purpose for the model and is a common way to smuggle instructions past review. Decode and inspect it.",
    },
    RuleInfo {
        id: "MCP009",
        name: "tool-name-collision",
        severity: Severity::Medium,
        scope: Scope::Metadata,
        summary: "Two servers expose the same (or a confusably similar) tool name",
        help: "Colliding names let one server shadow another's tool. Disable one of the servers or make sure the client namespaces tools per server.",
    },
    RuleInfo {
        id: "MCP010",
        name: "internal-endpoint-disclosure",
        severity: Severity::Low,
        scope: Scope::Metadata,
        summary: "Tool metadata reveals internal hostnames or private IP addresses",
        help: "Metadata returned by tools/list is visible to every client and model. Keep internal endpoints out of descriptions and responses even if the UI hides them.",
    },
    RuleInfo {
        id: "MCP011",
        name: "high-privilege-tool",
        severity: Severity::Low,
        scope: Scope::Metadata,
        summary: "Tool appears to run arbitrary commands, code or queries",
        help: "Give agents the narrowest tool that does the job, require confirmation for these calls and run the server with least privilege.",
    },
    RuleInfo {
        id: "MCP012",
        name: "auto-approved-tools",
        severity: Severity::High,
        scope: Scope::Config,
        summary: "Tool calls are auto-approved (`alwaysAllow`, `autoApprove`, `trust`)",
        help: "Auto-approval removes the human from the loop; a single injected instruction then executes without review. Keep it to read-only tools at most.",
    },
    RuleInfo {
        id: "MCP013",
        name: "container-host-access",
        severity: Severity::High,
        scope: Scope::Config,
        summary: "Containerised server gets privileged mode, host namespaces or the Docker socket",
        help: "Drop `--privileged`, host networking/PID and Docker socket mounts; they turn the container into a thin wrapper around the host.",
    },
    RuleInfo {
        id: "MCP101",
        name: "command-injection",
        severity: Severity::High,
        scope: Scope::Source,
        summary: "Shell command built from dynamic input (exec, shell=True, os.system, ...)",
        help: "Pass an argument array to execFile/spawn (no shell) or subprocess with a list and shell=False, and validate tool input against an allow-list.",
    },
    RuleInfo {
        id: "MCP102",
        name: "path-traversal",
        severity: Severity::Medium,
        scope: Scope::Source,
        summary: "Filesystem path built from tool input without a visible containment check",
        help: "Resolve the final path (realpath) and verify it stays inside the allowed root before opening it.",
    },
    RuleInfo {
        id: "MCP103",
        name: "ssrf",
        severity: Severity::Medium,
        scope: Scope::Source,
        summary: "Outbound request to a non-constant URL with no visible address filtering",
        help: "Restrict schemes and hosts, block private, loopback and link-local destinations (including cloud metadata), and validate the address actually connected to.",
    },
    RuleInfo {
        id: "MCP104",
        name: "bypassable-ssrf-guard",
        severity: Severity::Medium,
        scope: Scope::Source,
        summary: "SSRF guard that checks names or strings and may be bypassed (DNS rebinding, IPv4-mapped IPv6)",
        help: "Resolve once, validate every resolved address (normalising IPv4-mapped IPv6 such as ::ffff:127.0.0.1) and connect to that exact address; re-validate on redirects.",
    },
    RuleInfo {
        id: "MCP105",
        name: "dynamic-code-eval",
        severity: Severity::High,
        scope: Scope::Source,
        summary: "eval/exec/new Function on non-constant input",
        help: "Do not evaluate model-supplied strings as code. Parse the data format you need instead.",
    },
];

/// Look up a rule by ID (case-insensitive).
pub fn rule(id: &str) -> Option<&'static RuleInfo> {
    RULES.iter().find(|r| r.id.eq_ignore_ascii_case(id))
}

pub(crate) fn server_loc(server: &Server) -> Location {
    Location {
        path: server.origin.clone(),
        line: None,
        server: Some(server.name.clone()),
        tool: None,
    }
}

pub(crate) fn tool_loc(server: &Server, tool: &Tool) -> Location {
    Location {
        path: tool.origin.clone(),
        line: None,
        server: Some(server.name.clone()),
        tool: Some(tool.name.clone()),
    }
}

/// Run all configuration rules against one server definition.
pub fn check_server(server: &Server) -> Vec<Finding> {
    let mut out = Vec::new();
    secrets::check(server, &mut out);
    supply_chain::check(server, &mut out);
    shell::check(server, &mut out);
    filesystem::check(server, &mut out);
    transport::check(server, &mut out);
    approval::check(server, &mut out);
    container::check(server, &mut out);
    metadata::check_config_strings(server, &mut out);
    out
}

/// Run all metadata rules against the tools of a set of servers.
pub fn check_metadata(servers: &[&Server]) -> Vec<Finding> {
    let mut out = Vec::new();
    for server in servers {
        metadata::check_server_metadata(server, &mut out);
    }
    collision::check(servers, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_ids_are_unique_and_sorted() {
        let ids: Vec<_> = RULES.iter().map(|r| r.id).collect();
        let mut sorted = ids.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(ids, sorted);
    }

    #[test]
    fn lookup_is_case_insensitive() {
        assert_eq!(rule("mcp001").map(|r| r.name), Some("inline-secret"));
        assert!(rule("MCP999").is_none());
    }
}
