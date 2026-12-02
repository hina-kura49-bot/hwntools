//! Fixture-based tests for the configuration rules (MCP001-MCP005, MCP012, MCP013).

mod common;

use common::*;
use mcpwarden::finding::Severity;

#[test]
fn clean_config_produces_no_findings() {
    let f = scan_config("config/clean.json");
    assert!(f.is_empty(), "unexpected findings: {f:#?}");
}

#[test]
fn mcp001_flags_known_token_formats_as_high() {
    let f = scan_config("config/secrets.json");
    assert_eq!(severity_of(&f, "MCP001", "github"), Some(Severity::High));
    assert_eq!(severity_of(&f, "MCP001", "aws"), Some(Severity::High));
    assert_eq!(severity_of(&f, "MCP001", "remote"), Some(Severity::High));
    assert_eq!(severity_of(&f, "MCP001", "db-url"), Some(Severity::High));
}

#[test]
fn mcp001_flags_credential_named_env_and_flags() {
    let f = scan_config("config/secrets.json");
    let aws = for_server(&f, "MCP001", "aws");
    assert!(aws.iter().any(|x| x.message.contains("DB_PASSWORD")));
    assert!(has(&f, "MCP001", "cli-token"));
    let remote = for_server(&f, "MCP001", "remote");
    assert!(remote.iter().any(|x| x.message.contains("api_key")));
}

#[test]
fn mcp001_never_prints_the_full_secret() {
    let f = scan_config("config/secrets.json");
    for finding in &f {
        let ev = finding.evidence.as_deref().unwrap_or_default();
        assert!(
            !ev.contains("FAKEfakeFAKE"),
            "secret leaked in evidence: {ev}"
        );
        assert!(
            !ev.contains("Sup3rS3cret"),
            "secret leaked in evidence: {ev}"
        );
    }
}

#[test]
fn mcp001_ignores_placeholders() {
    let f = scan_config("config/vscode_mcp.jsonc");
    assert!(!f.iter().any(|x| x.rule_id == "MCP001"), "{f:#?}");
}

#[test]
fn mcp001_resolves_line_numbers() {
    let f = scan_config("config/secrets.json");
    let gh = for_server(&f, "MCP001", "github");
    assert_eq!(gh[0].location.line, Some(7));
}

#[test]
fn mcp002_flags_unpinned_packages() {
    let f = scan_config("config/supply_chain.json");
    for server in [
        "npx-bare",
        "npx-latest",
        "npx-range",
        "npx-github",
        "uvx-bare",
        "uvx-from",
        "pnpm-dlx",
        "docker-latest",
        "docker-untagged",
    ] {
        assert!(has(&f, "MCP002", server), "expected MCP002 for {server}");
    }
}

#[test]
fn mcp002_accepts_pinned_and_local() {
    let f = scan_config("config/supply_chain.json");
    for server in ["npx-pinned", "uvx-pinned", "docker-tagged", "local-node"] {
        assert!(!has(&f, "MCP002", server), "unexpected MCP002 for {server}");
    }
}

#[test]
fn mcp003_flags_shell_wrappers() {
    let f = scan_config("config/shell.json");
    assert_eq!(
        severity_of(&f, "MCP003", "pipe-to-shell"),
        Some(Severity::High)
    );
    assert_eq!(
        severity_of(&f, "MCP003", "bash-wrapper"),
        Some(Severity::Medium)
    );
    assert_eq!(
        severity_of(&f, "MCP003", "cmd-wrapper"),
        Some(Severity::Medium)
    );
    assert_eq!(
        severity_of(&f, "MCP003", "pwsh-encoded"),
        Some(Severity::Medium)
    );
    assert_eq!(
        severity_of(&f, "MCP003", "script-file"),
        Some(Severity::Low)
    );
    assert!(!has(&f, "MCP003", "direct"));
}

#[test]
fn mcp004_flags_broad_roots() {
    let f = scan_config("config/filesystem.json");
    assert_eq!(severity_of(&f, "MCP004", "fs-root"), Some(Severity::High));
    assert_eq!(
        severity_of(&f, "MCP004", "fs-windows"),
        Some(Severity::High)
    );
    assert_eq!(severity_of(&f, "MCP004", "fs-flag"), Some(Severity::High));
    assert_eq!(
        severity_of(&f, "MCP004", "docker-mount"),
        Some(Severity::High)
    );
    assert_eq!(severity_of(&f, "MCP004", "fs-ssh"), Some(Severity::High));
    assert_eq!(severity_of(&f, "MCP004", "fs-home"), Some(Severity::Medium));
    assert_eq!(
        severity_of(&f, "MCP004", "fs-users"),
        Some(Severity::Medium)
    );
    assert!(!has(&f, "MCP004", "fs-project"));
}

#[test]
fn mcp005_flags_plaintext_remote_endpoints() {
    let f = scan_config("config/transport.json");
    assert_eq!(
        severity_of(&f, "MCP005", "plain-remote"),
        Some(Severity::Medium)
    );
    assert_eq!(
        severity_of(&f, "MCP005", "plain-remote-auth"),
        Some(Severity::High)
    );
    assert!(has(&f, "MCP005", "ws-remote"));
    assert_eq!(for_server(&f, "MCP005", "proxy").len(), 2);
}

#[test]
fn mcp005_allows_loopback_and_tls() {
    let f = scan_config("config/transport.json");
    for server in ["loopback", "loopback-v6", "tls"] {
        assert!(!has(&f, "MCP005", server), "unexpected MCP005 for {server}");
    }
}

#[test]
fn mcp012_flags_auto_approval() {
    let f = scan_config("config/approval.json");
    assert_eq!(
        severity_of(&f, "MCP012", "cline-style"),
        Some(Severity::Medium)
    );
    assert_eq!(severity_of(&f, "MCP012", "wildcard"), Some(Severity::High));
    assert_eq!(
        severity_of(&f, "MCP012", "gemini-trust"),
        Some(Severity::High)
    );
    assert!(!has(&f, "MCP012", "normal"));
}

#[test]
fn mcp013_flags_container_host_access() {
    let f = scan_config("config/container.json");
    assert_eq!(
        severity_of(&f, "MCP013", "privileged"),
        Some(Severity::High)
    );
    assert_eq!(
        severity_of(&f, "MCP013", "docker-sock"),
        Some(Severity::High)
    );
    assert_eq!(severity_of(&f, "MCP013", "cap-admin"), Some(Severity::High));
    assert_eq!(for_server(&f, "MCP013", "host-net").len(), 2);
    assert!(!has(&f, "MCP013", "plain"));
}

#[test]
fn mcp013_ignores_flags_after_the_image() {
    let f = scan_config("config/container.json");
    assert!(!has(&f, "MCP013", "server-arg-after-image"));
}

#[test]
fn mcp007_flags_hidden_unicode_in_config() {
    let f = scan_config("config/hidden_unicode.json");
    assert!(has(&f, "MCP007", "zero\u{200B}width"));
    assert_eq!(severity_of(&f, "MCP007", "bidi-arg"), Some(Severity::High));
    assert_eq!(
        severity_of(&f, "MCP007", "tag-env"),
        Some(Severity::Critical)
    );
}

#[test]
fn parses_vscode_jsonc_and_claude_code_projects() {
    let f = scan_with(
        &[
            "config/vscode_mcp.jsonc",
            "config/claude_code_projects.json",
        ],
        &[],
        &[],
    );
    assert!(has(&f, "MCP002", "github"));
    assert!(has(&f, "MCP005", "remote"));
    assert!(has(&f, "MCP002", "proj-server"));
}

#[test]
fn invalid_inputs_are_errors() {
    use mcpwarden::{ScanOptions, scan};
    for bad in [
        "config/broken.json",
        "config/not_mcp.json",
        "config/missing.json",
    ] {
        let opts = ScanOptions {
            configs: vec![fixture(bad)],
            ..ScanOptions::default()
        };
        assert!(scan(&opts).is_err(), "{bad} should fail to load");
    }
}
