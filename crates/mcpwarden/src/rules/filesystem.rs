//! MCP004: overly broad filesystem roots handed to a server.

use super::util::{BroadPath, classify_path};
use super::{Finding, server_loc};
use crate::config::{Server, program_name};
use crate::finding::Severity;

const ID: &str = "MCP004";

/// Candidate path strings from an argument (`--root=/x`, `-v /x:/y:ro`, plain paths).
fn candidates(arg: &str, is_container: bool) -> Vec<&str> {
    let value = match arg.split_once('=') {
        Some((flag, v)) if flag.starts_with('-') => v,
        _ => arg,
    };
    let mut out = vec![value];
    if is_container {
        // Bind mounts: `src:dst[:opts]` or `type=bind,source=/x,target=/y`.
        if let Some(src) = value.split(',').find_map(|kv| {
            kv.strip_prefix("source=")
                .or_else(|| kv.strip_prefix("src="))
        }) {
            out.push(src);
        } else if (value.starts_with('/') || value.starts_with('~') || value.starts_with('$'))
            && let Some((src, _)) = value.split_once(':')
        {
            out.push(src);
        }
    }
    out
}

pub fn check(server: &Server, out: &mut Vec<Finding>) {
    let is_container = server
        .command
        .as_deref()
        .map(program_name)
        .is_some_and(|p| p == "docker" || p == "podman");
    let mut seen = Vec::new();
    for arg in &server.args {
        for cand in candidates(arg, is_container) {
            let Some(kind) = classify_path(cand) else {
                continue;
            };
            if seen.contains(&cand) {
                continue;
            }
            seen.push(cand);
            let (severity, msg) = match kind {
                BroadPath::Root => (
                    Severity::High,
                    format!("server is given the filesystem root `{cand}`"),
                ),
                BroadPath::Home => (
                    Severity::Medium,
                    format!("server is given an entire home directory `{cand}`"),
                ),
                BroadPath::Sensitive(what) => (
                    Severity::High,
                    format!("server is given access to {what} (`{cand}`)"),
                ),
            };
            out.push(
                Finding::new(ID, severity, msg, server_loc(server))
                    .with_evidence(cand.to_string())
                    .with_needle(arg.clone()),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::candidates;

    #[test]
    fn mount_sources_are_extracted() {
        assert_eq!(candidates("/:/host:ro", true), ["/:/host:ro", "/"]);
        assert_eq!(
            candidates("type=bind,source=/Users/a,target=/data", true),
            ["type=bind,source=/Users/a,target=/data", "/Users/a"]
        );
        assert_eq!(candidates("--root=/", false), ["/"]);
    }
}
