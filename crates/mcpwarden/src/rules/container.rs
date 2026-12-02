//! MCP013: container launch options that expose the host.

use super::{Finding, server_loc};
use crate::config::Server;
use crate::finding::Severity;

const ID: &str = "MCP013";

/// Split `--flag=value` or `--flag value` into `(flag, value)` pairs.
fn flag_pairs(args: &[String]) -> Vec<(&str, Option<&str>)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if let Some((f, v)) = a.split_once('=')
            && f.starts_with('-')
        {
            out.push((f, Some(v)));
        } else if a.starts_with('-') {
            let next = args
                .get(i + 1)
                .map(String::as_str)
                .filter(|n| !n.starts_with('-'));
            out.push((a, next));
        }
        i += 1;
    }
    out
}

pub fn check(server: &Server, out: &mut Vec<Finding>) {
    let Some(prog) = server.program() else {
        return;
    };
    if prog != "docker" && prog != "podman" {
        return;
    }
    // Only inspect options before the image name; later args belong to the server.
    let end = super::supply_chain::docker_image(&server.args)
        .map(|(i, _)| i)
        .unwrap_or(server.args.len());
    let opts = &server.args[..end];
    let mut push = |severity, msg: String, needle: &str| {
        out.push(
            Finding::new(ID, severity, msg, server_loc(server))
                .with_evidence(needle.to_string())
                .with_needle(needle.to_string()),
        );
    };
    for (flag, value) in flag_pairs(opts) {
        let v = value.unwrap_or_default();
        match flag {
            "--privileged" => push(
                Severity::High,
                "container runs with `--privileged`".into(),
                flag,
            ),
            "--network" | "--net" if v == "host" => push(
                Severity::Medium,
                "container shares the host network namespace".into(),
                flag,
            ),
            "--pid" | "--ipc" | "--uts" | "--userns" if v == "host" => push(
                Severity::Medium,
                format!(
                    "container shares the host `{}` namespace",
                    flag.trim_start_matches('-')
                ),
                flag,
            ),
            "--cap-add"
                if matches!(
                    v.to_ascii_uppercase().as_str(),
                    "ALL" | "SYS_ADMIN" | "SYS_PTRACE" | "SYS_MODULE" | "NET_ADMIN"
                ) =>
            {
                push(
                    Severity::High,
                    format!("container is granted capability `{v}`"),
                    flag,
                )
            }
            "--security-opt" if v.contains("unconfined") => push(
                Severity::High,
                format!("container disables a security profile (`{v}`)"),
                flag,
            ),
            "-v" | "--volume" | "--mount" if v.contains("docker.sock") => push(
                Severity::High,
                "Docker socket is mounted into the container (host root equivalent)".into(),
                v,
            ),
            _ => {}
        }
    }
}
