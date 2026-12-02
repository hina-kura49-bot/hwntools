//! MCP002: package runners that fetch unpinned or remote code at launch time.

use super::{Finding, server_loc};
use crate::config::{Server, program_name};
use crate::finding::Severity;
use regex::Regex;
use std::sync::LazyLock;

const ID: &str = "MCP002";

static EXACT_SEMVER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-+]+)?$").expect("valid regex")
});
static PY_PINNED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:===?|@)\s*v?\d+(?:\.\d+)*(?:[a-z0-9.+\-]*)$").expect("valid regex")
});
static COMMIT_REF: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[#@][0-9a-f]{7,40}$").expect("valid regex"));

/// Ecosystem a package spec belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Eco {
    Npm,
    Python,
}

/// Outcome of inspecting one package spec.
#[derive(Debug, PartialEq, Eq)]
enum Pin {
    Pinned,
    Local,
    Unpinned(&'static str),
    Remote,
    RemotePinned,
}

fn is_remote(spec: &str) -> bool {
    let lower = spec.to_ascii_lowercase();
    [
        "git+",
        "git:",
        "github:",
        "gitlab:",
        "bitbucket:",
        "http://",
        "https://",
    ]
    .iter()
    .any(|p| lower.starts_with(p))
}

fn is_local(spec: &str) -> bool {
    spec.starts_with('.')
        || spec.starts_with('/')
        || spec.starts_with('~')
        || spec.starts_with("file:")
        || spec.ends_with(".tgz") && !spec.contains("://")
        || spec.contains('\\')
}

fn classify(spec: &str, eco: Eco) -> Pin {
    if is_remote(spec) {
        return if COMMIT_REF.is_match(spec) {
            Pin::RemotePinned
        } else {
            Pin::Remote
        };
    }
    if is_local(spec) {
        return Pin::Local;
    }
    match eco {
        Eco::Npm => {
            // `@scope/name@ver` or `name@ver`; the scope's leading @ is not a separator.
            let body = spec.strip_prefix('@').unwrap_or(spec);
            match body.split_once('@') {
                None => Pin::Unpinned("no version"),
                Some((_, ver)) if EXACT_SEMVER.is_match(ver) => Pin::Pinned,
                Some((_, ver)) if ver.chars().next().is_some_and(|c| c.is_ascii_alphabetic()) => {
                    Pin::Unpinned("dist-tag instead of a version")
                }
                Some(_) => Pin::Unpinned("version range"),
            }
        }
        Eco::Python => {
            if PY_PINNED.is_match(spec) {
                Pin::Pinned
            } else if spec.contains(['<', '>', '~', '^', '*']) || spec.contains("!=") {
                Pin::Unpinned("version range")
            } else if spec.contains('@') {
                Pin::Unpinned("tag instead of a version")
            } else {
                Pin::Unpinned("no version")
            }
        }
    }
}

/// Collect package specs from runner arguments.
///
/// `value_flags` take a value that is not a package; `pkg_flags` take a value
/// that *is* a package spec. When a package flag is used, the first positional
/// argument is the binary to run rather than a package.
fn specs<'a>(args: &'a [String], value_flags: &[&str], pkg_flags: &[&str]) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut positional = None;
    let mut iter = args.iter().map(String::as_str);
    while let Some(arg) = iter.next() {
        if arg == "--" {
            if positional.is_none() {
                positional = iter.next();
            }
            break;
        }
        if let Some((flag, value)) = arg.split_once('=')
            && flag.starts_with('-')
        {
            if pkg_flags.contains(&flag) {
                out.push(value);
            }
            continue;
        }
        if pkg_flags.contains(&arg) {
            if let Some(v) = iter.next() {
                out.push(v);
            }
        } else if value_flags.contains(&arg) {
            iter.next();
        } else if arg.starts_with('-') {
            continue;
        } else {
            positional = Some(arg);
            break;
        }
    }
    if out.is_empty()
        && let Some(p) = positional
    {
        out.push(p);
    }
    out
}

const NPX_VALUE: &[&str] = &[
    "--cache",
    "--userconfig",
    "--registry",
    "-c",
    "--call",
    "--node-options",
];
const NPX_PKG: &[&str] = &["-p", "--package"];
const UVX_VALUE: &[&str] = &[
    "--python",
    "-p",
    "--index",
    "--index-url",
    "--extra-index-url",
    "--default-index",
    "--directory",
    "--cache-dir",
    "--env-file",
    "--constraints",
    "--overrides",
    "-c",
    "--config-file",
];
const UVX_PKG: &[&str] = &["--from", "--with"];
const PIPX_VALUE: &[&str] = &["--python", "--index-url", "-i", "--pip-args"];
const PIPX_PKG: &[&str] = &["--spec"];

/// Docker flags that take a separate value.
pub(crate) const DOCKER_VALUE_FLAGS: &[&str] = &[
    "-e",
    "--env",
    "--env-file",
    "-v",
    "--volume",
    "--mount",
    "--name",
    "-p",
    "--publish",
    "--network",
    "--net",
    "-w",
    "--workdir",
    "-u",
    "--user",
    "--entrypoint",
    "--platform",
    "-l",
    "--label",
    "--pid",
    "--cap-add",
    "--cap-drop",
    "--security-opt",
    "--add-host",
    "--hostname",
    "-h",
    "--memory",
    "-m",
    "--cpus",
    "--device",
    "--ipc",
    "--restart",
    "--tmpfs",
    "--ulimit",
    "--dns",
    "--log-driver",
    "--log-opt",
    "--runtime",
    "--gpus",
    "--pull",
    "--group-add",
    "--expose",
    "--label-file",
    "--cidfile",
];

/// Return `(index, image)` of the image argument of `docker run`, if any.
pub(crate) fn docker_image(args: &[String]) -> Option<(usize, &str)> {
    let run_pos = args.iter().position(|a| a == "run")?;
    let mut i = run_pos + 1;
    while i < args.len() {
        let a = args[i].as_str();
        if a.starts_with("--") && a.contains('=') {
            i += 1;
        } else if DOCKER_VALUE_FLAGS.contains(&a) {
            i += 2;
        } else if a.starts_with('-') {
            i += 1;
        } else {
            return Some((i, a));
        }
    }
    None
}

fn check_image(image: &str) -> Option<&'static str> {
    if image.contains("@sha256:") {
        return None;
    }
    let last = image.rsplit('/').next().unwrap_or(image);
    match last.split_once(':') {
        None => Some("no tag (defaults to `latest`)"),
        Some((_, "latest")) => Some("`latest` tag"),
        Some(_) => None,
    }
}

pub fn check(server: &Server, out: &mut Vec<Finding>) {
    let Some(cmd) = server.command.as_deref() else {
        return;
    };
    let prog = program_name(cmd);
    let args = &server.args;
    let first = args.first().map(String::as_str);
    let (runner, eco, found): (&str, Eco, Vec<&str>) = match (prog.as_str(), first) {
        ("npx", _) | ("bunx", _) => (prog.as_str(), Eco::Npm, specs(args, NPX_VALUE, NPX_PKG)),
        ("npm", Some("exec" | "x"))
        | ("pnpm", Some("dlx" | "exec"))
        | ("yarn", Some("dlx"))
        | ("bun", Some("x")) => (
            prog.as_str(),
            Eco::Npm,
            specs(&args[1..], NPX_VALUE, NPX_PKG),
        ),
        ("uvx", _) => ("uvx", Eco::Python, specs(args, UVX_VALUE, UVX_PKG)),
        ("uv", Some("tool")) if args.get(1).map(String::as_str) == Some("run") => (
            "uv tool run",
            Eco::Python,
            specs(&args[2..], UVX_VALUE, UVX_PKG),
        ),
        ("pipx", Some("run")) => (
            "pipx run",
            Eco::Python,
            specs(&args[1..], PIPX_VALUE, PIPX_PKG),
        ),
        ("docker" | "podman", _) => {
            if let Some((_, image)) = docker_image(args)
                && let Some(why) = check_image(image)
            {
                out.push(
                    Finding::new(
                        ID,
                        Severity::Medium,
                        format!("container image `{image}` is not pinned: {why}"),
                        server_loc(server),
                    )
                    .with_evidence(image.to_string())
                    .with_needle(image.to_string()),
                );
            }
            return;
        }
        _ => return,
    };
    for spec in found {
        let (severity, msg) = match classify(spec, eco) {
            Pin::Pinned | Pin::Local | Pin::RemotePinned => continue,
            Pin::Unpinned(why) => (
                Severity::Medium,
                format!(
                    "`{runner}` runs `{spec}` without an exact version ({why}); every launch may pull a different release"
                ),
            ),
            Pin::Remote => (
                Severity::Medium,
                format!("`{runner}` runs `{spec}` from a remote source without a pinned commit"),
            ),
        };
        out.push(
            Finding::new(ID, severity, msg, server_loc(server))
                .with_evidence(spec.to_string())
                .with_needle(spec.to_string()),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn npm_specs() {
        assert_eq!(classify("pkg", Eco::Npm), Pin::Unpinned("no version"));
        assert_eq!(
            classify("@scope/pkg", Eco::Npm),
            Pin::Unpinned("no version")
        );
        assert_eq!(classify("@scope/pkg@1.2.3", Eco::Npm), Pin::Pinned);
        assert_eq!(
            classify("pkg@latest", Eco::Npm),
            Pin::Unpinned("dist-tag instead of a version")
        );
        assert_eq!(
            classify("pkg@^1.2.0", Eco::Npm),
            Pin::Unpinned("version range")
        );
        assert_eq!(classify("github:user/repo", Eco::Npm), Pin::Remote);
        assert_eq!(
            classify("github:user/repo#0123abcd", Eco::Npm),
            Pin::RemotePinned
        );
        assert_eq!(classify("./local", Eco::Npm), Pin::Local);
    }

    #[test]
    fn python_specs() {
        assert_eq!(
            classify("mcp-server-git", Eco::Python),
            Pin::Unpinned("no version")
        );
        assert_eq!(classify("mcp-server-git==0.6.2", Eco::Python), Pin::Pinned);
        assert_eq!(classify("mcp-server-git@0.6.2", Eco::Python), Pin::Pinned);
        assert_eq!(
            classify("mcp-server-git@latest", Eco::Python),
            Pin::Unpinned("tag instead of a version")
        );
        assert_eq!(
            classify("pkg>=1.0", Eco::Python),
            Pin::Unpinned("version range")
        );
    }

    #[test]
    fn spec_extraction() {
        assert_eq!(
            specs(&s(&["-y", "pkg", "--flag"]), NPX_VALUE, NPX_PKG),
            ["pkg"]
        );
        assert_eq!(
            specs(&s(&["-p", "a@1.0.0", "-p", "b", "bin"]), NPX_VALUE, NPX_PKG),
            ["a@1.0.0", "b"]
        );
        assert_eq!(
            specs(
                &s(&["--python", "3.12", "--from", "x==1.0", "cmd"]),
                UVX_VALUE,
                UVX_PKG
            ),
            ["x==1.0"]
        );
        assert_eq!(
            specs(&s(&["--package=z", "bin"]), NPX_VALUE, NPX_PKG),
            ["z"]
        );
    }

    #[test]
    fn docker_images() {
        let args = s(&["run", "-i", "--rm", "-e", "TOKEN", "ghcr.io/org/img", "--x"]);
        assert_eq!(docker_image(&args), Some((5, "ghcr.io/org/img")));
        assert!(check_image("ghcr.io/org/img").is_some());
        assert!(check_image("img:latest").is_some());
        assert!(check_image("localhost:5000/img:1.2").is_none());
        assert!(check_image("img@sha256:abcd").is_none());
    }
}
