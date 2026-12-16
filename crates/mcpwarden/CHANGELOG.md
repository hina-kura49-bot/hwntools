# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Security

- Reports no longer print credentials. Finding messages, evidence and `mcpwarden list` pass
  through one scrub pass that removes URL passwords and query values, known token formats,
  `Bearer`/`Basic` credentials, `--token` style flag values and `NAME=value` secrets; several
  rules used to quote the raw URL, package spec or inline script. `redact()` now hides values
  shorter than 12 characters completely.
- The text report and `list` escape control characters (`\x1b`, ...) in everything that comes
  from a scanned file or its path, so a config cannot paint on the terminal.
- A source file with a call such as `exec(')` no longer aborts the scan (panic in the
  literal check).
- When a directory is scanned, config candidates that are symlinks, or lie below a symlinked
  directory, are skipped with a warning instead of followed out of the directory. A file
  given explicitly is still followed.
- A `command` with spaces is split into program and arguments from the string alone;
  mcpwarden no longer checks whether the string exists on disk.
- Size limits: config and tool metadata files up to 16 MiB, source files up to 2 MiB.
  Scan time is now linear in the number of findings, source hits and same-named tools, and
  JSONC stripping no longer needs eight times the file size in memory.

### Changed

- `--source` reports what the heuristics did not look at (directories skipped by name, test
  and minified files, oversized files, lines over 1000 characters) as a warning.

### Added

- Prebuilt binaries on PyPI: `pip install hwntools-mcpwarden` (or `pipx install hwntools-mcpwarden`)
  installs the `mcpwarden` command without a Rust toolchain. Wheels are built with maturin
  for Linux x86_64/aarch64 (manylinux and musllinux), macOS arm64/x86_64 and Windows
  x86_64 by the new `release` workflow, which publishes them to PyPI with Trusted
  Publishing when a `v*` tag is pushed.
  The PyPI name is `hwntools-mcpwarden` because `mcpwarden` is too close to an existing project.

## [0.1.0] - 2026-12-03

### Added

- `scan`, `list` and `rules` commands.
- Parsing of Claude Desktop, Cursor, VS Code (`mcp.json` and `settings.json`),
  Claude Code, Windsurf, Gemini CLI and generic MCP configs, with JSONC support.
- Auto-discovery of well-known client config locations.
- Tool metadata input (`--tools`) accepting `tools/list` results.
- Configuration rules MCP001-MCP005, MCP012, MCP013.
- Metadata rules MCP006-MCP011 (prompt-injection patterns, hidden Unicode,
  encoded payloads, tool-name collisions, internal endpoints, high-privilege tools).
- Source heuristics MCP101-MCP105 for TypeScript/JavaScript and Python servers (`--source`).
- Text, JSON and SARIF 2.1.0 output; `--fail-on`, `--min-severity` and `--ignore`.
