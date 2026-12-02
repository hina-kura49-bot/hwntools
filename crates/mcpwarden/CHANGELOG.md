# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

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
