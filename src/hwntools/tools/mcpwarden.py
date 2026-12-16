"""Wrapper for ``mcpwarden``: audit MCP server configs, tool metadata and server source.

Edge-AI devices increasingly ship MCP (Model Context Protocol) servers; this scans the
configs and tool descriptions pulled from a device or a project.

https://github.com/reflex-hs/hwntools/tree/main/crates/mcpwarden (installed with hwntools as
``hwntools-mcpwarden``, or ``cargo install --git https://github.com/reflex-hs/hwntools mcpwarden``)
"""

from __future__ import annotations

import os
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from ._common import Finding, Report, opt_int, opt_str, run_json

__all__ = ["McpwardenReport", "scan"]

PathArg = str | os.PathLike[str]


@dataclass
class McpwardenReport(Report):
    """Result of :func:`scan`."""

    summary: dict[str, Any] = field(default_factory=dict)
    configs: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _finding(d: dict[str, Any]) -> Finding:
    loc = d.get("location") or {}
    server, tool = opt_str(loc.get("server")), opt_str(loc.get("tool"))
    where = "/".join(x for x in (server, tool) if x) or None
    return Finding(
        tool="mcpwarden",
        rule_id=str(d.get("rule_id", "")),
        severity=str(d.get("severity", "info")),
        title=str(d.get("rule_name", "")),
        message=str(d.get("message", "")),
        path=opt_str(loc.get("path")),
        line=opt_int(loc.get("line")),
        location=where,
        evidence=opt_str(d.get("evidence")),
        raw=d,
    )


def parse(data: dict[str, Any], exit_code: int = 0) -> McpwardenReport:
    """Build a :class:`McpwardenReport` from ``mcpwarden scan --json`` output."""
    summary = dict(data.get("summary") or {})
    return McpwardenReport(
        tool="mcpwarden",
        version=str(data.get("version", "")),
        findings=[_finding(f) for f in data.get("findings", [])],
        raw=data,
        exit_code=exit_code,
        summary=summary,
        configs=list(summary.get("configs", [])),
        warnings=[str(w) for w in data.get("warnings", [])],
    )


def _list(x: PathArg | Iterable[PathArg] | None) -> list[str]:
    if x is None:
        return []
    if isinstance(x, (str, os.PathLike)):
        return [os.fspath(x)]
    return [os.fspath(p) for p in x]


def scan(
    paths: PathArg | Iterable[PathArg] | None = None,
    tools: PathArg | Iterable[PathArg] | None = None,
    source: PathArg | Iterable[PathArg] | None = None,
    min_severity: str | None = None,
    ignore: Iterable[str] = (),
    discover: bool = False,
    timeout: float | None = None,
) -> McpwardenReport:
    """Run ``mcpwarden scan ... --json --fail-on none``.

    *paths* are MCP config files or project dirs, *tools* saved ``tools/list`` JSON files,
    *source* server source dirs/files. With no inputs mcpwarden would scan the local user's
    own MCP configs; that only happens when ``discover=True`` is passed explicitly.
    """
    p, t, s = _list(paths), _list(tools), _list(source)
    if not (p or t or s or discover):
        raise ValueError("give paths, tools or source (or discover=True to scan local configs)")
    # Options as --opt=value, paths after "--": a path such as "--output=/x" must stay a path.
    args = ["scan"]
    args += [f"--tools={x}" for x in t]
    args += [f"--source={x}" for x in s]
    args += ["--json", "--fail-on", "none"]
    if min_severity:
        args.append(f"--min-severity={min_severity}")
    args += [f"--ignore={rule}" for rule in ignore]
    if p:
        args += ["--", *p]
    data, code, _ = run_json("mcpwarden", args, ok_codes=(0, 1), timeout=timeout)
    return parse(data, code)
