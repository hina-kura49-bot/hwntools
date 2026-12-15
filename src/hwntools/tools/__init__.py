"""Thin wrappers around the standalone Reflex Rust CLIs.

The tools live in this repository under ``crates/`` and are published on PyPI as prebuilt
binaries. ``pip install hwntools`` installs all four without a Rust toolchain on Linux
(x86_64/aarch64), macOS and Windows x86_64; elsewhere ``pip install "hwntools[tools]"`` or
``cargo install --git https://github.com/reflex-hs/hwntools <name>`` builds them from source.
hwntools runs it with ``--json`` and parses the result into dataclasses:

* :func:`fwsift.scan` - firmware rootfs / image triage
* :func:`bootlint.audit` - U-Boot env, FIT/DTB, kernel config audit
* :func:`baudhound.analyze` - UART detection in logic-analyzer captures
* :func:`mcpwarden.scan` - MCP server config / tool metadata audit

Binaries are found via ``$HWNTOOLS_<NAME>``, the scripts directory of the running Python
environment, ``PATH``, pip's ``--user`` scripts directory or ``~/.cargo/bin``.
"""

from __future__ import annotations

from . import baudhound, bootlint, fwsift, mcpwarden
from ._common import SEVERITIES, Finding, Report, ToolError, find_tool, severity_rank

__all__ = [
    "SEVERITIES",
    "Finding",
    "Report",
    "ToolError",
    "baudhound",
    "bootlint",
    "find_tool",
    "fwsift",
    "mcpwarden",
    "severity_rank",
]
