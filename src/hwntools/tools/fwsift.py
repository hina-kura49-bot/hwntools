"""Wrapper for ``fwsift``: static triage of an extracted rootfs or a raw firmware image.

https://github.com/reflex-hs/hwntools/tree/main/crates/fwsift (installed with hwntools as
``fwsift``, or ``cargo install --git https://github.com/reflex-hs/hwntools fwsift``)
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any

from ._common import Finding, Report, opt_int, opt_str, run_json

__all__ = ["Component", "FwsiftReport", "ImageSignature", "scan"]


@dataclass(frozen=True)
class Component:
    """A software component found in the rootfs (SBOM entry), with its version and identifiers."""

    name: str
    version: str
    kind: str
    purl: str
    cpe: str | None
    paths: list[str]
    vulnerabilities: list[str]


@dataclass(frozen=True)
class ImageSignature:
    """A signature found in a raw image during image triage."""

    offset: int
    kind: str
    description: str
    size: int | None


@dataclass
class FwsiftReport(Report):
    """Result of :func:`scan`: findings plus components, image signatures, ELF hardening stats."""

    rootfs: str | None = None
    image: str | None = None
    summary: dict[str, int] = field(default_factory=dict)
    components: list[Component] = field(default_factory=list)
    signatures: list[ImageSignature] = field(default_factory=list)
    hardening: dict[str, int] = field(default_factory=dict)
    stats: dict[str, int] = field(default_factory=dict)


def _finding(d: dict[str, Any]) -> Finding:
    path = opt_str(d.get("path"))
    return Finding(
        tool="fwsift",
        rule_id=str(d.get("rule_id", "")),
        severity=str(d.get("severity", "info")),
        title=str(d.get("title", "")),
        message=str(d.get("message", "")),
        path=path,
        line=opt_int(d.get("line")),
        location=path,
        evidence=opt_str(d.get("evidence")),
        raw=d,
    )


def parse(data: dict[str, Any], exit_code: int = 0) -> FwsiftReport:
    """Build a :class:`FwsiftReport` from fwsift's ``--json`` document."""
    tool = data.get("tool") or {}
    return FwsiftReport(
        tool="fwsift",
        version=str(tool.get("version", "")) if isinstance(tool, dict) else "",
        findings=[_finding(f) for f in data.get("findings", [])],
        raw=data,
        exit_code=exit_code,
        rootfs=opt_str(data.get("rootfs")),
        image=opt_str(data.get("image")),
        summary={k: int(v) for k, v in (data.get("summary") or {}).items()},
        components=[
            Component(
                name=str(c.get("name", "")),
                version=str(c.get("version", "")),
                kind=str(c.get("kind", "")),
                purl=str(c.get("purl", "")),
                cpe=opt_str(c.get("cpe")),
                paths=list(c.get("paths", [])),
                vulnerabilities=list(c.get("vulnerabilities", [])),
            )
            for c in data.get("components", [])
        ],
        signatures=[
            ImageSignature(
                offset=int(s.get("offset", 0)),
                kind=str(s.get("kind", "")),
                description=str(s.get("description", "")),
                size=opt_int(s.get("size")),
            )
            for s in data.get("signatures", [])
        ],
        hardening=dict(data.get("hardening") or {}),
        stats=dict(data.get("stats") or {}),
    )


def scan(
    target: str | os.PathLike[str],
    osv: bool = False,
    image: str | os.PathLike[str] | None = None,
    min_severity: str | None = None,
    max_file_size_mib: int | None = None,
    extra_args: tuple[str, ...] = (),
    timeout: float | None = None,
) -> FwsiftReport:
    """Run ``fwsift <target> --json``.

    *target* is an extracted rootfs directory or a raw image file (signature triage only).
    *image* adds a raw image to triage next to a rootfs directory. ``osv=True`` queries
    api.osv.dev for known vulnerabilities (network access).
    """
    # Values go in as --opt=value and paths after "--": a name that starts with "-" (they come
    # from firmware and from callers' globs) must never be read as an option of the tool.
    args = ["--json"]
    if image is not None:
        args.append(f"--image={os.fspath(image)}")
    if osv:
        args.append("--osv")
    if min_severity:
        args.append(f"--min-severity={min_severity}")
    if max_file_size_mib is not None:
        args += ["--max-file-size", str(max_file_size_mib)]
    args += [*extra_args, "--", os.fspath(target)]
    data, code, _ = run_json("fwsift", args, ok_codes=(0, 1), timeout=timeout)
    return parse(data, code)
