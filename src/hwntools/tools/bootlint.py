"""Wrapper for ``bootlint``: audit U-Boot env, FIT/DTB/DTS and kernel configs.

https://github.com/reflex-hs/hwntools/tree/main/crates/bootlint (installed with hwntools as
``bootlint``, or ``cargo install --git https://github.com/reflex-hs/hwntools bootlint``)
"""

from __future__ import annotations

import os
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from ._common import Finding, Report, opt_int, opt_str, run_json

__all__ = ["BootlintFile", "BootlintReport", "Score", "audit"]


@dataclass(frozen=True)
class Score:
    """bootlint's overall score for one analysed file."""

    value: int
    passed: int
    total: int


@dataclass
class BootlintFile:
    """One analysed file: its detected type, score and findings, or the error that stopped it."""

    path: str
    kind: str | None
    findings: list[Finding]
    details: list[str] = field(default_factory=list)
    score: Score | None = None
    error: str | None = None


@dataclass
class BootlintReport(Report):
    """Result of :func:`audit`."""

    files: list[BootlintFile] = field(default_factory=list)
    summary: dict[str, int] = field(default_factory=dict)

    @property
    def errors(self) -> list[BootlintFile]:
        """Files that bootlint could not analyse."""
        return [f for f in self.files if f.error]


def _finding(d: dict[str, Any], path: str) -> Finding:
    return Finding(
        tool="bootlint",
        rule_id=str(d.get("rule_id", "")),
        severity=str(d.get("severity", "info")),
        title=str(d.get("title", "")),
        message=str(d.get("message", "")),
        path=path,
        location=opt_str(d.get("location")),
        evidence=opt_str(d.get("evidence")),
        raw=d,
    )


def parse(data: dict[str, Any], exit_code: int = 0) -> BootlintReport:
    """Build a :class:`BootlintReport` from bootlint's ``--json`` document."""
    files: list[BootlintFile] = []
    for f in data.get("files", []):
        path = str(f.get("path", ""))
        sc = f.get("score")
        files.append(
            BootlintFile(
                path=path,
                kind=opt_str(f.get("kind")),
                findings=[_finding(x, path) for x in f.get("findings", [])],
                details=list(f.get("details", [])),
                score=Score(int(sc["value"]), int(sc["passed"]), int(sc["total"]))
                if isinstance(sc, dict)
                else None,
                error=opt_str(f.get("error")),
            )
        )
    return BootlintReport(
        tool="bootlint",
        version=str(data.get("version", "")),
        findings=[x for f in files for x in f.findings],
        raw=data,
        exit_code=exit_code,
        files=files,
        summary={
            k: int(v) for k, v in (data.get("summary") or {}).items() if opt_int(v) is not None
        },
    )


def audit(
    paths: str | os.PathLike[str] | Iterable[str | os.PathLike[str]],
    type: str = "auto",
    env_size: int | str | None = None,
    env_offset: int | str | None = None,
    min_severity: str | None = None,
    timeout: float | None = None,
) -> BootlintReport:
    """Run ``bootlint <paths> --json``.

    *type* is ``auto``, ``env``, ``env-bin``, ``fit``, ``dtb`` or ``kconfig``. Files that fail
    to parse are reported in :attr:`BootlintReport.errors` instead of raising.
    """
    plist = (
        [os.fspath(paths)]
        if isinstance(paths, (str, os.PathLike))
        else [os.fspath(p) for p in paths]
    )
    if not plist:
        raise ValueError("audit() needs at least one path")
    # Options as --opt=value, paths after "--": see fwsift.scan().
    args = ["--json"]
    if type != "auto":
        args.append(f"--type={type}")
    if env_size is not None:
        args.append(f"--env-size={env_size}")
    if env_offset is not None:
        args.append(f"--env-offset={env_offset}")
    if min_severity:
        args.append(f"--min-severity={min_severity}")
    args += ["--", *plist]
    # Exit 2 with a JSON body means "some file failed to analyse"; without a body it is fatal.
    data, code, _ = run_json("bootlint", args, ok_codes=(0, 1), json_on_codes=(2,), timeout=timeout)
    return parse(data, code)
