"""``analyze()``: unpack an image and run the Reflex audit tools on what was found."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..exceptions import ToolNotFoundError
from ..log import log
from ..tools import bootlint, fwsift
from ..tools._common import SEVERITIES, Finding, ToolError, severity_rank
from ..util.misc import safe_text
from ._unpack import UnpackResult, _is_env_bin, _looks_like_root, classify_tree, unpack

__all__ = ["AnalysisResult", "analyze"]


@dataclass
class AnalysisResult:
    """Result of :func:`analyze`: the unpack result, the tool reports and the merged findings."""

    unpack: UnpackResult
    fwsift: list[fwsift.FwsiftReport] = field(default_factory=list)
    bootlint: list[bootlint.BootlintReport] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    not_scanned: list[str] = field(default_factory=list)
    """Why part of the image was not scanned (a missing tool, no root filesystem found).
    Empty when every scan ran: only then does "no findings" mean a clean result."""

    @property
    def scanned(self) -> bool:
        """True if fwsift scanned at least one root filesystem and nothing was skipped."""
        return bool(self.fwsift) and not self.not_scanned

    def counts(self) -> dict[str, int]:
        """Number of findings per severity, most severe first (all five keys present)."""
        c: dict[str, int] = dict.fromkeys(reversed(SEVERITIES), 0)
        for f in self.findings:
            c[f.severity] = c.get(f.severity, 0) + 1
        return c

    def to_dict(self) -> dict[str, Any]:
        """JSON-ready summary: unpack info, severity counts, findings, components, warnings."""
        return {
            "unpack": self.unpack.to_dict(),
            "summary": self.counts(),
            "scanned": self.scanned,
            "not_scanned": self.not_scanned,
            "findings": [f.to_dict() for f in self.findings],
            "components": [
                {"name": c.name, "version": c.version, "purl": c.purl, "cpe": c.cpe}
                for r in self.fwsift
                for c in r.components
            ],
            "warnings": self.warnings,
            "notes": self.notes,
        }

    def report(self, limit: int = 40) -> str:
        """Concise human-readable summary (control characters shown as ``\\xNN``)."""
        u = self.unpack
        lines = [
            f"Image:    {u.image}",
            f"Unpacked: {u.outdir} (backend {u.backend}, {len(u.files)} files)",
            f"Found:    {len(u.rootfs)} rootfs, {len(u.kernels)} kernel(s), {len(u.dtbs)} DTB/FIT, "
            f"{len(u.env_candidates)} U-Boot env, {len(u.kconfigs)} kernel config(s)",
        ]
        for r in u.rootfs:
            lines.append(f"  rootfs: {r.relative_to(u.outdir)}")
        counts = self.counts()
        if self.findings:
            line = "Findings: " + ", ".join(f"{k} {v}" for k, v in counts.items() if v)
            if not self.scanned:
                line += " (incomplete scan, see below)"
        elif self.scanned:
            line = "Findings: none"
        else:
            line = "Findings: not scanned (" + "; ".join(self.not_scanned) + ")"
        lines.append(line)
        for f in self.findings[:limit]:
            where = f.path or ""
            if f.line:
                where += f":{f.line}"
            if f.location and f.location != f.path:
                where += f" [{f.location}]"
            lines.append(
                f"  {f.severity.upper():<8} {f.rule_id:<12} {f.title or f.message}  {where}"
            )
        if len(self.findings) > limit:
            lines.append(f"  ... {len(self.findings) - limit} more (use --json for all)")
        lines += [f"info: {n}" for n in self.notes]
        lines += [f"warning: {w}" for w in self.warnings]
        lines += [f"not scanned: {r}" for r in self.not_scanned if self.findings]
        return "\n".join(safe_text(line) for line in lines)


def analyze(
    image: str | os.PathLike[str],
    outdir: str | os.PathLike[str] | None = None,
    backend: str = "auto",
    osv: bool = False,
    timeout: float | None = None,
    force: bool = False,
) -> AnalysisResult:
    """Unpack *image*, run ``fwsift`` on every root filesystem and ``bootlint`` on DTB/FIT,
    U-Boot env and kernel config candidates; merge the findings (most severe first).

    *image* may also be a directory that is already extracted (``squashfs-root``): it is
    scanned in place, nothing is unpacked or written into it, and *outdir*, *backend* and
    *force* are ignored. If no root filesystem is recognised inside it, the directory itself
    is scanned as one.

    Missing tools are reported as warnings, so the unpack result is always returned. What
    could not be scanned is listed in :attr:`AnalysisResult.not_scanned`; check
    :attr:`AnalysisResult.scanned` before reading "no findings" as a clean image.
    *force* is passed to :func:`~hwntools.firmware.unpack` (redo an earlier extraction).
    """
    if Path(image).is_dir():
        up = _directory(Path(image), outdir is not None)
    else:
        up = unpack(image, outdir, backend=backend, timeout=timeout, force=force)
    res = AnalysisResult(unpack=up, warnings=list(up.warnings), notes=list(up.notes))

    if not up.rootfs:
        res.not_scanned.append("no root filesystem found, so fwsift had nothing to scan")
        hint = (
            "try another backend (--backend unblob or docker), look in the warnings for a "
            "missing extractor, or pass an already extracted directory"
        )
        res.notes.append(hint)
    for root in up.rootfs:
        rel = str(root.relative_to(up.outdir))
        try:
            rep = fwsift.scan(root, osv=osv, timeout=timeout)
        except ToolNotFoundError as exc:
            res.warnings.append(str(exc))
            res.not_scanned.append(f"fwsift is not installed ({len(up.rootfs)} rootfs skipped)")
            break
        except ToolError as exc:
            res.warnings.append(f"fwsift on {root}: {exc}")
            res.not_scanned.append(f"fwsift failed on {rel}")
            continue
        res.fwsift.append(rep)
        for f in rep.findings:
            res.findings.append(_rebase(f, rel))

    text_targets = [*up.dtbs, *up.kconfigs] + [p for p in up.env_candidates if not _is_bin(p)]
    bin_envs = [p for p in up.env_candidates if _is_bin(p)]
    jobs: list[tuple[list[Path], str]] = []
    if text_targets:
        jobs.append((text_targets, "auto"))
    jobs += [([p], "env-bin") for p in bin_envs]
    for paths, kind in jobs:
        try:
            brep = bootlint.audit(paths, type=kind, timeout=timeout)
        except ToolNotFoundError as exc:
            res.warnings.append(str(exc))
            res.not_scanned.append(
                f"bootlint is not installed ({len(text_targets) + len(bin_envs)} file(s) skipped)"
            )
            break
        except ToolError as exc:
            res.warnings.append(f"bootlint: {exc}")
            res.not_scanned.append(
                "bootlint failed on " + ", ".join(_rel(str(p), up.outdir) for p in paths)
            )
            continue
        res.bootlint.append(brep)
        for bf in brep.errors:
            res.warnings.append(
                f"bootlint could not analyse {_rel(bf.path, up.outdir)}: {bf.error}"
            )
        for f in brep.findings:
            res.findings.append(_with_path(f, _rel(f.path or "", up.outdir)))

    res.findings.sort(key=lambda f: (-severity_rank(f.severity), f.tool, f.rule_id, f.path or ""))
    found = ", ".join(f"{k} {v}" for k, v in res.counts().items() if v) or "no findings"
    if res.scanned:
        log.success("Analysis done: %s", found)
    else:
        log.warning("Analysis incomplete: %s; not scanned: %s", found, "; ".join(res.not_scanned))
    return res


def _directory(path: Path, outdir_given: bool) -> UnpackResult:
    """An :class:`UnpackResult` for a tree someone already extracted; nothing is written."""
    root = path.resolve()
    found = classify_tree(root)
    up = UnpackResult(
        image=root,
        outdir=root,
        backend="directory",
        files=found["files"],
        rootfs=found["rootfs"],
        kernels=found["kernels"],
        dtbs=found["dtbs"],
        env_candidates=found["env"],
        kconfigs=found["kconfigs"],
    )
    if outdir_given:
        up.warnings.append("the input is a directory: it is scanned in place, outdir is ignored")
    if _looks_like_root(root):
        up.rootfs = [root]
    elif not up.rootfs:
        up.rootfs = [root]
        up.notes.append(
            f"no root filesystem recognised in {root}; scanning it as a root filesystem"
        )
    return up


def _is_bin(p: Path) -> bool:
    try:
        head = p.read_bytes()[:8192]
    except OSError:
        return False
    return _is_env_bin(head) and b"\x00" in head[:64]


def _rel(path: str, base: Path) -> str:
    try:
        return str(Path(path).resolve().relative_to(base))
    except (ValueError, OSError):
        return path


def _with_path(f: Finding, path: str) -> Finding:
    return Finding(
        f.tool,
        f.rule_id,
        f.severity,
        f.message,
        f.title,
        path,
        f.line,
        f.offset,
        f.location,
        f.evidence,
        f.raw,
    )


def _rebase(f: Finding, prefix: str) -> Finding:
    path = f.path or ""
    if path.startswith("/"):
        path = path.lstrip("/") if prefix == "." else f"{prefix}{path}"
    location = None if f.location == f.path else f.location
    return Finding(
        f.tool,
        f.rule_id,
        f.severity,
        f.message,
        f.title,
        path,
        f.line,
        f.offset,
        location,
        f.evidence,
        f.raw,
    )
