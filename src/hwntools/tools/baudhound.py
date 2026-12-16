"""Wrapper for ``baudhound``: find the UART and its settings in a logic-analyzer capture.

https://github.com/reflex-hs/hwntools/tree/main/crates/baudhound (installed with hwntools as
``baudhound``, or ``cargo install --git https://github.com/reflex-hs/hwntools baudhound``)
"""

from __future__ import annotations

import os
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from ._common import Finding, Report, opt_int, opt_str, run_json

__all__ = ["BaudhoundReport", "Candidate", "Channel", "UartResult", "analyze"]


@dataclass(frozen=True)
class Candidate:
    """One baud rate / framing hypothesis for a channel, with its score and error counts."""

    baud: float
    standard: int | None
    framing: str
    inverted: bool
    frames: int
    framing_errors: int
    parity_errors: int
    printable_ratio: float
    phase_error: float | None
    score: float


@dataclass(frozen=True)
class UartResult(Candidate):
    """The selected UART settings for a channel. Use :attr:`baudrate` for the rate to configure."""

    measured_baud: float | None = None
    nonstandard: bool = False
    bytes: int = 0
    errors: int = 0

    @property
    def baudrate(self) -> int:
        """Standard rate if snapped, else the rounded estimate."""
        return self.standard if self.standard is not None else round(self.baud)


@dataclass
class Channel:
    """One logic-analyzer channel: its detected role, the UART result if any and decoded text."""

    file: str
    index: int
    name: str
    role: str  # uart-tx, uart-rx, clock, idle-high, idle-low, unknown
    edges: int
    idle_high: bool
    note: str | None
    uart: UartResult | None
    candidates: list[Candidate]
    clock: dict[str, Any] | None
    text: str | None
    findings: list[Finding]


@dataclass
class BaudhoundReport(Report):
    """Result of :func:`analyze`."""

    channels: list[Channel] = field(default_factory=list)

    @property
    def uarts(self) -> list[Channel]:
        """Channels on which a UART was detected."""
        return [c for c in self.channels if c.uart is not None]

    @property
    def best(self) -> Channel | None:
        """The most likely target TX channel (``uart-tx`` first, then by score)."""
        uarts = self.uarts
        if not uarts:
            return None
        return max(uarts, key=lambda c: (c.role == "uart-tx", c.uart.score if c.uart else 0.0))


def _candidate_kwargs(d: dict[str, Any]) -> dict[str, Any]:
    pe = d.get("phase_error")
    return {
        "baud": float(d.get("baud", 0.0)),
        "standard": opt_int(d.get("standard")),
        "framing": str(d.get("framing", "")),
        "inverted": bool(d.get("inverted", False)),
        "frames": int(d.get("frames", 0)),
        "framing_errors": int(d.get("framing_errors", 0)),
        "parity_errors": int(d.get("parity_errors", 0)),
        "printable_ratio": float(d.get("printable_ratio", 0.0)),
        "phase_error": float(pe) if isinstance(pe, (int, float)) else None,
        "score": float(d.get("score", 0.0)),
    }


def parse(data: dict[str, Any], exit_code: int = 0) -> BaudhoundReport:
    """Build a :class:`BaudhoundReport` from baudhound's ``--json`` document."""
    channels: list[Channel] = []
    for f in data.get("files", []):
        fpath = str(f.get("path", ""))
        for ch in f.get("channels", []):
            u = ch.get("uart")
            uart = None
            if isinstance(u, dict):
                mb = u.get("measured_baud")
                uart = UartResult(
                    **_candidate_kwargs(u),
                    measured_baud=float(mb) if isinstance(mb, (int, float)) else None,
                    nonstandard=bool(u.get("nonstandard", False)),
                    bytes=int(u.get("bytes", 0)),
                    errors=int(u.get("errors", 0)),
                )
            name = str(ch.get("name", ""))
            findings = [
                Finding(
                    tool="baudhound",
                    rule_id=str(x.get("tag", "")),
                    severity="info",
                    title=str(x.get("tag", "")),
                    message=str(x.get("hint", "")),
                    path=fpath,
                    line=opt_int(x.get("line")),
                    location=name,
                    evidence=opt_str(x.get("text")),
                    raw=x,
                )
                for x in ch.get("findings", [])
            ]
            channels.append(
                Channel(
                    file=fpath,
                    index=int(ch.get("index", 0)),
                    name=name,
                    role=str(ch.get("role", "unknown")),
                    edges=int(ch.get("edges", 0)),
                    idle_high=bool(ch.get("idle_high", False)),
                    note=opt_str(ch.get("note")),
                    uart=uart,
                    candidates=[
                        Candidate(**_candidate_kwargs(c)) for c in ch.get("candidates", [])
                    ],
                    clock=ch.get("clock") if isinstance(ch.get("clock"), dict) else None,
                    text=opt_str(ch.get("text")),
                    findings=findings,
                )
            )
    return BaudhoundReport(
        tool="baudhound",
        version=str(data.get("version", "")),
        findings=[x for c in channels for x in c.findings],
        raw=data,
        exit_code=exit_code,
        channels=channels,
    )


def analyze(
    capture: str | os.PathLike[str] | Iterable[str | os.PathLike[str]],
    samplerate: str | int | None = None,
    channels: Iterable[str | int] = (),
    baud: int | None = None,
    framing: str | None = None,
    top: int | None = None,
    fmt: str | None = None,
    unitsize: int | None = None,
    timeout: float | None = None,
) -> BaudhoundReport:
    """Run ``baudhound <capture> --json``.

    *capture* is a sigrok ``.sr``, a sigrok/Saleae CSV export or raw samples (then
    *samplerate*, e.g. ``"24M"``, is required).
    """
    files = (
        [os.fspath(capture)]
        if isinstance(capture, (str, os.PathLike))
        else [os.fspath(c) for c in capture]
    )
    # Options as --opt=value, paths after "--": see fwsift.scan().
    args = ["--json"]
    if fmt:
        args.append(f"--format={fmt}")
    if samplerate is not None:
        args.append(f"--samplerate={samplerate}")
    if unitsize is not None:
        args.append(f"--unitsize={unitsize}")
    for ch in channels:
        args.append(f"--channel={ch}")
    if baud is not None:
        args.append(f"--baud={baud}")
    if framing:
        args.append(f"--framing={framing}")
    if top is not None:
        args.append(f"--top={top}")
    args += ["--", *files]
    data, code, _ = run_json("baudhound", args, ok_codes=(0,), timeout=timeout)
    return parse(data, code)
