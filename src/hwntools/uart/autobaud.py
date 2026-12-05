"""Find the baud rate of a live UART by trying candidates and scoring the output.

Example::

    from hwntools.uart import autobaud
    best = autobaud("/dev/ttyUSB0")[0]
    print(best.baud, best.score)

For logic-analyzer captures (instead of a live port) the external ``baudhound`` tool is far
more accurate; :func:`autobaud_from_capture` runs it when it is installed.
"""

from __future__ import annotations

import os
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from ..log import log
from ..tubes.tube import Tube

if TYPE_CHECKING:
    from ..tools.baudhound import UartResult

__all__ = [
    "COMMON_BAUDS",
    "BaudResult",
    "autobaud",
    "autobaud_from_capture",
    "looks_like_console",
    "score_output",
]

#: Rates seen on embedded consoles, most common first.
COMMON_BAUDS: tuple[int, ...] = (
    115200,
    57600,
    38400,
    19200,
    9600,
    230400,
    460800,
    921600,
    1500000,
    74880,
    250000,
    500000,
    1000000,
    2000000,
    3000000,
    4800,
    2400,
    1200,
)

_KEYWORDS = (
    b"U-Boot",
    b"Linux",
    b"login",
    b"BusyBox",
    b"kernel",
    b"boot",
    b"root",
    b"Starting",
    b"Hit any key",
    b"DRAM",
    b"CPU",
    b"=>",
    b"#",
    b"version",
)


def score_output(data: bytes) -> float:
    """Score how much *data* looks like a text console (0.0 .. ~1.2).

    Combines the printable-ASCII ratio, the share of real line breaks and bonus points for
    typical boot-log words. Garbage from a wrong baud rate scores low.
    """
    if not data:
        return 0.0
    printable = sum(1 for b in data if 0x20 <= b < 0x7F or b in (0x09, 0x0A, 0x0D))
    ratio = printable / len(data)
    letters = sum(1 for b in data if 0x41 <= b <= 0x5A or 0x61 <= b <= 0x7A or b == 0x20)
    letter_ratio = letters / len(data)
    lines = data.count(b"\n")
    line_bonus = 0.05 if lines and len(data) / max(lines, 1) < 200 else 0.0
    kw = sum(1 for k in _KEYWORDS if k in data)
    kw_bonus = min(0.15, 0.03 * kw)
    # Very short samples are unreliable.
    weight = min(1.0, len(data) / 32)
    return round((0.6 * ratio + 0.4 * letter_ratio) * weight + line_bonus + kw_bonus, 4)


#: Minimum sample size for :func:`looks_like_console` to trust a capture.
CLEAN_MIN_BYTES = 12
#: Share of printable bytes a capture needs to count as clean console text.
CLEAN_MIN_PRINTABLE = 0.97


def looks_like_console(data: bytes) -> bool:
    """Return ``True`` when *data* is unambiguously clean console text.

    This is the early-stop test of :func:`autobaud`. Unlike :func:`score_output`, whose value
    depends on the content (digits and punctuation lower it, boot-log words raise it), it only
    asks whether the bytes decode cleanly: at least :data:`CLEAN_MIN_BYTES` bytes, at least
    :data:`CLEAN_MIN_PRINTABLE` of them printable ASCII, a line break and a few letters.
    Output read at a wrong baud rate is dominated by framing garbage (``0x00``, ``0x80``,
    ``0xf8``...), so a dozen clean bytes in a row practically never happen by accident.
    """
    if len(data) < CLEAN_MIN_BYTES:
        return False
    printable = sum(1 for b in data if 0x20 <= b < 0x7F or b in (0x09, 0x0A, 0x0D))
    if printable / len(data) < CLEAN_MIN_PRINTABLE:
        return False
    if b"\n" not in data and b"\r" not in data:
        return False
    letters = sum(1 for b in data if 0x41 <= b <= 0x5A or 0x61 <= b <= 0x7A)
    return letters >= 3


@dataclass(frozen=True)
class BaudResult:
    """One tried baud rate: its :func:`score_output` score and the first 256 bytes received."""

    baud: int
    score: float
    sample: bytes


def autobaud(
    port: str | None = None,
    bauds: Sequence[int] = COMMON_BAUDS,
    sample_time: float = 1.5,
    probe: bytes | None = b"\r\n",
    opener: Callable[[int], Tube] | None = None,
    stop_score: float | None = 0.95,
    stop_on_clean: bool = True,
) -> list[BaudResult]:
    """Try each baud rate, read for *sample_time* seconds and rank by :func:`score_output`.

    *probe* is sent after opening to make an idle console print a prompt (``None`` to stay
    listen-only; power-cycle the target during the scan instead). *opener* lets you supply
    your own tube factory (``baud -> Tube``); by default *port* is opened with pyserial.
    The scan stops early when a rate reaches *stop_score* or, with *stop_on_clean* (the
    default), as soon as a rate yields output that :func:`looks_like_console` accepts. The
    second rule matters for short replies such as a bare prompt: their score depends on the
    text and can stay just under *stop_score* even at the right rate. Pass
    ``stop_score=None, stop_on_clean=False`` to always try every rate.
    """
    if opener is None:
        if port is None:
            raise ValueError("either port or opener is required")
        from ..tubes.serialtube import serialtube

        def opener(baud: int) -> Tube:
            return serialtube(port, baudrate=baud, quiet=True)

    results: list[BaudResult] = []
    with log.progress("Autobaud") as p:
        for baud in bauds:
            p.status(f"trying {baud}")
            tube = opener(baud)
            try:
                tube.clean(0.05)
                if probe:
                    tube.send(probe)
                data = bytearray()
                end = time.monotonic() + sample_time
                while time.monotonic() < end:
                    try:
                        data += tube.recv(4096, timeout=max(0.0, min(0.1, end - time.monotonic())))
                    except EOFError:
                        break
            finally:
                tube.close()
            res = BaudResult(baud, score_output(bytes(data)), bytes(data[:256]))
            log.debug("baud %d: score %.3f (%d bytes)", baud, res.score, len(data))
            results.append(res)
            if stop_score is not None and res.score >= stop_score:
                break
            if stop_on_clean and looks_like_console(bytes(data)):
                log.debug("baud %d: clean console text, stopping early", baud)
                break
        results.sort(key=lambda r: r.score, reverse=True)
        if results and results[0].score > 0:
            p.success(f"best {results[0].baud} (score {results[0].score:.2f})")
        else:
            p.failure("no output on any baud rate")
    return results


def autobaud_from_capture(
    capture: str | os.PathLike[str], samplerate: str | int | None = None, **kwargs: Any
) -> UartResult | None:
    """Detect the UART settings in a logic-analyzer capture using ``baudhound``.

    Returns the most likely target-TX channel's :class:`~hwntools.tools.baudhound.UartResult`
    (``.baudrate``, ``.framing``, ``.inverted``...) or ``None`` if no UART was found. Use
    :func:`hwntools.tools.baudhound.analyze` for the full report.
    """
    from ..tools import baudhound

    report = baudhound.analyze(capture, samplerate=samplerate, **kwargs)
    best = report.best
    return best.uart if best is not None else None
