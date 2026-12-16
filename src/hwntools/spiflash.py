"""Wrappers around the ``flashrom`` CLI for reading and (carefully) writing SPI flash.

Example::

    from hwntools import Flashrom

    fr = Flashrom("ch341a_spi")
    print(fr.detect())                  # ['W25Q128.V']
    image = fr.read("dump.bin")         # reads twice and compares
"""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from .exceptions import HwnError, SafetyError, ToolNotFoundError
from .log import log
from .tools._common import which

__all__ = ["FlashChip", "Flashrom", "FlashromError", "parse_flashrom_chips"]

_FOUND_RE = re.compile(
    r'Found (?P<vendor>[\w\s/().-]+?) flash chip "(?P<name>[^"]+)" '
    r"\((?P<size>\d+) kB, (?P<bus>[^)]+)\)"
)


class FlashromError(HwnError):
    """flashrom exited with an error."""


@dataclass(frozen=True)
class FlashChip:
    """A chip reported by flashrom. *size* is in bytes."""

    vendor: str
    name: str
    size: int  # bytes
    bus: str


def parse_flashrom_chips(output: str) -> list[FlashChip]:
    """Parse ``Found <vendor> flash chip "<name>" (<n> kB, SPI)`` lines."""
    chips = []
    for m in _FOUND_RE.finditer(output):
        chips.append(FlashChip(m["vendor"].strip(), m["name"], int(m["size"]) * 1024, m["bus"]))
    return chips


class Flashrom:
    """Run flashrom with a fixed programmer (``ch341a_spi``, ``linux_spi:dev=...``, ...).

    Writing and erasing require ``force=True``; reads are verified by reading twice.
    """

    def __init__(
        self,
        programmer: str = "ch341a_spi",
        chip: str | None = None,
        flashrom: str = "flashrom",
        extra_args: Sequence[str] = (),
        timeout: float = 1800.0,
    ) -> None:
        self.programmer = programmer
        self.chip = chip
        self.timeout = timeout
        self.extra_args = list(extra_args)
        exe = which(flashrom)
        if exe is None:
            raise ToolNotFoundError(f"{flashrom!r} not found on PATH (install flashrom)")
        self.exe = exe

    def _argv(self, *args: str, chip: bool = True) -> list[str]:
        argv = [self.exe, "-p", self.programmer, *self.extra_args]
        if chip and self.chip:
            argv += ["-c", self.chip]
        return argv + list(args)

    def _run(self, *args: str, chip: bool = True, ok_codes: Sequence[int] = (0,)) -> str:
        argv = self._argv(*args, chip=chip)
        log.debug("Running %s", " ".join(argv))
        try:
            proc = subprocess.run(
                argv, capture_output=True, text=True, timeout=self.timeout, check=False
            )
        except subprocess.TimeoutExpired as exc:
            raise FlashromError(f"flashrom timed out: {' '.join(argv)}") from exc
        output = proc.stdout + proc.stderr
        if proc.returncode not in ok_codes:
            raise FlashromError(f"flashrom failed ({proc.returncode}): {output.strip()[-500:]}")
        return output

    def detect(self) -> list[FlashChip]:
        """Probe the programmer and return the detected chip(s).

        When several chip definitions match (common for clones), set ``chip=`` to one of
        the returned names.
        """
        out = self._run(chip=False, ok_codes=(0, 1))
        chips = parse_flashrom_chips(out)
        if not chips:
            raise FlashromError(f"no flash chip detected: {out.strip()[-300:]}")
        if len(chips) > 1 and self.chip is None:
            log.warn(
                "Multiple chip definitions match: %s; pass chip=...",
                ", ".join(c.name for c in chips),
            )
        else:
            log.success(
                "Detected %s %s (%d KiB)", chips[0].vendor, chips[0].name, chips[0].size // 1024
            )
        return chips

    @staticmethod
    def _path_arg(path: str | os.PathLike[str]) -> str:
        """*path* as a flashrom argument. flashrom has no ``--``, so a relative name that
        starts with ``-`` gets a ``./`` in front and cannot be read as an option."""
        text = os.fspath(path)
        return f".{os.sep}{text}" if text.startswith("-") else text

    def _read_once(self, path: Path) -> bytes:
        self._run("-r", self._path_arg(path))
        return path.read_bytes()

    def read(
        self, out: str | os.PathLike[str] | None = None, verify: bool = True, tries: int = 3
    ) -> bytes:
        """Read the whole chip. With *verify* it is read twice and both reads must match.

        On a mismatch (loose clip, marginal wiring) up to *tries* pairs are attempted.
        """
        with tempfile.TemporaryDirectory(prefix="hwn-flash-") as tmp:
            a, b = Path(tmp) / "a.bin", Path(tmp) / "b.bin"
            for attempt in range(1, tries + 1):
                log.info("Reading flash (attempt %d/%d)", attempt, tries)
                first = self._read_once(a)
                if not verify:
                    data = first
                    break
                second = self._read_once(b)
                if first == second:
                    data = first
                    log.success(
                        "Two reads match (sha256 %s)", hashlib.sha256(first).hexdigest()[:16]
                    )
                    break
                log.warn("Reads differ; check the clip/wiring and power")
            else:
                raise FlashromError(f"flash reads did not match after {tries} attempts")
        if out is not None:
            Path(out).write_bytes(data)
        return data

    def write(
        self, image: str | os.PathLike[str], force: bool = False, verify: bool = True
    ) -> None:
        """Program *image* to the chip. Destructive: requires ``force=True``.

        Make (and verify) a backup with :meth:`read` first.
        """
        if not force:
            raise SafetyError("flash write is destructive; pass force=True after taking a backup")
        path = Path(image)
        if not path.is_file():
            raise FileNotFoundError(path)
        log.warn("Writing %s to flash", path)
        args = ["-w", self._path_arg(path)]
        if not verify:
            args.append("-n")
        self._run(*args)
        log.success("Flash written%s", " and verified" if verify else "")

    def erase(self, force: bool = False) -> None:
        """Erase the whole chip. Destructive: requires ``force=True``."""
        if not force:
            raise SafetyError("flash erase is destructive; pass force=True")
        log.warn("Erasing flash")
        self._run("-E")

    def verify(self, image: str | os.PathLike[str]) -> bool:
        """Compare chip contents with *image* (``flashrom -v``)."""
        try:
            self._run("-v", self._path_arg(image))
        except FlashromError:
            return False
        return True
