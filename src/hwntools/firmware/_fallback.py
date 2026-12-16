"""The built-in extractor for common, simple firmware layouts.

Handles: uImage (header + data CRC check, payload decompression), gzip, xz, lzma, bzip2,
FDT/FIT carving, kernel ``IKCFG`` configs, U-Boot environments, ``tar``, ``cpio`` (newc) and
ZIP archives, and hands SquashFS / UBI / JFFS2 to ``unsquashfs`` / ``ubireader_extract_files``
/ ``jefferson`` when installed. All writes go through the path guard of :mod:`._safe` and every
decompression is bounded.

The work is done in Rust (``hwntools._native``, built from ``crates/hwntools-core``); this
module keeps the Python API.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from .. import _native
from ..tools._common import which

__all__ = ["FallbackExtractor", "Limits"]

_I64 = (1 << 63) - 1


@dataclass
class Limits:
    """Bounds for the built-in extractor. One extractor (and so one set of budgets) is used
    for a whole :func:`~hwntools.firmware.unpack`, including every nested stream and every
    chunk of the post-scan."""

    max_total: int = 2 * 1024**3  # bytes written in total
    max_stream: int = 512 * 1024**2  # bytes from a single decompression
    max_depth: int = 6
    max_files: int = 200_000  # files, directories and symlinks created
    max_ratio: int = 1000  # decompressed / compressed
    max_decompressed: int = 4 * 1024**3  # bytes inflated in total, written or not
    max_seconds: float | None = 600.0  # wall-clock time for the whole extraction; None = off
    max_failed_streams: int = 1000  # gzip/xz/lzma/bzip2 magics that did not decompress
    max_env_candidates: int = 256  # "bootcmd=" etc. hits checked for a U-Boot env CRC
    max_signatures: int = 250_000  # signature matches looked at per blob


def _int(value: int) -> int:
    return max(-_I64 - 1, min(int(value), _I64))


def _limits(limits: Limits) -> tuple[int, int, int, int, int, int, float | None, int, int, int]:
    return (
        _int(limits.max_total),
        _int(limits.max_stream),
        _int(limits.max_depth),
        _int(limits.max_files),
        _int(limits.max_ratio),
        _int(limits.max_decompressed),
        None if limits.max_seconds is None else float(limits.max_seconds),
        _int(limits.max_failed_streams),
        _int(limits.max_env_candidates),
        _int(limits.max_signatures),
    )


class FallbackExtractor:
    """Extract what the built-in extractor recognises into *outdir*.

    One instance keeps one set of budgets (:class:`Limits`) across all its :meth:`extract`
    calls. Problems are appended to :attr:`warnings`, plain information to :attr:`notes`, and
    the packages that would have extracted more to :attr:`missing_tools`.
    """

    def __init__(self, outdir: Path, limits: Limits | None = None, timeout: float = 600.0):
        self.outdir = Path(outdir)
        self.limits = limits if limits is not None else Limits()
        self.timeout = timeout  # for each external tool, in seconds
        self.warnings: list[str] = []
        self.notes: list[str] = []  # informational, not problems
        self.missing_tools: set[str] = set()
        self._core = _native.Extractor(self.outdir, _limits(self.limits), float(timeout))

    @property
    def written(self) -> int:
        """Bytes written so far."""
        return self._core.written

    @property
    def files(self) -> int:
        """Files written so far (directories and symlinks count towards ``max_files`` only)."""
        return self._core.files

    @property
    def decompressed(self) -> int:
        """Bytes inflated so far, written or not."""
        return self._core.decompressed

    @property
    def failed_streams(self) -> int:
        """Compressed-stream magics that did not decompress."""
        return self._core.failed_streams

    @property
    def env_candidates(self) -> int:
        """``bootcmd=`` etc. hits checked for a U-Boot environment."""
        return self._core.env_candidates

    def _collect(self) -> None:
        warnings, notes, missing = self._core.take_messages()
        self.warnings += warnings
        self.notes += notes
        self.missing_tools.update(missing)

    def _write(self, dirpath: Path, name: str, data: bytes) -> Path:
        try:
            return Path(self._core.write(Path(dirpath), os.fsencode(name), bytes(data)))
        finally:
            self._collect()

    def extract(self, data: bytes, dirpath: Path, depth: int = 0) -> None:
        """Scan *data* and extract everything recognised into *dirpath*.

        Raises :class:`~hwntools.firmware._safe.ExtractionLimitError` when a budget is used
        up and :class:`~hwntools.firmware._safe.UnsafePathError` when *dirpath* is not a safe
        directory inside the output directory; what was found until then is kept.
        """
        try:
            self._core.extract(bytes(data), Path(dirpath), _int(depth), which)
        finally:
            self._collect()
