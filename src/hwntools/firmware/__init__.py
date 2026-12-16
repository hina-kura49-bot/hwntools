"""Firmware helpers: entropy, signature scanning, carving and unpacking.

Example::

    from hwntools import firmware
    result = firmware.analyze("flash.bin")     # unpack + fwsift + bootlint
    print(result.report())

    for m in firmware.find_signatures(open("flash.bin", "rb").read()):
        print(hex(m.offset), m.description)
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import TYPE_CHECKING

from ..log import log
from ._analyze import AnalysisResult, analyze
from ._unpack import DOCKER_IMAGE, UnpackResult, classify_tree, docker_available, unpack
from .analysis import (
    SIGNATURES,
    EntropyBlock,
    Signature,
    SignatureMatch,
    SignatureMatches,
    entropy,
    entropy_map,
    find_signatures,
    shannon_entropy,
)

if TYPE_CHECKING:
    from ..tools.fwsift import FwsiftReport

__all__ = [
    "DOCKER_IMAGE",
    "SIGNATURES",
    "AnalysisResult",
    "EntropyBlock",
    "Signature",
    "SignatureMatch",
    "SignatureMatches",
    "UnpackResult",
    "analyze",
    "carve",
    "classify_tree",
    "docker_available",
    "entropy",
    "entropy_map",
    "entropy_plot",
    "find_signatures",
    "scan",
    "shannon_entropy",
    "unpack",
]

_BARS = " ▁▂▃▄▅▆▇█"


def entropy_plot(data: bytes, block_size: int = 4096, width: int = 64) -> str:
    """Return a compact text sparkline of the entropy map (one char per bucket)."""
    values = entropy(data, block_size)
    if not values:
        return ""
    per = max(1, -(-len(values) // width))
    buckets = [max(values[i : i + per]) for i in range(0, len(values), per)]
    return "".join(_BARS[min(8, int(v / 8 * 8 + 0.5))] for v in buckets)


def carve(
    data: bytes,
    offset: int,
    size: int | None = None,
    out: str | os.PathLike[str] | None = None,
) -> bytes:
    """Return ``data[offset:offset+size]`` (to the end if *size* is None); optionally save it."""
    if offset < 0 or offset > len(data):
        raise ValueError(f"offset {offset:#x} outside data of size {len(data):#x}")
    piece = data[offset:] if size is None else data[offset : offset + size]
    if size is not None and len(piece) < size:
        log.warn("carve: only %d of %d bytes available at %#x", len(piece), size, offset)
    if out is not None:
        Path(out).write_bytes(piece)
    return piece


def scan(target: str | os.PathLike[str], osv: bool = False) -> FwsiftReport:
    """Run ``fwsift`` on an extracted rootfs or a raw image (see :mod:`hwntools.tools`)."""
    from ..tools import fwsift

    return fwsift.scan(target, osv=osv)
