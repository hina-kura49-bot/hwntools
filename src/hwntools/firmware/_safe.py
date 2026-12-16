"""Filesystem safety helpers for extraction: path-traversal and symlink-escape guards.

The checks run in Rust (``hwntools._native``); the built-in extractor uses the same code for
every file it writes.
"""

from __future__ import annotations

import os
from pathlib import Path

from .. import _native
from ..exceptions import HwnError

__all__ = ["ExtractionLimitError", "UnsafePathError", "safe_dir", "safe_join"]


class UnsafePathError(HwnError):
    """An archive member tried to escape the extraction directory."""


class ExtractionLimitError(HwnError):
    """A size, depth or file-count limit was hit (decompression bomb guard)."""


def safe_join(base: Path, name: str) -> Path:
    """Return ``base / name`` after checking that it cannot escape *base*.

    Rejects absolute names, ``..`` components, NUL bytes and any path whose existing
    components are symlinks (so a planted symlink cannot redirect later writes).
    """
    return Path(_native.safe_join(Path(base), os.fsencode(name)))


def safe_dir(root: Path, path: Path) -> Path:
    """Return *path* (a directory at or below *root*) after checking it the same way.

    :func:`safe_join` trusts its *base*. This is the check for a base that was derived from
    extracted content: *path* must lie inside *root* and neither it nor any directory between
    the two may be a symlink. *root* itself is trusted (the caller chose it).
    """
    return Path(_native.safe_dir(Path(root), Path(path)))
