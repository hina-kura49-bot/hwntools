"""Filesystem safety helpers for extraction: path-traversal and symlink-escape guards."""

from __future__ import annotations

import os
from pathlib import Path, PurePosixPath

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
    if "\x00" in name:
        raise UnsafePathError(f"NUL byte in member name {name!r}")
    clean = name.replace("\\", "/")
    while clean.startswith("./"):
        clean = clean[2:]
    pure = PurePosixPath(clean)
    if pure.is_absolute() or clean.startswith("/"):
        clean = clean.lstrip("/")
        pure = PurePosixPath(clean)
    parts = [p for p in pure.parts if p not in ("", ".")]
    if not parts:
        raise UnsafePathError(f"empty member name {name!r}")
    if any(p == ".." for p in parts):
        raise UnsafePathError(f"path traversal in member name {name!r}")
    base_real = Path(os.path.realpath(base))
    cur = base_real
    for part in parts[:-1]:
        cur = cur / part
        if cur.is_symlink():
            raise UnsafePathError(f"member {name!r} goes through symlink {cur}")
    target = cur / parts[-1]
    if target.is_symlink():
        raise UnsafePathError(f"member {name!r} would overwrite symlink {target}")
    resolved_parent = (
        Path(os.path.realpath(target.parent)) if target.parent.exists() else target.parent
    )
    if base_real != resolved_parent and base_real not in resolved_parent.parents:
        raise UnsafePathError(f"member {name!r} resolves outside {base}")
    return target


def safe_dir(root: Path, path: Path) -> Path:
    """Return *path* (a directory at or below *root*) after checking it the same way.

    :func:`safe_join` trusts its *base*. This is the check for a base that was derived from
    extracted content: *path* must lie inside *root* and neither it nor any directory between
    the two may be a symlink. *root* itself is trusted (the caller chose it).
    """
    root_real = Path(os.path.realpath(root))
    absolute = Path(os.path.abspath(path))
    for anchor in (Path(os.path.abspath(root)), root_real):
        try:
            rel = absolute.relative_to(anchor)
        except ValueError:
            continue
        cur = root_real
        for part in rel.parts:
            cur = cur / part
            if cur.is_symlink():
                raise UnsafePathError(f"directory {str(path)!r} goes through symlink {cur}")
        return cur
    raise UnsafePathError(f"directory {str(path)!r} is outside {root}")
