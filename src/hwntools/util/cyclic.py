"""De Bruijn sequences for finding offsets (``cyclic``/``cyclic_find``), computed in Rust."""

from __future__ import annotations

from .. import _native

__all__ = ["cyclic", "cyclic_find"]

_DEFAULT_ALPHABET = b"abcdefghijklmnopqrstuvwxyz"


def cyclic(length: int | None = None, alphabet: bytes = _DEFAULT_ALPHABET, n: int = 4) -> bytes:
    """Return a De Bruijn sequence where every *n*-byte window is unique.

    Without *length* the full sequence (``len(alphabet) ** n`` bytes) is returned.
    """
    if n < 1:
        raise ValueError("n must be >= 1")
    return _native.cyclic(length, bytes(alphabet), n)


def cyclic_find(
    subseq: bytes | int,
    alphabet: bytes = _DEFAULT_ALPHABET,
    n: int | None = None,
    endian: str = "little",
) -> int:
    """Return the offset of *subseq* in :func:`cyclic` output, or ``-1``.

    An int is converted to 4 bytes using *endian* (as read from a crashed register).
    """
    if isinstance(subseq, int):
        subseq = subseq.to_bytes(4, endian)  # type: ignore[arg-type]
    if n is None:
        n = len(subseq)
    if n < 1:
        raise ValueError("n must be >= 1")
    return _native.cyclic_find(bytes(subseq), bytes(alphabet), n)
