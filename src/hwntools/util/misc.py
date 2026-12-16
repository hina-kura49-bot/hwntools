"""Byte helpers: hexdump, xor, hex/base64 conversion, chunking.

``hexdump``, ``xor``, ``printable_ratio`` and ``safe_text`` run in Rust (``hwntools._native``).
The hex and base64 helpers are the C codecs of the standard library, and ``chunks`` slices
lazily, so they stay here.
"""

from __future__ import annotations

import base64
import binascii
from collections.abc import Iterator

from .. import _native

__all__ = [
    "b64d",
    "b64e",
    "chunks",
    "enhex",
    "hexdump",
    "printable_ratio",
    "safe_text",
    "unhex",
    "xor",
]


def hexdump(data: bytes, base: int = 0, width: int = 16, skip_repeats: bool = True) -> str:
    """Return a classic ``xxd``-like hexdump of *data*.

    Identical consecutive lines are collapsed into ``*`` when *skip_repeats* is true.
    """
    if width < 1:
        raise ValueError("width must be >= 1")
    return _native.hexdump(bytes(data), base, width, skip_repeats)


def xor(*args: bytes | str | int, cut: str = "max") -> bytes:
    """XOR byte strings together, repeating shorter keys.

    ``cut`` selects the output length: ``"max"`` (default), ``"min"``, ``"left"`` or ``"right"``.
    Ints are treated as single bytes.
    """
    if not args:
        raise ValueError("xor() needs at least one argument")
    parts: list[bytes] = []
    for a in args:
        if isinstance(a, int):
            parts.append(bytes([a & 0xFF]))
        elif isinstance(a, str):
            parts.append(a.encode("latin-1"))
        else:
            parts.append(bytes(a))
    return _native.xor(parts, cut)


def enhex(data: bytes) -> str:
    """Bytes to a lowercase hex string."""
    return data.hex()


def unhex(text: str | bytes) -> bytes:
    """Hex string to bytes. Whitespace is ignored; an odd length gets a leading ``0``."""
    if isinstance(text, bytes):
        text = text.decode("ascii")
    text = "".join(text.split())
    if len(text) % 2:
        text = "0" + text
    return binascii.unhexlify(text)


def b64e(data: bytes) -> str:
    """Base64-encode *data* to ``str``."""
    return base64.b64encode(data).decode("ascii")


def b64d(text: str | bytes) -> bytes:
    """Base64-decode *text* (whitespace ignored, invalid characters rejected)."""
    if isinstance(text, str):
        text = text.encode("ascii")
    return base64.b64decode(b"".join(text.split()), validate=True)


def chunks(data: bytes, size: int) -> Iterator[bytes]:
    """Yield successive *size*-byte slices of *data*."""
    if size < 1:
        raise ValueError("size must be >= 1")
    for i in range(0, len(data), size):
        yield data[i : i + size]


def printable_ratio(data: bytes) -> float:
    """Fraction of bytes that are printable ASCII or common whitespace (0.0 for empty)."""
    return _native.printable_ratio(bytes(data))


def safe_text(text: str, keep: str = "") -> str:
    """Make *text* safe to print on a terminal: control characters become ``\\xNN``.

    Strings from a firmware image or a device (file names, link targets, image names,
    environment values) can carry escape sequences that retitle the terminal, clear the
    screen or hide what follows. C0 and C1 control characters and DEL are replaced by
    ``\\xNN``; bidirectional overrides and lone surrogates by ``\\uNNNN``. Characters listed
    in *keep* (e.g. ``"\\n\\t"``) are left alone. Other text, including non-ASCII, is unchanged.
    """
    out = _native.safe_text(
        text.encode("utf-8", "surrogatepass"), keep.encode("utf-8", "surrogatepass")
    )
    return out.decode("utf-8", "surrogatepass")
