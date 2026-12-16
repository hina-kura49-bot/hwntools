"""Byte helpers: hexdump, xor, hex/base64 conversion, chunking."""

from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Iterator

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

# Printable ASCII (0x20-0x7E) maps to itself; every other byte becomes ".".
_ASCII_TABLE = bytes(b if 0x20 <= b < 0x7F else 0x2E for b in range(256))


def hexdump(data: bytes, base: int = 0, width: int = 16, skip_repeats: bool = True) -> str:
    """Return a classic ``xxd``-like hexdump of *data*.

    Identical consecutive lines are collapsed into ``*`` when *skip_repeats* is true.
    """
    if width < 1:
        raise ValueError("width must be >= 1")
    lines: list[str] = []
    prev: bytes | None = None
    starred = False
    addr_width = max(8, len(f"{base + len(data):x}"))
    for off in range(0, len(data), width):
        row = data[off : off + width]
        if skip_repeats and row == prev and len(row) == width:
            if not starred:
                lines.append("*")
                starred = True
            continue
        starred = False
        prev = row
        if width > 8:
            half = width // 2
            if len(row) > half:
                hexpart = row[:half].hex(" ") + "  " + row[half:].hex(" ")
            else:
                # Keep the two-space group separator, as before, even when the
                # short last row does not reach the second group.
                hexpart = row.hex(" ") + "  "
        else:
            hexpart = row.hex(" ")
        pad = width * 3 + (1 if width > 8 else 0) - 1
        text = row.translate(_ASCII_TABLE).decode("ascii")
        lines.append(f"{base + off:0{addr_width}x}  {hexpart:<{pad}}  |{text}|")
    lines.append(f"{base + len(data):0{addr_width}x}")
    return "\n".join(lines)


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
    if any(not p for p in parts):
        raise ValueError("xor() arguments must not be empty")
    lengths = [len(p) for p in parts]
    size = {"max": max(lengths), "min": min(lengths), "left": lengths[0], "right": lengths[-1]}.get(
        cut
    )
    if size is None:
        raise ValueError("cut must be one of max, min, left, right")
    out = bytearray(size)
    for p in parts:
        n = len(p)
        for i in range(size):
            out[i] ^= p[i % n]
    return bytes(out)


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
    if not data:
        return 0.0
    good = sum(1 for b in data if 0x20 <= b < 0x7F or b in (0x09, 0x0A, 0x0D))
    return good / len(data)


# C0 and C1 controls (ESC, BEL, CR, CSI, ...), DEL, bidi overrides/isolates and lone surrogates.
_UNSAFE = re.compile("[\x00-\x1f\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069\ud800-\udfff]")


def safe_text(text: str, keep: str = "") -> str:
    """Make *text* safe to print on a terminal: control characters become ``\\xNN``.

    Strings from a firmware image or a device (file names, link targets, image names,
    environment values) can carry escape sequences that retitle the terminal, clear the
    screen or hide what follows. C0 and C1 control characters and DEL are replaced by
    ``\\xNN``; bidirectional overrides and lone surrogates by ``\\uNNNN``. Characters listed
    in *keep* (e.g. ``"\\n\\t"``) are left alone. Other text, including non-ASCII, is unchanged.
    """

    def escape(m: re.Match[str]) -> str:
        ch = m.group()
        if ch in keep:
            return ch
        return f"\\x{ord(ch):02x}" if ord(ch) < 0x100 else f"\\u{ord(ch):04x}"

    return _UNSAFE.sub(escape, text)
