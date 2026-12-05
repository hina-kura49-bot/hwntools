"""Integer packing helpers (``p32``/``u32`` and friends) and :func:`flat`."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Literal

from ..context import context

__all__ = [
    "flat",
    "p8",
    "p16",
    "p32",
    "p64",
    "pack",
    "u8",
    "u16",
    "u32",
    "u64",
    "unpack",
]

Endian = Literal["little", "big"]


def _endian(endian: str | None) -> Endian:
    e = endian or context.endian
    if e not in ("little", "big"):
        raise ValueError("endian must be 'little' or 'big'")
    return e  # type: ignore[return-value]


def pack(
    value: int, bits: int | None = None, endian: str | None = None, signed: bool = False
) -> bytes:
    """Pack *value* into ``bits`` bits (default ``context.bits``).

    Negative values are accepted and packed as two's complement even when ``signed`` is
    false, so ``p32(-1) == b"\\xff\\xff\\xff\\xff"``.
    """
    bits = bits or context.bits
    if bits % 8:
        raise ValueError("bits must be a multiple of 8")
    if not signed and value < 0:
        if value < -(1 << (bits - 1)):
            raise OverflowError(f"{value} does not fit in {bits} bits")
        value &= (1 << bits) - 1
    return value.to_bytes(bits // 8, _endian(endian), signed=signed)


def unpack(
    data: bytes, bits: int | None = None, endian: str | None = None, signed: bool = False
) -> int:
    """Unpack exactly ``bits // 8`` bytes into an int."""
    bits = bits or len(data) * 8
    if len(data) != bits // 8:
        raise ValueError(f"expected {bits // 8} bytes, got {len(data)}")
    return int.from_bytes(data, _endian(endian), signed=signed)


def p8(value: int, endian: str | None = None, signed: bool = False) -> bytes:
    """Pack *value* into 1 byte (see :func:`pack`)."""
    return pack(value, 8, endian, signed)


def p16(value: int, endian: str | None = None, signed: bool = False) -> bytes:
    """Pack *value* into 2 bytes (see :func:`pack`)."""
    return pack(value, 16, endian, signed)


def p32(value: int, endian: str | None = None, signed: bool = False) -> bytes:
    """Pack *value* into 4 bytes (see :func:`pack`)."""
    return pack(value, 32, endian, signed)


def p64(value: int, endian: str | None = None, signed: bool = False) -> bytes:
    """Pack *value* into 8 bytes (see :func:`pack`)."""
    return pack(value, 64, endian, signed)


def u8(data: bytes, endian: str | None = None, signed: bool = False) -> int:
    """Unpack exactly 1 byte into an int (see :func:`unpack`)."""
    return unpack(data, 8, endian, signed)


def u16(data: bytes, endian: str | None = None, signed: bool = False) -> int:
    """Unpack exactly 2 bytes into an int (see :func:`unpack`)."""
    return unpack(data, 16, endian, signed)


def u32(data: bytes, endian: str | None = None, signed: bool = False) -> int:
    """Unpack exactly 4 bytes into an int (see :func:`unpack`)."""
    return unpack(data, 32, endian, signed)


def u64(data: bytes, endian: str | None = None, signed: bool = False) -> int:
    """Unpack exactly 8 bytes into an int (see :func:`unpack`)."""
    return unpack(data, 64, endian, signed)


def _pad_to(out: bytearray, offset: int, fill: bytes) -> None:
    if offset < len(out):
        raise ValueError(f"flat(): data at offset {offset:#x} overlaps previous item")
    while len(out) < offset:
        out += fill[: offset - len(out)]


def _flat_into(
    out: bytearray, item: object, word_bits: int, endian: str | None, fill: bytes
) -> None:
    """Append *item* to *out*. Mapping keys are absolute offsets into *out*."""
    if isinstance(item, bool):
        raise TypeError("flat() does not accept bool")
    if isinstance(item, int):
        out += pack(item, word_bits, endian)
    elif isinstance(item, (bytes, bytearray, memoryview)):
        out += bytes(item)
    elif isinstance(item, str):
        out += item.encode("latin-1")
    elif isinstance(item, Mapping):
        for offset in sorted(item):
            if not isinstance(offset, int):
                raise TypeError("flat() mapping keys must be int offsets")
            _pad_to(out, offset, fill)
            _flat_into(out, item[offset], word_bits, endian, fill)
    elif isinstance(item, Iterable):
        for sub in item:
            _flat_into(out, sub, word_bits, endian, fill)
    else:
        raise TypeError(f"flat() cannot handle {type(item).__name__}")


def flat(
    *items: object,
    word_size: int | None = None,
    endian: str | None = None,
    filler: bytes = b"\x00",
    length: int | None = None,
) -> bytes:
    """Flatten ints, bytes, strings, lists and ``{offset: value}`` dicts into bytes.

    Ints are packed with ``word_size`` bits (default ``context.bits``). Dict keys are absolute
    offsets in the output; gaps and the optional final ``length`` padding use *filler*.

    >>> flat(0x41424344, b"!", {8: b"X"}, word_size=32, endian="big")
    b'ABCD!\\x00\\x00\\x00X'
    """
    if not filler:
        raise ValueError("filler must not be empty")
    bits = word_size or context.bits
    fill = filler * 64
    out = bytearray()
    for item in items:
        _flat_into(out, item, bits, endian, fill)
    if length is not None:
        if len(out) > length:
            raise ValueError(f"flat(): {len(out)} bytes exceed length={length}")
        _pad_to(out, length, fill)
    return bytes(out)
