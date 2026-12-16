"""Utility helpers: packing, hexdump, xor, cyclic patterns, CRCs."""

from __future__ import annotations

from .crc import crc8, crc16, crc16_ccitt, crc16_modbus, crc16_xmodem, crc32, crc32c, crc_generic
from .cyclic import cyclic, cyclic_find
from .misc import b64d, b64e, chunks, enhex, hexdump, printable_ratio, safe_text, unhex, xor
from .packing import flat, p8, p16, p32, p64, pack, u8, u16, u32, u64, unpack

__all__ = [
    "b64d",
    "b64e",
    "chunks",
    "crc8",
    "crc16",
    "crc16_ccitt",
    "crc16_modbus",
    "crc16_xmodem",
    "crc32",
    "crc32c",
    "crc_generic",
    "cyclic",
    "cyclic_find",
    "enhex",
    "flat",
    "hexdump",
    "p8",
    "p16",
    "p32",
    "p64",
    "pack",
    "printable_ratio",
    "safe_text",
    "u8",
    "u16",
    "u32",
    "u64",
    "unhex",
    "unpack",
    "xor",
]
