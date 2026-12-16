"""Parsers for device console output.

The parsing is done in Rust (``hwntools._native``, built from ``crates/hwntools-core``); these
functions keep the Python API and raise :class:`~hwntools.exceptions.ParseError`.
"""

from __future__ import annotations

from . import _native
from .exceptions import ParseError

__all__ = ["parse_env", "parse_md_b"]


def parse_md_b(text: bytes | str, start: int, length: int) -> bytes:
    """Parse U-Boot ``md.b`` output into bytes.

    Validates that line addresses are contiguous from *start* and that exactly *length* bytes
    are present. The ASCII column is ignored even when it contains hex-looking text, because
    only as many hex tokens as expected for each line are consumed.

    Raises :class:`~hwntools.exceptions.ParseError` on gaps, garbage or short output.
    """
    if isinstance(text, str):
        text = text.encode("latin-1")
    if length < 0:
        raise ParseError(f"md.b output has 0 bytes, expected {length}")
    data, err = _native.parse_md_b(bytes(text), start, length)
    if err is not None or data is None:
        raise ParseError(err or "md.b output could not be parsed")
    return data


def parse_env(text: bytes | str) -> dict[str, str]:
    """Parse ``printenv`` output into a dict (ignores the trailing size line and errors)."""
    if isinstance(text, bytes):
        text = text.decode("latin-1")
    return dict(_native.parse_env(text))
