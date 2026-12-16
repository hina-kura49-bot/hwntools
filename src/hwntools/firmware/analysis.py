"""Pure firmware analysis: entropy and signature scanning.

The scanning and entropy are done in Rust (``hwntools._native``, built from
``crates/hwntools-core``); this module keeps the Python API: dataclasses, defaults and
argument checks.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from .. import _native

__all__ = [
    "MAX_MATCHES",
    "SIGNATURES",
    "EntropyBlock",
    "Signature",
    "SignatureMatch",
    "SignatureMatches",
    "entropy",
    "entropy_map",
    "find_signatures",
    "shannon_entropy",
]


def shannon_entropy(data: bytes) -> float:
    """Shannon entropy of *data* in bits per byte (0.0 .. 8.0)."""
    return float(_native.shannon_entropy(bytes(data)))


@dataclass(frozen=True)
class EntropyBlock:
    """Shannon entropy (0.0 to 8.0 bits per byte) of the *size* bytes at *offset*."""

    offset: int
    size: int
    entropy: float


def entropy_map(data: bytes, block_size: int = 4096) -> list[EntropyBlock]:
    """Entropy per *block_size* block. High (>7.5) usually means compressed or encrypted."""
    if block_size <= 0:
        raise ValueError("block_size must be > 0")
    return [EntropyBlock(*t) for t in _native.entropy_map(bytes(data), block_size)]


def entropy(data: bytes, block_size: int = 4096) -> list[float]:
    """Just the entropy values of :func:`entropy_map`."""
    return [b.entropy for b in entropy_map(data, block_size)]


@dataclass(frozen=True)
class SignatureMatch:
    """A validated signature hit. *size* is the object length when the header tells it."""

    offset: int
    name: str
    description: str
    size: int | None = None  # length of the object when the header tells us
    info: dict[str, object] = field(default_factory=dict, compare=False)


Parser = Callable[[bytes, int], tuple[str, int | None, dict[str, object]] | None]


@dataclass(frozen=True)
class Signature:
    """A magic value to search for, with an optional header parser that validates a hit.

    *parse* is ``None`` (every hit of the magic is a match), the name of a built-in parser
    (``"uimage"``, ``"fdt"``, ``"squashfs"``, ``"elf"``, ``"gzip"``, ``"lzma"``, ``"jffs2"``,
    which run in Rust), or a callable ``parse(data, offset)`` that returns ``None`` to reject
    the hit or ``(description, size, info)``.
    """

    name: str
    magic: bytes
    parse: Parser | str | None = None
    description: str = ""
    #: Report one match for the whole object: later hits of the same signature inside a
    #: sized match are dropped (every JFFS2 node starts with the magic).
    merge: bool = False


SIGNATURES: tuple[Signature, ...] = (
    Signature("uimage", b"\x27\x05\x19\x56", "uimage", "U-Boot legacy image"),
    Signature("fdt", b"\xd0\x0d\xfe\xed", "fdt", "Device tree blob / FIT image"),
    Signature("squashfs", b"hsqs", "squashfs", "SquashFS (LE)"),
    Signature("squashfs", b"sqsh", "squashfs", "SquashFS (BE)"),
    Signature("gzip", b"\x1f\x8b\x08", "gzip", "gzip"),
    Signature("xz", b"\xfd7zXZ\x00", None, "xz compressed data"),
    Signature("lzma", b"\x5d\x00\x00", "lzma", "LZMA"),
    Signature("elf", b"\x7fELF", "elf", "ELF"),
    Signature("zstd", b"\x28\xb5\x2f\xfd", None, "Zstandard compressed data"),
    Signature("bzip2", b"BZh", None, "bzip2 compressed data"),
    Signature("lz4", b"\x04\x22\x4d\x18", None, "LZ4 frame"),
    Signature("cpio", b"070701", None, "cpio archive (newc)"),
    Signature("cramfs", b"\x45\x3d\xcd\x28", None, "CramFS"),
    Signature("jffs2", b"\x85\x19", "jffs2", "JFFS2 filesystem (LE)", merge=True),
    Signature("ubi", b"UBI#", None, "UBI erase counter header"),
    Signature("ubifs", b"\x31\x18\x10\x06", None, "UBIFS node"),
    Signature("zip", b"PK\x03\x04", None, "ZIP archive"),
    Signature("android_boot", b"ANDROID!", None, "Android boot image"),
    Signature("pem_key", b"-----BEGIN ", None, "PEM block (key or certificate)"),
)


#: Default for ``find_signatures(max_matches=...)``. A blob made of nothing but a short magic
#: would otherwise cost gigabytes of memory for the list of matches.
MAX_MATCHES = 250_000


class SignatureMatches(list[SignatureMatch]):
    """The list :func:`find_signatures` returns. :attr:`truncated` is true when the scan hit
    ``max_matches`` and only the matches at the lowest offsets were kept."""

    truncated: bool = False


def find_signatures(
    data: bytes,
    signatures: Iterable[Signature] = SIGNATURES,
    names: Iterable[str] | None = None,
    alignment: int = 1,
    max_matches: int | None = None,
) -> SignatureMatches:
    """Scan *data* for known magic values and return validated matches sorted by offset.

    Signatures with a header parser are only reported if the header looks sane, which keeps
    false positives for short magics (lzma, jffs2) down. ``alignment`` limits matches to
    offsets that are multiples of it (e.g. 4 or the flash erase size).

    At most *max_matches* matches are returned (default :data:`MAX_MATCHES`, ``0`` for no
    limit): the ones at the lowest offsets, with ``.truncated`` set on the result when there
    were more.
    """
    limit = MAX_MATCHES if max_matches is None else max_matches
    found, truncated = _native.find_signatures(
        bytes(data),
        [(s.name, bytes(s.magic), s.parse, s.description, s.merge) for s in signatures],
        None if names is None else list(names),
        max(alignment, 1),
        max(limit, 0),
    )
    matches = SignatureMatches(SignatureMatch(*m) for m in found)
    matches.truncated = truncated
    return matches
