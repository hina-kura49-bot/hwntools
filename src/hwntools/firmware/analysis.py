"""Pure firmware analysis: entropy and signature scanning.

Functions take ``bytes`` and return plain dataclasses/lists with no I/O, so a compiled
backend can replace them transparently (see :mod:`hwntools._backend`).
"""

from __future__ import annotations

import math
import re
import struct
import zlib
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from .._backend import native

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
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts if c)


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
    fast = native("entropy_map")
    if fast is not None:  # pragma: no cover - no native backend shipped yet
        return [EntropyBlock(*t) for t in fast(data, block_size)]
    return [
        EntropyBlock(
            off, len(data[off : off + block_size]), shannon_entropy(data[off : off + block_size])
        )
        for off in range(0, len(data), block_size)
    ]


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
    """A magic value to search for, with an optional header parser that validates a hit."""

    name: str
    magic: bytes
    parse: Parser | None = None
    description: str = ""
    #: Report one match for the whole object: later hits of the same signature inside a
    #: sized match are dropped (every JFFS2 node starts with the magic).
    merge: bool = False


def _uimage(data: bytes, off: int) -> tuple[str, int | None, dict[str, object]] | None:
    hdr = data[off : off + 64]
    if len(hdr) < 64:
        return None
    _magic, _hcrc, ts, size, load, ep, _dcrc, os_, arch, typ, comp = struct.unpack(
        ">7I4B", hdr[:32]
    )
    name = hdr[32:64].split(b"\0", 1)[0].decode("latin-1", "replace")
    comps = {0: "none", 1: "gzip", 2: "bzip2", 3: "lzma", 4: "lzo", 5: "lz4", 6: "zstd"}
    info: dict[str, object] = {
        "name": name,
        "load": load,
        "entry": ep,
        "timestamp": ts,
        "os": os_,
        "arch": arch,
        "type": typ,
        "compression": comps.get(comp, str(comp)),
    }
    return (
        f'uImage "{name}", data size {size}, load {load:#x}, compression {info["compression"]}',
        64 + size,
        info,
    )


def _fdt(data: bytes, off: int) -> tuple[str, int | None, dict[str, object]] | None:
    hdr = data[off : off + 40]
    if len(hdr) < 40:
        return None
    total, struct_off, strings_off, _rsv, version = struct.unpack(">5I", hdr[4:24])
    if not (
        0x40 <= total <= 0x10000000
        and version in range(1, 32)
        and struct_off < total
        and strings_off < total
    ):
        return None
    return (
        f"Flattened device tree / FIT, size {total}, version {version}",
        total,
        {"version": version},
    )


def _squashfs(data: bytes, off: int) -> tuple[str, int | None, dict[str, object]] | None:
    hdr = data[off : off + 96]
    if len(hdr) < 96:
        return None
    big = hdr[:4] == b"sqsh"
    fmt = ">" if big else "<"
    inodes, _mtime, block_size = struct.unpack(fmt + "3I", hdr[4:16])
    major, minor = struct.unpack(fmt + "2H", hdr[28:32])
    (bytes_used,) = struct.unpack(fmt + "Q", hdr[40:48])
    if major not in (2, 3, 4) or block_size & (block_size - 1):
        return None
    endian = "big" if big else "little"
    return (
        f"SquashFS v{major}.{minor} ({endian} endian), {inodes} inodes, size {bytes_used}",
        bytes_used if major == 4 else None,
        {"version": f"{major}.{minor}"},
    )


def _elf(data: bytes, off: int) -> tuple[str, int | None, dict[str, object]] | None:
    hdr = data[off : off + 20]
    if len(hdr) < 20 or hdr[4] not in (1, 2) or hdr[5] not in (1, 2):
        return None
    bits = 32 if hdr[4] == 1 else 64
    endian = "<" if hdr[5] == 1 else ">"
    (machine,) = struct.unpack(endian + "H", hdr[18:20])
    machines = {
        3: "x86",
        8: "MIPS",
        20: "PowerPC",
        40: "ARM",
        62: "x86-64",
        94: "Xtensa",
        183: "AArch64",
        243: "RISC-V",
    }
    m = machines.get(machine, f"machine {machine}")
    return (f"ELF {bits}-bit {'LSB' if endian == '<' else 'MSB'} {m}", None, {"bits": bits})


def _gzip(data: bytes, off: int) -> tuple[str, int | None, dict[str, object]] | None:
    hdr = data[off : off + 10]
    if len(hdr) < 10 or hdr[3] & 0xE0:
        return None
    return ("gzip compressed data", None, {})


def _lzma(data: bytes, off: int) -> tuple[str, int | None, dict[str, object]] | None:
    hdr = data[off : off + 13]
    if len(hdr) < 13:
        return None
    props = hdr[0]
    if props >= 9 * 5 * 5:
        return None
    (dict_size,) = struct.unpack("<I", hdr[1:5])
    (usize,) = struct.unpack("<Q", hdr[5:13])
    if dict_size & (dict_size - 1) or not (1 << 12) <= dict_size <= (1 << 28):
        return None
    if usize != 0xFFFFFFFFFFFFFFFF and usize > 1 << 32:
        return None
    return (f"LZMA compressed data, dict {dict_size}", None, {"uncompressed_size": usize})


#: JFFS2 node types; a node is marked obsolete by clearing the 0x2000 ("accurate") bit.
_JFFS2_TYPES = {0xE001, 0xE002, 0x2003, 0x2004, 0x2006, 0xE008, 0xE009}
_JFFS2_MAX_NODE = 1 << 20
_JFFS2_GAP = re.compile(rb"(?:\xff\xff\xff\xff|\x00\x00\x00\x00)+")


def _jffs2_node(data: bytes, off: int) -> int | None:
    """Length of the little-endian JFFS2 node at *off* (padded to 4), or None if the header
    is not a node: magic, known node type, sane length and the header CRC must all agree."""
    hdr = data[off : off + 12]
    if len(hdr) < 12:
        return None
    magic: int
    nodetype: int
    totlen: int
    hdr_crc: int
    magic, nodetype, totlen, hdr_crc = struct.unpack("<HHII", hdr)
    if magic != 0x1985 or (nodetype | 0x2000) not in _JFFS2_TYPES:
        return None
    if not 12 <= totlen <= _JFFS2_MAX_NODE or off + totlen > len(data):
        return None
    if (zlib.crc32(hdr[:8], 0xFFFFFFFF) ^ 0xFFFFFFFF) & 0xFFFFFFFF != hdr_crc:
        return None
    return (totlen + 3) & ~3


def _jffs2(data: bytes, off: int) -> tuple[str, int | None, dict[str, object]] | None:
    """Walk the nodes from *off* over erased (0xFF) or zeroed gaps; the size ends at the
    last valid node."""
    step = _jffs2_node(data, off)
    if step is None:
        return None
    nodes, pos = 0, off
    end = off
    while step is not None:
        nodes += 1
        pos += step
        end = pos
        gap = _JFFS2_GAP.match(data, pos)
        if gap:
            pos = gap.end()
        step = _jffs2_node(data, pos)
    return (f"JFFS2 filesystem (LE), {nodes} nodes, size {end - off}", end - off, {"nodes": nodes})


SIGNATURES: tuple[Signature, ...] = (
    Signature("uimage", b"\x27\x05\x19\x56", _uimage, "U-Boot legacy image"),
    Signature("fdt", b"\xd0\x0d\xfe\xed", _fdt, "Device tree blob / FIT image"),
    Signature("squashfs", b"hsqs", _squashfs, "SquashFS (LE)"),
    Signature("squashfs", b"sqsh", _squashfs, "SquashFS (BE)"),
    Signature("gzip", b"\x1f\x8b\x08", _gzip, "gzip"),
    Signature("xz", b"\xfd7zXZ\x00", None, "xz compressed data"),
    Signature("lzma", b"\x5d\x00\x00", _lzma, "LZMA"),
    Signature("elf", b"\x7fELF", _elf, "ELF"),
    Signature("zstd", b"\x28\xb5\x2f\xfd", None, "Zstandard compressed data"),
    Signature("bzip2", b"BZh", None, "bzip2 compressed data"),
    Signature("lz4", b"\x04\x22\x4d\x18", None, "LZ4 frame"),
    Signature("cpio", b"070701", None, "cpio archive (newc)"),
    Signature("cramfs", b"\x45\x3d\xcd\x28", None, "CramFS"),
    Signature("jffs2", b"\x85\x19", _jffs2, "JFFS2 filesystem (LE)", merge=True),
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
    wanted = set(names) if names is not None else None
    matches = SignatureMatches()
    for sig in signatures:
        if wanted is not None and sig.name not in wanted:
            continue
        found = 0
        merged_until = 0
        for m in re.finditer(re.escape(sig.magic), data):
            if limit > 0 and found > limit:  # one more than the limit: enough to know
                break
            off = m.start()
            if alignment > 1 and off % alignment:
                continue
            if off < merged_until:
                continue
            if sig.parse is not None:
                parsed = sig.parse(data, off)
                if parsed is None:
                    continue
                desc, size, info = parsed
            else:
                desc, size, info = sig.description, None, {}
            if sig.name == "pem_key":
                end = data.find(b"\n", off, off + 80)
                desc = data[off : end if end != -1 else off + 40].decode("latin-1").strip()
            matches.append(SignatureMatch(off, sig.name, desc, size, info))
            found += 1
            if sig.merge and size:
                merged_until = off + size
    matches.sort(key=lambda x: (x.offset, x.name))
    if limit > 0 and len(matches) > limit:
        del matches[limit:]
        matches.truncated = True
    return matches
