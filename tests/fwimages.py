"""Builders for small synthetic firmware images used in tests."""

from __future__ import annotations

import gzip
import io
import lzma
import struct
import tarfile
import zlib


def tar_rootfs(extra: dict[str, bytes] | None = None) -> bytes:
    files = {
        "etc/passwd": b"root:x:0:0:root:/root:/bin/sh\n",
        "etc/shadow": b"root::0:0:99999:7:::\n",
        "etc/inittab": b"ttyS0::respawn:-/bin/sh\n",
        "bin/busybox": b"\x7fELF" + b"\x00" * 60 + b"BusyBox v1.24.1",
        "sbin/init": b"#!/bin/sh\n",
    }
    files.update(extra or {})
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for d in ("etc", "bin", "sbin"):
            info = tarfile.TarInfo(d)
            info.type = tarfile.DIRTYPE
            tf.addfile(info)
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        link = tarfile.TarInfo("bin/sh")
        link.type = tarfile.SYMTYPE
        link.linkname = "busybox"
        tf.addfile(link)
    return buf.getvalue()


def evil_tar() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in (("../../escape.txt", b"x"), ("/abs.txt", b"abs")):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        link = tarfile.TarInfo("link")
        link.type = tarfile.SYMTYPE
        link.linkname = "/tmp"
        tf.addfile(link)
        info = tarfile.TarInfo("link/through.txt")
        info.size = 1
        tf.addfile(info, io.BytesIO(b"y"))
        ok = tarfile.TarInfo("ok.txt")
        ok.size = 2
        tf.addfile(ok, io.BytesIO(b"ok"))
    return buf.getvalue()


def uimage(
    payload: bytes, img_type: int = 2, comp: int = 0, name: bytes = b"Linux-4.4.60"
) -> bytes:
    """Legacy U-Boot image with correct header and data CRCs."""
    dcrc = zlib.crc32(payload) & 0xFFFFFFFF
    hdr = struct.pack(
        ">7I4B32s",
        0x27051956,
        0,
        0x5F000000,
        len(payload),
        0x80008000,
        0x80008000,
        dcrc,
        5,
        2,
        img_type,
        comp,
        name,
    )
    hcrc = zlib.crc32(hdr) & 0xFFFFFFFF
    return hdr[:4] + struct.pack(">I", hcrc) + hdr[8:] + payload


def fdt(strings: bytes = b"images\x00description\x00") -> bytes:
    """Minimal flattened device tree blob (header + empty struct block)."""
    struct_blk = struct.pack(">II", 1, 0) + struct.pack(">I", 2) + struct.pack(">I", 9)
    off_rsv = 0x28
    off_struct = off_rsv + 16
    off_strings = off_struct + len(struct_blk)
    total = off_strings + len(strings)
    hdr = struct.pack(
        ">10I",
        0xD00DFEED,
        total,
        off_struct,
        off_strings,
        off_rsv,
        17,
        16,
        0,
        len(strings),
        len(struct_blk),
    )
    return hdr + b"\x00" * 16 + struct_blk + strings


def uboot_env(size: int = 0x1000, redundant: bool = False) -> bytes:
    body = b"bootdelay=0\x00bootcmd=bootm 0x82000000\x00bootargs=console=ttyS0 init=/bin/sh\x00\x00"
    hdr_len = 5 if redundant else 4
    body = body + b"\x00" * (size - hdr_len - len(body))
    crc = zlib.crc32(body) & 0xFFFFFFFF
    return struct.pack("<I", crc) + (b"\x01" if redundant else b"") + body


def kernel_with_ikconfig() -> bytes:
    cfg = b"# Linux/arm 4.4.60 Kernel Configuration\nCONFIG_STRICT_DEVMEM=n\nCONFIG_MODULES=y\n"
    return (
        b"Linux version 4.4.60 (gcc)\x00"
        + b"\x11" * 64
        + b"IKCFG_ST"
        + gzip.compress(cfg)
        + b"IKCFG_ED"
    )


def cpio_newc(entries: list[tuple[str, int, bytes]]) -> bytes:
    out = bytearray()

    def add(name: str, mode: int, data: bytes) -> None:
        nb = name.encode() + b"\x00"
        fields = [0, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(nb), 0]
        out.extend(b"070701" + b"".join(f"{f:08x}".encode() for f in fields))
        out.extend(nb)
        while len(out) % 4:
            out.append(0)
        out.extend(data)
        while len(out) % 4:
            out.append(0)

    for e in entries:
        add(*e)
    add("TRAILER!!!", 0, b"")
    return bytes(out)


def full_image() -> bytes:
    """Flash-like image: env, kernel uImage, rootfs uImage(gzip(tar)), FIT, xz blob, cpio."""
    pad = b"\xff" * 0x100
    parts = [
        b"\x00" * 0x40,
        uboot_env(),
        pad,
        uimage(kernel_with_ikconfig(), img_type=2, comp=0),
        pad,
        uimage(gzip.compress(tar_rootfs()), img_type=3, comp=1, name=b"rootfs"),
        pad,
        fdt(),
        pad,
        lzma.compress(b"vendor blob " * 50, format=lzma.FORMAT_XZ),
        pad,
        cpio_newc(
            [
                ("initrd", 0o040755, b""),
                ("initrd/init", 0o100755, b"#!/bin/sh\n"),
                ("../cpio-escape", 0o100644, b"bad"),
            ]
        ),
        pad,
    ]
    return b"".join(parts)


def _mtd_crc(data: bytes) -> int:
    """JFFS2's CRC32: no pre- or post-inversion."""
    return (zlib.crc32(data, 0xFFFFFFFF) ^ 0xFFFFFFFF) & 0xFFFFFFFF


def jffs2_node(nodetype: int = 0xE001, body: bytes = b"\x00" * 28) -> bytes:
    """One little-endian JFFS2 node with a valid header CRC, padded to 4 bytes."""
    totlen = 12 + len(body)
    head = struct.pack("<HHI", 0x1985, nodetype, totlen)
    node = head + struct.pack("<I", _mtd_crc(head)) + body
    return node + b"\xff" * (-len(node) % 4)


def jffs2_image(nodes: int = 3) -> bytes:
    """A few nodes, a cleanmarker and erased (0xFF) space: enough for the node walk."""
    out = jffs2_node(0x2003, b"")  # cleanmarker
    for i in range(nodes):
        out += jffs2_node(0xE001, bytes([i]) * 40)
    return out + b"\xff" * 64


def zip_archive(members: dict[str, bytes]) -> bytes:
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in members.items():
            zf.writestr(name, data)
    return buf.getvalue()


def fake_jffs2_noise(count: int = 50, seed: int = 1) -> bytes:
    """Random-looking data with plenty of bare ``85 19`` magics (as in compressed data)."""
    import random

    rnd = random.Random(seed)
    out = bytearray(rnd.randbytes(64 * count))
    for i in range(count):
        out[i * 64 + 7 : i * 64 + 9] = b"\x85\x19"
    return bytes(out)
