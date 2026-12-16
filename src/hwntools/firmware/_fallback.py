"""Pure-Python extraction fallback for common, simple firmware layouts.

Handles: uImage (header + data CRC check, payload decompression), gzip, xz, lzma, bzip2,
FDT/FIT carving, kernel ``IKCFG`` configs, ``tar`` and ``cpio`` (newc) archives, and hands
SquashFS / UBI / JFFS2 to ``unsquashfs`` / ``ubireader_extract_files`` / ``jefferson`` when
installed. All writes go through :func:`safe_join` and every decompression is bounded.
"""

from __future__ import annotations

import bz2
import io
import lzma
import os
import shutil
import struct
import subprocess
import tarfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path

from ..util.crc import crc32
from ._safe import ExtractionLimitError, UnsafePathError, safe_dir, safe_join
from .analysis import find_signatures

__all__ = ["FallbackExtractor", "Limits"]

_COMP_UIMAGE = {0: "none", 1: "gzip", 2: "bzip2", 3: "lzma"}
_EXTERNAL = {
    "squashfs": ("unsquashfs", "squashfs-tools"),
    "ubi": ("ubireader_extract_files", "ubi_reader (pip install ubi_reader)"),
    "jffs2": ("jefferson", "jefferson (pip install jefferson)"),
}


@dataclass
class Limits:
    max_total: int = 2 * 1024**3  # bytes written in total
    max_stream: int = 512 * 1024**2  # bytes from a single decompression
    max_depth: int = 6
    max_files: int = 200_000
    max_ratio: int = 1000  # decompressed / compressed


@dataclass
class FallbackExtractor:
    outdir: Path
    limits: Limits = field(default_factory=Limits)
    timeout: float = 600.0
    written: int = 0
    files: int = 0
    warnings: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)  # informational, not problems
    missing_tools: set[str] = field(default_factory=set)
    _counter: int = 0

    # ------------------------------------------------------------------ accounting
    def _account(self, n: int, files: int = 1) -> None:
        self.written += n
        self.files += files
        if self.written > self.limits.max_total:
            raise ExtractionLimitError(f"extraction exceeded {self.limits.max_total} bytes")
        if self.files > self.limits.max_files:
            raise ExtractionLimitError(f"extraction exceeded {self.limits.max_files} files")

    def _write(self, dirpath: Path, name: str, data: bytes) -> Path:
        path = safe_join(dirpath, name)
        path.parent.mkdir(parents=True, exist_ok=True)
        self._account(len(data))
        path.write_bytes(data)
        return path

    def _name(self, kind: str, offset: int, ext: str) -> str:
        self._counter += 1
        return f"{offset:08x}.{kind}{ext}"

    # ------------------------------------------------------------------ decompression
    def _bounded(self, kind: str, data: bytes) -> tuple[bytes, int] | None:
        """Decompress a stream at the start of *data*. Returns (output, consumed) or None."""
        cap = min(self.limits.max_stream, max(len(data), 1) * self.limits.max_ratio)
        try:
            if kind == "gzip":
                d = zlib.decompressobj(16 + zlib.MAX_WBITS)
                out = d.decompress(data, cap)
                if d.unconsumed_tail and len(out) >= cap:
                    raise ExtractionLimitError(f"gzip stream exceeds {cap} bytes")
                if not d.eof:
                    return None
                return out, len(data) - len(d.unused_data)
            if kind in ("xz", "lzma"):
                fmt = lzma.FORMAT_XZ if kind == "xz" else lzma.FORMAT_ALONE
                dl = lzma.LZMADecompressor(format=fmt)
                out = dl.decompress(data, max_length=cap)
                if not dl.eof:
                    if len(out) >= cap and not dl.needs_input:
                        raise ExtractionLimitError(f"{kind} stream exceeds {cap} bytes")
                    # lzma-alone streams with unknown size may end without an EOF marker
                    if kind == "lzma" and out:
                        return out, len(data)
                    return None
                return out, len(data) - len(dl.unused_data)
            if kind == "bzip2":
                db = bz2.BZ2Decompressor()
                out = db.decompress(data, max_length=cap)
                if not db.eof:
                    if len(out) >= cap:
                        raise ExtractionLimitError(f"bzip2 stream exceeds {cap} bytes")
                    return None
                return out, len(data) - len(db.unused_data)
        except (OSError, EOFError, lzma.LZMAError, zlib.error, ValueError):
            return None
        return None

    # ------------------------------------------------------------------ archives
    def _extract_tar(self, data: bytes, dest: Path) -> int:
        count = 0
        try:
            tf = tarfile.open(fileobj=io.BytesIO(data), mode="r:")  # noqa: SIM115
        except tarfile.TarError:
            return 0
        with tf:
            for m in tf:
                try:
                    if m.isdir():
                        safe_join(dest, m.name).mkdir(parents=True, exist_ok=True)
                    elif m.isfile():
                        f = tf.extractfile(m)
                        if f is None:
                            continue
                        self._write(dest, m.name, f.read(self.limits.max_stream + 1)[: m.size])
                        count += 1
                    elif m.issym():
                        p = safe_join(dest, m.name)
                        p.parent.mkdir(parents=True, exist_ok=True)
                        os.symlink(m.linkname, p)
                        self._account(0)
                except UnsafePathError as exc:
                    self.warnings.append(f"tar: skipped unsafe member: {exc}")
                except FileExistsError:
                    continue
        return count

    def _extract_cpio(self, data: bytes, dest: Path) -> tuple[int, int]:
        """Extract a newc/crc cpio archive. Returns (files, bytes consumed)."""
        pos = 0
        count = 0
        while pos + 110 <= len(data):
            hdr = data[pos : pos + 110]
            if hdr[:6] not in (b"070701", b"070702"):
                break
            try:
                fields = [int(hdr[6 + i * 8 : 14 + i * 8], 16) for i in range(13)]
            except ValueError:
                break
            mode, filesize, namesize = fields[1], fields[6], fields[11]
            name_end = pos + 110 + namesize
            name = data[pos + 110 : name_end - 1].decode("utf-8", "replace")
            data_start = (name_end + 3) & ~3
            data_end = data_start + filesize
            if data_end > len(data):
                break
            pos = (data_end + 3) & ~3
            if name == "TRAILER!!!":
                break
            if name in (".", ""):
                continue
            body = data[data_start:data_end]
            ftype = mode & 0o170000
            try:
                if ftype == 0o040000:
                    safe_join(dest, name).mkdir(parents=True, exist_ok=True)
                elif ftype == 0o100000:
                    self._write(dest, name, body)
                    count += 1
                elif ftype == 0o120000:
                    p = safe_join(dest, name)
                    p.parent.mkdir(parents=True, exist_ok=True)
                    os.symlink(body.decode("utf-8", "replace"), p)
            except UnsafePathError as exc:
                self.warnings.append(f"cpio: skipped unsafe member: {exc}")
            except FileExistsError:
                continue
        return count, pos

    def _external(
        self, kind: str, data: bytes, offset: int, size: int | None, dirpath: Path
    ) -> int:
        """Carve *kind* and run its external extractor if installed. Returns bytes consumed."""
        blob = data[offset : offset + size] if size else data[offset:]
        img = self._write(dirpath, self._name(kind, offset, ".img"), blob)
        tool, pkg = _EXTERNAL[kind]
        exe = shutil.which(tool)
        if exe is None:
            self.missing_tools.add(pkg)
            self.warnings.append(
                f"{kind} at {offset:#x} carved to {img.name}; install {pkg} to extract it"
            )
            return len(blob)
        dest = safe_join(dirpath, f"{offset:08x}.{kind}-root")
        if kind == "squashfs":
            argv = [exe, "-no-xattrs", "-d", str(dest), str(img)]
        elif kind == "ubi":
            argv = [exe, "-o", str(dest), str(img)]
        else:
            argv = [exe, "-d", str(dest), str(img)]
        try:
            proc = subprocess.run(
                argv, capture_output=True, text=True, timeout=self.timeout, check=False
            )
            if proc.returncode != 0:
                self.warnings.append(f"{tool} failed on {img.name}: {proc.stderr.strip()[-200:]}")
        except subprocess.TimeoutExpired:
            self.warnings.append(f"{tool} timed out on {img.name}")
        return len(blob)

    # ------------------------------------------------------------------ main loop
    def extract(self, data: bytes, dirpath: Path, depth: int = 0) -> None:
        """Scan *data* and extract everything recognised into *dirpath*."""
        if depth > self.limits.max_depth:
            self.warnings.append(f"max depth {self.limits.max_depth} reached")
            return
        # *dirpath* may be named after extracted content (post-scan): never follow a symlink
        # planted there, and never leave the output directory.
        dirpath = safe_dir(self.outdir, dirpath)
        dirpath.mkdir(parents=True, exist_ok=True)
        if data[257:262] == b"ustar" and self._extract_tar(data, safe_join(dirpath, "tar-root")):
            return
        ikc = data.find(b"IKCFG_ST")
        if ikc != -1:
            got = self._bounded("gzip", data[ikc + 8 :])
            if got:
                self._write(dirpath, "ikconfig.config", got[0])
        self._uboot_envs(data, dirpath)
        covered = 0
        for m in find_signatures(data):
            if m.offset < covered:
                continue
            off, kind = m.offset, m.name
            if kind == "uimage":
                covered = self._uimage(data, off, dirpath, depth)
            elif kind == "fdt" and m.size:
                is_fit = (
                    b"images\x00" in data[off : off + m.size] or b"images" in data[off : off + 256]
                )
                self._write(
                    dirpath,
                    self._name("fit" if is_fit else "dtb", off, ".dtb"),
                    data[off : off + m.size],
                )
                covered = off + m.size
            elif kind in ("gzip", "xz", "lzma", "bzip2"):
                got = self._bounded(kind, data[off:])
                if got is None:
                    continue
                out, used = got
                sub = safe_join(dirpath, f"{off:08x}.{kind}")
                self._recurse(out, sub, depth, f"{off:08x}.{kind}.bin")
                covered = off + used
            elif kind == "cpio":
                n, used = self._extract_cpio(data[off:], safe_join(dirpath, f"{off:08x}.cpio-root"))
                if n:
                    covered = off + used
            elif kind in _EXTERNAL:
                covered = off + self._external(kind, data, off, m.size, dirpath)

    _ENV_SIZES = (0x1000, 0x2000, 0x4000, 0x8000, 0x10000, 0x20000, 0x40000)

    def _uboot_envs(self, data: bytes, dirpath: Path) -> None:
        """Carve U-Boot environment blocks whose CRC32 checks out (4- or 5-byte header)."""
        seen: list[tuple[int, int]] = []
        for key in (b"bootcmd=", b"bootdelay=", b"bootargs="):
            pos = data.find(key)
            while pos != -1:
                start = pos
                # Walk back over NUL-separated printable entries; a double NUL ends the block.
                while start > 0 and pos - start < 0x10000:
                    prev = data[start - 1]
                    if prev == 0 and start >= 2 and data[start - 2] == 0:
                        break
                    if not (0x20 <= prev < 0x7F or prev == 0):
                        break
                    start -= 1
                for crc_off in range(max(0, start - 9), start + 1):
                    if any(lo <= crc_off < hi for lo, hi in seen):
                        continue
                    stored = int.from_bytes(data[crc_off : crc_off + 4], "little")
                    hit = self._env_size(data, crc_off, stored)
                    if hit is None:
                        continue
                    hdr, size = hit
                    seen.append((crc_off, crc_off + size))
                    kind = "redundant" if hdr == 5 else "single"
                    self._write(
                        dirpath, f"{crc_off:08x}.uboot-env.bin", data[crc_off : crc_off + size]
                    )
                    self.notes.append(f"U-Boot env ({kind}, {size:#x} bytes) found at {crc_off:#x}")
                    break
                pos = data.find(key, pos + len(key))

    def _env_size(self, data: bytes, crc_off: int, stored: int) -> tuple[int, int] | None:
        for hdr in (4, 5):
            for size in self._ENV_SIZES:
                if crc_off + size > len(data):
                    break
                if crc32(data[crc_off + hdr : crc_off + size]) == stored:
                    return hdr, size
        return None

    def _recurse(self, out: bytes, sub: Path, depth: int, raw_name: str) -> None:
        sub.mkdir(parents=True, exist_ok=True)
        before = self.files
        self.extract(out, sub, depth + 1)
        if self.files == before:  # nothing inside: keep the decompressed blob itself
            self._write(sub, raw_name, out)

    def _uimage(self, data: bytes, off: int, dirpath: Path, depth: int) -> int:
        hdr = bytearray(data[off : off + 64])
        if len(hdr) < 64:
            return off
        (hcrc,) = struct.unpack(">I", hdr[4:8])
        size: int = struct.unpack(">I", hdr[12:16])[0]
        dcrc: int = struct.unpack(">I", hdr[24:28])[0]
        img_type, comp = hdr[30], hdr[31]
        check = bytearray(hdr)
        check[4:8] = b"\0\0\0\0"
        if crc32(bytes(check)) != hcrc:
            self.warnings.append(f"uImage at {off:#x}: header CRC mismatch, skipped")
            return off
        payload = data[off + 64 : off + 64 + size]
        if len(payload) < size:
            self.warnings.append(f"uImage at {off:#x}: truncated payload")
        elif crc32(payload) != dcrc:
            self.warnings.append(f"uImage at {off:#x}: data CRC mismatch")
        name = hdr[32:64].split(b"\0", 1)[0].decode("latin-1", "replace")
        kind = {2: "kernel", 3: "ramdisk", 4: "multi", 5: "firmware", 6: "script"}.get(
            img_type, "image"
        )
        sub = safe_join(dirpath, f"{off:08x}.uimage-{kind}")
        sub.mkdir(parents=True, exist_ok=True)
        try:
            self._write(sub, "uimage-name.txt", (name + "\n").encode())
        except UnsafePathError as exc:
            self.warnings.append(f"uImage at {off:#x}: {exc}")
        method = _COMP_UIMAGE.get(comp)
        if method and method != "none":
            got = self._bounded(method, payload)
            if got is not None:
                out = got[0]
                if kind == "kernel":
                    self._write(sub, "kernel.bin", out)
                    ikc = out.find(b"IKCFG_ST")
                    if ikc != -1:
                        cfg = self._bounded("gzip", out[ikc + 8 :])
                        if cfg:
                            self._write(sub, "ikconfig.config", cfg[0])
                else:
                    self._recurse(out, sub, depth, "payload.bin")
                return off + 64 + size
        self._write(sub, "kernel.bin" if kind == "kernel" else "payload.bin", payload)
        if kind != "kernel":
            self.extract(payload, sub, depth + 1)
        return off + 64 + size
