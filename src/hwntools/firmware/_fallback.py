"""Pure-Python extraction fallback for common, simple firmware layouts.

Handles: uImage (header + data CRC check, payload decompression), gzip, xz, lzma, bzip2,
FDT/FIT carving, kernel ``IKCFG`` configs, ``tar``, ``cpio`` (newc) and ZIP archives, and hands
SquashFS / UBI / JFFS2 to ``unsquashfs`` / ``ubireader_extract_files`` / ``jefferson`` when
installed. All writes go through :func:`safe_join` and every decompression is bounded.
"""

from __future__ import annotations

import bz2
import io
import lzma
import os
import struct
import subprocess
import tarfile
import time
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..tools._common import which
from ..util.crc import crc32
from ._safe import ExtractionLimitError, UnsafePathError, safe_dir, safe_join
from .analysis import SignatureMatch, find_signatures

__all__ = ["FallbackExtractor", "Limits"]

_COMP_UIMAGE = {0: "none", 1: "gzip", 2: "bzip2", 3: "lzma"}
_EXTERNAL = {
    "squashfs": ("unsquashfs", "squashfs-tools"),
    "ubi": ("ubireader_extract_files", "ubi_reader (pip install ubi_reader)"),
    "jffs2": ("jefferson", "jefferson (pip install jefferson)"),
}


#: Compressed input is fed to the decompressors in pieces of this size, so that no call
#: copies "the rest of the image".
_FEED = 1 << 20


@dataclass
class Limits:
    """Bounds for the built-in extractor. One extractor (and so one set of budgets) is used
    for a whole :func:`~hwntools.firmware.unpack`, including every nested stream and every
    chunk of the post-scan."""

    max_total: int = 2 * 1024**3  # bytes written in total
    max_stream: int = 512 * 1024**2  # bytes from a single decompression
    max_depth: int = 6
    max_files: int = 200_000  # files, directories and symlinks created
    max_ratio: int = 1000  # decompressed / compressed
    max_decompressed: int = 4 * 1024**3  # bytes inflated in total, written or not
    max_seconds: float | None = 600.0  # wall-clock time for the whole extraction; None = off
    max_failed_streams: int = 1000  # gzip/xz/lzma/bzip2 magics that did not decompress
    max_env_candidates: int = 256  # "bootcmd=" etc. hits checked for a U-Boot env CRC
    max_signatures: int = 250_000  # signature matches looked at per blob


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
    decompressed: int = 0
    failed_streams: int = 0
    env_candidates: int = 0
    _counter: int = 0
    _entries: int = 0  # directories and symlinks: they count towards max_files
    _deadline: float | None = None
    _warned: set[str] = field(default_factory=set)

    # ------------------------------------------------------------------ accounting
    def _account(self, n: int, files: int = 1) -> None:
        self.written += n
        self.files += files
        if self.written > self.limits.max_total:
            raise ExtractionLimitError(f"extraction exceeded {self.limits.max_total} bytes")
        if self.files + self._entries > self.limits.max_files:
            raise ExtractionLimitError(f"extraction exceeded {self.limits.max_files} files")

    def _entry(self) -> None:
        """Account for a directory or symlink (not a file: ``files`` keeps its meaning)."""
        self._entries += 1
        self._account(0, files=0)

    def _tick(self) -> None:
        """Raise once the wall-clock budget is used up. The clock starts at the first call."""
        limit = self.limits.max_seconds
        if limit is None:
            return
        now = time.monotonic()
        if self._deadline is None:
            self._deadline = now + limit
        if now >= self._deadline:
            raise ExtractionLimitError(f"extraction exceeded the time limit of {limit:g} s")

    def _warn_once(self, key: str, message: str) -> None:
        if key not in self._warned:
            self._warned.add(key)
            self.warnings.append(message)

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
    def _bounded(self, kind: str, data: bytes | memoryview) -> tuple[bytes, int] | None:
        """Decompress a stream at the start of *data*. Returns (output, consumed) or None.

        Bounded four ways: per stream (``max_stream``, ``max_ratio``), in total
        (``max_decompressed``, whether or not the output ends up on disk), in time, and in
        the number of attempts that fail (``max_failed_streams``).
        """
        self._tick()
        if self.failed_streams >= self.limits.max_failed_streams:
            self._warn_once(
                "failed-streams",
                f"{self.failed_streams} failed decompression attempts: "
                "not trying further compressed streams",
            )
            return None
        budget = self.limits.max_decompressed - self.decompressed
        if budget <= 0:
            raise ExtractionLimitError(
                f"decompressed more than {self.limits.max_decompressed} bytes in total"
            )
        cap = min(self.limits.max_stream, max(len(data), 1) * self.limits.max_ratio)
        dec: Any
        if kind == "gzip":
            dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
        elif kind in ("xz", "lzma"):
            dec = lzma.LZMADecompressor(
                format=lzma.FORMAT_XZ if kind == "xz" else lzma.FORMAT_ALONE
            )
        elif kind == "bzip2":
            dec = bz2.BZ2Decompressor()
        else:
            return None
        out = bytearray()
        pos = 0
        pending = b""  # zlib only: input it has not taken yet
        try:
            while not dec.eof:
                if len(out) >= cap:
                    raise ExtractionLimitError(f"{kind} stream exceeds {cap} bytes")
                if len(out) >= budget:
                    raise ExtractionLimitError(
                        f"decompressed more than {self.limits.max_decompressed} bytes in total"
                    )
                room = min(min(cap, budget) - len(out), 16 * _FEED)  # small steps: low peak
                if kind == "gzip":
                    if not pending:
                        pending = bytes(data[pos : pos + _FEED])
                        pos += len(pending)
                        if not pending:
                            break
                    out += dec.decompress(pending, room)
                    pending = dec.unconsumed_tail
                else:
                    chunk = b""
                    if dec.needs_input:
                        chunk = bytes(data[pos : pos + _FEED])
                        pos += len(chunk)
                        if not chunk:
                            break
                    out += dec.decompress(chunk, max_length=room)
                self._tick()
        except (OSError, EOFError, lzma.LZMAError, zlib.error, ValueError):
            self.failed_streams += 1
            return None
        finally:
            self.decompressed += len(out)
        if not dec.eof:
            # lzma-alone streams with unknown size may end without an EOF marker
            if kind == "lzma" and out:
                return bytes(out), len(data)
            self.failed_streams += 1
            return None
        return bytes(out), pos - len(dec.unused_data)

    # ------------------------------------------------------------------ archives
    def _extract_tar(self, data: bytes, dest: Path) -> int:
        count = 0
        try:
            tf = tarfile.open(fileobj=io.BytesIO(data), mode="r:")  # noqa: SIM115
        except tarfile.TarError:
            return 0
        with tf:
            for m in tf:
                self._tick()
                try:
                    if m.isdir():
                        self._entry()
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
                        self._entry()
                        os.symlink(m.linkname, p)
                except UnsafePathError as exc:
                    self.warnings.append(f"tar: skipped unsafe member: {exc}")
                except FileExistsError:
                    continue
        return count

    def _extract_cpio(self, data: bytes, dest: Path, start: int = 0) -> tuple[int, int]:
        """Extract the newc/crc cpio archive at *start*. Returns (files, bytes consumed)."""
        pos = start
        count = 0
        while pos + 110 <= len(data):
            self._tick()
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
                    self._entry()
                    safe_join(dest, name).mkdir(parents=True, exist_ok=True)
                elif ftype == 0o100000:
                    self._write(dest, name, body)
                    count += 1
                elif ftype == 0o120000:
                    p = safe_join(dest, name)
                    p.parent.mkdir(parents=True, exist_ok=True)
                    self._entry()
                    os.symlink(body.decode("utf-8", "replace"), p)
            except UnsafePathError as exc:
                self.warnings.append(f"cpio: skipped unsafe member: {exc}")
            except FileExistsError:
                continue
        return count, pos - start

    def _zip_end(self, data: bytes, start: int) -> int | None:
        """End of the ZIP archive whose first local header is at *start*: the first
        end-of-central-directory record whose central directory ends right before it."""
        pos = data.find(b"PK\x05\x06", start)
        while pos != -1:
            rec = data[pos : pos + 22]
            if len(rec) < 22:
                return None
            cd_size: int
            cd_off: int
            comment: int
            cd_size, cd_off, comment = struct.unpack("<IIH", rec[12:22])
            if start + cd_off + cd_size == pos:
                return min(len(data), pos + 22 + comment)
            pos = data.find(b"PK\x05\x06", pos + 4)
        return None

    def _extract_zip(self, data: bytes, start: int, dest: Path) -> int:
        """Extract the ZIP archive at *start* into *dest*. Returns bytes consumed (0: no ZIP).

        Members go through :func:`safe_join` and the size limits; encrypted members and
        symlinks are reported, not extracted.
        """
        end = self._zip_end(data, start)
        if end is None:
            return 0
        try:
            zf = zipfile.ZipFile(io.BytesIO(data[start:end]))
        except (zipfile.BadZipFile, ValueError, OSError):
            return 0
        with zf:
            for info in zf.infolist():
                self._tick()
                name = info.filename
                try:
                    if info.is_dir():
                        self._entry()
                        safe_join(dest, name).mkdir(parents=True, exist_ok=True)
                        continue
                    target = safe_join(dest, name)  # refuse ../ and absolute names first
                    if info.flag_bits & 0x1:
                        self.warnings.append(f"zip: {name!r} is encrypted, not extracted")
                        continue
                    if (info.external_attr >> 16) & 0o170000 == 0o120000:
                        self.warnings.append(f"zip: {name!r} is a symlink, not extracted")
                        continue
                    cap = min(
                        self.limits.max_stream, max(info.compress_size, 1) * self.limits.max_ratio
                    )
                    if info.file_size > cap:
                        self.warnings.append(f"zip: {name!r} is larger than {cap} bytes, skipped")
                        continue
                    with zf.open(info) as fh:
                        body = fh.read(cap + 1)
                    if len(body) > cap:
                        self.warnings.append(f"zip: {name!r} is larger than {cap} bytes, skipped")
                        continue
                    self.decompressed += len(body)
                    if self.decompressed > self.limits.max_decompressed:
                        raise ExtractionLimitError(
                            f"decompressed more than {self.limits.max_decompressed} bytes in total"
                        )
                    self._write(target.parent, target.name, body)
                except UnsafePathError as exc:
                    self.warnings.append(f"zip: skipped unsafe member: {exc}")
                except (zipfile.BadZipFile, NotImplementedError, RuntimeError, zlib.error) as exc:
                    self.warnings.append(f"zip: could not extract {name!r}: {exc}")
                except FileExistsError:
                    continue
        return end - start

    def _external(
        self, kind: str, data: bytes, offset: int, size: int | None, dirpath: Path
    ) -> int:
        """Carve *kind* and run its external extractor if installed. Returns bytes consumed:
        0 when the extractor ran and produced nothing, so that the data is scanned on."""
        blob = data[offset : offset + size] if size else data[offset:]
        img = self._write(dirpath, self._name(kind, offset, ".img"), blob)
        tool, pkg = _EXTERNAL[kind]
        exe = which(tool)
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
        self._tick()
        left = self.timeout
        if self._deadline is not None:
            left = min(left, max(1.0, self._deadline - time.monotonic()))
        try:
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=left, check=False)
            if proc.returncode != 0:
                self.warnings.append(f"{tool} failed on {img.name}: {proc.stderr.strip()[-200:]}")
        except subprocess.TimeoutExpired:
            self.warnings.append(f"{tool} timed out on {img.name}")
            return len(blob)
        if not (dest.is_dir() and any(dest.iterdir())):
            self.warnings.append(
                f"{kind} at {offset:#x}: {tool} extracted nothing (likely a false positive); "
                "scanning on after it"
            )
            img.unlink()
            self.written -= len(blob)
            self.files -= 1
            if dest.is_dir():
                dest.rmdir()
            return 0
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
        view = memoryview(data)  # slices of it do not copy the rest of the image
        ikc = data.find(b"IKCFG_ST")
        if ikc != -1:
            got = self._bounded("gzip", view[ikc + 8 :])
            if got:
                self._write(dirpath, "ikconfig.config", got[0])
        self._uboot_envs(data, dirpath)
        self._tick()
        matches = find_signatures(data, max_matches=self.limits.max_signatures)
        if matches.truncated:
            self.warnings.append(
                f"signature scan stopped after {len(matches)} matches; "
                f"data past {matches[-1].offset:#x} was not scanned"
            )
        covered = 0
        skip: dict[str, int] = {}  # kind -> end of a carve of that kind that gave nothing
        for i, m in enumerate(matches):
            if m.offset < covered or m.offset < skip.get(m.name, 0):
                continue
            self._tick()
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
                got = self._bounded(kind, view[off:])
                if got is None:
                    continue
                out, used = got
                sub = safe_join(dirpath, f"{off:08x}.{kind}")
                self._recurse(out, sub, depth, f"{off:08x}.{kind}.bin")
                covered = off + used
                del got, out  # free the inflated stream before the next one is read
            elif kind == "cpio":
                n, used = self._extract_cpio(
                    data, safe_join(dirpath, f"{off:08x}.cpio-root"), start=off
                )
                if n:
                    covered = off + used
            elif kind == "zip":
                used = self._extract_zip(data, off, safe_join(dirpath, f"{off:08x}.zip-root"))
                if used:
                    covered = off + used
            elif kind in _EXTERNAL:
                end = _unsized_end(matches, i, kind) if not m.size else off + m.size
                size = end - off if end else None
                used = self._external(kind, data, off, size, dirpath)
                if used:
                    covered = off + used
                else:
                    skip[kind] = off + (size or len(data) - off)

    _ENV_SIZES = (0x1000, 0x2000, 0x4000, 0x8000, 0x10000, 0x20000, 0x40000)

    def _uboot_envs(self, data: bytes, dirpath: Path) -> None:
        """Carve U-Boot environment blocks whose CRC32 checks out (4- or 5-byte header)."""
        seen: list[tuple[int, int]] = []
        for key in (b"bootcmd=", b"bootdelay=", b"bootargs="):
            pos = data.find(key)
            while pos != -1:
                if any(lo <= pos < hi for lo, hi in seen):  # inside an env already carved
                    pos = data.find(key, pos + len(key))
                    continue
                if self.env_candidates >= self.limits.max_env_candidates:
                    self._warn_once(
                        "env-candidates",
                        f"U-Boot environment scan stopped after {self.env_candidates} candidates",
                    )
                    return
                self.env_candidates += 1
                self._tick()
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


def _unsized_end(matches: list[SignatureMatch], i: int, kind: str) -> int:
    """Where to stop carving the unsized match ``matches[i]``: at the next match of another
    kind whose header gave a size (and so was validated), else at the end of the data
    (returned as 0). A UBI image is never cut: its volumes contain other filesystems."""
    if kind == "ubi":
        return 0
    start = matches[i].offset
    for m in matches[i + 1 :]:
        if m.offset > start and m.name != kind and m.size:
            return m.offset
    return 0
