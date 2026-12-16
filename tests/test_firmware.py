from __future__ import annotations

import contextlib
import gzip
import io
import json
import lzma
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from hwntools import HwnError, ToolNotFoundError
from hwntools import firmware as fw
from hwntools.firmware._fallback import FallbackExtractor, Limits
from hwntools.firmware._safe import UnsafePathError, safe_join
from hwntools.firmware._unpack import _unblob_problems, binwalk_major

from . import fwimages as img
from .conftest import posix_only
from .fake_tools import install_script, use_recording

# ---------------------------------------------------------------- analysis

# Fake executables and symlinks are POSIX-specific.
pytestmark = posix_only


def test_entropy() -> None:
    assert fw.shannon_entropy(b"") == 0.0
    assert fw.shannon_entropy(b"\x00" * 100) == 0.0
    assert fw.shannon_entropy(bytes(range(256))) == pytest.approx(8.0)
    blocks = fw.entropy_map(b"\x00" * 4096 + os.urandom(4096), 4096)
    assert blocks[0].entropy == 0.0
    assert blocks[1].entropy > 7.0
    assert len(fw.entropy(b"a" * 10, 4)) == 3
    plot = fw.entropy_plot(b"\x00" * 8192 + os.urandom(8192), 4096, width=2)
    assert len(plot) == 2
    assert plot[0] == " "
    assert plot[1] in "▇█"
    assert fw.entropy_plot(b"") == ""
    with pytest.raises(ValueError):
        fw.entropy_map(b"x", 0)


def test_find_signatures_full_image() -> None:
    data = img.full_image()
    names = [m.name for m in fw.find_signatures(data)]
    for expected in ("uimage", "fdt", "gzip", "xz", "cpio"):
        assert expected in names
    ui = next(m for m in fw.find_signatures(data) if m.name == "uimage")
    assert "Linux-4.4.60" in ui.description
    assert ui.size
    assert ui.info["compression"] == "none"
    fdt_m = next(m for m in fw.find_signatures(data) if m.name == "fdt")
    assert fdt_m.size == len(img.fdt())
    only = fw.find_signatures(data, names=["fdt"])
    assert {m.name for m in only} == {"fdt"}
    aligned = fw.find_signatures(data, alignment=0x100000)
    assert all(m.offset % 0x100000 == 0 for m in aligned)


def test_signature_parsers_reject_garbage() -> None:
    assert fw.find_signatures(b"\x27\x05\x19\x56" + b"\x00" * 10) == []  # short uImage
    assert fw.find_signatures(b"\xd0\x0d\xfe\xed" + b"\xff" * 60) == []  # insane fdt
    assert fw.find_signatures(b"hsqs" + b"\x00" * 120) == []  # bad squashfs version
    assert fw.find_signatures(b"\x5d\x00\x00\x00\x00\x00" + b"\x00" * 20) == []  # lzma dict 0
    assert fw.find_signatures(b"\x7fELF\x03\x03" + b"\x00" * 20) == []
    assert fw.find_signatures(b"\x1f\x8b\x08\xff" + b"\x00" * 10) == []


def test_signatures_elf_squashfs_pem_lzma() -> None:
    import struct

    elf = b"\x7fELF\x01\x01\x01" + b"\x00" * 11 + struct.pack("<H", 40) + b"\x00" * 20
    sq = bytearray(b"hsqs" + b"\x00" * 92)
    struct.pack_into("<3I", sq, 4, 5, 0, 131072)
    struct.pack_into("<2H", sq, 28, 4, 0)
    struct.pack_into("<Q", sq, 40, 4096)
    pem = b"-----BEGIN RSA PRIVATE KEY-----\nMIIB\n"
    lz = lzma.compress(b"hello" * 100, format=lzma.FORMAT_ALONE)
    found = {m.name: m for m in fw.find_signatures(elf + bytes(sq) + pem + lz)}
    assert "ARM" in found["elf"].description
    assert found["squashfs"].size == 4096
    assert "v4.0" in found["squashfs"].description
    assert found["pem_key"].description == "-----BEGIN RSA PRIVATE KEY-----"
    assert "lzma" in found


def test_carve(tmp_path: Path) -> None:
    data = b"0123456789"
    assert fw.carve(data, 2, 3) == b"234"
    assert fw.carve(data, 8) == b"89"
    out = tmp_path / "c.bin"
    assert fw.carve(data, 8, 5, out=out) == b"89"
    assert out.read_bytes() == b"89"
    with pytest.raises(ValueError):
        fw.carve(data, 11)


# ---------------------------------------------------------------- safety


def test_safe_join(tmp_path: Path) -> None:
    assert safe_join(tmp_path, "a/b.txt") == Path(os.path.realpath(tmp_path)) / "a" / "b.txt"
    assert safe_join(tmp_path, "/etc/passwd").name == "passwd"  # absolute made relative
    assert safe_join(tmp_path, "./x").name == "x"
    for bad in ("../x", "a/../../x", "a\x00b", "", "."):
        with pytest.raises(UnsafePathError):
            safe_join(tmp_path, bad)
    (tmp_path / "link").symlink_to("/tmp")
    with pytest.raises(UnsafePathError, match="symlink"):
        safe_join(tmp_path, "link/x")
    with pytest.raises(UnsafePathError, match="overwrite symlink"):
        safe_join(tmp_path, "link")


def test_fallback_blocks_tar_slip(tmp_path: Path) -> None:
    fx = FallbackExtractor(tmp_path)
    fx.extract(img.evil_tar(), tmp_path / "out")
    root = tmp_path / "out" / "tar-root"
    assert (root / "ok.txt").read_bytes() == b"ok"
    assert (root / "abs.txt").read_bytes() == b"abs"  # absolute path re-rooted
    assert not (tmp_path / "escape.txt").exists()
    assert not Path("/tmp/through.txt").exists()
    assert sum("unsafe member" in w for w in fx.warnings) == 2


def test_fallback_decompression_bomb(tmp_path: Path) -> None:
    bomb = gzip.compress(b"\x00" * (8 * 1024 * 1024))
    image = tmp_path / "bomb.bin"
    image.write_bytes(b"\x00" * 16 + bomb)
    res = fw.unpack(
        image, tmp_path / "out", backend="python", limits=Limits(max_stream=1024 * 1024)
    )
    assert any("exceeds" in w for w in res.warnings)
    total = sum(p.stat().st_size for p in res.files)
    assert total <= 1024 * 1024


def test_fallback_total_and_file_limits(tmp_path: Path) -> None:
    fx = FallbackExtractor(tmp_path, Limits(max_total=10))
    with pytest.raises(HwnError, match="exceeded"):
        fx._write(tmp_path, "a", b"x" * 11)
    fx2 = FallbackExtractor(tmp_path, Limits(max_files=1))
    fx2._write(tmp_path, "a", b"")
    with pytest.raises(HwnError, match="files"):
        fx2._write(tmp_path, "b", b"")
    fx3 = FallbackExtractor(tmp_path, Limits(max_depth=0))
    fx3.extract(b"data", tmp_path / "d", depth=1)
    assert "max depth" in fx3.warnings[0]


# ---------------------------------------------------------------- python unpack


def test_unpack_python_full_image(tmp_path: Path) -> None:
    image = tmp_path / "fw.bin"
    image.write_bytes(img.full_image())
    res = fw.unpack(image, backend="python")
    assert res.backend == "python"
    assert res.outdir == (tmp_path / "fw.bin.extracted").resolve()
    assert len(res.rootfs) == 1
    root = res.rootfs[0]
    assert (root / "etc" / "shadow").read_bytes().startswith(b"root::")
    assert os.readlink(root / "bin" / "sh") == "busybox"
    assert any(p.name == "kernel.bin" for p in res.kernels)
    assert any(p.name == "ikconfig.config" for p in res.kconfigs)
    assert any(p.suffix == ".dtb" and ".fit" in p.name for p in res.dtbs)
    assert any(p.name.endswith("uboot-env.bin") for p in res.env_candidates)
    assert any("U-Boot env (single" in n for n in res.notes)
    assert not any("U-Boot env" in w for w in res.warnings)
    assert any("cpio: skipped unsafe" in w for w in res.warnings)
    assert (
        res.outdir / f"{img.full_image().find(b'070701'):08x}.cpio-root" / "initrd" / "init"
    ).exists()
    assert any(p.name.endswith(".xz.bin") for p in res.files)
    assert "etc/" in res.tree() or "etc/" in res.tree(max_entries=1000)
    d = res.to_dict()
    assert d["backend"] == "python"
    assert d["rootfs"]
    assert json.dumps(d)
    assert res.tree(max_entries=1).endswith("...")


def test_unpack_uimage_crc_and_redundant_env(tmp_path: Path) -> None:
    good = img.uimage(b"payload" * 10, img_type=5)
    bad = bytearray(img.uimage(b"other" * 10, img_type=5))
    bad[8] ^= 0xFF  # header CRC broken
    trunc = img.uimage(b"Z" * 100, img_type=5)[:-10]
    image = tmp_path / "u.bin"
    image.write_bytes(
        good + b"\xff" * 16 + bytes(bad) + b"\xff" * 16 + img.uboot_env(0x2000, True) + trunc
    )
    res = fw.unpack(image, tmp_path / "o", backend="python")
    assert any("header CRC mismatch" in w for w in res.warnings)
    assert any("truncated payload" in w for w in res.warnings)
    assert any("redundant, 0x2000" in n for n in res.notes)
    assert any(p.name == "payload.bin" for p in res.files)


def test_unpack_lzma_bzip2_and_data_crc(tmp_path: Path) -> None:
    import bz2

    lz = img.uimage(lzma.compress(img.tar_rootfs(), format=lzma.FORMAT_ALONE), img_type=3, comp=3)
    bad = bytearray(img.uimage(b"q" * 64, img_type=5))
    bad[-1] ^= 1  # data CRC mismatch, header fine
    blob = lz + b"\xff" * 8 + bytes(bad) + b"\xff" * 8 + bz2.compress(b"bz data " * 20)
    image = tmp_path / "l.bin"
    image.write_bytes(blob)
    res = fw.unpack(image, tmp_path / "o", backend="python")
    assert res.rootfs
    assert any("data CRC mismatch" in w for w in res.warnings)
    assert any(".bzip2" in str(p) for p in res.files)


def test_unpack_external_tools_missing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import struct

    sq = bytearray(b"hsqs" + b"\x00" * 92)
    struct.pack_into("<3I", sq, 4, 5, 0, 131072)
    struct.pack_into("<2H", sq, 28, 4, 0)
    struct.pack_into("<Q", sq, 40, 200)
    image = tmp_path / "s.bin"
    image.write_bytes(bytes(sq) + b"\x00" * 200 + b"UBI#" + b"\x00" * 60)
    monkeypatch.setenv("PATH", str(tmp_path / "nobin"))
    res = fw.unpack(image, tmp_path / "o", backend="python")
    assert any("squashfs-tools" in w for w in res.warnings)
    assert any("install for full extraction" in w and "ubi_reader" in w for w in res.warnings)


@posix_only
@pytest.mark.skipif(
    not shutil.which("mksquashfs") or not shutil.which("unsquashfs"),
    reason="squashfs-tools not installed",
)
def test_unpack_python_real_squashfs(tmp_path: Path) -> None:
    src = tmp_path / "root"
    (src / "etc").mkdir(parents=True)
    (src / "bin").mkdir()
    (src / "etc" / "passwd").write_text("root::0:0::/root:/bin/sh\n")
    sq = tmp_path / "fs.sqsh"
    subprocess.run(
        ["mksquashfs", str(src), str(sq), "-noappend", "-quiet", "-no-xattrs"],
        check=True,
        capture_output=True,
    )
    image = tmp_path / "fw.bin"
    image.write_bytes(b"\xff" * 0x200 + sq.read_bytes())
    res = fw.unpack(image, tmp_path / "out", backend="python")
    assert res.rootfs
    assert (res.rootfs[0] / "etc" / "passwd").exists()


def test_jffs2_needs_a_valid_node_header() -> None:
    """#25: a bare ``85 19`` is not a JFFS2 node; a node with a good header CRC is."""
    assert fw.find_signatures(img.fake_jffs2_noise(), names=["jffs2"]) == []
    fs = img.jffs2_image(nodes=3)
    image = b"\x00" * 0x100 + fs + b"\x00" * 0x100
    hits = fw.find_signatures(image, names=["jffs2"])
    assert len(hits) == 1  # one image, not one hit per node
    assert hits[0].offset == 0x100
    assert hits[0].size == len(fs.rstrip(b"\xff"))  # nodes, not the erased tail
    assert "4 nodes" in hits[0].description


def test_false_jffs2_does_not_hide_later_data(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#32: noise with ``85 19`` before a gzip cpio must not swallow the rest of the image."""
    monkeypatch.setenv("PATH", str(tmp_path / "nobin"))
    cpio = img.cpio_newc(
        [
            ("etc", 0o040755, b""),
            ("etc/passwd", 0o100644, b"root::0:0\n"),
            ("bin", 0o040755, b""),
            ("bin/sh", 0o100755, b"\x7fELF"),
        ]
    )
    image = tmp_path / "fw.bin"
    image.write_bytes(img.fake_jffs2_noise() + gzip.compress(cpio))
    res = fw.unpack(image, tmp_path / "out", backend="python")
    assert not any(".jffs2" in str(p) for p in res.files)
    assert res.rootfs


@posix_only
def test_jffs2_that_extracts_nothing_is_not_consumed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#32: when jefferson extracts nothing, the data after the match is still scanned."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    install_script(bindir, "jefferson", "import sys; sys.exit(0)")  # extracts nothing
    monkeypatch.setenv("PATH", str(bindir))
    payload = gzip.compress(img.tar_rootfs())
    image = tmp_path / "fw.bin"
    image.write_bytes(img.jffs2_image() + payload)
    res = fw.unpack(image, tmp_path / "out", backend="python")
    assert any("jefferson extracted nothing" in w for w in res.warnings)
    assert not any(p.name.endswith(".jffs2.img") for p in res.files)
    assert res.rootfs


def test_unpack_zip(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """#43: the built-in extractor opens ZIP archives, safely."""
    monkeypatch.setenv("PATH", str(tmp_path / "nobin"))
    members = {
        "meta.json": b"{}",
        "fw/digital-0.bin": img.fake_jffs2_noise(),  # stored deflated: not carved again
        "../escape.txt": b"x",
        "/abs.txt": b"y",
    }
    image = tmp_path / "update.zip"
    image.write_bytes(img.zip_archive(members))
    res = fw.unpack(image, tmp_path / "out", backend="python")
    root = tmp_path / "out" / "00000000.zip-root"
    assert (root / "meta.json").read_bytes() == b"{}"
    assert (root / "fw" / "digital-0.bin").read_bytes() == members["fw/digital-0.bin"]
    assert not (tmp_path / "escape.txt").exists()
    assert not (tmp_path / "out" / "escape.txt").exists()
    assert (root / "abs.txt").read_bytes() == b"y"  # made relative, as for tar and cpio
    assert sum("zip: skipped unsafe member" in w for w in res.warnings) == 1
    assert not any(".jffs2" in str(p) for p in res.files)


def test_unpack_zip_embedded_and_encrypted(tmp_path: Path) -> None:
    import struct
    import zipfile

    raw = bytearray(img.zip_archive({"secret.bin": b"s" * 100, "plain.txt": b"hello"}))
    # Mark the first member as encrypted (flag bit 0) in both headers.
    local = raw.find(b"PK\x03\x04")
    central = raw.find(b"PK\x01\x02")
    struct.pack_into("<H", raw, local + 6, struct.unpack_from("<H", raw, local + 6)[0] | 1)
    struct.pack_into("<H", raw, central + 8, struct.unpack_from("<H", raw, central + 8)[0] | 1)
    image = tmp_path / "fw.bin"
    image.write_bytes(b"\xff" * 0x40 + bytes(raw) + b"\xff" * 0x40)
    assert zipfile.is_zipfile(io.BytesIO(bytes(raw)))
    res = fw.unpack(image, tmp_path / "out", backend="python")
    root = tmp_path / "out" / "00000040.zip-root"
    assert (root / "plain.txt").read_bytes() == b"hello"
    assert not (root / "secret.bin").exists()
    assert any("encrypted" in w and "secret.bin" in w for w in res.warnings)


def test_unpack_refuses_bad_outdirs(tmp_path: Path) -> None:
    image = tmp_path / "x.bin"
    image.write_bytes(b"x")
    busy = tmp_path / "busy"
    busy.mkdir()
    (busy / "f").write_text("x")
    with pytest.raises(HwnError, match="not empty"):
        fw.unpack(image, busy)
    with pytest.raises(HwnError, match="must not contain"):
        fw.unpack(image, tmp_path / "empty" / "..")
    with pytest.raises(FileNotFoundError):
        fw.unpack(tmp_path / "nope.bin")
    with pytest.raises(ValueError, match="backend"):
        fw.unpack(image, tmp_path / "o1", backend="magic")


# ---------------------------------------------------------------- rootfs detection


def _touch(path: Path, data: bytes = b"") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def test_rootfs_minimal_initramfs_without_top_level_bin(tmp_path: Path) -> None:
    """#34: init, etc/, usr/sbin/<daemon>, lib64/ and no top-level bin/ or sbin/."""
    root = tmp_path / "out" / "00000000.cpio-root"
    _touch(root / "init", b"#!/bin/sh\n")
    (root / "etc").mkdir()
    _touch(root / "usr" / "sbin" / "gatewayd", b"\x7fELF")
    (root / "lib64").mkdir()
    (root / "home").mkdir()
    assert fw.classify_tree(tmp_path / "out")["rootfs"] == [root]


def test_rootfs_usr_merged_with_absolute_symlinks(tmp_path: Path) -> None:
    """#34: bin -> /usr/bin must count without being resolved on the host."""
    root = tmp_path / "out" / "squashfs-root"
    _touch(root / "etc" / "passwd", b"root:x:0:0::/root:/bin/sh\n")
    _touch(root / "usr" / "bin" / "busybox", b"\x7fELF")
    (root / "bin").symlink_to("/nonexistent-on-this-host/usr/bin")
    (root / "sbin").symlink_to("/nonexistent-on-this-host/usr/sbin")
    assert fw.classify_tree(tmp_path / "out")["rootfs"] == [root]


def test_rootfs_not_claimed_for_usr_or_config_dirs(tmp_path: Path) -> None:
    out = tmp_path / "out"
    _touch(out / "pkg" / "usr" / "bin" / "tool", b"\x7fELF")  # usr/ alone: bin + lib
    (out / "pkg" / "usr" / "lib").mkdir()
    _touch(out / "conf" / "etc" / "hosts", b"127.0.0.1 localhost\n")  # etc/ alone
    assert fw.classify_tree(out)["rootfs"] == []


# ---------------------------------------------------------------- external backends (fakes)

FAKE_UNBLOB = r"""
import json, os, sys
args = sys.argv[1:]
out = args[args.index("-e") + 1]
report = args[args.index("--report") + 1]
src = args[-1]
mode = os.environ.get("FAKE_UNBLOB_MODE", "ok")
log = os.environ.get("FAKE_LOG")
if log:
    open(log, "a").write(json.dumps(["unblob"] + args) + "\n")
root = os.path.join(out, os.path.basename(src) + "_extract")
reports = []
if mode in ("ok", "unknown"):
    if mode == "unknown":
        os.makedirs(root, exist_ok=True)
        open(os.path.join(root, "0-8192.unknown"), "wb").write(open(src, "rb").read()[:8192])
    for d in ("etc", "bin"):
        os.makedirs(os.path.join(root, "squashfs-root", d), exist_ok=True)
    open(os.path.join(root, "squashfs-root", "etc", "passwd"), "w").write("root::0:0\n")
else:
    os.makedirs(root, exist_ok=True)
    # Everything but the SquashFS came out, as with unblob on macOS without sasquatch.
    open(os.path.join(root, "kernel.bin"), "wb").write(b"\x27\x05\x19\x56" + b"\x00" * 60)
    reports =[{"handler_name": "squashfs_v4_le", "__typename__": "ChunkReport",
                "extraction_reports": [{"severity": "ERROR", "dependencies": ["sasquatch"],
                                         "__typename__": "ExtractorDependencyNotFoundReport"}]}]
os.makedirs(os.path.dirname(report), exist_ok=True)
json.dump([{"task": {"path": src}, "reports": reports, "subtasks": []}], open(report, "w"))
sys.exit(0 if mode in ("ok", "unknown") else 1)
"""

FAKE_DOCKER = r"""
import json, os, sys
args = sys.argv[1:]
log = os.environ.get("FAKE_LOG")
if log:
    open(log, "a").write(json.dumps(["docker"] + args) + "\n")
if args[:2] == ["image", "inspect"]:
    sys.exit(1 if os.environ.get("FAKE_DOCKER_NOIMAGE") else 0)
if args[0] == "run":
    if os.environ.get("FAKE_DOCKER_FAIL"):
        sys.exit(1)  # no output at all, like a container that dies early
    import csv
    mounts = [next(csv.reader([args[i + 1]])) for i, a in enumerate(args) if a == "--mount"]
    mounts = [dict(f.partition("=")[::2] for f in m) for m in mounts]
    host_out = [m["source"] for m in mounts if m["target"] == "/data/output"][0]
    host_in = [m["source"] for m in mounts if m["target"] == "/data/input"][0]
    if log:
        open(log, "a").write(json.dumps(["docker-input", sorted(os.listdir(host_in))]) + "\n")
    i = args.index("-e")
    rep = args[args.index("--report") + 1].replace("/data/output", host_out)
    for d in ("etc", "sbin"):
        os.makedirs(os.path.join(host_out, "fw.bin_extract", "squashfs-root", d), exist_ok=True)
    os.makedirs(os.path.dirname(rep), exist_ok=True)
    json.dump([{"task": {}, "reports": [], "subtasks": []}], open(rep, "w"))
    sys.exit(0)
sys.exit(2)
"""

FAKE_BINWALK = r"""
import json, os, sys
args = sys.argv[1:]
ver = os.environ.get("FAKE_BINWALK_VERSION", "3")
log = os.environ.get("FAKE_LOG")
if log:
    open(log, "a").write(json.dumps(["binwalk"] + args) + "\n")
if args[0] in ("--version", "--help"):
    if ver == "3" and args[0] == "--version":
        print("binwalk 3.1.0")
    elif ver == "2" and args[0] == "--help":
        print("\nBinwalk v2.3.4\nCraig Heffner, ReFirmLabs")
    elif ver == "2":
        print("binwalk: error: unrecognized option --version", file=sys.stderr)
        sys.exit(1)
    sys.exit(0)
out = args[args.index("--directory" if ver == "3" else "-C") + 1]
for d in ("etc", "bin"):
    os.makedirs(os.path.join(out, "_fw.bin.extracted", "squashfs-root", d), exist_ok=True)
if os.environ.get("FAKE_BINWALK_FAIL"):
    sys.exit(3)
"""


@pytest.fixture
def fakebin(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    d = tmp_path / "fakebin"
    d.mkdir()
    monkeypatch.setenv("PATH", str(d))  # nothing real is visible
    monkeypatch.setenv("FAKE_LOG", str(tmp_path / "argv.log"))
    monkeypatch.delenv("HWNTOOLS_UNBLOB_DOCKER", raising=False)
    return d


def _log(tmp_path: Path) -> list[list[str]]:
    p = tmp_path / "argv.log"
    return [json.loads(x) for x in p.read_text().splitlines()] if p.exists() else []


def _image(tmp_path: Path) -> Path:
    d = tmp_path / "in"
    d.mkdir(exist_ok=True)
    image = d / "fw.bin"
    image.write_bytes(img.full_image())
    return image


def test_unblob_native_ok(fakebin: Path, tmp_path: Path) -> None:
    install_script(fakebin, "unblob", FAKE_UNBLOB)
    res = fw.unpack(_image(tmp_path), tmp_path / "out")
    assert res.backend == "unblob"
    assert res.rootfs
    assert isinstance(res.report, list)
    assert not any(".hwntools" in str(p) for p in res.files)


def test_unblob_unknown_chunk_postscan(
    fakebin: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    install_script(fakebin, "unblob", FAKE_UNBLOB)
    monkeypatch.setenv("FAKE_UNBLOB_MODE", "unknown")
    res = fw.unpack(_image(tmp_path), tmp_path / "out")
    assert res.backend == "unblob"
    env = [p for p in res.env_candidates if p.name.endswith("uboot-env.bin")]
    assert env
    assert ".unknown.hwn" in str(env[0])
    assert not any(p.name.endswith(".unknown") for p in res.env_candidates)
    assert any("U-Boot env (single" in n for n in res.notes)
    assert not any("U-Boot env" in w for w in res.warnings)


def test_unblob_falls_back_to_docker(fakebin: Path, tmp_path: Path) -> None:
    install_script(fakebin, "unblob", FAKE_UNBLOB)
    install_script(fakebin, "docker", FAKE_DOCKER)
    os.environ["FAKE_UNBLOB_MODE"] = "sasquatch"
    try:
        res = fw.unpack(_image(tmp_path), tmp_path / "out")
    finally:
        del os.environ["FAKE_UNBLOB_MODE"]
    assert res.backend == "unblob-docker"
    assert any("sasquatch" in w and "Docker" in w for w in res.warnings)
    run = next(a for a in _log(tmp_path) if a[:2] == ["docker", "run"])
    assert "--rm" in run
    assert run[run.index("--network") + 1] == "none"
    assert "-v" not in run
    mounts = [run[i + 1] for i, a in enumerate(run) if a == "--mount"]
    assert len(mounts) == 2
    assert mounts[0].startswith("type=bind,source=")
    assert mounts[0].endswith(",target=/data/input,readonly")
    assert str((tmp_path / "in").resolve()) not in mounts[0]  # not the image's directory
    assert mounts[1] == f"type=bind,source={(tmp_path / 'out').resolve()},target=/data/output"
    assert run[-1] == "/data/input/fw.bin"
    assert res.rootfs  # docker output classified


def test_unblob_problems_without_docker_are_warnings(
    fakebin: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    install_script(fakebin, "unblob", FAKE_UNBLOB)
    install_script(fakebin, "docker", FAKE_DOCKER)
    monkeypatch.setenv("FAKE_UNBLOB_MODE", "sasquatch")
    monkeypatch.setenv("FAKE_DOCKER_NOIMAGE", "1")
    res = fw.unpack(_image(tmp_path), tmp_path / "out")
    assert res.backend == "unblob"
    assert any(w.startswith("unblob: squashfs_v4_le") for w in res.warnings)


def test_docker_first_via_env_and_explicit(
    fakebin: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    install_script(fakebin, "unblob", FAKE_UNBLOB)
    install_script(fakebin, "docker", FAKE_DOCKER)
    monkeypatch.setenv("HWNTOOLS_UNBLOB_DOCKER", "1")
    assert fw.unpack(_image(tmp_path), tmp_path / "o1").backend == "unblob-docker"
    monkeypatch.delenv("HWNTOOLS_UNBLOB_DOCKER")
    assert fw.unpack(_image(tmp_path), tmp_path / "o2", backend="docker").backend == "unblob-docker"
    assert not any(a[0] == "unblob" for a in _log(tmp_path))
    monkeypatch.setenv("FAKE_DOCKER_NOIMAGE", "1")
    with pytest.raises(ToolNotFoundError, match="docker pull"):
        fw.unpack(_image(tmp_path), tmp_path / "o3", backend="docker")


def test_partial_unblob_result_kept_when_docker_fails(
    fakebin: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#24: a usable native result is not thrown away, and the Docker error says something."""
    install_script(fakebin, "unblob", FAKE_UNBLOB)
    install_script(fakebin, "docker", FAKE_DOCKER)
    monkeypatch.setenv("FAKE_UNBLOB_MODE", "sasquatch")
    monkeypatch.setenv("FAKE_DOCKER_FAIL", "1")
    res = fw.unpack(_image(tmp_path), tmp_path / "out")
    assert res.backend == "unblob"
    assert any(p.name == "kernel.bin" for p in res.files)
    assert any(w.startswith("unblob: squashfs_v4_le") for w in res.warnings)
    docker_warning = next(w for w in res.warnings if "unblob (docker) failed" in w)
    assert docker_warning.rstrip()[-1] != ":"  # not an empty error
    assert "native unblob result kept" in docker_warning


def test_auto_moves_on_when_a_backend_fails(
    fakebin: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#24: in auto mode a failing backend is reported and the next one is tried."""
    install_script(fakebin, "unblob", "import sys; print('boom', file=sys.stderr); sys.exit(5)")
    res = fw.unpack(_image(tmp_path), tmp_path / "out")
    assert res.backend == "python"
    assert res.rootfs
    assert any("unblob failed (5): boom" in w for w in res.warnings)
    with pytest.raises(HwnError, match="unblob failed"):
        fw.unpack(_image(tmp_path), tmp_path / "out2", backend="unblob")


def test_explicit_missing_backends(fakebin: Path, tmp_path: Path) -> None:
    with pytest.raises(ToolNotFoundError, match="unblob"):
        fw.unpack(_image(tmp_path), tmp_path / "a", backend="unblob")
    with pytest.raises(ToolNotFoundError, match="binwalk"):
        fw.unpack(_image(tmp_path), tmp_path / "b", backend="binwalk")
    assert fw.docker_available() is False


@pytest.mark.parametrize("version", ["2", "3"])
def test_binwalk_versions(
    fakebin: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, version: str
) -> None:
    install_script(fakebin, "binwalk", FAKE_BINWALK)
    monkeypatch.setenv("FAKE_BINWALK_VERSION", version)
    assert binwalk_major(str(fakebin / "binwalk")) == int(version)
    res = fw.unpack(_image(tmp_path), tmp_path / "out")
    assert res.backend == "binwalk"
    assert res.rootfs
    call = next(
        a for a in _log(tmp_path) if a[0] == "binwalk" and a[1] not in ("--version", "--help")
    )
    if version == "3":
        assert call[1:4] == ["--extract", "--matryoshka", "--directory"]
    else:
        assert "-e" in call
        assert "-M" in call
        assert "-C" in call
    monkeypatch.setenv("FAKE_BINWALK_FAIL", "1")
    with pytest.raises(HwnError, match="binwalk failed"):
        fw.unpack(_image(tmp_path), tmp_path / "out2", backend="binwalk")
    res = fw.unpack(_image(tmp_path), tmp_path / "out3")  # auto: on to the built-in extractor
    assert res.backend == "python"
    assert any("binwalk failed (3)" in w for w in res.warnings)


def test_unblob_problems_parser() -> None:
    rep = [
        {
            "reports": [
                {
                    "__typename__": "ChunkReport",
                    "handler_name": "gzip",
                    "extraction_reports": [{"severity": "ERROR", "__typename__": "X"}],
                }
            ],
            "subtasks": [
                {
                    "reports": [
                        {
                            "__typename__": "ChunkReport",
                            "handler_name": "ubi",
                            "extraction_reports": [
                                {"severity": "ERROR", "__typename__": "ExtractCommandFailedReport"}
                            ],
                        }
                    ]
                }
            ],
        }
    ]
    assert _unblob_problems(rep) == ["ubi: ExtractCommandFailedReport"]
    assert _unblob_problems(None) == []


def test_unblob_failure(fakebin: Path, tmp_path: Path) -> None:
    install_script(fakebin, "unblob", "import sys; sys.exit(5)")
    with pytest.raises(HwnError, match="unblob failed"):
        fw.unpack(_image(tmp_path), tmp_path / "out", backend="unblob")


# ---------------------------------------------------------------- analyze


def test_analyze_with_fake_tools(
    fakebin: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    use_recording(monkeypatch, fakebin, "fwsift", "fwsift_findings")
    use_recording(monkeypatch, fakebin, "bootlint", "bootlint_findings")
    res = fw.analyze(_image(tmp_path), tmp_path / "out", backend="python")
    assert res.fwsift
    assert res.bootlint
    assert res.findings[0].severity == "critical"
    cred = next(f for f in res.findings if f.rule_id == "CRED-001")
    assert cred.path
    assert cred.path.endswith("/etc/shadow")
    assert not cred.path.startswith("/")
    assert res.counts()["critical"] >= 1
    text = res.report(limit=3)
    assert "rootfs:" in text
    assert "more (use --json" in text
    d = res.to_dict()
    assert d["summary"]["critical"] >= 1
    assert d["components"]
    calls = _log(tmp_path)
    assert any(c[0] == "BOOTLINT" and "--type=env-bin" in c for c in calls)
    assert any(c[0] == "BOOTLINT" and "--type" not in c for c in calls)


def test_analyze_without_tools_still_unpacks(
    fakebin: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("CARGO_HOME", str(tmp_path / "nocargo"))
    res = fw.analyze(_image(tmp_path), tmp_path / "out", backend="python")
    assert res.findings == []
    assert any(
        "cargo install --git https://github.com/reflex-hs/hwntools fwsift" in w
        for w in res.warnings
    )
    assert any(
        "cargo install --git https://github.com/reflex-hs/hwntools bootlint" in w
        for w in res.warnings
    )
    assert "Findings: not scanned" in res.report()


def test_analyze_tool_errors_become_warnings(
    fakebin: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    use_recording(monkeypatch, fakebin, "fwsift", "fwsift_clean", exit_code=2)
    use_recording(monkeypatch, fakebin, "bootlint", "bootlint_error")
    res = fw.analyze(_image(tmp_path), tmp_path / "out", backend="python")
    assert any(w.startswith("fwsift on") for w in res.warnings)
    assert any("could not analyse" in w for w in res.warnings)


def test_analyze_without_fwsift_is_not_a_clean_result(
    fakebin: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#20: a missing fwsift must not read as "Findings: none"."""
    monkeypatch.setenv("CARGO_HOME", str(tmp_path / "nocargo"))
    use_recording(monkeypatch, fakebin, "bootlint", "bootlint_clean")
    res = fw.analyze(_image(tmp_path), tmp_path / "out", backend="python")
    assert res.unpack.rootfs
    assert res.scanned is False
    assert any("fwsift" in r for r in res.not_scanned)
    text = res.report()
    assert "Findings: none" not in text
    assert "not scanned" in text
    d = res.to_dict()
    assert d["scanned"] is False
    assert d["not_scanned"]


def test_analyze_without_rootfs_is_not_a_clean_result(
    fakebin: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#35: 0 rootfs means nothing was scanned by fwsift, which the report must say."""
    use_recording(monkeypatch, fakebin, "fwsift", "fwsift_clean")
    use_recording(monkeypatch, fakebin, "bootlint", "bootlint_clean")
    image = tmp_path / "in" / "esp.bin"
    image.parent.mkdir()
    image.write_bytes(b"\xe9\x03\x02\x20" + os.urandom(4096))
    res = fw.analyze(image, tmp_path / "out", backend="python")
    assert res.unpack.rootfs == []
    assert res.scanned is False
    assert any("no root filesystem" in r for r in res.not_scanned)
    assert "Findings: none" not in res.report()
    assert not any(c[0] == "FWSIFT" for c in _log(tmp_path))


def test_analyze_clean_scan_still_says_none(
    fakebin: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    use_recording(monkeypatch, fakebin, "fwsift", "fwsift_clean")
    use_recording(monkeypatch, fakebin, "bootlint", "bootlint_clean")
    res = fw.analyze(_image(tmp_path), tmp_path / "out", backend="python")
    assert res.scanned is True
    assert res.not_scanned == []
    assert "Findings: none" in res.report()
    assert res.to_dict()["scanned"] is True


def test_analyze_extracted_directory(
    fakebin: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#35: an extracted tree is scanned as it is, without unpacking or writing into it."""
    use_recording(monkeypatch, fakebin, "fwsift", "fwsift_findings")
    use_recording(monkeypatch, fakebin, "bootlint", "bootlint_clean")
    root = tmp_path / "squashfs-root"
    _touch(root / "etc" / "passwd", b"root::0:0::/root:/bin/sh\n")
    _touch(root / "bin" / "busybox", b"\x7fELF")
    before = sorted(p.relative_to(root) for p in root.rglob("*"))
    res = fw.analyze(root)
    assert res.unpack.backend == "directory"
    assert res.unpack.rootfs == [root.resolve()]
    assert res.scanned is True
    assert res.findings
    assert not any(f.path and f.path.startswith(("/", "./")) for f in res.findings)
    assert sorted(p.relative_to(root) for p in root.rglob("*")) == before

    with pytest.raises(HwnError, match="is a directory, not a firmware image"):
        fw.unpack(root, tmp_path / "out")

    plain = tmp_path / "loose"  # not recognisable as a root: scanned as one anyway
    _touch(plain / "usr" / "sbin" / "daemon", b"\x7fELF")
    res = fw.analyze(plain)
    assert res.unpack.rootfs == [plain.resolve()]
    assert any("as a root filesystem" in n for n in res.notes)


def test_firmware_scan_convenience(
    fakebin: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    use_recording(monkeypatch, fakebin, "fwsift", "fwsift_clean")
    assert fw.scan(tmp_path).findings == []


# ---------------------------------------------------------------- real docker smoke (optional)


def _docker_ready() -> bool:
    return bool(os.environ.get("HWNTOOLS_TEST_DOCKER")) and fw.docker_available()


@pytest.mark.skipif(
    not _docker_ready(), reason="set HWNTOOLS_TEST_DOCKER=1 with the unblob image pulled"
)
def test_real_docker_unblob_squashfs(tmp_path: Path) -> None:
    src = tmp_path / "root"
    (src / "etc").mkdir(parents=True)
    (src / "bin").mkdir()
    (src / "etc" / "passwd").write_text("root::0:0::/root:/bin/sh\n")
    (src / "bin" / "busybox").write_text("x")
    indir = tmp_path / "in"
    indir.mkdir()
    sq = indir / "fs.sqsh"
    subprocess.run(
        ["mksquashfs", str(src), str(sq), "-noappend", "-quiet", "-no-xattrs"],
        check=True,
        capture_output=True,
    )
    res = fw.unpack(sq, tmp_path / "out", backend="docker")
    assert res.backend == "unblob-docker"
    assert res.rootfs
    assert (res.rootfs[0] / "etc" / "passwd").exists()


def test_tree_lists_entries_under_their_parent(tmp_path: Path) -> None:
    """Regression: tree() followed os.walk's breadth-first order, so files under a
    sub-directory were printed below unrelated siblings."""
    out = tmp_path / "out"
    (out / "a" / "deep").mkdir(parents=True)
    (out / "b").mkdir()
    (out / "a" / "deep" / "x.bin").write_bytes(b"x")
    (out / "a" / "one.txt").write_text("1")
    (out / "b" / "two.txt").write_text("2")
    (out / "top.bin").write_bytes(b"t")
    (out / ".hwntools").mkdir()
    (out / ".hwntools" / "unpack.json").write_text("{}")
    with contextlib.suppress(OSError):  # Windows without symlink rights
        (out / "b" / "link").symlink_to("two.txt")
    res = fw.UnpackResult(image=tmp_path / "img", outdir=out, backend="python")
    lines = res.tree().splitlines()
    expected = [
        "a/",
        "  deep/",
        "    x.bin",
        "  one.txt",
        "b/",
    ]
    assert lines[:5] == expected
    rest = [line for line in lines[5:] if "link" not in line]
    assert rest == ["  two.txt", "top.bin"]
    assert not any(".hwntools" in line for line in lines)
    if (out / "b" / "link").is_symlink():
        assert "  link -> two.txt" in lines
    assert res.tree(max_entries=2).splitlines() == ["a/", "  deep/", "..."]


def test_unpack_force_redoes_a_previous_unpack(tmp_path: Path) -> None:
    image = tmp_path / "fw.bin"
    image.write_bytes(img.full_image())
    first = fw.unpack(image, backend="python")
    assert (first.outdir / ".hwntools" / "unpack.json").is_file()
    stale = first.outdir / "stale.txt"
    stale.write_text("left over")
    with pytest.raises(HwnError, match="--force"):
        fw.unpack(image, backend="python")
    again = fw.unpack(image, backend="python", force=True)
    assert not stale.exists()
    assert len(again.files) == len(first.files)
    assert (again.outdir / ".hwntools" / "unpack.json").is_file()


def test_unpack_force_refuses_unknown_directories(tmp_path: Path) -> None:
    image = tmp_path / "in" / "fw.bin"
    image.parent.mkdir()
    image.write_bytes(img.full_image())
    precious = tmp_path / "precious"
    precious.mkdir()
    (precious / "notes.txt").write_text("keep me")
    with pytest.raises(HwnError, match="not created by hwntools"):
        fw.unpack(image, precious, backend="python", force=True)
    assert (precious / "notes.txt").read_text() == "keep me"
    a_file = tmp_path / "file.txt"
    a_file.write_text("x")
    with pytest.raises(HwnError, match="not a directory"):
        fw.unpack(image, a_file, backend="python", force=True)
    # An empty existing directory needs no --force and gets marked.
    empty = tmp_path / "empty"
    empty.mkdir()
    fw.unpack(image, empty, backend="python")
    assert (empty / ".hwntools" / "unpack.json").is_file()


def test_unsized_carve_stops_at_the_next_sized_match(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """#32: a carve whose size is unknown must not run over a validated object after it."""
    import struct

    monkeypatch.setenv("PATH", str(tmp_path / "nobin"))
    sq3 = bytearray(b"hsqs" + b"\x00" * 92)  # SquashFS 3.x: the header gives no size
    struct.pack_into("<3I", sq3, 4, 5, 0, 65536)
    struct.pack_into("<2H", sq3, 28, 3, 0)
    fit = img.fdt()
    image = tmp_path / "fw.bin"
    image.write_bytes(b"\x00" * 0x10 + bytes(sq3) + b"\x00" * 0x100 + fit + b"\x00" * 0x10)
    res = fw.unpack(image, tmp_path / "out", backend="python")
    carved = next(p for p in res.files if p.name.endswith(".squashfs.img"))
    assert carved.stat().st_size == 96 + 0x100
    assert res.dtbs
