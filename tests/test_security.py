"""Regression tests for hostile inputs: firmware images, tool arguments and devices."""

from __future__ import annotations

import io
import os
import tarfile
from pathlib import Path

import pytest

from hwntools import firmware as fw
from hwntools.firmware._fallback import FallbackExtractor
from hwntools.firmware._safe import UnsafePathError, safe_dir

from . import fwimages as img
from .conftest import posix_only
from .fake_tools import install_script

# ---------------------------------------------------------------- extraction escapes


def _tar(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


# A stand-in for an extractor that keeps symlinks from the archive as they are.
FAKE_PLANTING_BINWALK = r"""
import os, sys
args = sys.argv[1:]
if args[0] in ("--version", "--help"):
    print("binwalk 3.1.0")
    sys.exit(0)
out = os.path.join(args[args.index("--directory") + 1], "_fw.bin.extracted")
os.makedirs(out)
stage = os.environ["FAKE_STAGE"]
victim = os.environ["FAKE_VICTIM"]
for name in os.listdir(stage):
    with open(os.path.join(stage, name), "rb") as src, open(os.path.join(out, name), "wb") as dst:
        dst.write(src.read())
mode = os.environ["FAKE_PLANT"]
if mode == "symlink":
    os.symlink(victim, os.path.join(out, "chunk.hwn"))
elif mode == "dangling":
    os.symlink(os.path.join(victim, "missing"), os.path.join(out, "chunk.hwn"))
elif mode == "file":
    open(os.path.join(out, "chunk.hwn"), "w").write("in the way")
"""


@pytest.fixture
def planted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A fake binwalk on PATH that drops ``chunk`` and plants something at ``chunk.hwn``."""
    bindir = tmp_path / "fakebin"
    install_script(bindir, "binwalk", FAKE_PLANTING_BINWALK)
    monkeypatch.setenv("PATH", str(bindir))
    stage = tmp_path / "stage"
    stage.mkdir()
    (stage / "chunk").write_bytes(_tar({"start/x/plugin/evil.vim": b"echo owned\n"}))
    victim = tmp_path / "victim"
    victim.mkdir()
    monkeypatch.setenv("FAKE_STAGE", str(stage))
    monkeypatch.setenv("FAKE_VICTIM", str(victim))
    image = tmp_path / "fw.bin"
    image.write_bytes(b"\xa5" * 64)
    return image


@posix_only
@pytest.mark.parametrize("plant", ["symlink", "dangling", "file"])
def test_postscan_never_writes_through_a_planted_hwn_entry(
    planted: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, plant: str
) -> None:
    monkeypatch.setenv("FAKE_PLANT", plant)
    res = fw.unpack(planted, tmp_path / "out", backend="binwalk")  # must not raise
    assert list((tmp_path / "victim").iterdir()) == []
    extracted = [p for p in res.files if p.name == "evil.vim"]
    assert len(extracted) == 1
    assert (tmp_path / "out").resolve() in extracted[0].resolve().parents
    assert "chunk.1.hwn" in extracted[0].parts


@posix_only
def test_extract_refuses_a_symlinked_destination(tmp_path: Path) -> None:
    out, victim = tmp_path / "out", tmp_path / "victim"
    out.mkdir()
    victim.mkdir()
    (out / "link").symlink_to(victim)
    data = _tar({"a.txt": b"a"})
    for dest in (out / "link", out / "link" / "deeper", victim):
        fx = FallbackExtractor(out)
        with pytest.raises(UnsafePathError):
            fx.extract(data, dest)
    assert list(victim.iterdir()) == []
    with pytest.raises(UnsafePathError):
        safe_dir(out, out / ".." / "victim")
    assert safe_dir(out, out) == Path(os.path.realpath(out))
    assert safe_dir(out, out / "a" / "b") == Path(os.path.realpath(out)) / "a" / "b"


@posix_only
def test_uimage_name_file_goes_through_the_guard(tmp_path: Path) -> None:
    out, victim = tmp_path / "out", tmp_path / "victim.txt"
    sub = out / "00000000.uimage-kernel"
    sub.mkdir(parents=True)
    (sub / "uimage-name.txt").symlink_to(victim)
    fx = FallbackExtractor(out)
    fx.extract(img.uimage(b"A" * 16, name=b"OWNED"), out)
    assert not victim.exists()
    assert any("uimage-name.txt" in w for w in fx.warnings)
