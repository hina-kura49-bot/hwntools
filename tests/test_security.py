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


# ---------------------------------------------------------------- resource limits


def test_find_signatures_caps_the_number_of_matches() -> None:
    data = b"BZh" * 5000  # the bzip2 magic (no header check), 5000 times
    capped = fw.find_signatures(data, max_matches=100)
    assert len(capped) == 100
    assert capped.truncated
    assert [m.offset for m in capped] == list(range(0, 300, 3))  # the lowest offsets survive
    everything = fw.find_signatures(data, max_matches=0)
    assert len(everything) == 5000
    assert not everything.truncated
    assert not fw.find_signatures(img.full_image()).truncated


def test_sigs_cli_reports_truncation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from hwntools.cli import main
    from hwntools.firmware import analysis

    monkeypatch.setattr(analysis, "MAX_MATCHES", 10)
    blob = tmp_path / "blob.bin"
    blob.write_bytes(b"BZh" * 50)
    assert main(["sigs", str(blob)]) == 0
    captured = capsys.readouterr()
    assert len(captured.out.splitlines()) == 10
    assert "first 10 matches" in captured.err


def test_uboot_env_scan_is_capped(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from hwntools.firmware import _fallback

    calls = 0
    real_crc = _fallback.crc32

    def counting(data: bytes, init: int = 0) -> int:
        nonlocal calls
        calls += 1
        return real_crc(data, init)

    monkeypatch.setattr(_fallback, "crc32", counting)
    fx = FallbackExtractor(tmp_path, _fallback.Limits(max_env_candidates=5))
    fx.extract(b"bootcmd=" * 4000, tmp_path / "out")
    assert calls <= 5 * 10 * 14
    assert sum("U-Boot environment scan stopped" in w for w in fx.warnings) == 1


def test_failed_decompression_attempts_are_capped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from hwntools.firmware import _fallback

    attempts = 0
    real = zlib_decompressobj = _fallback.zlib.decompressobj

    def counting(*args: int) -> object:
        nonlocal attempts
        attempts += 1
        return real(*args)

    assert zlib_decompressobj is real
    monkeypatch.setattr(_fallback.zlib, "decompressobj", counting)
    data = (b"\x1f\x8b\x08\x00" + b"\xff" * 4) * 500  # 500 plausible headers, no valid stream
    fx = FallbackExtractor(tmp_path, _fallback.Limits(max_failed_streams=7))
    fx.extract(data, tmp_path / "out")
    assert attempts == 7
    assert sum("failed decompression attempts" in w for w in fx.warnings) == 1


def _stream_with_dtb(size: int) -> bytes:
    """A gzip stream that inflates to a tiny DTB plus zeros: nothing but the DTB is written."""
    import gzip

    return gzip.compress(img.fdt() + b"\x00" * size)


def test_total_decompressed_bytes_are_budgeted(tmp_path: Path) -> None:
    from hwntools.firmware._fallback import Limits

    mib = 1024 * 1024
    image = tmp_path / "fw.bin"
    image.write_bytes(b"".join(_stream_with_dtb(mib) for _ in range(8)))
    res = fw.unpack(
        image, tmp_path / "out", backend="python", limits=Limits(max_decompressed=3 * mib)
    )
    assert any("decompressed" in w and "extraction stopped" in w for w in res.warnings)
    assert 1 <= len(res.dtbs) <= 3  # the default limits would carve all eight
    res = fw.unpack(image, tmp_path / "all", backend="python")
    assert len(res.dtbs) == 8
    assert not res.warnings


@posix_only
def test_builtin_extractor_has_a_deadline(tmp_path: Path) -> None:
    from hwntools.firmware._fallback import Limits

    image = tmp_path / "fw.bin"
    image.write_bytes(img.full_image())
    res = fw.unpack(image, tmp_path / "out", backend="python", limits=Limits(max_seconds=0))
    assert any("time limit" in w for w in res.warnings)
    assert not res.rootfs
    assert fw.unpack(image, tmp_path / "ok", backend="python", limits=Limits(max_seconds=None))


FAKE_CHUNKY_UNBLOB = r"""
import json, os, sys
args = sys.argv[1:]
out = os.path.join(args[args.index("-e") + 1], "fw.bin_extract")
os.makedirs(out)
payload = open(os.environ["FAKE_CHUNK"], "rb").read()
for n in range(4):
    open(os.path.join(out, "%d.unknown" % n), "wb").write(payload)
report = args[args.index("--report") + 1]
json.dump([{"task": {}, "reports": [], "subtasks": []}], open(report, "w"))
"""


@posix_only
def test_postscan_shares_one_budget(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import gzip

    from hwntools.firmware._fallback import Limits

    bindir = tmp_path / "fakebin"
    install_script(bindir, "unblob", FAKE_CHUNKY_UNBLOB)
    monkeypatch.setenv("PATH", str(bindir))
    chunk = tmp_path / "chunk.bin"
    chunk.write_bytes(gzip.compress(b"\x00" * 100_000))
    monkeypatch.setenv("FAKE_CHUNK", str(chunk))
    image = tmp_path / "fw.bin"
    image.write_bytes(b"\xa5" * 64)
    res = fw.unpack(image, tmp_path / "out", limits=Limits(max_total=250_000))
    carved = [p for p in res.files if ".hwn" in str(p)]
    assert len(carved) == 2  # 4 chunks of 100 kB each do not fit in one 250 kB budget
    assert sum("post-scan stopped" in w for w in res.warnings) == 1


# ---------------------------------------------------------------- terminal escapes

ESC = "\x1b"


def test_safe_text_escapes_control_characters() -> None:
    from hwntools.util import safe_text

    assert safe_text("plain ascii, ünïcödé, 日本語") == "plain ascii, ünïcödé, 日本語"
    assert safe_text("a\x1b[31mb\x07\x7f\x9b") == r"a\x1b[31mb\x07\x7f\x9b"
    assert safe_text("x\r\n\ty") == r"x\x0d\x0a\x09y"
    assert safe_text("x\r\n\ty", keep="\n\t") == "x\\x0d\n\ty"
    assert safe_text("rtl\u202eoverride") == r"rtl\u202eoverride"
    assert safe_text("bad\udc80surrogate") == r"bad\udc80surrogate"


def test_logger_escapes_untrusted_text() -> None:
    from hwntools.log import Logger

    stream = io.StringIO()
    logger = Logger(stream)
    logger.info("bootargs = %s", "console=ttyS0\x1b]0;owned\x07")
    logger.failure("two\nlines stay two lines")
    with logger.progress("Reading /tmp/\x1b[2Jx") as p:
        p.status("\x1b[31m50%", force=True)
    text = stream.getvalue()
    assert ESC not in text
    assert "\x07" not in text
    assert r"console=ttyS0\x1b]0;owned\x07" in text
    assert "two\nlines stay two lines" in text
    assert r"\x1b[2Jx" in text


def test_sigs_cli_escapes_names_from_the_image(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from hwntools.cli import main

    blob = tmp_path / "fw.bin"
    blob.write_bytes(
        img.uimage(b"", name=b"\x1b]0;TITLE\x07\x1b[2J") + b"-----BEGIN \x1b[5mBLINK\x1b[0m-----\n"
    )
    assert main(["sigs", str(blob)]) == 0
    out = capsys.readouterr().out
    assert ESC not in out
    assert "\x07" not in out
    assert r"\x1b]0;TITLE\x07\x1b[2J" in out
    assert r"-----BEGIN \x1b[5mBLINK" in out


@posix_only
def test_unpack_cli_escapes_file_names_and_link_targets(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    from hwntools.cli import main

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        info = tarfile.TarInfo("env\x1b[31mRED")
        data = b"bootcmd=run x\nbootargs=y\n"
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
        link = tarfile.TarInfo("lnk")
        link.type = tarfile.SYMTYPE
        link.linkname = "\x1b]0;T\x07target"
        tf.addfile(link)
    image = tmp_path / "fw.tar"
    image.write_bytes(buf.getvalue())
    assert (
        main(
            [
                "fw",
                "unpack",
                str(image),
                "-o",
                str(tmp_path / "out"),
                "--tree",
                "--backend",
                "python",
            ]
        )
        == 0
    )
    out = capsys.readouterr().out
    assert ESC not in out
    assert "\x07" not in out
    assert r"env\x1b[31mRED" in out
    assert r"lnk -> \x1b]0;T\x07target" in out
    res = fw.unpack(image, tmp_path / "again", backend="python")
    assert ESC not in res.tree()


def test_analysis_report_escapes_tool_output(tmp_path: Path) -> None:
    from hwntools.firmware._analyze import AnalysisResult
    from hwntools.firmware._unpack import UnpackResult
    from hwntools.tools._common import Finding

    up = UnpackResult(image=tmp_path / "fw.bin", outdir=tmp_path, backend="python")
    finding = Finding("fwsift", "FW-1", "high", "msg\x1b[2J", "title\x1b[0m", "etc/\x1b[31mx")
    res = AnalysisResult(unpack=up, findings=[finding], warnings=["w\x1b[1m"], notes=["n\x07"])
    report = res.report()
    assert ESC not in report
    assert "\x07" not in report
    assert r"title\x1b[0m" in report


# ---------------------------------------------------------------- docker backend


@posix_only
def test_docker_sees_only_the_image_and_odd_paths_work(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import json

    from .test_firmware import FAKE_DOCKER

    bindir = tmp_path / "fakebin"
    install_script(bindir, "docker", FAKE_DOCKER)
    monkeypatch.setenv("PATH", str(bindir))
    monkeypatch.setenv("FAKE_LOG", str(tmp_path / "argv.log"))
    indir = tmp_path / "downloads"
    indir.mkdir()
    (indir / "id_rsa").write_text("secret")
    image = indir / "fw.bin"
    image.write_bytes(b"\xa5" * 64)
    out = tmp_path / 'odd:dir,with "quotes"'
    res = fw.unpack(image, out, backend="docker")
    assert res.backend == "unblob-docker"
    assert (out / "fw.bin_extract" / "squashfs-root" / "etc").is_dir()  # the right host dir
    calls = [json.loads(line) for line in (tmp_path / "argv.log").read_text().splitlines()]
    assert ["docker-input", ["fw.bin"]] in calls  # no sibling files in the container
    run = next(c for c in calls if c[:2] == ["docker", "run"])
    assert not any(str(indir) in arg for arg in run)
    assert run[run.index("--user") + 1] == f"{os.getuid()}:{os.getgid()}"
    assert image.read_bytes() == b"\xa5" * 64


# ---------------------------------------------------------------- external tool arguments


@pytest.fixture
def recorded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Fake Rust tools on PATH that log their argv and print an empty JSON report."""
    from .fake_tools import FAKE_JSON_TOOL

    bindir = tmp_path / "bin"
    empty = tmp_path / "empty.json"
    empty.write_text("{}")
    for name in ("fwsift", "bootlint", "baudhound", "mcpwarden"):
        install_script(bindir, name, FAKE_JSON_TOOL)
        monkeypatch.setenv(f"FAKE_{name.upper()}_JSON", str(empty))
    monkeypatch.setenv("PATH", str(bindir))
    monkeypatch.setenv("FAKE_LOG", str(tmp_path / "argv.log"))
    return tmp_path / "argv.log"


def _last_argv(log: Path) -> list[str]:
    import json

    argv: list[str] = json.loads(log.read_text().splitlines()[-1])
    return argv


@posix_only
def test_tool_paths_cannot_be_taken_for_options(recorded: Path) -> None:
    from hwntools.tools import baudhound, bootlint, fwsift, mcpwarden

    evil = "--output=/tmp/hwn-owned"

    fwsift.scan(evil, image=evil, min_severity="low", extra_args=("--all",))
    argv = _last_argv(recorded)
    assert argv[-2:] == ["--", evil]
    assert f"--image={evil}" in argv
    assert evil not in argv[:-2]
    assert argv.index("--all") < argv.index("--")

    bootlint.audit([evil, "-x"], type="env")
    argv = _last_argv(recorded)
    assert argv[-3:] == ["--", evil, "-x"]
    assert evil not in argv[:-3]

    baudhound.analyze([evil], samplerate="24M", channels=["-1"])
    argv = _last_argv(recorded)
    assert argv[-2:] == ["--", evil]
    assert "--channel=-1" in argv

    mcpwarden.scan([evil], tools=[evil], source=evil, ignore=["-r"])
    argv = _last_argv(recorded)
    assert argv[1] == "scan"
    assert argv[-2:] == ["--", evil]
    assert f"--tools={evil}" in argv
    assert f"--source={evil}" in argv
    assert "--ignore=-r" in argv
    assert evil not in argv[:-2]

    mcpwarden.scan(tools=["t.json"])
    assert "--" not in _last_argv(recorded)


def _real_dirs() -> list[str]:
    return [d for d in os.environ.get("HWNTOOLS_TEST_BIN_DIRS", "").split(os.pathsep) if d]


@pytest.mark.skipif(not _real_dirs(), reason="set HWNTOOLS_TEST_BIN_DIRS to run against real tools")
def test_real_tools_take_option_like_paths_as_paths(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from hwntools.tools import ToolError, baudhound, bootlint, fwsift, mcpwarden

    monkeypatch.setenv("PATH", os.pathsep.join([*_real_dirs(), os.environ.get("PATH", "")]))
    monkeypatch.chdir(tmp_path)
    owned = tmp_path / "owned"
    evil = f"--output={owned}"
    (tmp_path / evil.replace("/", "_")).write_text("bootdelay=3\n")
    for call in (
        lambda: mcpwarden.scan([evil]),
        lambda: mcpwarden.scan(tools=[evil]),
        lambda: fwsift.scan(evil),
        lambda: bootlint.audit(evil, type="env"),
        lambda: baudhound.analyze(evil),
    ):
        with pytest.raises(
            ToolError, match=r"(?i)no such file|not found|cannot|does not exist|os error|failed"
        ):
            call()
    assert not owned.exists()
    # A real file whose name looks like an option is analysed, not parsed as one.
    odd = tmp_path / "--json"
    odd.write_text("bootdelay=3\nbootcmd=bootm\n")
    assert bootlint.audit("--json", type="env").files


@posix_only
def test_flashrom_gets_dash_names_as_paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from hwntools import Flashrom

    from .fake_tools import FAKE_FLASHROM

    install_script(tmp_path / "bin", "flashrom", FAKE_FLASHROM)
    monkeypatch.setenv("PATH", str(tmp_path / "bin"))
    chip = tmp_path / "chip.bin"
    chip.write_bytes(b"\x00" * 16)
    monkeypatch.setenv("FAKE_FLASH_IMAGE", str(chip))
    monkeypatch.setenv("FAKE_FLASH_LOG", str(tmp_path / "log.txt"))
    monkeypatch.chdir(tmp_path)
    (tmp_path / "-E").write_bytes(b"\x00" * 16)
    fr = Flashrom("ch341a_spi")
    fr.verify("-E")
    fr.write("-E", force=True)
    lines = (tmp_path / "log.txt").read_text().splitlines()
    assert lines[-2].split()[-2:] == ["-v", "./-E"]
    assert "-w ./-E" in lines[-1]
    fr.verify(chip)
    assert (tmp_path / "log.txt").read_text().splitlines()[-1].split()[-1] == str(chip)


# ---------------------------------------------------------------- tool lookup


@posix_only
def test_find_tool_prefers_known_install_dirs_over_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from hwntools.tools import _common, find_tool

    from .fake_tools import FAKE_JSON_TOOL

    on_path = install_script(tmp_path / "elsewhere", "bootlint", FAKE_JSON_TOOL)
    install_script(tmp_path / "elsewhere", "fwsift", FAKE_JSON_TOOL)
    install_script(tmp_path / "elsewhere", "baudhound", FAKE_JSON_TOOL)
    user = install_script(tmp_path / "user-bin", "bootlint", FAKE_JSON_TOOL)
    cargo = install_script(tmp_path / "cargo" / "bin", "fwsift", FAKE_JSON_TOOL)
    monkeypatch.setenv("PATH", str(on_path.parent))
    monkeypatch.setenv("CARGO_HOME", str(tmp_path / "cargo"))
    monkeypatch.setattr(_common, "_script_dirs", lambda: [tmp_path / "venv-bin", user.parent])
    assert find_tool("bootlint") == str(user)  # pip install --user before PATH
    assert find_tool("fwsift") == str(cargo)  # cargo install before PATH
    assert find_tool("baudhound") == str(on_path.parent / "baudhound")  # PATH still works


@posix_only
def test_tools_in_the_working_directory_are_not_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from hwntools import ToolNotFoundError
    from hwntools.tools import _common, find_tool

    from .fake_tools import FAKE_JSON_TOOL

    work = tmp_path / "extracted-firmware"
    for name in ("fwsift", "unblob", "flashrom"):
        install_script(work, name, FAKE_JSON_TOOL)
    monkeypatch.chdir(work)
    monkeypatch.setenv("CARGO_HOME", str(tmp_path / "cargo"))
    for path in (".", "", f"{os.pathsep}{tmp_path / 'empty'}", "bin/.."):
        monkeypatch.setenv("PATH", path)
        with pytest.raises(ToolNotFoundError):
            find_tool("fwsift")
        assert _common.which("unblob") is None
        assert _common.which("flashrom") is None
    monkeypatch.setenv("PATH", str(work))  # named in full: the user's choice
    assert find_tool("fwsift") == str(work / "fwsift")
    assert _common.which("./unblob") is not None  # so is an explicit path


# ---------------------------------------------------------------- hostile devices


def _flood_tube(chunks: list[bytes]):  # type: ignore[no-untyped-def]
    from hwntools.tubes.tube import Tube

    class FloodTube(Tube):
        def __init__(self) -> None:
            super().__init__(timeout=2.0)
            self.pending = list(chunks)

        def _recv_raw(self, numb: int, timeout: float | None) -> bytes:
            return self.pending.pop(0) if self.pending else b""

        def _send_raw(self, data: bytes) -> None:
            pass

        def _close(self) -> None:
            pass

    return FloodTube()


def test_tube_buffer_is_capped() -> None:
    from hwntools import BufferLimitError

    tube = _flood_tube([b"A" * 4096] * 64)
    tube.max_buffer = 10_000
    with pytest.raises(BufferLimitError, match="10000 bytes"):
        tube.recvuntil(b"never sent")
    assert len(tube.buffer) <= 10_000
    unlimited = _flood_tube([b"A" * 4096] * 64 + [b"\n"])
    unlimited.max_buffer = None
    assert len(unlimited.recvuntil(b"\n")) == 64 * 4096 + 1


def test_recvregex_does_not_rescan_per_read(monkeypatch: pytest.MonkeyPatch) -> None:
    import re

    from hwntools.tubes import tube as tube_mod

    searches = 0

    class CountingPattern:
        def __init__(self, pattern: bytes) -> None:
            self._pat = re.compile(pattern)
            self.pattern = pattern

        def search(self, data: bytes) -> re.Match[bytes] | None:
            nonlocal searches
            searches += 1
            return self._pat.search(data)

    class FakeRe:
        Pattern = CountingPattern
        Match = re.Match
        compile = staticmethod(re.compile)

    monkeypatch.setattr(tube_mod, "re", FakeRe)
    reads = 512
    tube = _flood_tube([b"A" * 4096] * reads + [b"END42 tail"])
    m = tube.recvregex(CountingPattern(rb"END(\d+)"))  # type: ignore[arg-type]
    assert m is not None
    assert m.group(1) == b"42"
    assert isinstance(m.string, bytes)  # a stable copy, not the live buffer
    assert m.string[: m.start()] == b"A" * 4096 * reads
    assert tube.buffer == b" tail"
    assert searches <= 16  # it was one search (and one copy of the buffer) per read


def test_openocd_reply_size_is_capped() -> None:
    import socket
    import threading

    from hwntools import OpenOCD
    from hwntools.openocd import OpenOCDError

    srv = socket.create_server(("127.0.0.1", 0))

    def serve() -> None:
        conn, _ = srv.accept()
        with conn:
            conn.recv(4096)
            try:
                for _ in range(64):
                    conn.sendall(b"x" * 65536)  # never the 0x1a terminator
            except OSError:
                pass

    threading.Thread(target=serve, daemon=True).start()
    client = OpenOCD(port=srv.getsockname()[1], timeout=5)
    client.max_reply = 256 * 1024
    try:
        with pytest.raises(OpenOCDError, match="larger than 262144 bytes"):
            client.raw("version")
        assert len(client._buf) == 0
    finally:
        client.close()
        srv.close()


@posix_only
def test_read_file_does_not_trust_the_reported_size() -> None:
    from hwntools import HwnError, LinuxShell
    from hwntools.linux_shell import CommandResult
    from hwntools.sim import FakeLinuxShell, SimTube

    sh = LinuxShell(SimTube(FakeLinuxShell(), timeout=5))
    sh._tools.update({"base64": True, "dd": True, "md5sum": False})
    commands: list[str] = []

    def fake_run(cmd: str, timeout: float | None = None, check: bool = False) -> CommandResult:
        commands.append(cmd)
        if cmd.startswith("wc -c"):
            return CommandResult("999999999999\n", 0)
        return CommandResult("QUFB" * 100_000 + "\n", 0)  # far more than one chunk

    sh.run = fake_run  # type: ignore[method-assign]
    try:
        with pytest.raises(HwnError, match="max_size"):
            sh.read_file("/dev/zero")
        assert len(commands) == 1  # refused before reading anything
        with pytest.raises(HwnError, match="more than the 16384 bytes"):
            sh.read_file("/dev/zero", max_size=None)
        assert len(commands) == 3
    finally:
        sh.tube.close()
