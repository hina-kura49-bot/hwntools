from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from hwntools import __version__, context
from hwntools.cli import main
from hwntools.sim import FakeUBoot, PtyBridge

from . import fwimages as img
from .conftest import posix_only
from .fake_tools import use_recording

MEM = bytes(range(256)) * 4


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as ei:
        main(["--version"])
    assert ei.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_hexdump(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    f = tmp_path / "f.bin"
    f.write_bytes(b"A" * 64 + b"hello")
    assert main(["hexdump", str(f), "-s", "0x40", "-n", "5"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("00000040  68 65 6c 6c 6f")
    assert main(["hexdump", str(f), "--all", "-w", "8"]) == 0
    assert "*" not in capsys.readouterr().out


def test_hexdump_stdin(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    import io

    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"xyz")))
    assert main(["hexdump", "-"]) == 0
    assert "|xyz|" in capsys.readouterr().out


def test_entropy_and_sigs(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    f = tmp_path / "fw.bin"
    f.write_bytes(img.full_image() + os.urandom(4096))
    assert main(["entropy", str(f), "--block", "0x1000"]) == 0
    assert "high" in capsys.readouterr().out
    assert main(["entropy", str(f), "--plot", "--width", "8"]) == 0
    assert len(capsys.readouterr().out.strip()) <= 8
    assert main(["sigs", str(f)]) == 0
    assert "uimage" in capsys.readouterr().out
    assert main(["sigs", str(f), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert any(d["name"] == "fdt" for d in data)


@posix_only
def test_fw_unpack_and_analyze(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    f = tmp_path / "fw.bin"
    f.write_bytes(img.full_image())
    assert main(["-q", "fw", "unpack", str(f), "--backend", "python", "--tree"]) == 0
    out = capsys.readouterr().out
    assert "rootfs" in out
    assert "backend: python" in out
    assert "etc/" in out
    assert "info: U-Boot env (single" in out
    assert "warning: U-Boot env" not in out
    assert main(["-q", "fw", "unpack", str(f), "--backend", "python"]) == 2  # not empty
    assert main(["-q", "fw", "unpack", str(f), "--backend", "python", "--force"]) == 0
    assert "backend: python" in capsys.readouterr().out
    assert (
        main(
            [
                "-q",
                "fw",
                "unpack",
                str(f),
                "-o",
                str(tmp_path / "j"),
                "--backend",
                "python",
                "--json",
            ]
        )
        == 0
    )
    unpacked = json.loads(capsys.readouterr().out)
    assert unpacked["rootfs"]
    assert any("U-Boot env" in n for n in unpacked["notes"])

    bindir = tmp_path / "bin"
    use_recording(monkeypatch, bindir, "fwsift", "fwsift_findings")
    use_recording(monkeypatch, bindir, "bootlint", "bootlint_findings")
    assert (
        main(["-q", "fw", "analyze", str(f), "-o", str(tmp_path / "a"), "--backend", "python"]) == 0
    )
    out = capsys.readouterr().out
    assert "CRED-001" in out
    assert "CRITICAL" in out
    assert "info: U-Boot env" in out
    assert (
        main(
            ["-q", "fw", "analyze", str(f), "-o", str(tmp_path / "a"), "--backend", "python", "-f"]
        )
        == 0
    )
    capsys.readouterr()
    assert (
        main(
            [
                "-q",
                "fw",
                "analyze",
                str(f),
                "-o",
                str(tmp_path / "b"),
                "--backend",
                "python",
                "--json",
                "--fail-on",
                "high",
            ]
        )
        == 1
    )
    assert json.loads(capsys.readouterr().out)["summary"]["critical"] >= 1
    assert (
        main(
            [
                "-q",
                "fw",
                "analyze",
                str(f),
                "-o",
                str(tmp_path / "c"),
                "--backend",
                "python",
                "--fail-on",
                "critical",
                "--limit",
                "1",
            ]
        )
        == 1
    )
    assert main(["-q", "fw", "unpack", str(f), "-o", str(tmp_path / "c")]) == 2  # not empty


@posix_only
def test_fw_analyze_fail_on_when_nothing_was_scanned(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    """#20/#35: with --fail-on, "not scanned" must not exit 0 like a clean image."""
    monkeypatch.setenv("CARGO_HOME", str(tmp_path / "nocargo"))
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    f = tmp_path / "fw.bin"
    f.write_bytes(img.full_image())
    argv = ["-q", "fw", "analyze", str(f), "--backend", "python", "--fail-on", "high"]
    assert main([*argv, "-o", str(tmp_path / "a")]) == 3
    out = capsys.readouterr()
    assert "Findings: none" not in out.out
    assert "not scanned" in out.out
    assert main([*argv, "-o", str(tmp_path / "b"), "--json"]) == 3
    assert json.loads(capsys.readouterr().out)["scanned"] is False
    # without --fail-on the exit status stays 0
    assert (
        main(["-q", "fw", "analyze", str(f), "-o", str(tmp_path / "c"), "--backend", "python"]) == 0
    )


@posix_only
def test_fw_analyze_directory(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    bindir = tmp_path / "bin"
    use_recording(monkeypatch, bindir, "fwsift", "fwsift_findings")
    use_recording(monkeypatch, bindir, "bootlint", "bootlint_clean")
    root = tmp_path / "squashfs-root"
    (root / "etc").mkdir(parents=True)
    (root / "bin").mkdir()
    (root / "etc" / "passwd").write_text("root::0:0::/root:/bin/sh\n")
    assert main(["-q", "fw", "analyze", str(root)]) == 0
    out = capsys.readouterr().out
    assert "CRED-001" in out
    assert main(["-q", "fw", "unpack", str(root)]) == 2


@posix_only
def test_uboot_env_and_dump_over_pty(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    with PtyBridge(FakeUBoot(memory=MEM, autoboot_delay=10)) as bridge:
        assert (
            main(
                [
                    "--timeout",
                    "3",
                    "uboot",
                    "env",
                    "-p",
                    bridge.port,
                    "--interrupt",
                    "--interrupt-timeout",
                    "5",
                    "--json",
                ]
            )
            == 0
        )
        env = json.loads(capsys.readouterr().out)
        assert env["baudrate"] == "115200"
        assert main(["uboot", "env", "-p", bridge.port]) == 0
        assert "bootdelay=1" in capsys.readouterr().out
        out = tmp_path / "d.bin"
        assert (
            main(
                [
                    "-v",
                    "uboot",
                    "dump",
                    "-p",
                    bridge.port,
                    "--addr",
                    "0x80000000",
                    "--size",
                    "0x200",
                    "-o",
                    str(out),
                    "--chunk",
                    "0x100",
                ]
            )
            == 0
        )
        assert out.read_bytes() == MEM[:0x200]
    assert context.log_level == 10  # -v sets debug


def test_uboot_via_tcp_and_errors(capsys: pytest.CaptureFixture[str]) -> None:
    import socket
    import threading

    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    dev = FakeUBoot(autoboot_delay=10)
    dev._stop_autoboot()

    def serve() -> None:
        conn, _ = srv.accept()
        conn.setblocking(False)
        while not dev.closed:
            try:
                data = conn.recv(4096)
                if not data:
                    break
                dev.write(data)
            except BlockingIOError:
                pass
            try:
                out = dev.read(4096, 0.01)
            except EOFError:
                break
            if out:
                conn.sendall(out)
        conn.close()

    threading.Thread(target=serve, daemon=True).start()
    assert main(["--timeout", "2", "uboot", "env", "-p", f"tcp:127.0.0.1:{port}"]) == 0
    assert "ipaddr=" in capsys.readouterr().out
    dev.close()
    srv.close()


def test_autobaud_cli(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["autobaud", "-p", "loop://", "--bauds", "115200", "--time", "0.1"]) == 0
    assert "115200" in capsys.readouterr().out
    assert main(["autobaud", "-p", "loop://", "--bauds", "9600", "--time", "0.05", "--listen"]) == 1


def test_hwn_error_exit_code(tmp_path: Path) -> None:
    assert main(["-q", "fw", "unpack", str(tmp_path / "missing.bin"), "--backend", "unblob"]) in (
        2,
    )


def test_python_m_entrypoint() -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "hwntools", "--version"], capture_output=True, text=True
    )
    assert proc.returncode == 0
    assert __version__ in proc.stdout
