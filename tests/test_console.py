from __future__ import annotations

import importlib
import io
import re
import sys
import time
from pathlib import Path

import pytest

from hwntools.cli import main
from hwntools.console import EXIT_KEY, MENU_KEY, Console
from hwntools.sim import FakeUBoot, PtyBridge, SimDevice, SimTube

from .conftest import posix_only


def _wait_for(out: io.BytesIO, needle: bytes, timeout: float = 5.0) -> None:
    end = time.monotonic() + timeout
    while needle not in out.getvalue():
        if time.monotonic() > end:
            raise AssertionError(f"{needle!r} not in {out.getvalue()!r}")
        time.sleep(0.02)


class BreakTube(SimTube):
    def __init__(self, device: SimDevice) -> None:
        super().__init__(device)
        self.breaks = 0

    def send_break(self, duration: float = 0.25) -> None:
        self.breaks += 1


def test_console_piped_session_with_timestamped_log(tmp_path: Path) -> None:
    dev = FakeUBoot(autoboot_delay=5)
    out = io.BytesIO()
    log_path = tmp_path / "logs" / "session.log"
    con = Console(
        SimTube(dev),
        log_path=log_path,
        timestamps=True,
        label="sim",
        stdin=io.BytesIO(b"\rprintenv bootcmd\r\n"),  # CRLF from a pipe is one Enter
        stdout=out,
        drain=0.3,
    )
    assert con.run() == 0
    text = out.getvalue()
    assert b"U-Boot 2020.04" in text
    assert b"bootcmd=sf probe" in text
    assert dev.commands == ["printenv bootcmd"]
    assert dev.received.endswith(b"printenv bootcmd\r")
    lines = log_path.read_text().splitlines()
    assert lines[0].startswith("--- hwn console: sim, started ")
    assert lines[-1].startswith("--- hwn console: closed ")
    body = lines[1:-1]
    assert all(re.match(r"\[\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{3}\] ", line) for line in body)
    assert any(
        line.endswith("] bootcmd=sf probe; sf read 0x82000000 0x50000 0x300000; bootm 0x82000000")
        for line in body
    )
    # Appends: a second session keeps the first one.
    Console(
        SimTube(FakeUBoot()),
        log_path=log_path,
        stdin=io.BytesIO(b""),
        stdout=io.BytesIO(),
        drain=0.1,
    ).run()
    assert log_path.read_text().count("--- hwn console: closed") == 2


def test_console_raw_log_and_eol(tmp_path: Path) -> None:
    dev = FakeUBoot(autoboot_delay=5)
    log_path = tmp_path / "raw.log"
    con = Console(
        SimTube(dev),
        log_path=log_path,
        eol="crlf",
        stdin=io.BytesIO(b"x\nversion\n"),
        stdout=io.BytesIO(),
        drain=0.3,
    )
    con.run()
    assert dev.received.endswith(b"version\r\n")
    raw = log_path.read_bytes()
    assert b"\r\n=> version\r\nU-Boot 2020.04" in raw
    assert not re.search(rb"^\[\d{4}-", raw.split(b"\n", 1)[1], re.M)
    with pytest.raises(ValueError):
        Console(SimTube(dev), eol="nope")


def test_console_menu_keys() -> None:
    dev = FakeUBoot(autoboot_delay=5)
    out = io.BytesIO()
    tube = BreakTube(dev)
    con = Console(tube, stdin=io.BytesIO(), stdout=out)
    assert con.handle_keys(b"\r")
    con.on_receive(b"AB")
    assert out.getvalue().endswith(b"AB")
    assert con.handle_keys(MENU_KEY + b"h")
    assert b"hex view on" in out.getvalue()
    con.on_receive(b"AB")
    assert out.getvalue().endswith(b"41 42 ")
    con.on_receive(bytes(14))
    assert out.getvalue().endswith(b"00 \r\n")  # 16 bytes per row
    assert con.handle_keys(MENU_KEY + b"h")
    assert b"hex view off" in out.getvalue()
    assert con.handle_keys(MENU_KEY + b"e")
    assert b"local echo on" in out.getvalue()
    assert con.handle_keys(b"v")
    assert out.getvalue().endswith(b"v")
    assert con.handle_keys(b"\r")
    assert out.getvalue().endswith(b"\r\n")
    assert con.handle_keys(MENU_KEY + b"e")
    assert con.handle_keys(MENU_KEY + b"b")
    assert tube.breaks == 1
    assert b"sent BREAK" in out.getvalue()
    assert con.handle_keys(MENU_KEY + b"?")
    assert b"Ctrl-T b        send BREAK" in out.getvalue()
    before = len(dev.received)
    assert con.handle_keys(MENU_KEY + MENU_KEY + MENU_KEY + EXIT_KEY)
    assert dev.received[before:] == MENU_KEY + EXIT_KEY
    assert not con.handle_key(EXIT_KEY)


def test_console_break_unsupported_and_target_closing() -> None:
    dev = FakeUBoot(autoboot_delay=5)
    out = io.BytesIO()
    con = Console(SimTube(dev), stdin=io.BytesIO(), stdout=out)
    con.send_break()
    assert b"BREAK is not supported" in out.getvalue()

    class Slow(io.RawIOBase):
        """stdin that never ends by itself."""

        def readable(self) -> bool:
            return True

        def readinto(self, b: bytearray) -> int:  # type: ignore[override]
            time.sleep(0.05)
            b[0:1] = b"\r"
            return 1

    dev2 = FakeUBoot(autoboot_delay=5)
    out2 = io.BytesIO()
    con2 = Console(SimTube(dev2), stdin=io.BufferedReader(Slow()), stdout=out2)
    import threading

    threading.Timer(0.3, dev2.close).start()
    assert con2.run() == 0
    assert con2.closed_by_target
    assert b"connection closed by the target" in out2.getvalue()
    con2.handle_key(b"x")  # sending after close is harmless


def test_console_flushes_tube_buffer() -> None:
    tube = SimTube(FakeUBoot(autoboot_delay=5))
    tube.unrecv(b"already read")
    out = io.BytesIO()
    Console(tube, stdin=io.BytesIO(b""), stdout=out, drain=0.1).run()
    assert out.getvalue().startswith(b"already read")


def _stdin(monkeypatch: pytest.MonkeyPatch, data: bytes) -> None:
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(data)))


def test_cli_console_sim(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    _stdin(monkeypatch, b"\rmd.b 80000000 20\r")
    log_path = tmp_path / "s.log"
    assert main(["console", "--sim", "--log", str(log_path), "-t"]) == 0
    out = capsys.readouterr().out
    assert "80000000: 27 05 19 56 68 77 6e 74" in out
    assert "hwntools sim" in log_path.read_text()
    assert main(["console"]) == 2
    assert "a port is required" in capsys.readouterr().err
    assert main(["console", "/dev/null", "--sim"]) == 2
    assert main(["console", "tcp:127.0.0.1:1", "-b", "auto"]) == 2


def test_cli_console_auto_baud(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    ab = importlib.import_module("hwntools.uart.autobaud")

    calls: list[str] = []

    def fake_autobaud(port: str, **kwargs: object) -> list[ab.BaudResult]:
        calls.append(port)
        return [ab.BaudResult(57600, 1.0, b"=> ")]

    monkeypatch.setattr(ab, "autobaud", fake_autobaud)
    _stdin(monkeypatch, b"hello\r")
    assert main(["console", "loop://", "-b", "auto", "--hex"]) == 0
    out = capsys.readouterr()
    assert calls == ["loop://"]
    assert "loop:// @ 57600" in out.err
    assert "68 65 6c 6c 6f 0d" in out.out  # loop:// echoes, shown in hex

    monkeypatch.setattr(ab, "autobaud", lambda port, **kw: [ab.BaudResult(9600, 0.0, b"")])
    _stdin(monkeypatch, b"")
    assert main(["console", "loop://", "-b", "auto"]) == 2
    assert "autobaud found no output" in capsys.readouterr().err


@posix_only
def test_cli_console_over_pty(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    dev = FakeUBoot(autoboot_delay=30)
    dev.write(b"\r")  # already sitting at the prompt
    with PtyBridge(dev) as bridge:
        _stdin(monkeypatch, b"echo hi there\r")
        assert main(["console", bridge.port, "-b", "115200", "--echo"]) == 0
        # The pty's own line discipline may echo input too (Linux), so only check that the
        # command arrived intact and its output came back.
        assert dev.commands == ["echo hi there"]
        assert "hi there" in capsys.readouterr().out
