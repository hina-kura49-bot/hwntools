"""USB selectors, auto-reconnect and dump resume, with a fake USB-serial adapter."""

from __future__ import annotations

import importlib
import io
import json
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from hwntools import HwnError, ReconnectedError, UBoot, serial
from hwntools.cli import main
from hwntools.console import Console
from hwntools.sim import FakeUBoot

# hwntools.tubes.serialtube is shadowed by the class of the same name in hwntools.tubes.
st = importlib.import_module("hwntools.tubes.serialtube")

MEM = bytes(range(256)) * 64  # 16 KiB
BASE = 0x80000000


class Gone(OSError):
    """What pyserial raises when the adapter disappears (SerialException is an OSError)."""


class FakeSerial:
    """The parts of ``serial.Serial`` that serialtube uses, backed by a SimDevice."""

    def __init__(self, bus: FakeBus, path: str, baudrate: int = 115200, **_: Any) -> None:
        self.bus = bus
        self.path = path
        self.baudrate = baudrate
        self.timeout: float | None = 0
        self.gone = False
        self.closed = False

    def _check(self) -> None:
        if self.gone:
            raise Gone(6, "Device not configured")

    @property
    def in_waiting(self) -> int:
        self._check()
        self.bus.device.tick()
        return len(self.bus.device._out)

    def read(self, n: int) -> bytes:
        self._check()
        return self.bus.device.read(n, self.timeout or 0)

    def write(self, data: bytes) -> int:
        self._check()
        self.bus.device.write(data)
        return len(data)

    def flush(self) -> None:
        self._check()

    def send_break(self, duration: float) -> None:
        self._check()

    def close(self) -> None:
        self.closed = True


class FakeBus:
    """One adapter that can be unplugged and comes back (maybe under another name)."""

    def __init__(self, device: FakeUBoot, path: str = "/dev/ttyUSB0") -> None:
        self.device = device
        self.info: dict[str, SimpleNamespace] = {}
        self.open_ports: list[FakeSerial] = []
        self.pending: tuple[str, int] | None = None  # (new path, polls until it shows up)
        self.opens: list[str] = []
        self.plug(path)

    def adapter(self, path: str, serial_number: str = "A50285BI") -> SimpleNamespace:
        return SimpleNamespace(
            device=path,
            description="FT232R USB UART",
            vid=0x0403,
            pid=0x6001,
            serial_number=serial_number,
            location="1-1.2",
            manufacturer="FTDI",
            product="FT232R USB UART",
        )

    def plug(self, path: str) -> None:
        self.info = {path: self.adapter(path)}

    def unplug(self, comes_back_as: str | None = None, after_polls: int = 2) -> None:
        for port in self.open_ports:
            port.gone = True
        self.info = {}
        with self.device._cond:
            self.device._out.clear()  # bytes in flight are lost with the adapter
        self.pending = (comes_back_as, after_polls) if comes_back_as else None

    def comports(self) -> list[SimpleNamespace]:
        if self.pending is not None:
            path, polls = self.pending
            if polls <= 0:
                self.plug(path)
                self.pending = None
            else:
                self.pending = (path, polls - 1)
        return list(self.info.values())

    def open(self, port: str, **settings: Any) -> FakeSerial:
        if port not in self.info:
            raise Gone(2, f"could not open port {port}: No such file or directory")
        self.opens.append(port)
        conn = FakeSerial(self, port, baudrate=settings.get("baudrate", 115200))
        self.open_ports.append(conn)
        return conn


@pytest.fixture
def bus(monkeypatch: pytest.MonkeyPatch) -> FakeBus:
    b = FakeBus(FakeUBoot(memory=MEM, mem_base=BASE, autoboot_delay=5))
    monkeypatch.setattr(st, "_comports", b.comports)
    monkeypatch.setattr(st, "_open_port", b.open)
    monkeypatch.setattr(st.serialtube, "poll_interval", 0.01)
    return b


class UnplugAfter(FakeUBoot):
    """A FakeUBoot that pulls the adapter out while answering the n-th ``md.b``."""

    bus: FakeBus
    unplug_on: set[int]
    comes_back_as: str | None = "/dev/ttyUSB1"

    def _md(self, args: list[str]) -> None:
        super()._md(args)
        if self.md_calls in self.unplug_on:
            self.bus.unplug(self.comes_back_as)


def _unplugging_bus(
    monkeypatch: pytest.MonkeyPatch, unplug_on: set[int], comes_back_as: str | None
) -> FakeBus:
    dev = UnplugAfter(memory=MEM, mem_base=BASE, autoboot_delay=5)
    b = FakeBus(dev)
    dev.bus = b
    dev.unplug_on = unplug_on
    dev.comes_back_as = comes_back_as
    monkeypatch.setattr(st, "_comports", b.comports)
    monkeypatch.setattr(st, "_open_port", b.open)
    monkeypatch.setattr(st.serialtube, "poll_interval", 0.01)
    return b


# ---------------------------------------------------------------- selectors and listing


def test_parse_selector_forms() -> None:
    assert st.parse_selector("/dev/ttyUSB0") is None
    assert st.parse_selector("usb:0403:6001") == st.UsbId(0x0403, 0x6001, None)
    assert st.parse_selector("usb:0403:6001:A5:0") == st.UsbId(0x0403, 0x6001, "A5:0")
    assert st.parse_selector("usb:A50285BI") == st.UsbId(serial_number="A50285BI")
    with pytest.raises(ValueError, match="bad USB selector"):
        st.parse_selector("usb:")
    with pytest.raises(ValueError, match="not a USB selector"):
        st.find_port("/dev/ttyUSB0")


def test_find_port_and_list(bus: FakeBus) -> None:
    (info,) = st.list_ports()
    assert info.selector == "usb:0403:6001:A50285BI"
    assert str(info.usb_id) == "0403:6001 serial A50285BI"
    assert st.find_port("usb:A50285BI").device == "/dev/ttyUSB0"
    assert st.find_port(vid=0x0403, pid=0x6001).device == "/dev/ttyUSB0"
    with pytest.raises(HwnError, match="no serial port matches 10c4:ea60"):
        st.find_port("usb:10c4:ea60")
    bus.info["/dev/ttyUSB1"] = bus.adapter("/dev/ttyUSB1", serial_number="B0")
    with pytest.raises(
        HwnError, match=r"2 serial ports match 0403:6001 \(/dev/ttyUSB0, /dev/ttyUSB1\)"
    ):
        st.find_port("usb:0403:6001")
    assert st.find_port("usb:0403:6001:B0").device == "/dev/ttyUSB1"


def test_selectors_without_serial_number() -> None:
    p = st.PortInfo("/dev/ttyACM0", vid=0x1A86, pid=0x7523)
    assert p.selector == "usb:1a86:7523"
    assert st.PortInfo("/dev/x", serial_number="S1").selector == "usb:S1"
    assert st.PortInfo("/dev/ttyS0").selector is None
    assert st.PortInfo("/dev/ttyS0").usb_id is None
    assert str(st.UsbId(location="1-2")) == "at 1-2"
    assert str(st.UsbId()) == "unknown adapter"
    assert str(st.UsbId(0x1A86)) == "1a86:*"


def test_macos_tty_and_cu_names() -> None:
    assert st._twin("/dev/tty.usbserial-1420") == "/dev/cu.usbserial-1420"
    assert st._twin("/dev/cu.usbserial-1420") == "/dev/tty.usbserial-1420"
    assert st._twin("/dev/ttyUSB0") == "/dev/ttyUSB0"


def test_open_by_selector(bus: FakeBus, capsys: pytest.CaptureFixture[str]) -> None:
    io_ = serial("usb:A50285BI", 115200)
    assert io_.port == "/dev/ttyUSB0"
    assert io_.usb_id == st.UsbId(0x0403, 0x6001, "A50285BI", "1-1.2")
    assert "Found usb:A50285BI on /dev/ttyUSB0" in capsys.readouterr().err
    io_.close()


def test_hwn_ports(bus: FakeBus, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["ports"]) == 0
    assert "usb:0403:6001:A50285BI" in capsys.readouterr().out
    assert main(["ports", "--usb", "--json"]) == 0
    rows = json.loads(capsys.readouterr().out)
    assert rows[0]["vid"] == "0403"
    assert rows[0]["serial_number"] == "A50285BI"
    bus.info = {}
    assert main(["ports"]) == 1


# ---------------------------------------------------------------- reconnect


def test_dump_survives_reenumeration(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    bus = _unplugging_bus(monkeypatch, unplug_on={3}, comes_back_as="/dev/ttyUSB1")
    io_ = serial("/dev/ttyUSB0", 115200, reconnect=True, reconnect_timeout=5)
    assert io_.usb_id is not None
    assert io_.usb_id.serial_number == "A50285BI"
    ub = UBoot(io_)
    ub.interrupt(timeout=3)
    out = tmp_path / "flash.bin"
    data = ub.dump(BASE, 0x2000, out=out, chunk=0x400)
    assert data == MEM[:0x2000]
    assert out.read_bytes() == data
    assert io_.reconnects == 1
    assert io_.port == "/dev/ttyUSB1"
    assert bus.opens == ["/dev/ttyUSB0", "/dev/ttyUSB1"]
    err = capsys.readouterr().err
    assert "Serial port /dev/ttyUSB0 lost" in err
    assert "/dev/ttyUSB0 is now /dev/ttyUSB1" in err
    assert "resuming the dump at 0x80000800" in err
    io_.close()


def test_reconnect_to_same_name_and_keeps_baudrate(monkeypatch: pytest.MonkeyPatch) -> None:
    bus = _unplugging_bus(monkeypatch, unplug_on={1, 2}, comes_back_as="/dev/ttyUSB0")
    io_ = serial("usb:0403:6001", 115200, reconnect=True, reconnect_timeout=5)
    io_.set_baudrate(921600)
    ub = UBoot(io_)
    ub.interrupt(timeout=3)
    assert ub.dump(BASE, 0x1000, chunk=0x400) == MEM[:0x1000]
    assert io_.reconnects == 2
    assert bus.open_ports[-1].baudrate == 921600
    io_.close()


def test_port_that_does_not_come_back_leaves_a_resumable_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    bus = _unplugging_bus(monkeypatch, unplug_on={2}, comes_back_as=None)
    io_ = serial("/dev/ttyUSB0", 115200, reconnect=True, reconnect_timeout=0.2)
    ub = UBoot(io_)
    ub.interrupt(timeout=3)
    out = tmp_path / "flash.bin"
    with pytest.raises(EOFError, match="did not come back within 0s"):
        ub.dump(BASE, 0x1000, out=out, chunk=0x400)
    assert out.read_bytes() == MEM[:0x400]
    assert "Run the same dump again to resume" in capsys.readouterr().err
    io_.close()
    # Plug it back in (as another name) and run the same dump again: it resumes.
    bus.plug("/dev/ttyUSB3")
    io2 = serial("usb:A50285BI", 115200)
    ub2 = UBoot(io2)
    ub2.sync()
    assert ub2.dump(BASE, 0x1000, out=out, chunk=0x400) == MEM[:0x1000]
    io2.close()


def test_without_reconnect_the_error_is_raised(bus: FakeBus) -> None:
    io_ = serial("/dev/ttyUSB0", 115200)
    bus.unplug("/dev/ttyUSB1")
    with pytest.raises(Gone):
        io_.recv(1, timeout=0.1)
    with pytest.raises(Gone):
        io_.send(b"x")
    assert io_.reconnects == 0


def test_reconnect_on_send_and_break(bus: FakeBus) -> None:
    io_ = serial("/dev/ttyUSB0", 115200, reconnect=True, reconnect_timeout=5)
    bus.unplug("/dev/ttyUSB1")
    with pytest.raises(ReconnectedError) as exc:
        io_.send(b"\r")
    assert (exc.value.old_port, exc.value.port) == ("/dev/ttyUSB0", "/dev/ttyUSB1")
    bus.unplug("/dev/ttyUSB2", after_polls=0)
    with pytest.raises(ReconnectedError):
        io_.send_break()
    io_.send(b"\r")  # usable again
    io_.close()


def test_reconnect_without_usb_identity_reopens_the_same_path(
    bus: FakeBus, monkeypatch: pytest.MonkeyPatch
) -> None:
    bus.info = {"/dev/pts/7": SimpleNamespace(device="/dev/pts/7", description="pty")}
    io_ = serial("/dev/pts/7", reconnect=True, reconnect_timeout=5, quiet=True)
    assert io_.usb_id is None
    exists = iter([False, False, True])
    monkeypatch.setattr(st, "_path_exists", lambda _p: next(exists))
    for port in bus.open_ports:
        port.gone = True
    with pytest.raises(ReconnectedError, match="/dev/pts/7 reconnected as /dev/pts/7"):
        io_.recv(1, timeout=0.1)
    io_.close()


def test_ambiguous_adapters_are_not_guessed(bus: FakeBus) -> None:
    io_ = serial("/dev/ttyUSB0", reconnect=True, reconnect_timeout=5, quiet=True)
    io_.usb_id = st.UsbId(0x0403, 0x6001)  # no serial number known
    bus.unplug()
    bus.info = {
        "/dev/ttyUSB1": bus.adapter("/dev/ttyUSB1", "X"),
        "/dev/ttyUSB2": bus.adapter("/dev/ttyUSB2", "Y"),
    }
    with pytest.raises(EOFError, match="2 adapters match 0403:6001"):
        io_.recv(1, timeout=0.1)
    io_.close()


def test_closing_while_waiting_stops_the_wait(bus: FakeBus) -> None:
    io_ = serial("/dev/ttyUSB0", reconnect=True, reconnect_timeout=30, quiet=True)
    bus.unplug()  # never comes back
    threading.Timer(0.1, io_.close).start()
    t0 = time.monotonic()
    with pytest.raises(EOFError, match="closed while waiting"):
        io_.recv(1, timeout=0.1)
    assert time.monotonic() - t0 < 5


def test_console_keeps_running_across_a_reconnect(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class UnplugOnFirstLine(FakeUBoot):
        def on_line(self, line: str) -> None:
            super().on_line(line)
            if line.strip() == "version":
                bus.unplug("/dev/ttyUSB1")

    bus = FakeBus(UnplugOnFirstLine(autoboot_delay=5))
    monkeypatch.setattr(st, "_comports", bus.comports)
    monkeypatch.setattr(st, "_open_port", bus.open)
    monkeypatch.setattr(st.serialtube, "poll_interval", 0.01)
    io_ = serial("/dev/ttyUSB0", reconnect=True, reconnect_timeout=5, quiet=True)
    out = io.BytesIO()
    log_path = tmp_path / "session.log"
    keys = io.BytesIO(b"\rversion\rprintenv bootcmd\r")
    con = Console(io_, log_path=log_path, stdin=keys, stdout=out, drain=0.5)
    assert con.run() == 0
    text = out.getvalue()
    assert b"--- reconnected: /dev/ttyUSB0 -> /dev/ttyUSB1 ---" in text
    assert bus.device.commands[0] == "version"
    log_text = log_path.read_text()
    assert "--- hwn console: reconnected: /dev/ttyUSB0 -> /dev/ttyUSB1 at " in log_text
    io_.close()


def test_hwn_console_reconnect_flag(
    bus: FakeBus, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(b"\r")))
    assert main(["console", "usb:A50285BI", "--reconnect", "--reconnect-timeout", "7"]) == 0
    err = capsys.readouterr().err
    assert "usb:A50285BI (/dev/ttyUSB0) @ 115200" in err
    assert "wait up to 7s for 0403:6001 serial A50285BI" in err
