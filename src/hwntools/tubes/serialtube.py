"""Serial-port tube built on pyserial (``pip install hwntools[serial]``).

Besides device paths and pyserial URLs, ports can be selected by USB identity, which keeps
scripts working when the adapter shows up under another name::

    io = serial("usb:0403:6001:A50285BI", 115200)   # FTDI FT232R with this serial number
    io = serial("usb:A50285BI")                     # serial number only
    io = serial("usb:10c4:ea60")                    # the only CP210x plugged in

With ``reconnect=True`` the tube survives the adapter being unplugged or re-enumerated
(``/dev/ttyUSB0`` coming back as ``/dev/ttyUSB1``): it waits for the same adapter to come back,
reopens it with the same settings and raises :class:`~hwntools.exceptions.ReconnectedError`
from the call that noticed, so the caller can resynchronise.
"""

from __future__ import annotations

import contextlib
import os
import re
import sys
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, TypeVar

from ..context import context
from ..exceptions import HwnError, ReconnectedError
from ..log import log
from .tube import Tube

if TYPE_CHECKING:
    import serial as _pyserial

__all__ = [
    "PortInfo",
    "UsbId",
    "find_port",
    "list_ports",
    "parse_selector",
    "serial",
    "serialtube",
]

_T = TypeVar("_T")


def _import_pyserial() -> Any:
    try:
        import serial as pyserial
    except ImportError as exc:  # pragma: no cover - depends on environment
        raise HwnError(
            "pyserial is required for serial tubes: pip install 'hwntools[serial]'"
        ) from exc
    return pyserial


# ---------------------------------------------------------------------- port discovery


@dataclass(frozen=True)
class UsbId:
    """How to recognise a USB-serial adapter: VID, PID, serial number and USB location."""

    vid: int | None = None
    pid: int | None = None
    serial_number: str | None = None
    location: str | None = None

    def matches(self, port: PortInfo, use_location: bool = False) -> bool:
        """Return ``True`` if *port* is this adapter."""
        if self.vid is not None and port.vid != self.vid:
            return False
        if self.pid is not None and port.pid != self.pid:
            return False
        if self.serial_number is not None and port.serial_number != self.serial_number:
            return False
        return not (use_location and self.location is not None and port.location != self.location)

    def __str__(self) -> str:
        parts = []
        if self.vid is not None:
            pid = f"{self.pid:04x}" if self.pid is not None else "*"
            parts.append(f"{self.vid:04x}:{pid}")
        if self.serial_number:
            parts.append(f"serial {self.serial_number}")
        if self.location and not self.serial_number:
            parts.append(f"at {self.location}")
        return " ".join(parts) or "unknown adapter"


@dataclass(frozen=True)
class PortInfo:
    """One serial port as reported by the operating system."""

    device: str
    description: str = ""
    vid: int | None = None
    pid: int | None = None
    serial_number: str | None = None
    location: str | None = None
    manufacturer: str | None = None
    product: str | None = None

    @property
    def usb_id(self) -> UsbId | None:
        """The USB identity of the adapter, or ``None`` for non-USB ports."""
        if self.vid is None and self.serial_number is None:
            return None
        return UsbId(self.vid, self.pid, self.serial_number, self.location)

    @property
    def selector(self) -> str | None:
        """A ``usb:`` selector that finds this adapter again, or ``None`` for non-USB ports."""
        if self.vid is None or self.pid is None:
            return f"usb:{self.serial_number}" if self.serial_number else None
        sel = f"usb:{self.vid:04x}:{self.pid:04x}"
        return f"{sel}:{self.serial_number}" if self.serial_number else sel


def _comports() -> list[Any]:  # pragma: no cover - replaced in tests, depends on the host
    _import_pyserial()
    from serial.tools import list_ports as _lp

    return list(_lp.comports())


def list_ports() -> list[PortInfo]:
    """Return the serial ports of this machine, USB adapters with VID/PID/serial number."""
    out = [
        PortInfo(
            device=p.device,
            description=getattr(p, "description", "") or "",
            vid=getattr(p, "vid", None),
            pid=getattr(p, "pid", None),
            serial_number=getattr(p, "serial_number", None) or None,
            location=getattr(p, "location", None) or None,
            manufacturer=getattr(p, "manufacturer", None) or None,
            product=getattr(p, "product", None) or None,
        )
        for p in _comports()
    ]
    return sorted(out, key=lambda p: p.device)


_SELECTOR = re.compile(
    r"usb:(?:(?P<vid>[0-9a-fA-F]{4}):(?P<pid>[0-9a-fA-F]{4})(?::(?P<sn>.+))?|(?P<sn_only>[^:]+))"
)


def parse_selector(spec: str) -> UsbId | None:
    """Parse ``usb:VID:PID[:SERIAL]`` or ``usb:SERIAL``; ``None`` if *spec* is not a selector."""
    if not spec.startswith("usb:"):
        return None
    m = _SELECTOR.fullmatch(spec)
    if m is None:
        raise ValueError(f"bad USB selector {spec!r}; use usb:VID:PID[:SERIAL] or usb:SERIAL")
    if m.group("sn_only"):
        return UsbId(serial_number=m.group("sn_only"))
    return UsbId(int(m.group("vid"), 16), int(m.group("pid"), 16), m.group("sn"))


def _twin(device: str) -> str:
    """macOS lists ``/dev/cu.*`` while people often open ``/dev/tty.*``: map one to the other."""
    if device.startswith("/dev/tty."):
        return "/dev/cu." + device[len("/dev/tty.") :]
    if device.startswith("/dev/cu."):
        return "/dev/tty." + device[len("/dev/cu.") :]
    return device


def _same_device(a: str, b: str) -> bool:
    if sys.platform == "win32":
        return a.upper() == b.upper()
    return a == b or _twin(a) == b


def find_port(
    spec: str | UsbId | None = None,
    *,
    vid: int | None = None,
    pid: int | None = None,
    serial_number: str | None = None,
    ports: Iterable[PortInfo] | None = None,
) -> PortInfo:
    """Find exactly one serial port by USB identity.

    Pass a selector string (``"usb:0403:6001:A50285BI"``), a :class:`UsbId`, or keyword
    arguments. Raises :class:`~hwntools.exceptions.HwnError` when no port or more than one port
    matches (add the serial number to tell identical adapters apart).
    """
    if isinstance(spec, str):
        parsed = parse_selector(spec)
        if parsed is None:
            raise ValueError(f"not a USB selector: {spec!r} (expected usb:VID:PID[:SERIAL])")
        wanted = parsed
    elif spec is None:
        wanted = UsbId(vid, pid, serial_number)
    else:
        wanted = spec
    candidates = list(ports) if ports is not None else list_ports()
    found = [p for p in candidates if wanted.matches(p)]
    if not found:
        raise HwnError(f"no serial port matches {wanted} (run `hwn ports` to list them)")
    if len(found) > 1:
        names = ", ".join(p.device for p in found)
        raise HwnError(f"{len(found)} serial ports match {wanted} ({names}); add the serial number")
    return found[0]


def _identify(device: str) -> UsbId | None:
    """Return the USB identity of a device path, if the OS knows it."""
    try:
        ports = list_ports()
    except Exception:  # pragma: no cover - best effort on odd platforms
        return None
    for p in ports:
        if _same_device(device, p.device):
            return p.usb_id
    return None


def _open_port(port: str, **settings: Any) -> Any:
    """Open *port* with pyserial (a seam for tests)."""
    return _import_pyserial().serial_for_url(port, **settings)


def _path_exists(path: str) -> bool:
    return sys.platform == "win32" or os.path.exists(path)


# ---------------------------------------------------------------------- the tube


class serialtube(Tube):  # noqa: N801 - pwntools naming
    """A tube over a serial port.

    *port* may be a device path (``/dev/ttyUSB0``, ``COM3``), any pyserial URL
    (``rfc2217://host:port``, ``socket://host:port``, ``loop://``) or a USB selector
    (``usb:VID:PID[:SERIAL]``, ``usb:SERIAL``). Line settings default to ``context.serial``.

    Args:
        reconnect: when the port disappears (adapter unplugged or re-enumerated), wait for the
            same adapter to come back, reopen it and raise
            :class:`~hwntools.exceptions.ReconnectedError` from the call that noticed. The
            adapter is found again by USB VID/PID/serial number, so a new device name is fine.
            Without a USB identity (ptys, URLs) the same path is reopened.
        reconnect_timeout: how long to wait for the adapter to come back before giving up with
            :class:`EOFError`.

    Example::

        io = serial("/dev/ttyUSB0", 115200)
        io.sendline(b"")
        print(io.recvline())
    """

    #: Seconds between two looks for the adapter while waiting for it to come back.
    poll_interval = 0.25

    def __init__(
        self,
        port: str,
        baudrate: int | None = None,
        bytesize: int | None = None,
        parity: str | None = None,
        stopbits: float | None = None,
        xonxoff: bool | None = None,
        rtscts: bool | None = None,
        timeout: float | None = None,
        newline: bytes | None = None,
        convert_newlines: bool = False,
        quiet: bool = False,
        reconnect: bool = False,
        reconnect_timeout: float = 60.0,
        **kwargs: Any,
    ) -> None:
        super().__init__(timeout=timeout, newline=newline)
        d = context.serial
        self.baudrate = baudrate or d.baudrate
        self.convert_newlines = convert_newlines
        self.reconnect = reconnect
        self.reconnect_timeout = reconnect_timeout
        #: How many times the port was reopened.
        self.reconnects = 0
        self.usb_id: UsbId | None = parse_selector(port)
        if self.usb_id is not None:
            info = find_port(self.usb_id)
            if not quiet:
                log.info("Found %s on %s (%s)", port, info.device, info.description or "serial")
            self.usb_id = info.usb_id or self.usb_id
            port = info.device
        elif reconnect and "://" not in port:
            self.usb_id = _identify(port)
        self.port = port
        self._settings: dict[str, Any] = {
            "baudrate": self.baudrate,
            "bytesize": bytesize or d.bytesize,
            "parity": parity or d.parity,
            "stopbits": stopbits or d.stopbits,
            "xonxoff": d.xonxoff if xonxoff is None else xonxoff,
            "rtscts": d.rtscts if rtscts is None else rtscts,
            "timeout": 0,
            **kwargs,
        }
        self._generation = 0
        self._reconnect_lock = threading.Lock()
        self.conn: _pyserial.Serial = _open_port(port, **self._settings)
        if not quiet:
            log.info("Opened serial port %s @ %d", port, self.baudrate)
            if reconnect:
                log.info(
                    "Auto-reconnect is on: if the port disappears, wait up to %.0fs for %s",
                    reconnect_timeout,
                    self.usb_id or port,
                )

    # ------------------------------------------------------------------ reconnect
    def _guard(self, fn: Callable[[], _T]) -> _T:
        gen = self._generation
        try:
            return fn()
        except OSError as exc:  # pyserial's SerialException is an OSError
            if not self.reconnect or self.closed:
                raise
            self._reconnect(exc, gen)
            raise  # pragma: no cover - _reconnect always raises

    def _locate(self) -> str | None:
        """Return the path the adapter is on now, or ``None`` if it is not back yet."""
        if self.usb_id is None:
            return self.port if "://" in self.port or _path_exists(self.port) else None
        found = [p for p in list_ports() if self.usb_id.matches(p)]
        if len(found) > 1 and self.usb_id.location is not None:
            found = [p for p in found if self.usb_id.matches(p, use_location=True)] or found
        if len(found) > 1:
            same = [p for p in found if _same_device(self.port, p.device)]
            if len(same) != 1:
                raise EOFError(
                    f"{len(found)} adapters match {self.usb_id} "
                    f"({', '.join(p.device for p in found)}); cannot tell which one to reopen. "
                    "Open the port with a usb:VID:PID:SERIAL selector."
                )
            found = same
        if not found:
            return None
        dev = found[0].device
        # Keep the flavour that was opened (/dev/tty.* rather than /dev/cu.* on macOS).
        if self.port.startswith("/dev/tty.") and dev.startswith("/dev/cu."):
            return _twin(dev)
        return dev

    def _reconnect(self, exc: BaseException, gen: int) -> None:
        with self._reconnect_lock:
            if self._generation != gen:  # another thread already reopened the port
                raise ReconnectedError(
                    f"serial port reconnected on {self.port}", port=self.port, old_port=self.port
                ) from exc
            old = self.port
            log.warn(
                "Serial port %s lost (%s); waiting up to %.0fs for %s to come back",
                old,
                exc,
                self.reconnect_timeout,
                self.usb_id or old,
            )
            with contextlib.suppress(Exception):  # the port is already gone
                self.conn.close()
            started = time.monotonic()
            deadline = started + self.reconnect_timeout
            last_err: BaseException = exc
            while True:
                if self.closed:
                    raise EOFError("serial port closed while waiting to reconnect") from exc
                path = self._locate()
                if path is not None:
                    try:
                        conn = _open_port(path, **self._settings)
                    except OSError as err:  # enumerated but not ready yet (udev, permissions)
                        last_err = err
                    else:
                        break
                if time.monotonic() >= deadline:
                    raise EOFError(
                        f"serial port {old} did not come back within "
                        f"{self.reconnect_timeout:.0f}s (last error: {last_err})"
                    ) from exc
                time.sleep(self.poll_interval)
            self.conn = conn
            self.port = path
            self._generation += 1
            self.reconnects += 1
            took = time.monotonic() - started
            if path != old:
                log.success("Reconnected after %.1fs: %s is now %s", took, old, path)
            else:
                log.success("Reconnected to %s after %.1fs", path, took)
            raise ReconnectedError(
                f"serial port {old} reconnected as {path}; data in flight may be lost",
                port=path,
                old_port=old,
            ) from exc

    # ------------------------------------------------------------------ primitives
    def _recv_raw(self, numb: int, timeout: float | None) -> bytes:
        if self.closed:
            raise EOFError("serial port closed")
        return self._guard(lambda: self._recv_once(numb, timeout))

    def _recv_once(self, numb: int, timeout: float | None) -> bytes:
        end = None if timeout is None else time.monotonic() + timeout
        while True:
            waiting = self.conn.in_waiting
            if waiting:
                return bytes(self.conn.read(min(numb, waiting)))
            remaining = None if end is None else end - time.monotonic()
            if remaining is not None and remaining <= 0:
                return b""
            # Block on a single byte with the remaining timeout.
            self.conn.timeout = 0.05 if remaining is None else min(0.05, remaining)
            first = self.conn.read(1)
            self.conn.timeout = 0
            if first:
                more = self.conn.in_waiting
                rest = self.conn.read(min(numb - 1, more)) if more and numb > 1 else b""
                return bytes(first) + bytes(rest)

    def _send_raw(self, data: bytes) -> None:
        if self.convert_newlines:
            data = data.replace(b"\n", b"\r\n")

        def write() -> None:
            self.conn.write(data)
            self.conn.flush()

        self._guard(write)

    def _close(self) -> None:
        self.conn.close()

    def set_baudrate(self, baudrate: int) -> None:
        """Change the baud rate of the open port (kept across reconnects)."""
        self.conn.baudrate = baudrate
        self.baudrate = baudrate
        self._settings["baudrate"] = baudrate

    def send_break(self, duration: float = 0.25) -> None:
        """Send a BREAK condition (some consoles use it as a magic SysRq / interrupt)."""
        self._guard(lambda: self.conn.send_break(duration))


def serial(port: str, baud: int | None = None, **kwargs: Any) -> serialtube:
    """Open *port* at *baud* (default ``context.serial.baudrate``) and return a tube.

    *port* can be a device path, a pyserial URL or ``usb:VID:PID[:SERIAL]``. Pass
    ``reconnect=True`` to survive the adapter being unplugged and plugged back in.
    """
    return serialtube(port, baudrate=baud, **kwargs)
