"""Interactive serial console with session logging (``hwn console``).

A small, dependency-free terminal in the spirit of ``miniterm`` / ``picocom``, built on any
:class:`~hwntools.tubes.tube.Tube`: a serial port, a ``tcp:`` ser2net bridge or a simulated
device. Keys go to the target one by one (so Ctrl-C reaches U-Boot instead of killing the
console) and everything the target prints can be appended to a log file, optionally with a
timestamp at the start of every line, as evidence for the report.

Keys:

* ``Ctrl-]`` quits.
* ``Ctrl-T`` opens the menu; the next key selects: ``b`` send BREAK, ``h`` toggle the hex
  view, ``e`` toggle local echo, ``Ctrl-T`` / ``Ctrl-]`` send that key literally,
  ``?`` show the keys.

Example::

    from hwntools import serial
    from hwntools.console import Console

    with serial("/dev/ttyUSB0", 115200) as io:
        Console(io, log_path="session.log", timestamps=True).run()

With a tube opened with ``reconnect=True`` (``hwn console --reconnect``) the console keeps
running when the USB adapter is unplugged and plugged back in: it shows a notice, writes a
marker line to the log and carries on with the same adapter, even under a new device name.
"""

from __future__ import annotations

import contextlib
import datetime as _dt
import os
import sys
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import IO, Any

from .exceptions import ReconnectedError
from .tubes.tube import Tube

__all__ = ["EOL", "EXIT_KEY", "MENU_KEY", "Console"]

#: Quit key (Ctrl-], like telnet and miniterm).
EXIT_KEY = b"\x1d"
#: Menu key (Ctrl-T, like miniterm).
MENU_KEY = b"\x14"
#: What the Enter key sends for each ``eol`` setting.
EOL = {"cr": b"\r", "lf": b"\n", "crlf": b"\r\n"}

_HELP = (
    "--- hwn console keys ---\r\n"
    "  Ctrl-]          quit\r\n"
    "  Ctrl-T b        send BREAK\r\n"
    "  Ctrl-T h        toggle hex view\r\n"
    "  Ctrl-T e        toggle local echo\r\n"
    "  Ctrl-T Ctrl-T   send Ctrl-T\r\n"
    "  Ctrl-T Ctrl-]   send Ctrl-]\r\n"
)


def _now() -> str:
    return _dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


class Console:
    """Connect *tube* to the terminal.

    Args:
        tube: the connection to the target.
        log_path: append everything received to this file (raw bytes). A header and a footer
            line mark each session.
        timestamps: prefix every line in the log with ``[YYYY-mm-dd HH:MM:SS.mmm]``.
        echo: print typed characters locally (for targets that do not echo).
        eol: what Enter sends: ``"cr"`` (default), ``"lf"`` or ``"crlf"``.
        hex_view: show received bytes as hex instead of text (the log stays raw).
        label: name of the connection used in messages and the log header.
        stdin: binary stream of keys; defaults to the terminal. When it is not a terminal
            (a pipe or a file), its bytes are sent as keys and the console exits once the
            input ends and the target has been quiet for *drain* seconds.
        stdout: binary stream for the target's output; defaults to the terminal.
        drain: see *stdin*.
    """

    def __init__(
        self,
        tube: Tube,
        log_path: str | os.PathLike[str] | None = None,
        timestamps: bool = False,
        echo: bool = False,
        eol: str = "cr",
        hex_view: bool = False,
        label: str = "",
        stdin: IO[bytes] | None = None,
        stdout: IO[bytes] | None = None,
        drain: float = 0.5,
    ) -> None:
        if eol not in EOL:
            raise ValueError(f"eol must be one of {', '.join(EOL)}")
        self.tube = tube
        self.log_path = Path(log_path) if log_path is not None else None
        self.timestamps = timestamps
        self.echo = echo
        self.eol = EOL[eol]
        self.hex_view = hex_view
        self.label = label or type(tube).__name__
        self.stdin = stdin if stdin is not None else sys.stdin.buffer
        self.stdout = stdout if stdout is not None else sys.stdout.buffer
        self.drain = drain
        self.stop = threading.Event()
        self.closed_by_target = False
        self.last_activity = time.monotonic()
        self._out_lock = threading.Lock()
        self._log: IO[bytes] | None = None
        self._log_bol = True  # next logged byte starts a line
        self._hex_col = 0
        self._menu = False
        self._last_key = b""

    # ------------------------------------------------------------------ output side
    def _write_out(self, data: bytes) -> None:
        with self._out_lock:
            self.stdout.write(data)
            self.stdout.flush()

    def _status(self, text: str) -> None:
        """A console message: on its own line, in the output stream, never sent or logged."""
        self._write_out(b"\r\n--- " + text.encode() + b" ---\r\n")
        self._hex_col = 0

    def _render(self, data: bytes) -> bytes:
        if not self.hex_view:
            return data
        out = bytearray()
        for b in data:
            out += f"{b:02x} ".encode()
            self._hex_col += 1
            if self._hex_col == 16:
                out += b"\r\n"
                self._hex_col = 0
        return bytes(out)

    def _log_write(self, data: bytes) -> None:
        if self._log is None or not data:
            return
        if not self.timestamps:
            self._log.write(data)
        else:
            out = bytearray()
            for line in data.splitlines(keepends=True):
                if self._log_bol:
                    out += f"[{_now()}] ".encode()
                out += line
                self._log_bol = line.endswith(b"\n")
            self._log.write(out)
        self._log.flush()

    def on_receive(self, data: bytes) -> None:
        """Handle bytes from the target: show them and append them to the log."""
        self.last_activity = time.monotonic()
        self._log_write(data)
        self._write_out(self._render(data))

    def on_reconnect(self, exc: ReconnectedError) -> None:
        """The tube reopened its port: tell the user and mark the log."""
        text = f"reconnected: {exc.old_port} -> {exc.port}" if exc.old_port else "reconnected"
        self._status(text)
        if self._log is not None:
            prefix = b"" if self._log_bol else b"\n"
            self._log.write(prefix + f"--- hwn console: {text} at {_now()} ---\n".encode())
            self._log.flush()
            self._log_bol = True

    def _pump(self) -> None:
        while not self.stop.is_set():
            try:
                data = self.tube._recv_raw(4096, 0.05)
            except ReconnectedError as exc:
                self.on_reconnect(exc)
                continue
            except (EOFError, OSError):
                self.closed_by_target = True
                self.stop.set()
                return
            if data:
                self.on_receive(data)

    # ------------------------------------------------------------------ input side
    def _send(self, data: bytes) -> None:
        try:
            try:
                self.tube._send_raw(data)
            except ReconnectedError as exc:
                self.on_reconnect(exc)
                self.tube._send_raw(data)  # the key was lost with the old port: send it again
        except (EOFError, OSError, ReconnectedError):
            self.closed_by_target = True
            self.stop.set()
            return
        self.last_activity = time.monotonic()
        if self.echo:
            self._write_out(b"\r\n" if data == self.eol else data)

    def send_break(self) -> None:
        """Send a BREAK if the connection supports it (serial ports do; TCP does not)."""
        fn = getattr(self.tube, "send_break", None)
        if fn is None:
            self._status("BREAK is not supported on this connection")
            return
        fn()
        self._status("sent BREAK")

    def _menu_key(self, key: bytes) -> None:
        self._menu = False
        if key in (MENU_KEY, EXIT_KEY):
            self._send(key)
        elif key in (b"b", b"B"):
            self.send_break()
        elif key in (b"h", b"H"):
            self.hex_view = not self.hex_view
            self._status(f"hex view {'on' if self.hex_view else 'off'}")
        elif key in (b"e", b"E"):
            self.echo = not self.echo
            self._status(f"local echo {'on' if self.echo else 'off'}")
        else:
            self._write_out(b"\r\n" + _HELP.encode())
            self._hex_col = 0

    def handle_key(self, key: bytes) -> bool:
        """Process one key (one byte, or one UTF-8 character). Returns ``False`` to quit."""
        last, self._last_key = self._last_key, key
        if self._menu:
            self._menu_key(key)
            return not self.stop.is_set()
        if key == EXIT_KEY:
            return False
        if key == MENU_KEY:
            self._menu = True
            return True
        if key in (b"\r", b"\n"):
            if key == b"\n" and last == b"\r":
                return True  # CRLF from a pipe: one Enter
            key = self.eol
        self._send(key)
        return not self.stop.is_set()

    def handle_keys(self, keys: bytes) -> bool:
        """Process several keys; ``False`` once a key asked to quit."""
        return all(self.handle_key(keys[i : i + 1]) for i in range(len(keys)))

    # ------------------------------------------------------------------ main loop
    @contextlib.contextmanager
    def _logging(self) -> Iterator[None]:
        if self.log_path is None:
            yield
            return
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        with self.log_path.open("ab") as fh:
            self._log = fh
            fh.write(f"--- hwn console: {self.label}, started {_now()} ---\n".encode())
            fh.flush()
            try:
                yield
            finally:
                if not self._log_bol:
                    fh.write(b"\n")
                fh.write(f"--- hwn console: closed {_now()} ---\n".encode())
                self._log = None

    def run(self) -> int:
        """Run until the quit key, the end of piped input or the target closing.

        Returns 0 (also when the target closes the connection).
        """
        with self._logging():
            if self.tube.buffer:
                self.on_receive(self.tube._take(len(self.tube.buffer)))
            reader = threading.Thread(target=self._pump, name="hwn-console", daemon=True)
            reader.start()
            try:
                for key in _keys(self.stdin, self.stop):
                    if not self.handle_key(key):
                        break
                else:
                    if not _isatty(self.stdin):
                        self._wait_quiet()
            except KeyboardInterrupt:  # pragma: no cover - only without a raw terminal
                pass
            finally:
                self.stop.set()
                reader.join(timeout=1.0)
        if self.closed_by_target:
            self._status("connection closed by the target")
        elif _isatty(self.stdin):  # pragma: no cover - interactive only
            self._status("exit")
        return 0

    def _wait_quiet(self, cap: float = 10.0) -> None:
        end = time.monotonic() + cap
        while not self.stop.is_set() and time.monotonic() < end:
            if time.monotonic() - self.last_activity >= self.drain:
                return
            time.sleep(0.02)


# ---------------------------------------------------------------------- key readers


def _isatty(stream: Any) -> bool:
    try:
        return bool(stream.isatty())
    except (AttributeError, ValueError):
        return False


def _keys(stream: IO[bytes], stop: threading.Event) -> Iterator[bytes]:
    """Yield keys from *stream* until it ends or *stop* is set."""
    if _isatty(stream):
        if os.name == "nt":  # pragma: no cover - Windows only
            yield from _keys_windows(stop)
        else:
            yield from _keys_posix(stream.fileno(), stop)
        return
    read = getattr(stream, "read1", None) or stream.read
    while not stop.is_set():
        chunk = read(1024)
        if not chunk:
            return
        for i in range(len(chunk)):
            if stop.is_set():
                return
            yield chunk[i : i + 1]


def _keys_posix(fd: int, stop: threading.Event) -> Iterator[bytes]:  # pragma: no cover - tty
    import select
    import termios

    old = termios.tcgetattr(fd)
    new = termios.tcgetattr(fd)
    # Keys pass straight through: no line editing, no local echo, no signals (Ctrl-C and
    # Ctrl-Z go to the target), no CR->NL mapping and no XON/XOFF. Output processing stays on.
    new[0] &= ~(termios.ICRNL | termios.INLCR | termios.IGNCR | termios.IXON)
    new[3] &= ~(termios.ICANON | termios.ECHO | termios.ISIG | termios.IEXTEN)
    new[6][termios.VMIN] = 1
    new[6][termios.VTIME] = 0
    termios.tcsetattr(fd, termios.TCSANOW, new)
    try:
        while not stop.is_set():
            ready, _, _ = select.select([fd], [], [], 0.1)
            if not ready:
                continue
            data = os.read(fd, 64)
            if not data:
                return
            for i in range(len(data)):
                yield data[i : i + 1]
    finally:
        termios.tcsetattr(fd, termios.TCSAFLUSH, old)


def _keys_windows(stop: threading.Event) -> Iterator[bytes]:  # pragma: no cover - Windows
    import msvcrt

    while not stop.is_set():
        if not msvcrt.kbhit():  # type: ignore[attr-defined,unused-ignore]
            time.sleep(0.02)
            continue
        ch = msvcrt.getwch()  # type: ignore[attr-defined,unused-ignore]
        if ch in ("\x00", "\xe0"):  # function / arrow keys: skip the scan code
            msvcrt.getwch()  # type: ignore[attr-defined,unused-ignore]
            continue
        yield ch.encode("utf-8")
