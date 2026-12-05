"""Simulated devices for dry runs and tests: a fake U-Boot console and a fake Linux shell.

A :class:`SimDevice` can be driven in-process through :class:`SimTube`, or exposed on a real
pseudo-terminal with :class:`PtyBridge` (POSIX only) so that :func:`hwntools.serial` talks to
it exactly like a USB-UART adapter::

    from hwntools import serial
    from hwntools.sim import FakeUBoot, PtyBridge

    with PtyBridge(FakeUBoot()) as bridge:
        io = serial(bridge.port)
        ...

These fakes model the behaviour that matters for scripting (echo, prompts, autoboot timing,
``md.b`` formatting, login prompts) and are not emulators.
"""

from __future__ import annotations

import contextlib
import os
import shlex
import subprocess
import threading
import time
from collections.abc import Callable, Mapping

from .tubes.tube import Tube

__all__ = ["FakeLinuxShell", "FakeUBoot", "PtyBridge", "SimDevice", "SimTube"]


class SimDevice:
    """Base class: a byte-oriented device with an output queue and an input handler."""

    def __init__(self) -> None:
        self._out = bytearray()
        self._cond = threading.Condition()
        self.received = bytearray()  # everything the host ever sent
        self.closed = False

    # -- for subclasses
    def emit(self, data: bytes | str) -> None:
        """Queue *data* as device output (``str`` is UTF-8 encoded)."""
        if isinstance(data, str):
            data = data.encode()
        with self._cond:
            self._out += data
            self._cond.notify_all()

    def on_input(self, data: bytes) -> None:
        """Handle bytes sent by the host. Override in subclasses."""

    def tick(self) -> None:
        """Called periodically while the host reads; use for time-based behaviour."""

    # -- host side
    def write(self, data: bytes) -> None:
        """Host side: deliver *data* to the device. Raises :class:`EOFError` once closed."""
        if self.closed:
            raise EOFError("device closed")
        self.received += data
        self.on_input(data)

    def read(self, numb: int, timeout: float | None) -> bytes:
        """Host side: return up to *numb* bytes of output, ``b""`` on timeout."""
        end = None if timeout is None else time.monotonic() + timeout
        while True:
            self.tick()
            with self._cond:
                if self._out:
                    out = bytes(self._out[:numb])
                    del self._out[:numb]
                    return out
                if self.closed:
                    raise EOFError("device closed")
                remaining = None if end is None else end - time.monotonic()
                if remaining is not None and remaining <= 0:
                    return b""
                self._cond.wait(0.02 if remaining is None else min(0.02, remaining))

    def close(self) -> None:
        """Close the device; pending and future reads raise :class:`EOFError`."""
        self.closed = True
        with self._cond:
            self._cond.notify_all()


class SimTube(Tube):
    """In-process tube connected to a :class:`SimDevice`."""

    def __init__(
        self, device: SimDevice, timeout: float | None = None, newline: bytes | None = None
    ):
        super().__init__(timeout=timeout, newline=newline)
        self.device = device

    def _recv_raw(self, numb: int, timeout: float | None) -> bytes:
        return self.device.read(numb, timeout)

    def _send_raw(self, data: bytes) -> None:
        self.device.write(data)

    def _close(self) -> None:
        self.device.close()


class _LineDevice(SimDevice):
    """Adds terminal-style line editing with echo."""

    def __init__(self, crlf: bool = True) -> None:
        super().__init__()
        self._line = bytearray()
        self.echo = True
        self.nl = "\r\n" if crlf else "\n"
        self._last_cr = False

    def on_input(self, data: bytes) -> None:
        for byte in data:
            ch = bytes([byte])
            if ch == b"\n" and self._last_cr:
                self._last_cr = False
                continue
            self._last_cr = ch == b"\r"
            if ch in (b"\r", b"\n"):
                line = self._line.decode("latin-1")
                self._line.clear()
                if self.echo:
                    self.emit(self.nl)
                self.on_line(line)
            elif ch == b"\x03":
                self._line.clear()
                self.on_ctrl_c()
            elif ch in (b"\x7f", b"\x08"):
                if self._line:
                    self._line.pop()
                    if self.echo:
                        self.emit(b"\x08 \x08")
            else:
                if self.on_char(ch):
                    continue
                self._line += ch
                if self.echo:
                    self.emit(ch)

    def on_char(self, ch: bytes) -> bool:
        """Return True to swallow the character."""
        return False

    def on_line(self, line: str) -> None:  # pragma: no cover - overridden
        pass

    def on_ctrl_c(self) -> None:  # pragma: no cover - overridden
        pass


def _split_commands(line: str) -> list[str]:
    """Split on ``;`` outside of single/double quotes (like U-Boot's hush parser)."""
    parts: list[str] = []
    cur: list[str] = []
    quote = ""
    for ch in line:
        if quote:
            if ch == quote:
                quote = ""
        elif ch in "'\"":
            quote = ch
        elif ch == ";":
            parts.append("".join(cur))
            cur = []
            continue
        cur.append(ch)
    parts.append("".join(cur))
    return parts


class FakeUBoot(_LineDevice):
    """A U-Boot console with autoboot countdown, env and a memory region for ``md.b``.

    Args:
        memory: bytes visible at ``mem_base``.
        env: initial environment.
        autoboot_delay: seconds the countdown waits for a key (``0`` = boot immediately).
        stop_string: if set, only this string (e.g. ``"tpl"``) stops autoboot.
        corrupt_md_every: corrupt one byte of every N-th ``md.b`` output (tests retries).
    """

    BANNER = (
        "\r\n\r\nU-Boot 2020.04 (Mar 12 2024 - 10:21:07 +0000)\r\n\r\n"
        "CPU:   Simulated ARMv7 @ 800 MHz\r\nDRAM:  128 MiB\r\n"
        "SF: Detected w25q128 with page size 256 Bytes, erase size 4 KiB, total 16 MiB\r\n"
        "In:    serial\r\nOut:   serial\r\nErr:   serial\r\nNet:   eth0\r\n"
    )

    def __init__(
        self,
        memory: bytes = b"",
        mem_base: int = 0x80000000,
        env: Mapping[str, str] | None = None,
        prompt: str = "=> ",
        autoboot_delay: float = 1.0,
        stop_string: str | None = None,
        corrupt_md_every: int = 0,
        max_md_count: int = 0x10000,
    ) -> None:
        super().__init__()
        self.memory = bytearray(memory)
        self.mem_base = mem_base
        self.env: dict[str, str] = dict(
            env
            if env is not None
            else {
                "baudrate": "115200",
                "bootargs": "console=ttyS0,115200 root=/dev/mtdblock3 rootfstype=squashfs",
                "bootcmd": "sf probe; sf read 0x82000000 0x50000 0x300000; bootm 0x82000000",
                "bootdelay": "1",
                "ethaddr": "00:11:22:33:44:55",
                "ipaddr": "192.168.1.10",
                "serverip": "192.168.1.2",
            }
        )
        self.prompt = prompt
        self.autoboot_delay = autoboot_delay
        self.stop_string = stop_string
        self.corrupt_md_every = corrupt_md_every
        self.max_md_count = max_md_count
        self.saved_env: dict[str, str] | None = None
        self.state = "booting"
        self.md_calls = 0
        self.commands: list[str] = []
        self._stop_buf = ""
        self._deadline = time.monotonic() + autoboot_delay
        self.emit(self.BANNER)
        self.emit(f"Hit any key to stop autoboot: {max(1, int(autoboot_delay + 0.999)):2d} ")

    # -- autoboot
    def tick(self) -> None:
        if self.state == "booting" and time.monotonic() >= self._deadline:
            self._boot()

    def _boot(self) -> None:
        self.state = "linux"
        self.echo = False
        self.emit("\r\n## Booting kernel from Legacy Image at 82000000 ...\r\n")
        self.emit("Starting kernel ...\r\n\r\n")
        self.emit("[    0.000000] Booting Linux on physical CPU 0x0\r\n")
        self.emit(f"[    0.000000] Kernel command line: {self.env.get('bootargs', '')}\r\n")

    def _stop_autoboot(self) -> None:
        self.state = "prompt"
        self.echo = True
        self._line.clear()
        self.emit("\r\n" + self.prompt)

    def on_input(self, data: bytes) -> None:
        if self.state == "booting":
            if time.monotonic() >= self._deadline:
                self._boot()
                return
            if self.stop_string is None:
                self._stop_autoboot()
                return
            self._stop_buf += data.decode("latin-1")
            if self.stop_string in self._stop_buf:
                self._stop_autoboot()
            return
        if self.state == "linux":
            return
        super().on_input(data)

    def on_ctrl_c(self) -> None:
        self.emit("<INTERRUPT>" + self.nl + self.prompt)

    # -- commands
    def on_line(self, line: str) -> None:
        line = line.strip()
        if line:
            self.commands.append(line)
            for cmd in _split_commands(line):
                if self.state != "prompt":
                    return
                self._run(cmd.strip())
        if self.state == "prompt":
            self.emit(self.prompt)

    def _say(self, text: str) -> None:
        self.emit(text + self.nl)

    def _run(self, cmd: str) -> None:
        if not cmd:
            return
        try:
            argv = shlex.split(cmd)
        except ValueError:
            argv = cmd.split()
        name, args = argv[0], argv[1:]
        if name == "printenv":
            self._printenv(args)
        elif name == "setenv":
            if not args:
                self._say("setenv - set environment variables")
            elif len(args) == 1:
                self.env.pop(args[0], None)
            else:
                self.env[args[0]] = " ".join(args[1:])
        elif name == "saveenv":
            self.saved_env = dict(self.env)
            self._say(
                "Saving Environment to SPI Flash... Erasing SPI flash...Writing to SPI flash...done"
            )
            self._say("OK")
        elif name in ("md.b", "md"):
            self._md(args)
        elif name == "version":
            self._say("U-Boot 2020.04 (Mar 12 2024 - 10:21:07 +0000)")
        elif name == "echo":
            self._say(" ".join(args))
        elif name in ("boot", "bootm", "run") and (name != "run" or args[:1] == ["bootcmd"]):
            self._boot()
        elif name == "help":
            self._say("md      - memory display\r\nprintenv- print environment variables")
        else:
            self._say(f"Unknown command '{name}' - try 'help'")

    def _printenv(self, args: list[str]) -> None:
        if args:
            for key in args:
                if key in self.env:
                    self._say(f"{key}={self.env[key]}")
                else:
                    self._say(f'## Error: "{key}" not defined')
            return
        for key in sorted(self.env):
            self._say(f"{key}={self.env[key]}")
        size = sum(len(k) + len(v) + 2 for k, v in self.env.items())
        self._say("")
        self._say(f"Environment size: {size}/65532 bytes")

    def _md(self, args: list[str]) -> None:
        if not args:
            self._say("Usage:\r\nmd [.b, .w, .l, .q] address [# of objects]")
            return
        addr = int(args[0], 16)
        count = int(args[1], 16) if len(args) > 1 else 0x40
        count = min(count, self.max_md_count)
        self.md_calls += 1
        corrupt = bool(self.corrupt_md_every) and self.md_calls % self.corrupt_md_every == 0
        lines = []
        for off in range(0, count, 16):
            n = min(16, count - off)
            a = addr + off
            row = bytearray()
            for i in range(n):
                idx = a + i - self.mem_base
                row.append(self.memory[idx] if 0 <= idx < len(self.memory) else 0xFF)
            if corrupt and off == 0:
                row[0] ^= 0xFF
                corrupt = False
                # Simulate a dropped character on a noisy line.
                hexs = " ".join(f"{b:02x}" for b in row)[1:]
            else:
                hexs = " ".join(f"{b:02x}" for b in row)
            pad = " " * ((16 - n) * 3)
            text = "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in row)
            lines.append(f"{a:08x}: {hexs}{pad}    {text}")
        self.emit(self.nl.join(lines) + self.nl)


class FakeLinuxShell(_LineDevice):
    """A serial console with an optional login prompt in front of a real ``/bin/sh``.

    Every command line is executed with ``sh -c`` (POSIX only) in *cwd*, so file reads,
    ``base64``, ``od`` and friends behave like on a device. ``path`` restricts the tools that are
    available, which lets tests exercise fallbacks.
    """

    def __init__(
        self,
        credentials: Mapping[str, str] | None = None,
        root: bool = True,
        cwd: str | None = None,
        path: str | None = None,
        hostname: str = "device",
        boot_log: str = "",
        command_hook: Callable[[str], str | None] | None = None,
    ) -> None:
        super().__init__()
        self.credentials = dict(credentials) if credentials else None
        self.root = root
        self.cwd = cwd
        self.path = path
        self.hostname = hostname
        self.command_hook = command_hook
        self.commands: list[str] = []
        self.login_attempts: list[tuple[str, str]] = []
        self._user = ""
        if boot_log:
            self.emit(boot_log.replace("\n", "\r\n"))
        if self.credentials is None:
            self.state = "shell"
            self.emit(self.prompt)
        else:
            self.state = "login"
            self.emit(f"\r\n{hostname} login: ")

    @property
    def prompt(self) -> str:
        """The shell prompt, ``root@<hostname>:~# `` or ``user@<hostname>:~$ ``."""
        return f"root@{self.hostname}:~# " if self.root else f"user@{self.hostname}:~$ "

    def on_ctrl_c(self) -> None:
        self.emit("^C" + self.nl + (self.prompt if self.state == "shell" else ""))

    def on_line(self, line: str) -> None:
        if self.state == "login":
            self._user = line.strip()
            self.state = "password"
            self.echo = False
            self.emit("Password: ")
            return
        if self.state == "password":
            self.echo = True
            self.emit(self.nl)
            assert self.credentials is not None
            self.login_attempts.append((self._user, line))
            if self.credentials.get(self._user) == line and self._user:
                self.state = "shell"
                self.root = self._user == "root"
                self.emit(self.prompt)
            else:
                self.state = "login"
                time.sleep(0.01)
                self.emit(f"Login incorrect{self.nl}{self.hostname} login: ")
            return
        if line.strip():
            self.commands.append(line)
            self.emit(self._execute(line))
        self.emit(self.prompt)

    def _execute(self, line: str) -> str:
        if self.command_hook is not None:
            hooked = self.command_hook(line)
            if hooked is not None:
                return hooked
        env = dict(os.environ)
        if self.path is not None:
            env["PATH"] = self.path
        try:
            proc = subprocess.run(
                ["/bin/sh", "-c", line],
                capture_output=True,
                cwd=self.cwd,
                env=env,
                timeout=30,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return "sh: command timed out" + self.nl
        out = proc.stdout + proc.stderr
        return out.decode("latin-1").replace("\n", self.nl)


class PtyBridge:
    """Expose a :class:`SimDevice` on a pseudo-terminal (POSIX only).

    ``bridge.port`` is the slave device path to open with :func:`hwntools.serial`.
    """

    def __init__(self, device: SimDevice) -> None:
        import pty
        import tty

        self.device = device
        self.master, self._slave = pty.openpty()
        tty.setraw(self._slave)
        self.port = os.ttyname(self._slave)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="hwn-pty-bridge", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        import select

        os.set_blocking(self.master, False)
        pending = bytearray()  # device output not yet accepted by the pty
        while not self._stop.is_set():
            try:
                wlist = [self.master] if pending else []
                r, w, _ = select.select([self.master], wlist, [], 0.005)
            except (OSError, ValueError):
                return
            if r:
                try:
                    data = os.read(self.master, 4096)
                except BlockingIOError:
                    data = b""
                except OSError:
                    return
                if data:
                    try:
                        self.device.write(data)
                    except EOFError:
                        return
            try:
                pending += self.device.read(65536, 0.0)
            except EOFError:
                return
            if pending and (w or not wlist):
                try:
                    n = os.write(self.master, pending)
                except BlockingIOError:
                    n = 0
                except OSError:
                    return
                del pending[:n]

    def close(self) -> None:
        """Stop the bridge thread, close the pseudo-terminal and the device."""
        self._stop.set()
        self._thread.join(timeout=2)
        for fd in (self.master, self._slave):
            with contextlib.suppress(OSError):
                os.close(fd)
        self.device.close()

    def __enter__(self) -> PtyBridge:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
