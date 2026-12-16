"""Client for OpenOCD's TCL RPC server (default port 6666).

Example::

    from hwntools import OpenOCD

    ocd = OpenOCD()                 # openocd -f interface/... -f target/... running locally
    ocd.halt()
    boot = ocd.read_memory(0x08000000, 0x100)
    ocd.dump(0x08000000, 0x10000, out="flash.bin")
"""

from __future__ import annotations

import contextlib
import os
import re
import socket
from collections.abc import Sequence
from pathlib import Path

from .exceptions import HwnError, HwnTimeoutError, SafetyError
from .log import log

__all__ = ["OpenOCD", "OpenOCDError"]

_TERM = b"\x1a"


class OpenOCDError(HwnError):
    """OpenOCD reported an error for a command."""


def _tcl_quote(arg: str) -> str:
    if arg and re.fullmatch(r"[A-Za-z0-9_./:\-+]+", arg):
        return arg
    return "{" + arg.replace("\\", "\\\\").replace("{", "\\{").replace("}", "\\}") + "}"


class OpenOCD:
    """Talk to a running OpenOCD instance over its TCL RPC socket.

    Each command is sent as ``<cmd>\\x1a`` and the reply is read until ``\\x1a``. Errors are
    detected by wrapping commands in ``catch`` so they are reported as :class:`OpenOCDError`.
    """

    #: Largest reply accepted, in bytes. A server that never sends the terminator would
    #: otherwise grow the buffer without end.
    max_reply: int = 64 * 1024 * 1024

    def __init__(self, host: str = "127.0.0.1", port: int = 6666, timeout: float = 10.0) -> None:
        self.host = host
        self.port = port
        self.timeout = timeout
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self._buf = bytearray()
        self._has_read_memory: bool | None = None

    # ------------------------------------------------------------------ transport
    def raw(self, command: str, timeout: float | None = None) -> str:
        """Send a raw TCL command and return OpenOCD's reply (no error checking)."""
        self.sock.settimeout(timeout if timeout is not None else self.timeout)
        try:
            self.sock.sendall(command.encode() + _TERM)
        except OSError as exc:
            raise EOFError(f"OpenOCD connection lost: {exc}") from exc
        searched = 0  # the terminator is one byte: only new data needs a look
        while (idx := self._buf.find(_TERM, searched)) == -1:
            searched = len(self._buf)
            if searched > self.max_reply:
                self._buf.clear()
                raise OpenOCDError(
                    f"reply to {command!r} is larger than {self.max_reply} bytes "
                    "(set max_reply to allow more)"
                )
            try:
                data = self.sock.recv(65536)
            except TimeoutError as exc:
                raise HwnTimeoutError(f"OpenOCD did not answer {command!r}") from exc
            except OSError as exc:
                raise EOFError(f"OpenOCD connection lost: {exc}") from exc
            if not data:
                raise EOFError("OpenOCD closed the connection")
            self._buf += data
        reply = bytes(self._buf[:idx])
        del self._buf[: idx + 1]
        return reply.decode("latin-1")

    def cmd(self, command: str, timeout: float | None = None) -> str:
        """Run *command*; raise :class:`OpenOCDError` if it fails. Returns its result."""
        wrapped = f'set _hwn_rc [catch {{{command}}} _hwn_res]; set _hwn_o "$_hwn_rc $_hwn_res"'
        reply = self.raw(wrapped, timeout)
        code, _, result = reply.partition(" ")
        if code.strip() != "0":
            raise OpenOCDError(f"{command!r} failed: {result.strip()}")
        return result

    def close(self) -> None:
        """Close the RPC connection (OpenOCD keeps running)."""
        with contextlib.suppress(OSError):
            self.sock.close()

    def __enter__(self) -> OpenOCD:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # ------------------------------------------------------------------ target control
    def version(self) -> str:
        """Return OpenOCD's version string."""
        return self.cmd("version").strip()

    def targets(self) -> list[str]:
        """Return configured target names."""
        return self.cmd("target names").split()

    def halt(self, timeout_ms: int = 1000) -> None:
        """Halt the current target, waiting up to *timeout_ms* milliseconds."""
        self.cmd(f"halt {timeout_ms}")

    def resume(self, address: int | None = None) -> None:
        """Resume execution, at *address* if given."""
        self.cmd("resume" if address is None else f"resume {address:#x}")

    def step(self) -> None:
        """Single-step one instruction."""
        self.cmd("step")

    def reset(self, mode: str = "halt") -> None:
        """``reset run|halt|init``."""
        if mode not in ("run", "halt", "init"):
            raise ValueError("mode must be run, halt or init")
        self.cmd(f"reset {mode}", timeout=max(self.timeout, 30))

    def state(self) -> str:
        """Current target state (``halted``, ``running``, ...)."""
        name = self.cmd("target current").strip()
        return self.cmd(f"{name} curstate").strip()

    def reg(self, name: str, value: int | None = None) -> int:
        """Read (or write then read) a CPU register."""
        if value is not None:
            self.cmd(f"reg {name} {value:#x}")
        out = self.cmd(f"reg {name}")
        m = re.search(r"0x[0-9a-fA-F]+", out.split(":")[-1])
        if not m:
            raise OpenOCDError(f"cannot parse register output: {out!r}")
        return int(m.group(0), 16)

    # ------------------------------------------------------------------ memory
    def read_memory(self, address: int, size: int, width: int = 8) -> bytes:
        """Read *size* bytes at *address*.

        Uses ``read_memory`` (OpenOCD >= 0.12) and falls back to ``mem2array`` on older
        builds. *width* is the access width in bits (8/16/32/64); *size* must be a multiple
        of ``width // 8``.
        """
        if width not in (8, 16, 32, 64):
            raise ValueError("width must be 8, 16, 32 or 64")
        step = width // 8
        if size % step:
            raise ValueError("size must be a multiple of the access width")
        count = size // step
        if count == 0:
            return b""
        if self._has_read_memory is not False:
            try:
                out = self.cmd(f"read_memory {address:#x} {width} {count}")
                self._has_read_memory = True
                values = [int(v, 0) for v in out.split()]
                return b"".join(v.to_bytes(step, "little") for v in values)
            except OpenOCDError as exc:
                if "invalid command name" not in str(exc):
                    raise
                self._has_read_memory = False
        out = self.cmd(
            f"mem2array _hwn_arr {width} {address:#x} {count}; "
            "set _hwn_o {}; foreach {k v} [array get _hwn_arr] {lappend _hwn_o [list $k $v]}; "
            "set _hwn_o"
        )
        pairs = re.findall(r"\{?(\d+) (\d+)\}?", out)
        vals = {int(k): int(v) for k, v in pairs}
        return b"".join(vals[i].to_bytes(step, "little") for i in range(count))

    def write_memory(self, address: int, data: bytes, width: int = 8) -> None:
        """Write *data* at *address* (RAM / MMIO; use :meth:`flash_write_image` for flash)."""
        step = width // 8
        if width not in (8, 16, 32, 64) or len(data) % step:
            raise ValueError("bad width or data length")
        values = [int.from_bytes(data[i : i + step], "little") for i in range(0, len(data), step)]
        for i in range(0, len(values), 256):
            part = values[i : i + 256]
            addr = address + i * step
            self.cmd(f"write_memory {addr:#x} {width} {{{' '.join(hex(v) for v in part)}}}")

    def read_u32(self, address: int) -> int:
        """Read one little-endian 32-bit word at *address* (32-bit access)."""
        return int.from_bytes(self.read_memory(address, 4, 32), "little")

    def write_u32(self, address: int, value: int) -> None:
        """Write one little-endian 32-bit word at *address* (32-bit access)."""
        self.write_memory(address, value.to_bytes(4, "little"), 32)

    def dump(
        self,
        address: int,
        size: int,
        out: str | os.PathLike[str] | None = None,
        chunk: int = 0x1000,
        width: int = 8,
    ) -> bytes:
        """Read a large region over RPC in chunks with progress; optionally save it."""
        buf = bytearray()
        with log.progress(f"Reading {size:#x} bytes at {address:#x} via OpenOCD") as p:
            while len(buf) < size:
                n = min(chunk, size - len(buf))
                buf += self.read_memory(address + len(buf), n, width)
                p.status(f"{len(buf):#x}/{size:#x}")
        if out is not None:
            Path(out).write_bytes(buf)
        return bytes(buf)

    # ------------------------------------------------------------------ server-side files
    def dump_image(self, path: str, address: int, size: int) -> None:
        """Have OpenOCD write memory to *path* on the OpenOCD host (fast, server side)."""
        self.cmd(
            f"dump_image {_tcl_quote(path)} {address:#x} {size:#x}", timeout=max(self.timeout, 120)
        )

    def load_image(
        self, path: str, address: int | None = None, file_type: str | None = None
    ) -> str:
        """Load an image file (on the OpenOCD host) into target RAM."""
        parts = ["load_image", _tcl_quote(path)]
        if address is not None:
            parts.append(f"{address:#x}")
        if file_type:
            parts.append(file_type)
        return self.cmd(" ".join(parts), timeout=max(self.timeout, 120))

    def flash_banks(self) -> str:
        """Return OpenOCD's ``flash banks`` listing."""
        return self.cmd("flash banks")

    def flash_read_bank(
        self, bank: int, path: str, offset: int = 0, length: int | None = None
    ) -> None:
        """Dump a flash bank to *path* on the OpenOCD host."""
        cmd = f"flash read_bank {bank} {_tcl_quote(path)} {offset:#x}"
        if length is not None:
            cmd += f" {length:#x}"
        self.cmd(cmd, timeout=max(self.timeout, 600))

    def flash_write_image(
        self, path: str, offset: int = 0, erase: bool = True, force: bool = False
    ) -> str:
        """Program flash from an image file. Destructive: requires ``force=True``."""
        if not force:
            raise SafetyError("flash_write_image modifies flash; pass force=True if intended")
        log.warn("Programming flash from %s", path)
        args: Sequence[str] = (
            ["flash", "write_image"]
            + (["erase"] if erase else [])
            + [
                _tcl_quote(path),
                f"{offset:#x}",
            ]
        )
        return self.cmd(" ".join(args), timeout=max(self.timeout, 600))
