"""Work with a Linux serial console: detect login/root prompts, log in, run commands with
reliable output framing, exfiltrate files and upload files over a plain text console.

Example::

    from hwntools import *

    sh = LinuxShell(serial("/dev/ttyUSB0"))
    if sh.detect() == "login":
        sh.login("root", "")
    print(sh.run("id"))
    data = sh.read_file("/etc/shadow")
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
import secrets
import shlex
import time
from collections.abc import Iterable, Sequence
from typing import Literal

from .context import context
from .exceptions import HwnError, HwnTimeoutError, ParseError
from .log import log
from .tubes.tube import Tube

__all__ = ["DEFAULT_CREDENTIALS", "CommandResult", "LinuxShell", "ShellState"]

ShellState = Literal["root", "user", "login", "password", "unknown"]

#: Small list of credentials commonly found on embedded Linux consoles. Only used when
#: :meth:`LinuxShell.try_default_credentials` is called explicitly.
DEFAULT_CREDENTIALS: tuple[tuple[str, str], ...] = (
    ("root", ""),
    ("root", "root"),
    ("root", "admin"),
    ("admin", "admin"),
    ("root", "password"),
    ("root", "12345"),
    ("root", "123456"),
    ("root", "toor"),
    ("root", "default"),
    ("root", "vizxv"),
    ("root", "xc3511"),
    ("admin", "password"),
    ("admin", ""),
    ("user", "user"),
    ("ubnt", "ubnt"),
    ("pi", "raspberry"),
)

_LOGIN_RE = re.compile(rb"(?i)(?:login|username)\s*:\s*$")
_PASSWORD_RE = re.compile(rb"(?i)password\s*:\s*$")
_ROOT_RE = re.compile(rb"#\s?$")
_USER_RE = re.compile(rb"[$>%]\s?$")
_ANSI_RE = re.compile(rb"\x1b\[[0-9;?]*[A-Za-z]")


class CommandResult(str):
    """Command output (a ``str``) with the exit status in ``.status``."""

    status: int

    def __new__(cls, output: str, status: int) -> CommandResult:
        obj = super().__new__(cls, output)
        obj.status = status
        return obj


class LinuxShell:
    """Helper around a tube connected to a Linux console (serial, telnet, adb shell...)."""

    def __init__(self, tube: Tube, timeout: float | None = None) -> None:
        self.tube = tube
        self.timeout = timeout
        self._tools: dict[str, bool] = {}
        self._at_login = False

    def _t(self, timeout: float | None) -> float:
        if timeout is not None:
            return timeout
        return self.timeout if self.timeout is not None else context.timeout

    # ------------------------------------------------------------------ state detection
    @staticmethod
    def classify(output: bytes) -> ShellState:
        """Classify the tail of console output as a prompt type."""
        tail = _ANSI_RE.sub(b"", output).replace(b"\r", b"").rstrip(b"\n")
        last = tail.rsplit(b"\n", 1)[-1]
        if _PASSWORD_RE.search(last):
            return "password"
        if _LOGIN_RE.search(last):
            return "login"
        if _ROOT_RE.search(last):
            return "root"
        if _USER_RE.search(last):
            return "user"
        return "unknown"

    def detect(self, timeout: float = 3.0) -> ShellState:
        """Report which prompt the console shows.

        Pending output is checked first, so a fresh ``login:`` prompt is recognised without
        sending anything (an Enter there would count as a failed login). Otherwise the console
        is poked with Enter.
        """
        pending = self.tube.clean(0.1)
        if pending:
            state0 = self.classify(pending)
            if state0 != "unknown":
                return state0
        self.tube.sendline(b"")
        deadline = time.monotonic() + timeout
        seen = bytearray()
        state: ShellState = "unknown"
        while time.monotonic() < deadline:
            chunk = self.tube.recv(4096, timeout=0.2)
            if chunk:
                seen += chunk
                state = self.classify(bytes(seen))
                if state != "unknown" and not self.tube.can_recv(0.15):
                    return state
            elif state != "unknown":
                return state
        return self.classify(bytes(seen))

    # ------------------------------------------------------------------ login
    def login(self, username: str, password: str, timeout: float = 10.0) -> bool:
        """Log in at a ``login:`` prompt. Returns ``True`` on success."""
        state: ShellState = "login" if self._at_login else self.detect()
        self._at_login = False
        if state in ("root", "user"):
            return True
        if state == "password":  # stale password prompt: fail it to get back to login
            self.tube.sendline(b"")
            self.tube.recvregex(_LOGIN_RE, timeout=timeout)
        elif state != "login":
            self.tube.sendline(b"")
            if self.tube.recvregex(_LOGIN_RE, timeout=timeout) is None:
                raise HwnError("no login prompt found")
        self.tube.sendline(username)
        if self.tube.recvregex(_PASSWORD_RE, timeout=timeout) is None:
            # Some consoles log in password-less users directly.
            return self.detect() in ("root", "user")
        self.tube.sendline(password)
        deadline = time.monotonic() + timeout
        seen = bytearray()
        while time.monotonic() < deadline:
            seen += self.tube.recv(4096, timeout=0.2)
            st = self.classify(bytes(seen))
            if st in ("root", "user") and not self.tube.can_recv(0.1):
                return True
            if st == "login":
                self._at_login = True
                return False
            if b"incorrect" in seen.lower():
                self._at_login = self.tube.recvregex(_LOGIN_RE, timeout=timeout) is not None
                return False
        return False

    def try_default_credentials(
        self,
        credentials: Iterable[tuple[str, str]] = DEFAULT_CREDENTIALS,
        delay: float = 0.0,
    ) -> tuple[str, str] | None:
        """Try each ``(user, password)`` pair. Returns the working pair or ``None``.

        Only use this on devices you are authorised to test: failed logins may be logged or
        trigger lockouts.
        """
        creds = list(credentials)
        with log.progress("Trying default credentials") as p:
            for user, password in creds:
                p.status(f"{user}:{password or '<empty>'}")
                if self.login(user, password):
                    p.success(f"logged in as {user}:{password or '<empty>'}")
                    return (user, password)
                if delay:
                    time.sleep(delay)
            p.failure(f"none of {len(creds)} pairs worked")
        return None

    # ------------------------------------------------------------------ commands
    def run(self, cmd: str, timeout: float | None = None, check: bool = False) -> CommandResult:
        """Run *cmd* and return its output; ``.status`` holds the exit code.

        Output is framed by random markers so that echo, prompts and kernel messages
        around it are discarded reliably.
        """
        tag = secrets.token_hex(4)
        start, end = f"HWN{tag}S", f"HWN{tag}E"
        # The markers are split with '' so the echoed command line never contains them.
        a, b = start[:4], start[4:]
        c, d = end[:4], end[4:]
        line = f"echo {a}''{b}; {cmd}; echo \"{c}\"''\"{d}$?\""
        # The output is framed by unique markers, so stale bytes (the previous prompt) cannot
        # be mistaken for it: drop what has arrived, without waiting for the line to go quiet.
        self.tube.clean(0)
        self.tube.sendline(line)
        data = self.tube.recvregex(
            re.compile(re.escape(end).encode() + rb"(\d+)"), timeout=self._t(timeout)
        )
        if data is None:
            raise HwnTimeoutError(f"timeout running {cmd!r}")
        status = int(data.group(1))
        blob = data.string[: data.start()]
        idx = blob.rfind(start.encode())
        if idx == -1:
            raise ParseError(f"start marker missing in output of {cmd!r}")
        body = blob[idx + len(start) :]
        body = body.replace(b"\r\n", b"\n").replace(b"\r", b"")
        if body.startswith(b"\n"):
            body = body[1:]
        self.tube.recvuntil(b"\n", timeout=0.5)  # rest of the marker line
        result = CommandResult(body.decode("latin-1"), status)
        if check and status != 0:
            raise HwnError(f"{cmd!r} exited with status {status}: {result.strip()[:200]}")
        return result

    def has(self, tool: str) -> bool:
        """Return ``True`` if *tool* is available on the device (cached)."""
        if tool not in self._tools:
            out = self.run(f"command -v {shlex.quote(tool)} >/dev/null 2>&1 && echo yes || echo no")
            self._tools[tool] = out.strip().endswith("yes")
        return self._tools[tool]

    def file_size(self, path: str) -> int:
        """Return the size in bytes of the remote file *path* (``wc -c``)."""
        out = self.run(f"wc -c < {shlex.quote(path)}")
        if out.status != 0:
            raise HwnError(f"cannot read {path}: {out.strip()}")
        try:
            return int(out.strip().split()[-1])
        except (ValueError, IndexError):
            raise ParseError(f"unexpected wc output: {out!r}") from None

    # ------------------------------------------------------------------ exfiltration
    def read_file(
        self,
        path: str,
        method: Literal["auto", "base64", "hexdump", "od"] = "auto",
        chunk: int = 16384,
        verify: bool = True,
        timeout: float | None = None,
        max_size: int | None = 1024**3,
    ) -> bytes:
        """Read a remote file over the console.

        ``auto`` picks ``base64``, then ``hexdump``, then ``od``. Large files are read in
        *chunk*-byte pieces with ``dd`` so that a glitch only costs one chunk. With *verify*,
        the result is compared with ``md5sum`` when the device has it.

        The size comes from the device, and so does every byte after it: a file reported
        as larger than *max_size* (1 GiB by default, ``None`` for no limit) is refused, and
        a chunk that is longer than what was asked for stops the read.
        """
        meth = self._pick_read_method(method)
        size = self.file_size(path)
        if max_size is not None and size > max_size:
            raise HwnError(
                f"{path} is reported as {size} bytes, more than max_size={max_size}; "
                "pass a larger max_size (or None) to read it anyway"
            )
        q = shlex.quote(path)
        use_dd = size > chunk and self.has("dd")
        step = chunk if use_dd else max(size, 1)
        out = bytearray()
        with log.progress(f"Reading {path} ({size} bytes) via {meth}") as p:
            while len(out) < size:
                block = len(out) // step
                src = (
                    f"dd if={q} bs={step} skip={block} count=1 2>/dev/null"
                    if use_dd
                    else f"cat {q}"
                )
                data = self._read_chunk(src, meth, timeout)
                if not data:
                    break
                if len(data) > step:
                    raise ParseError(
                        f"the device sent {len(data)} bytes for {path}, "
                        f"more than the {step} bytes asked for"
                    )
                out += data
                p.status(f"{len(out)}/{size}")
            p.success(f"{len(out)} bytes")
        if len(out) != size:
            raise HwnError(f"read {len(out)} bytes from {path}, expected {size}")
        if verify and self.has("md5sum"):
            remote = self.run(f"md5sum {q}").strip().split()
            if remote and remote[0] != hashlib.md5(out, usedforsecurity=False).hexdigest():
                raise HwnError(f"md5 mismatch for {path}")
        return bytes(out)

    def _pick_read_method(self, method: str) -> str:
        if method != "auto":
            return method
        for tool in ("base64", "hexdump", "od"):
            if self.has(tool):
                return tool
        raise HwnError("no base64, hexdump or od on the device; cannot exfiltrate")

    def _read_chunk(self, src: str, meth: str, timeout: float | None) -> bytes:
        t = self._t(timeout) * 3
        if meth == "base64":
            res = self.run(f"{src} | base64", timeout=t)
            try:
                return base64.b64decode("".join(res.split()), validate=True)
            except binascii.Error as exc:
                raise ParseError(f"bad base64 from device: {exc}") from exc
        if meth == "hexdump":
            res = self.run(f'{src} | hexdump -v -e \'16/1 "%02x" "\\n"\'', timeout=t)
        elif meth == "od":
            res = self.run(f"{src} | od -An -v -tx1", timeout=t)
        else:
            raise ValueError(f"unknown method {meth!r}")
        text = "".join(res.split())
        # hexdump pads the last line with spaces, which split() already removed.
        try:
            return binascii.unhexlify(text)
        except binascii.Error as exc:
            raise ParseError(f"bad hex from device: {exc}") from exc

    # ------------------------------------------------------------------ upload
    def upload(
        self,
        data: bytes,
        remote_path: str,
        method: Literal["auto", "base64", "printf"] = "auto",
        chunk: int = 512,
        mode: str | None = None,
        verify: bool = True,
    ) -> None:
        """Write *data* to *remote_path* using ``base64 -d`` or ``printf`` octal escapes."""
        meth = method
        if meth == "auto":
            meth = "base64" if self.has("base64") else "printf"
        q = shlex.quote(remote_path)
        self.run(f": > {q}", check=True)
        with log.progress(f"Uploading {len(data)} bytes to {remote_path} via {meth}") as p:
            for off in range(0, len(data), chunk):
                piece = data[off : off + chunk]
                if meth == "base64":
                    enc = base64.b64encode(piece).decode()
                    cmd = f"echo {enc} | base64 -d >> {q}"
                elif meth == "printf":
                    enc = "".join(f"\\{b:03o}" for b in piece)
                    cmd = f"printf '{enc}' >> {q}"
                else:
                    raise ValueError(f"unknown method {meth!r}")
                self.run(cmd, check=True)
                p.status(f"{min(off + chunk, len(data))}/{len(data)}")
            p.success("done")
        if mode:
            self.run(f"chmod {shlex.quote(mode)} {q}", check=True)
        if verify:
            size = self.file_size(remote_path)
            if size != len(data):
                raise HwnError(f"upload size mismatch: remote {size}, local {len(data)}")
            if self.has("md5sum"):
                remote = self.run(f"md5sum {q}").strip().split()
                if remote and remote[0] != hashlib.md5(data, usedforsecurity=False).hexdigest():
                    raise HwnError("upload md5 mismatch")

    def run_many(self, cmds: Sequence[str], timeout: float | None = None) -> list[CommandResult]:
        """Run several commands, returning their results in order."""
        return [self.run(c, timeout=timeout) for c in cmds]
