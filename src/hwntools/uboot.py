"""Drive a U-Boot console: stop autoboot, run commands, read env, dump memory with ``md.b``.

Example::

    from hwntools import *

    io = serial("/dev/ttyUSB0", 115200)
    ub = UBoot(io)
    ub.interrupt()                       # power-cycle the target now
    env = ub.printenv()
    ub.run("sf probe; sf read 0x82000000 0x0 0x1000000")
    data = ub.dump(0x82000000, 0x1000000, out="flash.bin")
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import time
from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING

from .context import context
from .exceptions import HwnError, HwnTimeoutError, ParseError, ReconnectedError, SafetyError
from .log import log
from .parsing import parse_env, parse_md_b
from .tubes.tube import Tube

if TYPE_CHECKING:
    from .tools.bootlint import BootlintReport

__all__ = ["DEFAULT_PROMPTS", "UBoot", "parse_env", "parse_md_b"]

#: Regexes matched against the *end* of the console output to recognise a U-Boot prompt.
DEFAULT_PROMPTS: tuple[bytes, ...] = (
    rb"=> $",
    rb"U-Boot> $",
    rb"Marvell>> $",
    rb"ath> $",
    rb"ar7240> $",
    rb"(?:IPQ|MT|RT|QCA)[\w-]*\s?[#>] $",
    rb"(?:uboot|u-boot|boot)\s?[#>] $",
    rb"hisilicon\s?# $",
    rb"\w+>\s?$",
)

_AUTOBOOT = re.compile(rb"(?i)(hit any key|press any key|autoboot in|stop autoboot)")


class UBoot:
    """High-level helper around a tube connected to a U-Boot console.

    Args:
        tube: any :class:`~hwntools.tubes.Tube` (serial, remote, process, sim).
        prompt: exact prompt bytes (e.g. ``b"=> "``). Detected automatically when omitted.
        prompts: regexes used for detection, see :data:`DEFAULT_PROMPTS`.
        timeout: default command timeout (falls back to ``context.timeout``).
        settle: how long the line must stay quiet before a command is sent when the console
            state is uncertain (after a timeout, a reconnect, or unexpected output). Defaults to
            the time of about 20 characters at the tube's baud rate, at least 20 ms.
        always_settle: wait for *settle* seconds of quiet before *every* command, like
            hwntools 0.3 did. Use it for consoles that print asynchronous messages after the
            prompt. By default a command that ended cleanly at the prompt lets the next one be
            sent right away.
    """

    def __init__(
        self,
        tube: Tube,
        prompt: bytes | str | None = None,
        prompts: Sequence[bytes] = DEFAULT_PROMPTS,
        timeout: float | None = None,
        settle: float | None = None,
        always_settle: bool = False,
    ) -> None:
        self.tube = tube
        self.prompt: bytes | None = prompt.encode() if isinstance(prompt, str) else prompt
        self._prompt_res = [re.compile(p) for p in prompts]
        self.timeout = timeout
        self._settle = settle
        self.always_settle = always_settle
        # True right after output ended at the prompt: nothing more is expected on the line.
        self._at_prompt = False

    @property
    def settle(self) -> float:
        """Quiet time (seconds) used to resynchronise; see the *settle* argument."""
        if self._settle is not None:
            return self._settle
        return max(0.02, 20 * self._char_time())

    @settle.setter
    def settle(self, value: float | None) -> None:
        self._settle = value

    def _char_time(self) -> float:
        """Seconds per character on the line (8N1); 0 when the tube has no baud rate."""
        baud = getattr(self.tube, "baudrate", None)
        return 10.0 / baud if isinstance(baud, int) and baud > 0 else 0.0

    # ------------------------------------------------------------------ prompt handling
    def _t(self, timeout: float | None) -> float:
        if timeout is not None:
            return timeout
        return self.timeout if self.timeout is not None else context.timeout

    def _match_prompt(self, data: bytes) -> bytes | None:
        tail = data[-64:]
        if self.prompt is not None and tail.endswith(self.prompt):
            return self.prompt
        last = tail.rsplit(b"\n", 1)[-1].lstrip(b"\r")
        for rx in self._prompt_res:
            m = rx.search(last)
            if m:
                return last[m.start() :] if m.start() else last
        return None

    def interrupt(
        self,
        key: bytes | str = b"\x03",
        timeout: float = 30.0,
        interval: float = 0.05,
        wait_banner: bool = False,
    ) -> bytes:
        """Spam *key* until a U-Boot prompt appears, then return the detected prompt.

        Power-cycle (or reset) the target right after calling this. Common keys are Ctrl-C
        (default), space, Enter, or a vendor string such as ``"tpl"``. With ``wait_banner`` the
        spam only starts after an autoboot banner (``Hit any key``) is seen.
        """
        keyb = key.encode() if isinstance(key, str) else key
        deadline = time.monotonic() + timeout
        seen = bytearray()
        with log.progress("Interrupting U-Boot autoboot") as p:
            if wait_banner:
                p.status("waiting for autoboot banner")
                while not _AUTOBOOT.search(bytes(seen)):
                    if time.monotonic() >= deadline:
                        raise HwnTimeoutError("no autoboot banner seen")
                    seen += self.tube.recv(4096, timeout=0.1)
            p.status(f"sending {keyb!r} every {interval:.2f}s")
            while time.monotonic() < deadline:
                self.tube.send(keyb)
                chunk = self.tube.recv(4096, timeout=interval)
                if chunk:
                    seen += chunk
                    del seen[:-4096]
                    found = self._match_prompt(bytes(seen))
                    if found is not None:
                        # Let the line settle, swallow echoes of our spam, then confirm.
                        self.tube.clean(max(0.2, self.settle))
                        prompt = self.sync(found)
                        p.success(f"got prompt {prompt!r}")
                        return prompt
            raise HwnTimeoutError(
                f"no U-Boot prompt within {timeout}s; last output: {bytes(seen[-200:])!r}"
            )

    def sync(self, hint: bytes | None = None, timeout: float = 3.0) -> bytes:
        """Resynchronise with the console and learn the exact prompt.

        Sends Ctrl-C (which U-Boot answers with a fresh prompt and, unlike an empty line,
        never repeats the previous command) and reads until the output ends in a prompt.
        """
        self._at_prompt = False
        self.tube.clean(max(0.05, self.settle))
        self.tube.send(b"\x03")
        deadline = time.monotonic() + timeout
        seen = bytearray()
        while time.monotonic() < deadline:
            seen += self.tube.recv(4096, timeout=0.1)
            found = self._match_prompt(bytes(seen))
            if found is not None and not self.tube.can_recv(max(0.05, self.settle)):
                self.prompt = found
                self._at_prompt = True
                return found
        if hint is not None:
            self.prompt = hint
            return hint
        raise HwnTimeoutError(f"could not detect the U-Boot prompt; got {bytes(seen[-120:])!r}")

    detect_prompt = sync

    # ------------------------------------------------------------------ commands
    def run(self, cmd: str, timeout: float | None = None) -> str:
        """Run *cmd* and return its output (without echo and prompt) as text."""
        return self.run_raw(cmd, timeout).decode("latin-1")

    def run_raw(self, cmd: str, timeout: float | None = None) -> bytes:
        """Like :meth:`run` but returns bytes."""
        if "\n" in cmd or "\r" in cmd:
            raise ValueError("command must be a single line")
        if self.prompt is None:
            self.sync()
        assert self.prompt is not None
        self._drain()
        self._at_prompt = False
        self.tube.sendline(cmd)
        data = self._recv_prompt(self.prompt, self._t(timeout))
        if data is None:
            raise HwnTimeoutError(f"timeout waiting for prompt after {cmd!r}")
        self._at_prompt = True
        return self._strip_echo(data, cmd)

    def _drain(self) -> None:
        """Throw away stale output before a command, waiting only as long as needed.

        After a command that ended cleanly at the prompt nothing more is expected, so whatever
        has already arrived is dropped without waiting. Otherwise (first command, after a
        timeout, or when stale bytes do show up) wait until the line is quiet for
        :attr:`settle` seconds, which is what every command paid for in hwntools 0.3.
        """
        if self.always_settle or not self._at_prompt:
            self.tube.clean(self.settle)
            return
        if self.tube.clean(0):
            log.debug("Unexpected output after the prompt; waiting for the line to settle")
            self.tube.clean(self.settle)

    def _recv_prompt(self, prompt: bytes, timeout: float) -> bytes | None:
        """Receive up to a prompt that starts a line; return the output before it.

        A prompt in the middle of a line (``=> `` in the ASCII column of ``md.b`` output while
        dumping a U-Boot image) is not the end of the output. On timeout the data stays
        buffered and ``None`` is returned.
        """
        end = time.monotonic() + timeout
        got = bytearray()
        while True:
            chunk = self.tube.recvuntil(prompt, timeout=max(0.0, end - time.monotonic()))
            if not chunk:
                self.tube.unrecv(bytes(got))
                return None
            got += chunk
            before = got[: -len(prompt)]
            if not before or before.endswith((b"\n", b"\r")):
                return bytes(before)

    @staticmethod
    def _strip_echo(data: bytes, cmd: str) -> bytes:
        data = data.replace(b"\r\n", b"\n").replace(b"\r", b"")
        first, sep, rest = data.partition(b"\n")
        if first.strip() == cmd.encode("latin-1").strip() or not sep:
            data = rest if sep else b""
        return data

    def version(self) -> str:
        """Return the output of U-Boot's ``version`` command."""
        return self.run("version").strip()

    # ------------------------------------------------------------------ environment
    def printenv(self, name: str | None = None) -> dict[str, str]:
        """Return the environment (or a single variable) as a dict."""
        out = self.run(f"printenv {name}" if name else "printenv")
        return parse_env(out)

    def getenv(self, name: str) -> str | None:
        """Return the value of one environment variable, or ``None`` if it is not set."""
        return self.printenv(name).get(name)

    def setenv(self, name: str, value: str | None) -> None:
        """Set (or with ``None`` delete) a variable in RAM. Use :meth:`saveenv` to persist."""
        if not re.fullmatch(r"[A-Za-z0-9_.\-]+", name):
            raise ValueError(f"invalid env variable name {name!r}")
        if value is None:
            self.run(f"setenv {name}")
            return
        if "\n" in value or "\r" in value:
            raise ValueError("env values must be single-line")
        # Quote so that ';' inside bootcmd-like values is stored, not executed.
        self.run(f"setenv {name} '{value}'" if "'" not in value else f'setenv {name} "{value}"')

    def saveenv(self, force: bool = False) -> str:
        """Persist the environment to flash. Destructive: requires ``force=True``."""
        if not force:
            raise SafetyError("saveenv writes to flash; pass force=True if this is intended")
        log.warn("Writing U-Boot environment to persistent storage")
        return self.run("saveenv", timeout=max(self._t(None), 30.0))

    def inject_bootargs(
        self,
        extra: str = "init=/bin/sh",
        boot: bool = False,
        replace_init: bool = True,
    ) -> str:
        """Append *extra* to ``bootargs`` in RAM (not saved) and optionally boot.

        Existing ``init=`` arguments are replaced when *extra* contains one and
        ``replace_init`` is true. Returns the new bootargs.
        """
        current = self.getenv("bootargs") or ""
        args = current.split()
        new_args = extra.split()
        if replace_init and any(a.startswith("init=") for a in new_args):
            args = [a for a in args if not a.startswith("init=")]
        for a in new_args:
            if a not in args:
                args.append(a)
        value = " ".join(args)
        self.setenv("bootargs", value)
        log.info("bootargs = %s", value)
        if boot:
            self.boot()
        return value

    def audit_env(
        self, env: dict[str, str] | None = None, min_severity: str | None = None
    ) -> BootlintReport:
        """Audit the environment with ``bootlint`` (reads it with :meth:`printenv` if needed).

        The env is written to a temporary ``key=value`` file and passed as ``--type env``.
        """
        import tempfile

        from .tools import bootlint

        data = env if env is not None else self.printenv()
        with tempfile.TemporaryDirectory(prefix="hwn-env-") as tmp:
            path = Path(tmp) / "uboot-env.txt"
            path.write_text("".join(f"{k}={v}\n" for k, v in sorted(data.items())))
            return bootlint.audit(path, type="env", min_severity=min_severity)

    def boot(self, cmd: str = "boot") -> None:
        """Start booting (does not wait for a prompt)."""
        log.info("Booting with %r", cmd)
        self.tube.sendline(cmd)
        self.prompt = self.prompt  # prompt stays known for a later interrupt()

    # ------------------------------------------------------------------ memory
    def md(self, addr: int, length: int, timeout: float | None = None) -> bytes:
        """Read *length* bytes at *addr* with a single ``md.b`` command."""
        if length <= 0:
            return b""
        if timeout is not None:
            t = timeout
        else:
            # md.b prints about 5 characters per byte; allow 1.5x the line time plus slack.
            line_time = 5 * length * self._char_time()
            t = max(self._t(None), 2.0 + length / 400, 2.0 + 1.5 * line_time)
        out = self.run_raw(f"md.b {addr:x} {length:x}", timeout=t)
        return parse_md_b(out, addr, length)

    def dump(
        self,
        addr: int,
        size: int,
        out: str | os.PathLike[str] | None = None,
        chunk: int = 0x1000,
        resume: bool = True,
        retries: int = 3,
    ) -> bytes:
        """Dump *size* bytes from *addr* using ``md.b`` in *chunk*-sized requests.

        With *out*, data is appended to the file as it arrives; if the file already holds a
        partial dump and *resume* is true, reading continues where it stopped. Each chunk is
        retried up to *retries* times on parse errors or timeouts. Returns the full data.

        While a dump to *out* runs, a small record of the job (``<out>.hwn-dump.json``: the
        address and size) sits next to it and is removed when the dump completes. A dump is
        only resumed from a file whose record shows the same address; a file from another
        address, or one without a record (a finished dump, or a file from elsewhere), is
        refused with :class:`HwnError` instead of being continued into a mix of two dumps.
        Pass ``resume=False`` (``--no-resume``) to start over.

        If the tube was opened with ``reconnect=True`` and the adapter drops off the bus, the
        dump waits for it to come back, resynchronises with the prompt and carries on from the
        last complete chunk. If the port does not come back, the partial file stays on disk
        and running the same call again resumes it.
        """
        if size < 0 or chunk <= 0:
            raise ValueError("size must be >= 0 and chunk > 0")
        path = Path(out) if out is not None else None
        record = Path(f"{path}{_DUMP_RECORD}") if path is not None else None
        buf = bytearray()
        if path is not None and record is not None:
            if path.exists() and resume:
                existing = path.read_bytes()
                if existing:
                    _check_resume(path, record, existing, addr, size)
                    buf += existing
                    log.info(
                        "Resuming dump at offset %#x (%d bytes on disk)",
                        len(existing),
                        len(existing),
                    )
            else:
                path.write_bytes(b"")
            record.write_text(json.dumps({"addr": addr, "size": size, "chunk": chunk}) + "\n")
        fh = path.open("ab") if path is not None else None
        try:
            with log.progress(f"Dumping {size:#x} bytes from {addr:#x}") as p:
                start_time = time.monotonic()
                done_at_start = len(buf)
                while len(buf) < size:
                    off = len(buf)
                    n = min(chunk, size - off)
                    try:
                        data = self._md_retry(addr + off, n, retries)
                    except EOFError:
                        if path is not None and buf:
                            log.warn(
                                "Connection lost at offset %#x; %d bytes are saved in %s. "
                                "Run the same dump again to resume.",
                                off,
                                len(buf),
                                path,
                            )
                        raise
                    buf += data
                    if fh is not None:
                        fh.write(data)
                        fh.flush()
                    elapsed = max(time.monotonic() - start_time, 1e-6)
                    rate = (len(buf) - done_at_start) / elapsed
                    eta = (size - len(buf)) / rate if rate else 0
                    p.status(
                        f"{len(buf):#x}/{size:#x} ({100 * len(buf) / size:.1f}%) "
                        f"{rate:.0f} B/s eta {eta:.0f}s"
                    )
                p.success(f"{size} bytes")
        finally:
            if fh is not None:
                fh.close()
        if record is not None:
            record.unlink(missing_ok=True)  # complete: nothing left to resume
        return bytes(buf)

    #: Give up on a chunk after this many reconnects in a row without progress.
    max_reconnects = 10

    def _md_retry(self, addr: int, n: int, retries: int) -> bytes:
        last: Exception | None = None
        attempt = 0
        reconnects = 0
        while attempt <= retries:
            try:
                return self.md(addr, n)
            except ReconnectedError as exc:
                reconnects += 1
                if reconnects > self.max_reconnects:
                    raise HwnError(
                        f"md.b at {addr:#x}: the port reconnected {reconnects - 1} times in a row"
                    ) from exc
                log.info("Adapter is back on %s; resuming the dump at %#x", exc.port, addr)
                self._resync()
                continue  # a reconnect does not use up a retry
            except (ParseError, HwnTimeoutError) as exc:
                last = exc
                attempt += 1
                log.warn("md.b at %#x failed (%s), retry %d/%d", addr, exc, attempt, retries)
                self._resync()
        raise HwnError(f"md.b at {addr:#x} failed after {retries} retries: {last}")

    def _resync(self) -> None:
        """Drop half-read output and get back to a clean prompt (best effort)."""
        self._at_prompt = False
        try:
            self.tube.clean(max(0.2, self.settle))
            with contextlib.suppress(HwnTimeoutError):
                self.sync(self.prompt)
        except ReconnectedError:
            # Lost again while resynchronising: the next md() call starts over.
            self._at_prompt = False


#: Suffix of the job record :meth:`UBoot.dump` keeps next to its output file while it runs.
_DUMP_RECORD = ".hwn-dump.json"


def _check_resume(path: Path, record: Path, existing: bytes, addr: int, size: int) -> None:
    """Refuse to resume *path* unless its job record shows the same dump (see ``dump()``)."""
    redo = "use resume=False / --no-resume to start over, or pick another file"
    try:
        job = json.loads(record.read_text())
        old_addr = int(job["addr"])
        old_size = int(job["size"])
    except FileNotFoundError:
        raise HwnError(
            f"{path} exists ({len(existing)} bytes) but there is no record of what was dumped "
            f"into it ({record.name} is missing): it may be a finished dump or come from "
            f"elsewhere; {redo}"
        ) from None
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise HwnError(f"cannot read {record}: {exc}; {redo}") from None
    if old_addr != addr:
        raise HwnError(
            f"{path} was dumped from {old_addr:#x} (size {old_size:#x}), not {addr:#x}; {redo}"
        )
    if len(existing) > size:
        raise HwnError(f"{path} is larger than the requested dump; refusing to resume ({redo})")
