"""The :class:`Tube` base class: buffered, timeout-aware byte streams.

Subclasses implement three primitives:

* ``_recv_raw(numb, timeout)`` -> bytes. Return ``b""`` on timeout, raise :class:`EOFError`
  when the other side is gone.
* ``_send_raw(data)``
* ``_close()``

Everything else (``recvuntil``, ``sendlineafter``, ``interactive`` ...) is built on top.
The receive buffer, its limit and the delimiter search are in Rust
(:class:`hwntools._native.RecvBuffer`); the loops that call ``_recv_raw`` stay here so that
subclasses written in Python (such as :class:`~hwntools.sim.SimTube`) keep working. Like
pwntools, receive helpers return ``b""`` on timeout and keep any partial data in the
buffer, so nothing is lost. Pass ``strict=True`` (or use :meth:`Tube.expect`) to raise
:class:`~hwntools.exceptions.HwnTimeoutError` instead.
"""

from __future__ import annotations

import logging
import re
import sys
import threading
import time
from abc import ABC, abstractmethod
from collections.abc import Iterable, Sequence
from types import TracebackType
from typing import IO

from .. import _native
from ..context import context
from ..exceptions import BufferLimitError, HwnTimeoutError
from ..log import log
from ..util.misc import hexdump

__all__ = ["Tube"]

Delims = bytes | str | Sequence[bytes | str]

_DEFAULT = object()
_READ = 4096  # bytes asked for per read


def _b(data: bytes | bytearray | str | int) -> bytes:
    if isinstance(data, str):
        return data.encode("latin-1")
    if isinstance(data, int):
        return str(data).encode()
    return bytes(data)


class _Deadline:
    def __init__(self, timeout: float | None) -> None:
        self.end = None if timeout is None else time.monotonic() + max(0.0, timeout)

    def remaining(self) -> float | None:
        if self.end is None:
            return None
        return max(0.0, self.end - time.monotonic())

    def expired(self) -> bool:
        return self.end is not None and time.monotonic() >= self.end


class Tube(ABC):
    """Abstract bidirectional byte stream with pwntools-like helpers."""

    #: Most bytes the receive buffer may hold. A device that keeps sending while a
    #: ``recvuntil()``/``recvregex()`` waits for something else would otherwise fill the
    #: host's memory; reading past it raises :class:`~hwntools.exceptions.BufferLimitError`.
    #: Set it on a tube (``io.max_buffer = None`` for no limit) before a ``recvall()`` of
    #: more than this.
    max_buffer: int | None = 256 * 1024 * 1024

    def __init__(self, timeout: float | None = None, newline: bytes | None = None) -> None:
        #: Received bytes nothing has read yet. Compares equal to ``bytes`` with the same
        #: content; ``len()``, ``bytes()``, ``in`` and slicing work as on ``bytes``.
        self.buffer = _native.RecvBuffer()
        self._timeout = timeout
        self.newline = newline if newline is not None else context.newline
        self.closed = False
        self._lock = threading.RLock()

    # ------------------------------------------------------------------ primitives
    @abstractmethod
    def _recv_raw(self, numb: int, timeout: float | None) -> bytes:
        """Read up to *numb* bytes, waiting at most *timeout* seconds."""

    @abstractmethod
    def _send_raw(self, data: bytes) -> None:
        """Write all of *data*."""

    @abstractmethod
    def _close(self) -> None:
        """Release the underlying resource."""

    # ------------------------------------------------------------------ helpers
    @property
    def timeout(self) -> float | None:
        """Default timeout for this tube (falls back to ``context.timeout``)."""
        return context.timeout if self._timeout is None else self._timeout

    @timeout.setter
    def timeout(self, value: float | None) -> None:
        self._timeout = value

    def _resolve(self, timeout: object) -> float | None:
        if timeout is _DEFAULT:
            return self.timeout
        if timeout is None:
            return None
        return float(timeout)  # type: ignore[arg-type]

    def _fill(self, timeout: float | None) -> bool:
        """Read once into the buffer. Returns ``False`` on timeout."""
        data = self._recv_raw(_READ, timeout)
        if not data:
            return False
        if context.log_level <= logging.DEBUG:
            log.debug("Received %#x bytes:", len(data))
            for line in hexdump(data).splitlines():
                log.debug("    %s", line)
        limit = self.max_buffer
        if not self.buffer.push(data, limit):
            raise BufferLimitError(
                f"the peer sent more than {limit} bytes that nothing has read yet; "
                "set tube.max_buffer to allow more"
            )
        return True

    def unrecv(self, data: bytes) -> None:
        """Push *data* back to the front of the receive buffer."""
        self.buffer.unrecv(bytes(data))

    def _take(self, n: int) -> bytes:
        return self.buffer.take(max(0, n))

    # ------------------------------------------------------------------ receiving
    def recv(self, numb: int = 4096, timeout: object = _DEFAULT) -> bytes:
        """Return up to *numb* bytes; whatever is available first. ``b""`` on timeout."""
        with self._lock:
            if not self.buffer:
                self._fill(self._resolve(timeout))
            return self._take(numb)

    def recvn(self, numb: int, timeout: object = _DEFAULT, strict: bool = False) -> bytes:
        """Return exactly *numb* bytes, or ``b""`` on timeout (buffer kept)."""
        with self._lock:
            dl = _Deadline(self._resolve(timeout))
            while len(self.buffer) < numb:
                if dl.expired() or (not self._fill(dl.remaining()) and dl.expired()):
                    if strict:
                        raise HwnTimeoutError(f"recvn({numb}) timed out")
                    return b""
            return self._take(numb)

    def recvuntil(
        self,
        delims: Delims,
        drop: bool = False,
        timeout: object = _DEFAULT,
        strict: bool = False,
    ) -> bytes:
        """Receive until one of *delims* is seen.

        Returns everything up to and including the delimiter (excluded if *drop*). On timeout
        returns ``b""`` (or raises with ``strict=True``) and leaves the data buffered.
        """
        dlist = [_b(delims)] if isinstance(delims, (bytes, str)) else [_b(d) for d in delims]
        if not dlist or any(not d for d in dlist):
            raise ValueError("recvuntil() needs non-empty delimiters")
        with self._lock:
            dl = _Deadline(self._resolve(timeout))
            searched = 0
            while True:
                best = self.buffer.find(dlist, searched)
                if best is not None:
                    idx, dlen = best
                    data = self._take(idx + dlen)
                    return data[:idx] if drop else data
                searched = len(self.buffer)
                if dl.expired() or (not self._fill(dl.remaining()) and dl.expired()):
                    if strict:
                        tail = self.buffer.tail(200)
                        raise HwnTimeoutError(
                            f"timed out waiting for {dlist!r}; buffered: {tail!r}"
                        )
                    return b""

    def recvregex(
        self,
        regex: bytes | str | re.Pattern[bytes],
        timeout: object = _DEFAULT,
        strict: bool = False,
    ) -> re.Match[bytes] | None:
        """Receive until *regex* matches the buffer; consume through the match end.

        Returns the match object (positions are relative to the consumed data) or ``None``.
        The pattern is matched by Python's :mod:`re` on a copy of the buffer, so any pattern
        that works with ``re.search`` works here.
        """
        pat = regex if isinstance(regex, re.Pattern) else re.compile(_b(regex))
        with self._lock:
            dl = _Deadline(self._resolve(timeout))
            while True:
                # The buffer lives in Rust: search a copy of it, which also gives the match
                # object a stable ``.string`` after the data is consumed.
                m = pat.search(bytes(self.buffer))
                if m is not None:
                    self._take(m.end())
                    return m
                before = len(self.buffer)
                if dl.expired() or (not self._fill(dl.remaining()) and dl.expired()):
                    if strict:
                        raise HwnTimeoutError(f"timed out waiting for /{pat.pattern!r}/")
                    return None
                if len(self.buffer) - before >= _READ:
                    # A full read: more is probably waiting. Take what has already arrived,
                    # until the buffer has doubled, before searching all of it again; one
                    # search per read is quadratic when a device floods the line.
                    target = max(2 * len(self.buffer), 16 * _READ)
                    try:
                        while len(self.buffer) < target and self._fill(0):
                            pass
                    except EOFError:
                        pass  # search what is there; the next read reports the EOF again

    def recvline(
        self, keepends: bool = True, timeout: object = _DEFAULT, strict: bool = False
    ) -> bytes:
        """Receive one line terminated by ``\\n``."""
        line = self.recvuntil(b"\n", timeout=timeout, strict=strict)
        if not keepends and line:
            line = line.rstrip(b"\r\n")
        return line

    def recvlines(
        self, numlines: int, keepends: bool = False, timeout: object = _DEFAULT
    ) -> list[bytes]:
        """Receive *numlines* lines (fewer if the timeout hits)."""
        out = []
        for _ in range(numlines):
            line = self.recvline(keepends=True, timeout=timeout)
            if not line:
                break
            out.append(line if keepends else line.rstrip(b"\r\n"))
        return out

    def recvline_contains(
        self, items: bytes | str | Iterable[bytes | str], timeout: object = _DEFAULT
    ) -> bytes:
        """Receive lines until one contains any of *items*; returns that line or ``b""``."""
        needles = [_b(items)] if isinstance(items, (bytes, str)) else [_b(i) for i in items]
        dl = _Deadline(self._resolve(timeout))
        while True:
            line = self.recvline(timeout=dl.remaining())
            if not line:
                return b""
            if any(n in line for n in needles):
                return line

    def recvall(self, timeout: object = _DEFAULT) -> bytes:
        """Receive until EOF (or until *timeout* elapses)."""
        with self._lock:
            dl = _Deadline(self._resolve(timeout))
            try:
                while not dl.expired():
                    self._fill(dl.remaining() if dl.end is not None else 0.25)
            except EOFError:
                pass
            return self._take(len(self.buffer))

    def clean(self, timeout: float = 0.05) -> bytes:
        """Drain everything that arrives until the line is quiet for *timeout* seconds."""
        with self._lock:
            try:
                while self._fill(timeout):
                    pass
            except EOFError:
                pass
            return self._take(len(self.buffer))

    def can_recv(self, timeout: float = 0.0) -> bool:
        """Return ``True`` if data is buffered or arrives within *timeout*."""
        with self._lock:
            if self.buffer:
                return True
            try:
                return self._fill(timeout)
            except EOFError:
                return False

    # ------------------------------------------------------------------ sending
    def send(self, data: bytes | bytearray | str | int) -> None:
        """Send *data* (``str`` is encoded as latin-1, ``int`` as its decimal digits)."""
        raw = _b(data)
        if context.log_level <= logging.DEBUG:
            log.debug("Sent %#x bytes:", len(raw))
            for line in hexdump(raw).splitlines():
                log.debug("    %s", line)
        self._send_raw(raw)

    def sendline(self, data: bytes | bytearray | str | int = b"") -> None:
        """Send *data* followed by :attr:`newline`."""
        self.send(_b(data) + self.newline)

    def sendlines(self, lines: Iterable[bytes | str]) -> None:
        """Send each item of *lines* with :meth:`sendline`."""
        for line in lines:
            self.sendline(line)

    def sendafter(
        self, delim: Delims, data: bytes | str | int, timeout: object = _DEFAULT
    ) -> bytes:
        """Wait for *delim* (raising on timeout), then send *data*. Returns what was received."""
        got = self.recvuntil(delim, timeout=timeout, strict=True)
        self.send(data)
        return got

    def sendlineafter(
        self, delim: Delims, data: bytes | str | int, timeout: object = _DEFAULT
    ) -> bytes:
        """Wait for *delim* (raising on timeout), then send *data* plus newline."""
        got = self.recvuntil(delim, timeout=timeout, strict=True)
        self.sendline(data)
        return got

    def expect(self, delims: Delims, timeout: object = _DEFAULT) -> bytes:
        """Like ``recvuntil(..., strict=True)``: raise if *delims* does not show up."""
        return self.recvuntil(delims, timeout=timeout, strict=True)

    # ------------------------------------------------------------------ interactive
    def interactive(
        self,
        prompt: str = "",
        stdin: IO[bytes] | None = None,
        stdout: IO[bytes] | None = None,
        escape: bytes = b"\x1d",
    ) -> None:
        """Connect the tube to the terminal until EOF or the escape key (Ctrl-]).

        Received bytes are written raw to *stdout*; local lines are sent as typed (the
        terminal stays in cooked mode, so line editing works as usual).
        """
        out = stdout if stdout is not None else sys.stdout.buffer
        inp = stdin if stdin is not None else sys.stdin.buffer
        log.info("Switching to interactive mode (Ctrl-] then Enter to quit)")
        if self.buffer:
            out.write(self._take(len(self.buffer)))
            out.flush()
        stop = threading.Event()

        def pump() -> None:
            while not stop.is_set():
                try:
                    data = self._recv_raw(4096, 0.1)
                except (EOFError, OSError):
                    log.info("Got EOF while reading in interactive")
                    stop.set()
                    return
                if data:
                    out.write(data)
                    out.flush()

        reader = threading.Thread(target=pump, name="hwn-interactive", daemon=True)
        reader.start()
        try:
            while not stop.is_set():
                if prompt:
                    out.write(prompt.encode())
                    out.flush()
                line = inp.readline()
                if not line:
                    break
                if escape in line:
                    break
                try:
                    self._send_raw(
                        line.replace(b"\n", self.newline) if self.newline != b"\n" else line
                    )
                except (EOFError, OSError):
                    break
        except KeyboardInterrupt:
            log.info("Interrupted")
        finally:
            stop.set()
            reader.join(timeout=1.0)

    # ------------------------------------------------------------------ lifecycle
    def close(self) -> None:
        """Close the tube. Safe to call more than once; tubes also work as context managers."""
        if not self.closed:
            self.closed = True
            self._close()

    def __enter__(self) -> Tube:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def __del__(self) -> None:
        try:
            if not self.closed:
                self.close()
        except Exception:  # pragma: no cover - interpreter shutdown
            pass
