"""pwntools-style console logging: ``[*] info``, ``[+] success``, ``[!] warn``, progress lines.

Messages go to ``stderr`` so that tool output on ``stdout`` stays clean. Output is filtered by
``context.log_level``.
"""

from __future__ import annotations

import logging
import os
import sys
import threading
import time
from typing import IO, Any, NoReturn

from .context import context
from .exceptions import HwnError
from .util.misc import safe_text

__all__ = ["Logger", "Progress", "log"]

_RESET = "\x1b[0m"
_COLORS = {
    "info": "\x1b[34;1m",
    "success": "\x1b[32;1m",
    "warn": "\x1b[33;1m",
    "failure": "\x1b[31;1m",
    "error": "\x1b[41;1m",
    "debug": "\x1b[31m",
    "progress": "\x1b[35;1m",
}
_SYMBOLS = {
    "info": "*",
    "success": "+",
    "warn": "!",
    "failure": "-",
    "error": "ERROR",
    "debug": "DEBUG",
    "progress": "x",
}


class Logger:
    """Small logger with pwntools' look and feel."""

    def __init__(self, stream: IO[str] | None = None) -> None:
        self._stream = stream
        self._lock = threading.Lock()

    @property
    def stream(self) -> IO[str]:
        return self._stream if self._stream is not None else sys.stderr

    @stream.setter
    def stream(self, value: IO[str] | None) -> None:
        self._stream = value

    def _color(self) -> bool:
        if os.environ.get("NO_COLOR"):
            return False
        isatty = getattr(self.stream, "isatty", None)
        return bool(isatty and isatty())

    def _prefix(self, kind: str) -> str:
        sym = _SYMBOLS[kind]
        if self._color():
            return f"[{_COLORS[kind]}{sym}{_RESET}]"
        return f"[{sym}]"

    def _emit(self, kind: str, level: int, msg: str, *args: Any) -> None:
        if level < context.log_level:
            return
        # Messages quote file names and device output: never let those drive the terminal.
        text = safe_text(msg % args if args else msg, keep="\n\t")
        with self._lock:
            self.stream.write(f"{self._prefix(kind)} {text}\n")
            self.stream.flush()

    def debug(self, msg: str, *args: Any) -> None:
        """Log at debug level (``[DEBUG]``)."""
        self._emit("debug", logging.DEBUG, msg, *args)

    def info(self, msg: str, *args: Any) -> None:
        """Log an informational message (``[*]``)."""
        self._emit("info", logging.INFO, msg, *args)

    def success(self, msg: str, *args: Any) -> None:
        """Log a success message (``[+]``)."""
        self._emit("success", logging.INFO, msg, *args)

    def failure(self, msg: str, *args: Any) -> None:
        """Log a failure message (``[-]``) without raising."""
        self._emit("failure", logging.INFO, msg, *args)

    def warn(self, msg: str, *args: Any) -> None:
        """Log a warning (``[!]``)."""
        self._emit("warn", logging.WARNING, msg, *args)

    warning = warn

    def error(self, msg: str, *args: Any) -> NoReturn:
        """Log an error and raise :class:`~hwntools.exceptions.HwnError` (like pwntools)."""
        self._emit("error", logging.ERROR, msg, *args)
        raise HwnError(msg % args if args else msg)

    def hexdump(self, data: bytes, level: int = logging.DEBUG) -> None:
        """Log a hexdump of *data* at *level* (debug by default)."""
        from .util import hexdump

        if level < context.log_level:
            return
        for line in hexdump(data).splitlines():
            self._emit("debug" if level <= logging.DEBUG else "info", level, "%s", line)

    def progress(self, msg: str, status: str = "") -> Progress:
        """Start a progress line; update it with :meth:`Progress.status`."""
        return Progress(self, msg, status)


class Progress:
    """A single status line that can be updated in place.

    On a TTY the line is rewritten; otherwise updates are rate limited to one every few
    seconds so logs stay readable.
    """

    def __init__(self, logger: Logger, msg: str, status: str = "", min_interval: float = 2.0):
        self._logger = logger
        self.msg = msg
        self._done = False
        self._last = 0.0
        self._min_interval = min_interval
        self._enabled = context.log_level <= logging.INFO
        self.status(status, force=True)

    def _write(self, kind: str, status: str, final: bool) -> None:
        if not self._enabled:
            return
        log_ = self._logger
        msg, status = safe_text(self.msg), safe_text(status)
        line = f"{log_._prefix(kind)} {msg}: {status}" if status else f"{log_._prefix(kind)} {msg}"
        with log_._lock:
            if log_._color():
                log_.stream.write("\r\x1b[2K" + line + ("\n" if final else ""))
            else:
                log_.stream.write(line + "\n")
            log_.stream.flush()

    def status(self, status: str, *args: Any, force: bool = False) -> None:
        """Update the progress line (rate-limited without a terminal unless *force*)."""
        if self._done:
            return
        text = status % args if args else status
        now = time.monotonic()
        tty = self._logger._color()
        if not force and not tty and now - self._last < self._min_interval:
            return
        self._last = now
        self._write("progress", text, final=False)

    def success(self, status: str = "Done", *args: Any) -> None:
        """Finish the progress line as successful."""
        if not self._done:
            self._done = True
            self._write("success", status % args if args else status, final=True)

    def failure(self, status: str = "Failed", *args: Any) -> None:
        """Finish the progress line as failed."""
        if not self._done:
            self._done = True
            self._write("failure", status % args if args else status, final=True)

    def __enter__(self) -> Progress:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        if exc_type is None:
            self.success()
        else:
            self.failure()


log = Logger()
"""The global :class:`Logger` instance."""
