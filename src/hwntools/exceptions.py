"""Exception hierarchy used across hwntools."""

from __future__ import annotations

__all__ = [
    "BufferLimitError",
    "HwnError",
    "HwnTimeoutError",
    "ParseError",
    "ReconnectedError",
    "SafetyError",
    "ToolNotFoundError",
]


class HwnError(Exception):
    """Base class for every error raised by hwntools."""


class HwnTimeoutError(HwnError, TimeoutError):
    """An expected response did not arrive in time."""


class ParseError(HwnError, ValueError):
    """Device output could not be parsed."""


class BufferLimitError(HwnError):
    """A peer sent more unread data than a receive buffer may hold (``Tube.max_buffer``)."""


class SafetyError(HwnError):
    """A destructive operation was requested without ``force=True``."""


class ToolNotFoundError(HwnError, FileNotFoundError):
    """A required external program (flashrom, binwalk, ...) is not on PATH."""


class ReconnectedError(HwnError):
    """A tube opened with ``reconnect=True`` lost its port and reopened it.

    Raised from the read or write that noticed the disconnect, once the port is open again,
    so that callers know that bytes in flight may have been lost and can resynchronise
    (:meth:`hwntools.UBoot.dump` does this by itself). The tube stays usable.

    Attributes:
        port: the device path the tube is connected to now (it may have changed).
        old_port: the device path that went away.
    """

    def __init__(self, message: str, port: str = "", old_port: str = "") -> None:
        super().__init__(message)
        self.port = port
        self.old_port = old_port
