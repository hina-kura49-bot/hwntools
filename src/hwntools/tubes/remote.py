"""TCP client tube (ser2net, telnet consoles, network-exposed UART bridges).

The connection is made with :func:`socket.create_connection` and then handed to the Rust
core, which reads it on a background thread and writes to it without holding the GIL.
"""

from __future__ import annotations

import socket
import warnings

from .. import _native
from ..log import log
from .tube import Tube

__all__ = ["remote"]


class remote(Tube):  # noqa: N801 - pwntools naming
    """Connect to *host*:*port* over TCP.

    Telnet option negotiation is not interpreted; raw ser2net ports work as-is. Set
    ``strip_telnet=True`` to drop basic IAC sequences from received data (also when a
    sequence is split across two reads).
    """

    def __init__(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        connect_timeout: float = 10.0,
        newline: bytes | None = None,
        strip_telnet: bool = False,
        quiet: bool = False,
    ) -> None:
        super().__init__(timeout=timeout, newline=newline)
        self.host = host
        self.port = port
        self.strip_telnet = strip_telnet
        self._attach(socket.create_connection((host, port), timeout=connect_timeout))
        if not quiet:
            log.info("Connected to %s:%d", host, port)

    @classmethod
    def from_socket(cls, sock: socket.socket, timeout: float | None = None) -> remote:
        """Wrap an already connected socket. The tube takes it over (it is detached from
        *sock*, which must not be used afterwards)."""
        obj = cls.__new__(cls)
        Tube.__init__(obj, timeout=timeout)
        peer = sock.getpeername()
        obj.host, obj.port = str(peer[0]), int(peer[1])
        obj.strip_telnet = False
        obj._attach(sock)
        return obj

    def _attach(self, sock: socket.socket) -> None:
        sock.setblocking(True)
        self._conn = _native.TcpConnection(sock.detach())
        self._telnet = _native.TelnetFilter()
        self._sock_dup: socket.socket | None = None

    @property
    def sock(self) -> socket.socket:
        """Deprecated: a duplicate of the connection's socket, to be removed in the next release.

        It is the same connection, so options (``setsockopt``) and ``getpeername`` work, but
        the tube reads the socket itself: reading from this one takes data away from the tube.
        Use :meth:`send` and :meth:`recv` for data. It is closed with the tube.
        """
        self._sock_dup = duplicate_socket(self._conn, self._sock_dup, "remote.sock")
        return self._sock_dup

    @staticmethod
    def _strip_iac(data: bytes) -> bytes:
        """Drop Telnet IAC sequences from one complete piece of data."""
        return _native.strip_telnet(data)

    def _recv_raw(self, numb: int, timeout: float | None) -> bytes:
        if self.closed:
            raise EOFError("connection closed")
        data = self._conn.recv(numb, timeout)
        return self._telnet.feed(data) if self.strip_telnet else data

    def _send_raw(self, data: bytes) -> None:
        if self.closed:
            raise EOFError("connection closed")
        self._conn.send(data)

    def _close(self) -> None:
        if self._sock_dup is not None:
            self._sock_dup.close()
        self._conn.close()


def duplicate_socket(
    conn: _native.TcpConnection, current: socket.socket | None, name: str
) -> socket.socket:
    """The deprecated ``.sock`` attribute: one duplicate of *conn*'s socket per owner."""
    warnings.warn(
        f"{name} is deprecated and will be removed in the next release: the connection is "
        "read in the Rust core, so reading from this socket takes data away from it. "
        "Use it only for socket options.",
        DeprecationWarning,
        stacklevel=3,
    )
    if current is None or current.fileno() == -1:
        current = socket.socket(fileno=socket.dup(conn.fileno()))
    return current
