"""TCP client tube (ser2net, telnet consoles, network-exposed UART bridges).

The connection is made with :func:`socket.create_connection` and then handed to the Rust
core, which reads it on a background thread and writes to it without holding the GIL.
"""

from __future__ import annotations

import socket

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
        self._conn.close()
