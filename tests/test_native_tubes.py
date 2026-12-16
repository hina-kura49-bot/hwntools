"""Behaviour that comes with the Rust tube engine (receive buffer, Telnet filter, transports)."""

from __future__ import annotations

import socket
import threading
import time

import pytest

from hwntools import cyclic, cyclic_find, remote
from hwntools.sim import SimDevice, SimTube


def test_strip_telnet_sequence_split_across_reads() -> None:
    """Issue #49: an IAC sequence cut in two by the network is still removed."""
    srv = socket.create_server(("127.0.0.1", 0))
    pieces = [b"ab\xff", b"\xfb", b"\x01cd\xff\xfa\x18", b"\x01\xff", b"\xf0ef\xff", b"\xff\n"]

    def serve() -> None:
        conn, _ = srv.accept()
        with conn:
            for p in pieces:
                conn.sendall(p)
                time.sleep(0.05)  # separate reads on the client

    threading.Thread(target=serve, daemon=True).start()
    r = remote("127.0.0.1", srv.getsockname()[1], strip_telnet=True, timeout=5, quiet=True)
    try:
        assert r.recvline() == b"abcdef\xff\n"
    finally:
        r.close()
        srv.close()


def test_receive_buffer_acts_like_bytes() -> None:
    t = SimTube(SimDevice(), timeout=0.05)
    try:
        assert not t.buffer
        t.unrecv(b"hello world")
        assert t.buffer == b"hello world"
        assert t.buffer == bytearray(b"hello world")
        assert t.buffer != b"other"
        assert len(t.buffer) == 11
        assert bytes(t.buffer) == b"hello world"
        assert b"o w" in t.buffer
        assert ord("h") in t.buffer
        assert t.buffer[-5:] == b"world"
        assert t.buffer[0] == ord("h")
        assert "hello world" in repr(t.buffer)
        assert t.recvuntil(b" ") == b"hello "
        assert t.buffer == b"world"
    finally:
        t.close()


def test_remote_from_socket_takes_the_socket_over() -> None:
    srv = socket.create_server(("127.0.0.1", 0))
    c = socket.create_connection(srv.getsockname())
    s, _ = srv.accept()
    r = remote.from_socket(c, timeout=1)
    try:
        assert c.fileno() == -1  # detached: the tube owns it now
        r.send(b"ping\n")
        assert s.recv(16) == b"ping\n"
        s.close()
        with pytest.raises(EOFError):
            r.recvn(1, timeout=2)
    finally:
        r.close()
        srv.close()


def test_cyclic_edge_cases() -> None:
    assert cyclic(alphabet=b"a", n=4) == b"a"  # crashed with IndexError before
    assert cyclic(alphabet=b"", n=2) == b""
    with pytest.raises(ValueError, match="exceeds the maximum 0"):
        cyclic(1, alphabet=b"")
    with pytest.raises(ValueError):
        cyclic_find(b"")
    seq = cyclic(alphabet=b"abc", n=3)
    assert cyclic_find(seq[5:7], alphabet=b"abc", n=3) == -1  # shorter than n: not a window
    assert cyclic_find(seq[5:8], alphabet=b"abc", n=3) == 5


def test_remote_sock_is_a_deprecated_handle_on_the_same_connection() -> None:
    """``remote.sock`` stays for one release: a duplicate of the tube's socket, for options."""
    srv = socket.create_server(("127.0.0.1", 0))
    r = remote("127.0.0.1", srv.getsockname()[1], timeout=2, quiet=True)
    s, _ = srv.accept()
    try:
        with pytest.warns(DeprecationWarning, match="remote.sock"):
            sock = r.sock
        assert sock.getpeername() == srv.getsockname()
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        assert sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY) != 0
        with pytest.warns(DeprecationWarning, match="remote.sock"):
            assert r.sock is sock  # one duplicate per tube
        r.send(b"still works\n")  # the tube keeps its own handle
        assert s.recv(32) == b"still works\n"
    finally:
        r.close()
    assert sock.fileno() == -1  # closed with the tube
    assert s.recv(1) == b""  # and the peer sees the end of the connection
    s.close()
    srv.close()


def test_openocd_sock_is_a_deprecated_handle_on_the_same_connection() -> None:
    from hwntools.openocd import OpenOCD

    srv = socket.create_server(("127.0.0.1", 0))
    c = OpenOCD(port=srv.getsockname()[1], timeout=2)
    s, _ = srv.accept()
    try:
        with pytest.warns(DeprecationWarning, match="OpenOCD.sock"):
            sock = c.sock
        assert sock.getpeername() == srv.getsockname()
    finally:
        c.close()
    assert sock.fileno() == -1
    assert s.recv(1) == b""
    s.close()
    srv.close()
