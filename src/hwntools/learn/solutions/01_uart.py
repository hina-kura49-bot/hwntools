"""Lesson 1: talk to a UART (reference solution)."""


def solve(io):
    io.recvuntil(b"Kernel command line: ")
    return io.recvline().decode().strip()
