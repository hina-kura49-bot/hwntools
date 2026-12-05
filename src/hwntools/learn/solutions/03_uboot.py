"""Lesson 3: stop U-Boot (reference solution)."""

from hwntools import UBoot


def solve(io):
    ub = UBoot(io)
    ub.interrupt()
    ub.inject_bootargs("init=/bin/sh")
    ub.boot()
    io.recvuntil(b"Kernel command line: ")
    return io.recvline().decode().strip()
