"""Lesson 1: talk to a UART.

`io` is the console of a simulated router that was just powered on. It prints its boot
log by itself. Return the Linux kernel command line it prints, as a str.
"""


def solve(io):
    # The board prints, among other things:
    #     Hit any key to stop autoboot:  3
    #     ...
    #     [    0.000000] Kernel command line: console=ttyS0,115200 ...
    #
    # TODO: read everything up to b"Kernel command line: " with io.recvuntil(...),
    #       then read the rest of that line with io.recvline().
    #       Return it as str without the line ending (.decode().strip()).
    return None
