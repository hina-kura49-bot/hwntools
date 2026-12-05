"""Lesson 7: SPI flash and JTAG.

An OpenOCD server is attached over JTAG to a Cortex-M chip and listens on TCP `port`
(on 127.0.0.1). A Cortex-M flash starts with its vector table at 0x08000000:
the first 32-bit word is the initial stack pointer, the second one the address of the
reset handler (the first code that runs). Return the reset handler address as an int.
The checker uses a different chip every run.
"""

from hwntools import OpenOCD


def solve(port):
    ocd = OpenOCD(port=port)
    try:
        ocd.halt()
        # TODO: read the 32-bit word at 0x08000004 with ocd.read_u32(...) and return it.
        return None
    finally:
        ocd.close()
