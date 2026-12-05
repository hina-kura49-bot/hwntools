"""Lesson 7: SPI flash and JTAG (reference solution)."""

from hwntools import OpenOCD


def solve(port):
    ocd = OpenOCD(port=port)
    try:
        ocd.halt()
        return ocd.read_u32(0x08000004)
    finally:
        ocd.close()
