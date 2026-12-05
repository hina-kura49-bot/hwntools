"""Lesson 4: dump the flash.

`io` is the console of the router, just powered on. Its firmware is in a SPI flash.
Copy the first 0x8000 bytes (32 KiB) of the flash out over the console and return them
as bytes. The checker compares a SHA-256 hash of what you return with the real image.
"""

from hwntools import UBoot
from hwntools.learn.lab import FLASH_SIZE, RAM_ADDR  # 0x8000 and 0x82000000


def solve(io):
    ub = UBoot(io)
    ub.interrupt()
    # TODO 1: wake up the flash chip: ub.run("sf probe")

    # TODO 2: copy flash -> RAM: ub.run(f"sf read {RAM_ADDR:x} 0 {FLASH_SIZE:x}")

    # TODO 3: copy RAM -> your computer over md.b and return the bytes:
    #         return ub.dump(RAM_ADDR, FLASH_SIZE)
    return None
