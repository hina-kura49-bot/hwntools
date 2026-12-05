"""Lesson 4: dump the flash (reference solution)."""

from hwntools import UBoot
from hwntools.learn.lab import FLASH_SIZE, RAM_ADDR


def solve(io):
    ub = UBoot(io)
    ub.interrupt()
    ub.run("sf probe")
    ub.run(f"sf read {RAM_ADDR:x} 0 {FLASH_SIZE:x}")
    return ub.dump(RAM_ADDR, FLASH_SIZE)
