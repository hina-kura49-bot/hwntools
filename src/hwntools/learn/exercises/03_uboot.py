"""Lesson 3: stop U-Boot.

`io` is the console of a router that was just powered on; it waits 3 seconds for a key
before it boots Linux. Stop autoboot, add `init=/bin/sh` to the kernel command line for
this one boot (RAM only, never saveenv), boot, and return the kernel command line the
board prints, as a str.

Want to try it by hand first? Run `hwn learn console`.
"""

from hwntools import UBoot


def solve(io):
    ub = UBoot(io)
    # TODO 1: stop autoboot. ub.interrupt() sends Ctrl-C until the U-Boot prompt appears.

    # TODO 2: add init=/bin/sh to bootargs: ub.inject_bootargs("init=/bin/sh")

    # TODO 3: boot with ub.boot(), then read the line after b"Kernel command line: "
    #         (like lesson 1) and return it as str.
    return None
