"""Lesson 8: capture the flag (reference solution)."""

import base64
import contextlib
import re

from hwntools import HwnTimeoutError, UBoot, firmware
from hwntools.learn import lab


def solve():
    # 1. Find the stop string: one fresh power-on per guess.
    for key in lab.STOP_STRING_CANDIDATES:
        ub = UBoot(lab.ctf_device())
        try:
            ub.interrupt(key=key, timeout=3)
            break
        except HwnTimeoutError:
            continue
    # 2. bootcmd says where the image is in flash; copy it to RAM and dump it.
    bootcmd = ub.printenv()["bootcmd"]
    m = re.search(r"sf read \S+ (0x[0-9a-f]+) (0x[0-9a-f]+)", bootcmd)
    off, size = int(m.group(1), 16), int(m.group(2), 16)
    ub.run("sf probe")
    ub.run(f"sf read {lab.RAM_ADDR:x} {off:x} {size:x}")
    ub.dump(lab.RAM_ADDR, size, out="ctf.bin", resume=False)
    # 3. Unpack, then look for FLAG{...} in every file, as text or inside base64.
    rootfs = firmware.unpack("ctf.bin", "ctf.extracted", backend="python").rootfs[0]
    for path in sorted(p for p in rootfs.rglob("*") if p.is_file()):
        data = path.read_bytes()
        candidates = re.findall(rb"FLAG\{[^}]*\}", data)
        for token in re.findall(rb"[A-Za-z0-9+/]{16,}={0,2}", data):
            with contextlib.suppress(ValueError):
                candidates += re.findall(rb"FLAG\{[^}]*\}", base64.b64decode(token))
        for flag in candidates:
            if lab.check_flag(flag.decode()):
                return flag.decode()
    return None
