import base64
import contextlib
import re
import shutil

from hwntools import HwnTimeoutError, UBoot, firmware
from hwntools.learn.lab import RAM_ADDR, STOP_STRING_CANDIDATES, check_flag, ctf_device

# 1. Find the stop string: one fresh power-on per guess.
for key in STOP_STRING_CANDIDATES:
    ub = UBoot(ctf_device())
    try:
        ub.interrupt(key=key, timeout=3)
        print("stop string:", repr(key))
        break
    except HwnTimeoutError:
        print("not", repr(key))

# 2. Read the env to learn where the image lives, then dump it.
env = ub.printenv()
print(env["bootcmd"])
m = re.search(r"sf read \S+ (0x[0-9a-f]+) (0x[0-9a-f]+)", env["bootcmd"])
off, size = int(m.group(1), 16), int(m.group(2), 16)
ub.run("sf probe")
ub.run(f"sf read {RAM_ADDR:x} {off:x} {size:x}")
ub.dump(RAM_ADDR, size, out="ctf.bin", resume=False)

# 3. Unpack, then grep every file for a flag, in plain text or base64.
shutil.rmtree("ctf.bin.extracted", ignore_errors=True)
rootfs = firmware.unpack("ctf.bin", backend="python").rootfs[0]
for path in sorted(p for p in rootfs.rglob("*") if p.is_file()):
    data = path.read_bytes()
    candidates = re.findall(rb"FLAG\{[^}]*\}", data)
    for token in re.findall(rb"[A-Za-z0-9+/]{16,}={0,2}", data):
        with contextlib.suppress(ValueError):
            candidates += re.findall(rb"FLAG\{[^}]*\}", base64.b64decode(token))
    for flag in candidates:
        print(path.relative_to(rootfs), "->", flag.decode(), check_flag(flag.decode()))
