from pathlib import Path

from hwntools import UBoot
from hwntools.learn.lab import FLASH_SIZE, RAM_ADDR, device


def connect(**kwargs):
    ub = UBoot(device(**kwargs))
    ub.interrupt()
    ub.run("sf probe")
    ub.run(f"sf read {RAM_ADDR:x} 0 {FLASH_SIZE:x}")
    return ub


# First attempt (a new file): the jumper wire falls off after three md.b commands.
ub = connect(unplug_after_md=3)
try:
    ub.dump(RAM_ADDR, FLASH_SIZE, out="flash2.bin", resume=False)
except EOFError as exc:
    print("connection lost:", exc)

# Second attempt: same call, same file. It continues where it stopped.
ub = connect()
data = ub.dump(RAM_ADDR, FLASH_SIZE, out="flash2.bin")
print(data == Path("flash.bin").read_bytes())
