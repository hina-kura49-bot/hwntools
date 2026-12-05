from pathlib import Path

from hwntools import UBoot
from hwntools.learn.lab import FLASH_SIZE, RAM_ADDR, device

ub = UBoot(device(corrupt_md_every=3))  # every 3rd md.b loses a character
ub.interrupt()
ub.run("sf probe")
ub.run(f"sf read {RAM_ADDR:x} 0 {FLASH_SIZE:x}")
data = ub.dump(RAM_ADDR, FLASH_SIZE, chunk=0x2000)
print(data == Path("flash.bin").read_bytes())
