from hwntools import UBoot
from hwntools.learn.lab import FLASH_SIZE, RAM_ADDR, device

ub = UBoot(device())
ub.interrupt()

print(ub.run("sf probe").strip())
print(ub.run(f"sf read {RAM_ADDR:x} 0 {FLASH_SIZE:x}").strip())  # flash -> RAM
# RAM -> file, over md.b. resume=False starts a new file, so the script can be run again.
data = ub.dump(RAM_ADDR, FLASH_SIZE, out="flash.bin", resume=False)
print(len(data), data[:24])
