from hwntools import UBoot
from hwntools.learn.lab import device

ub = UBoot(device())
ub.interrupt()  # spam Ctrl-C until a U-Boot prompt appears

print(ub.version())
env = ub.printenv()
for key in ("bootcmd", "bootargs", "bootdelay"):
    print(f"{key:9} = {env[key]}")
