from hwntools import LinuxShell
from hwntools.sim import FakeLinuxShell, SimTube

ROOTFS = "flash.bin.extracted/00003400.uimage-ramdisk/tar-root"

console = FakeLinuxShell(credentials={"root": ""}, cwd=ROOTFS, hostname="rx-ap100")
sh = LinuxShell(SimTube(console))

print(sh.detect())
print(sh.try_default_credentials())
print(sh.detect())

res = sh.run("cat etc/inittab")
print(res, "status:", res.status)
print(sh.run("grep -n sh etc/init.d/rcS"))
print(sh.run("ls etc/does-not-exist").status)
