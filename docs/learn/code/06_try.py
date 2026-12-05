from pathlib import Path

from hwntools import LinuxShell
from hwntools.sim import FakeLinuxShell, SimTube

ROOTFS = "flash.bin.extracted/00003400.uimage-ramdisk/tar-root"
sh = LinuxShell(SimTube(FakeLinuxShell(credentials={"root": ""}, cwd=ROOTFS)))
sh.login("root", "")

shadow = sh.read_file("etc/shadow")  # base64 over the console, md5-checked
print(shadow.decode())
Path("shadow.txt").write_bytes(shadow)
