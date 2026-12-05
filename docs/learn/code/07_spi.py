import stat
import sys
from pathlib import Path

from hwntools import Flashrom

# A stand-in for the flashrom program: it prints what flashrom prints and "reads"
# the chip by copying flash.bin. Real flashrom would talk to a CH341A clip instead.
fake = Path("fake-flashrom")
fake.write_text(f"""#!{sys.executable}
import shutil, sys
print('Found Winbond flash chip "W25Q128.V" (16384 kB, SPI) on ch341a_spi.')
if "-r" in sys.argv:
    shutil.copy("flash.bin", sys.argv[sys.argv.index("-r") + 1])
    print("Reading flash... done.")
""")
fake.chmod(fake.stat().st_mode | stat.S_IEXEC)

fr = Flashrom("ch341a_spi", flashrom=str(fake.resolve()))
print(fr.detect())
image = fr.read("spi-dump.bin")  # reads twice and compares
print(len(image), image == Path("flash.bin").read_bytes())
