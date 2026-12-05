from pathlib import Path

from hwntools import Flashrom, SafetyError

fr = Flashrom("ch341a_spi", flashrom=str(Path("fake-flashrom").resolve()))
try:
    fr.write("flash.bin")
except SafetyError as exc:
    print("refused:", exc)
