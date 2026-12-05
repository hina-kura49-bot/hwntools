from hwntools import OpenOCD
from hwntools.learn.lab import OpenOCDStandIn

with OpenOCDStandIn() as server:  # real life: `openocd -f interface/... -f target/...`
    ocd = OpenOCD(port=server.port)
    print(ocd.version())
    ocd.halt()
    print(hex(ocd.reg("pc")))
    sp, reset = ocd.read_u32(0x08000000), ocd.read_u32(0x08000004)
    print(f"initial SP {sp:#x}, reset handler {reset:#x}")
    print(ocd.read_memory(0x08000008, 8).hex())
    ocd.close()
