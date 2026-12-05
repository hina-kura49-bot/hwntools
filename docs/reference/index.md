# API reference

Generated from the docstrings in the source code. `from hwntools import *` brings the most
common names into scope, like `from pwn import *` does in pwntools; everything else lives in
the submodules below.

| Module | What it does |
|---|---|
| [`hwntools`](hwntools.md) | the names exported by `from hwntools import *` |
| [`hwntools.tubes`](tubes.md) | the `Tube` API with `serial`, `remote` and `process` |
| [`hwntools.uboot`](uboot.md) | drive a U-Boot console; `md.b` and `printenv` parsers |
| [`hwntools.linux_shell`](linux_shell.md) | log in, run commands and move files over a Linux console |
| [`hwntools.uart`](uart.md) *(experimental)* | baud rate detection |
| [`hwntools.openocd`](openocd.md) *(experimental)* | OpenOCD TCL RPC client |
| [`hwntools.spiflash`](spiflash.md) *(experimental)* | flashrom wrapper |
| [`hwntools.firmware`](firmware.md) | entropy, signatures, carving, `unpack()` and `analyze()` |
| [`hwntools.tools`](tools.md) *(experimental)* | wrappers for the Reflex Rust CLIs |
| [`hwntools.sim`](sim.md) | simulated U-Boot and Linux consoles |
| [`hwntools.util`](util.md) | packing, hexdump, xor, cyclic patterns, CRCs |
| [`hwntools.context`, `hwntools.log`](context.md) | global settings and pwntools-style logging |
| [`hwntools.exceptions`](exceptions.md) | the exception hierarchy |
