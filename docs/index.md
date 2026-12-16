---
description: >-
  hwntools is pwntools for hardware: script UART consoles, U-Boot, Linux shells, JTAG/OpenOCD,
  SPI flash and firmware triage from one Python file.
hide:
  - navigation
---

# hwntools

<div class="hwn-hero" markdown>

![A circuit board wired through a USB-UART adapter to a laptop](art/hero.svg)

<p class="hwn-tagline"><b>pwntools for hardware.</b> UART, U-Boot, JTAG, SPI flash and firmware
triage, scripted from one Python file.</p>

[Learn hwntools](learn/index.md){ .md-button .md-button--primary }
[Install](getting-started/installation.md){ .md-button }
[GitHub](https://github.com/reflex-hs/hwntools){ .md-button }

</div>

Every hardware assessment starts the same way: find the UART, stop U-Boot, dump the flash by
hand, unpack it, grep for passwords. **hwntools** turns that first day into a script, with the
same `recvuntil` / `sendline` feel as [pwntools](https://github.com/Gallopsled/pwntools), for
IoT, embedded Linux and edge-AI devices.

## Three lines

Stop U-Boot and dump the SPI flash over the serial console:

```python
from hwntools import *

ub = UBoot(serial("/dev/ttyUSB0", 115200)); ub.interrupt()    # now power-cycle the target
ub.run("sf probe; sf read 0x82000000 0x0 0x1000000")          # flash -> RAM
ub.dump(0x82000000, 0x1000000, out="flash.bin")               # RAM -> file, resumable md.b dump
```

No board on your desk yet? The [Learn](learn/index.md) track walks you through a whole
assessment of a simulated router, and the same calls run against the built-in simulator, in-process and
without any extra packages:

```python
from hwntools import UBoot
from hwntools.sim import FakeUBoot, SimTube

ub = UBoot(SimTube(FakeUBoot(memory=bytes(range(256)) * 16)))
ub.interrupt()
print(ub.printenv()["bootcmd"], ub.dump(0x80000000, 0x1000)[:16].hex())
```

## Install

```console
pip install hwntools            # core + the Reflex Rust tools (prebuilt, no Rust needed)
pip install "hwntools[serial]"  # + pyserial for real serial ports
```

Python 3.10 or newer, with a Rust core inside the wheels and no third-party Python dependencies. See
[Installation](getting-started/installation.md) for the optional external programs.

## What it covers

<div class="grid cards" markdown>

-   ![](art/uart-adapter.svg){ .hwn-icon } __Serial consoles__

    ---

    pwntools-style tubes over serial, TCP (ser2net) and processes. Auto-detect the baud rate.

    [:octicons-arrow-right-24: UART and serial](guides/serial.md)

-   ![](art/pcb.svg){ .hwn-icon } __U-Boot__

    ---

    Stop autoboot, read and audit the environment, resumable `md.b` flash dumps, one-shot
    `init=/bin/sh`.

    [:octicons-arrow-right-24: U-Boot](guides/uboot.md)

-   ![](art/router.svg){ .hwn-icon } __Linux shells__

    ---

    Classify the prompt, log in, run commands with exit codes, pull files out and push tools
    in, all over UART.

    [:octicons-arrow-right-24: Linux shell](guides/linux-shell.md)

-   ![](art/jtag-debugger.svg){ .hwn-icon } __JTAG / SWD and SPI flash__

    ---

    OpenOCD TCL RPC (halt, registers, memory, flash banks) and flashrom with double-read
    verification.

    [:octicons-arrow-right-24: OpenOCD](guides/openocd.md) ·
    [SPI flash](guides/spi-flash.md)

-   ![](art/flash-bin.svg){ .hwn-icon } __Firmware triage__

    ---

    `hwn fw analyze`: unpack with unblob / binwalk / a safe built-in extractor, then find
    credentials, open shells and weak boot settings.

    [:octicons-arrow-right-24: Firmware analysis](guides/firmware.md)

-   ![](art/laptop.svg){ .hwn-icon } __Simulator__

    ---

    A fake U-Boot and Linux shell, in-process or on a real pseudo-terminal, so you can write
    the script before the board arrives.

    [:octicons-arrow-right-24: Simulator quickstart](getting-started/simulator.md)

</div>

!!! warning "Authorized use only"

    hwntools is meant for testing devices you own or are explicitly permitted to assess.
    Flash writes and environment changes can permanently damage hardware. Read
    [Safety and legal](safety.md) before connecting anything.

## Project status

hwntools is alpha software (version 0.2). `uart`, `openocd`, `spiflash` and `tools` are
**experimental**: they are tested against simulated devices and recorded tool output, not yet
against real hardware, and their APIs may change in minor releases. See the
[changelog](changelog.md).

hwntools is built and maintained by [Reflex Hardware Security](https://reflex-hs.jp), a
hardware security assessment company for robots, drones, edge AI and IoT devices. We also make
[Reflex Atlas](https://reflex-hs.jp/en/atlas/), engagement and findings management for hardware
security teams.
