---
description: Read a SPI flash with a clip and a debugger port with JTAG/SWD, using Flashrom and OpenOCD.
---

# 7. SPI flash and JTAG

![](../art/jtag-debugger.svg){ .hwn-lesson-art }

<div class="hwn-lesson-meta" markdown>

**Goal:** see how hwntools drives the two other classic interfaces.

**You will learn**

- `Flashrom`: read a SPI flash chip directly, verified by a double read
- `OpenOCD`: halt a CPU, read registers and memory over JTAG/SWD
- what you need in real life, and what the stand-ins here replace

**In your terminal:** `hwn learn 7` ([how](terminal.md))

</div>

!!! note "These use stand-ins"

    The built-in simulator has no SPI programmer and no debug port. In this lesson,
    hwntools talks to two small **stand-ins** for the external programs it normally drives:
    a fake `flashrom` executable and a fake OpenOCD server. The hwntools calls are the real
    ones; what comes back is canned. On real hardware you replace only the stand-in line.

## SPI flash with `Flashrom`

Dumping over `md.b` is slow and needs a working U-Boot. The faster, more reliable way is to
read the chip itself: clip a programmer such as a CH341A onto the 8-pin flash chip (board
powered off) and run [flashrom](https://flashrom.org). `Flashrom` wraps that program,
parses the detected chip, and reads the chip **twice**, comparing both reads, because a
badly seated clip gives you corrupted data that looks fine.

The stand-in prints what flashrom prints and "reads" the chip by copying your `flash.bin`
(POSIX only, because it is a script with a `#!` line):

```python title="07_spi.py"
--8<-- "docs/learn/code/07_spi.py"
```

```text title="Output"
[+] Detected Winbond W25Q128.V (16384 KiB)
[FlashChip(vendor='Winbond', name='W25Q128.V', size=16777216, bus='SPI')]
[*] Reading flash (attempt 1/3)
[+] Two reads match (sha256 7ef5b7f225393bbd)
32768 True
```

On real hardware: `pip install hwntools`, install flashrom, and write
`Flashrom("ch341a_spi")`. The real read returns the whole 16 MiB chip, not just the 32 KiB
image.

## JTAG and SWD with `OpenOCD`

JTAG (and SWD on ARM microcontrollers) is the CPU's debug port: you can stop the CPU, read
and write registers and memory, and often read out the internal flash. The usual tool is
[OpenOCD](https://openocd.org), which you start with config files for your debugger and
target. It then listens for commands on TCP port 6666, and hwntools' `OpenOCD` class talks
to that port.

`lab.OpenOCDStandIn` answers a handful of commands like OpenOCD would for a small
Cortex-M chip. A classic first read is the **vector table** at the start of flash: the
initial stack pointer and the address of the reset handler, which tells you where the
firmware's code starts.

```python title="07_jtag.py"
--8<-- "docs/learn/code/07_jtag.py"
```

```text title="Output"
Open On-Chip Debugger 0.12.0 (lab stand-in)
0x8000134
initial SP 0x20005000, reset handler 0x8000135
0001020304050607
```

The reset handler address is odd (`...135`) because Cortex-M marks Thumb code with the
lowest bit; the code itself is at `0x8000134`, where the program counter stopped.

On real hardware: run e.g. `openocd -f interface/stlink.cfg -f target/stm32f1x.cfg` and use
`OpenOCD()` with the default port. `ocd.dump(addr, size, out=...)` reads large regions, and
`flash_read_bank()` reads internal flash on the OpenOCD side, which is much faster. Many
production chips have readout protection enabled; then these reads fail, and that is a
finding too (a good one, for the vendor).

## Try it

!!! question "Try it"

    Using the same stand-in, try to write `flash.bin` back to the chip with `fr.write()`.
    What does hwntools do?

??? success "Solution"

    ```python title="07_try.py"
    --8<-- "docs/learn/code/07_try.py"
    ```

    ```text title="Output"
    refused: flash write is destructive; pass force=True after taking a backup
    ```

    Like `saveenv()` in lesson 3, `write()` and `erase()` raise `SafetyError` unless you
    pass `force=True`. With `force=True`, `write()` also verifies the chip afterwards.

[Next: Capture the flag :octicons-arrow-right-24:](08-capture-the-flag.md){ .md-button .md-button--primary }
