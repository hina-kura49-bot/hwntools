---
description: Open the simulated board's serial console and read its boot log with recvuntil and recvline.
---

# 1. Talk to a UART

![](../art/uart-adapter.svg){ .hwn-lesson-art }

<div class="hwn-lesson-meta" markdown>

**Goal:** read the boot log of the simulated router from Python.

**You will learn**

- what a *tube* is and how to open one
- `recvuntil`, `recvline` and `recvline_contains`
- what a boot log tells you before you touch anything

**In your terminal:** `hwn learn 1` ([how](terminal.md))

</div>

## A console is just a stream of bytes

On a real board you would solder or clip a USB-UART adapter to the TX, RX and GND pins
and open the port with `serial("/dev/ttyUSB0", 115200)`. hwntools hands you back a **tube**:
an object you can read bytes from and send bytes to. TCP (`remote()`), local programs
(`process()`) and the simulator (`SimTube`) give you the same kind of object, so the code
after the first line is the same everywhere.

`lab.device()` "powers on" the simulated router and returns a `SimTube` connected to its
console. The board starts printing straight away, like a real one.

```python title="01_boot_log.py"
--8<-- "docs/learn/code/01_boot_log.py"
```

```text title="Output"
U-Boot 2020.04 (Mar 12 2024 - 10:21:07 +0000)

CPU:   Simulated ARMv7 @ 800 MHz
DRAM:  128 MiB
SF: Detected w25q128 with page size 256 Bytes, erase size 4 KiB, total 16 MiB
In:    serial
Out:   serial
Err:   serial
Net:   eth0
Hit any key to stop autoboot:
kernel cmdline: console=ttyS0,115200 root=/dev/ram0 rw
```

It takes about three seconds: that is the autoboot countdown running out.

## What just happened

- `io.recvuntil(b"Hit any key to stop autoboot:")` read everything up to and including that
  text. Reads wait for data; if the text never comes, they give up after `context.timeout`
  (10 seconds by default) and return `b""`, leaving what arrived in the buffer, just like
  pwntools. Pass `strict=True` to get an `HwnTimeoutError` instead.
- `io.recvline()` read up to the next newline.
- Everything is `bytes`. Use `.decode()` to print it.

## Reading the boot log

Even before you type anything, this log is useful:

- **`U-Boot 2020.04`**: the bootloader and its version. Old versions have known bugs.
- **`SF: Detected w25q128 ... total 16 MiB`**: there is a 16 MiB SPI flash chip. That is
  where the firmware lives, and its size is how much you would dump.
- **`Hit any key to stop autoboot`**: the boot can be interrupted. You will do that in
  lesson 3.
- **`Kernel command line: console=ttyS0,115200 ...`**: Linux uses this UART as its console
  too, so whatever Linux prints later (and maybe a login prompt) comes out of the same pins.

!!! tip "On real hardware"

    To just *watch* a console and type into it, you do not need a script:
    `hwn console /dev/ttyUSB0 -b 115200 --log session.log` opens an interactive terminal
    and keeps a log of everything the board printed (Ctrl-] quits). Try it now with
    `hwn console --sim`, and press a key within five seconds to stop the simulated autoboot.

!!! note "Simulator limit"

    The simulated board stops after printing the kernel command line. A real one would
    keep going with hundreds of kernel messages and end at a login prompt or a shell.

## Try it

!!! question "Try it"

    Power on a fresh device and print only the line that names the network interface
    (the one starting with `Net:`), using a single call. Hint: look at the tube methods
    whose names start with `recvline`.

??? success "Solution"

    `recvline_contains()` reads lines until one contains the given bytes:

    ```python title="01_try.py"
    --8<-- "docs/learn/code/01_try.py"
    ```

    ```text title="Output"
    Net:   eth0
    ```

[Next: Find the baud rate :octicons-arrow-right-24:](02-find-the-baud-rate.md){ .md-button .md-button--primary }
