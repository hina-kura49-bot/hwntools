---
description: >-
  Learn hardware hacking with hwntools, step by step, on a simulated router. No hardware needed.
hide:
  - toc
---

# Learn hwntools

<div class="hwn-learn-hero" markdown>

![A circuit board wired through a USB-UART adapter to a laptop](../art/hero.svg)

This track teaches the first day of a hardware assessment, one short lesson at a time:
read a serial console, find its baud rate, stop U-Boot, dump the flash, find what is wrong
in the firmware, get a shell and capture a flag. Everything runs on a **simulated router**
on your own computer, so you need no board, no soldering iron and no USB-UART adapter.

</div>

Each lesson has a goal, code you can run, the output it really prints, a small
**Try it** challenge with a hidden solution, and a link to the next lesson. Plan on
10 to 15 minutes per lesson.

## Set up once

You need Python 3.10 or newer. Make a folder for the track and install hwntools into a
virtual environment:

```console
$ mkdir hwn-learn && cd hwn-learn
$ python -m venv .venv && source .venv/bin/activate     # Windows: .venv\Scripts\activate
$ pip install hwntools
$ hwn --version
hwntools 0.3.0
```

The practice device ships with hwntools as `hwntools.learn.lab`: it builds a small
synthetic router firmware and plugs it into the simulator (`hwntools.sim`). Every lesson
starts with `from hwntools.learn.lab import ...`; there is nothing else to download.

!!! tip "Prefer the terminal? `hwn learn`"

    The same lessons run as an interactive terminal tutorial with exercise files, automatic
    checks, hints and saved progress: `pip install hwntools && hwn learn`.
    See [Learn in your terminal](terminal.md).

??? info "What is real and what is lab scaffolding?"

    The consoles, prompts and timing come from hwntools' own simulator
    (`FakeUBoot`, `FakeLinuxShell`, `SimTube`), and every `UBoot`, `LinuxShell`, `autobaud`,
    `firmware`, `Flashrom` and `OpenOCD` call in the lessons is the real library code you
    would run against a board. `hwntools.learn.lab`
    ([source](https://github.com/reflex-hs/hwntools/blob/main/src/hwntools/learn/lab.py))
    only adds what the simulator does not have: a firmware image to find things in, an
    `sf read` command, a "loose cable", a console that garbles text at the wrong baud rate,
    and stand-ins for the `flashrom` and OpenOCD programs. The lessons say each time when a
    stand-in is used.

Save each code block under the file name shown in its title and run it with
`python <name>.py` from the same folder. The lessons build on each other's files (lesson 4
writes `flash.bin`, lesson 5 unpacks it, lesson 6 explores the result), so do them in order.

## Lessons

<div class="grid cards" markdown>

-   ![](../art/shield-lock.svg){ .hwn-icon } __0. Before you start__

    ---

    What hardware hacking is, the usual attack path, and the rules: authorization and
    not bricking things.

    [:octicons-arrow-right-24: Start here](00-before-you-start.md)

-   ![](../art/uart-adapter.svg){ .hwn-icon } __1. Talk to a UART__

    ---

    Open the board's serial console and read its boot log with `recvuntil` and `recvline`.

    [:octicons-arrow-right-24: Lesson 1](01-talk-to-a-uart.md)

-   ![](../art/laptop.svg){ .hwn-icon } __2. Find the baud rate__

    ---

    Garbage on the console? Let `autobaud()` try the common rates and score the output.

    [:octicons-arrow-right-24: Lesson 2](02-find-the-baud-rate.md)

-   ![](../art/pcb.svg){ .hwn-icon } __3. Stop U-Boot__

    ---

    Interrupt autoboot, read the environment and change the kernel command line in RAM.

    [:octicons-arrow-right-24: Lesson 3](03-stop-u-boot.md)

-   ![](../art/flash-bin.svg){ .hwn-icon } __4. Dump the flash__

    ---

    Copy the SPI flash out over the console with `md.b`, survive a loose wire and resume.

    [:octicons-arrow-right-24: Lesson 4](04-dump-the-flash.md)

-   ![](../art/flash-bin.svg){ .hwn-icon } __5. Analyze the firmware__

    ---

    Unpack the dump, find a forgotten `init=/bin/sh`, and run `hwn fw analyze`.

    [:octicons-arrow-right-24: Lesson 5](05-analyze-the-firmware.md)

-   ![](../art/router.svg){ .hwn-icon } __6. Get a shell__

    ---

    Log in with an empty root password and look around a Linux console from a script.

    [:octicons-arrow-right-24: Lesson 6](06-get-a-shell.md)

-   ![](../art/jtag-debugger.svg){ .hwn-icon } __7. SPI flash and JTAG__

    ---

    The same work with a flash clip and a debugger: `Flashrom` and `OpenOCD`.

    [:octicons-arrow-right-24: Lesson 7](07-spi-and-jtag.md)

-   ![](../art/hero.svg){ .hwn-icon } __8. Capture the flag__

    ---

    A locked-down board hides a flag. Put everything together and get it out.

    [:octicons-arrow-right-24: Lesson 8](08-capture-the-flag.md)

</div>

When you finish, the [guides](../guides/serial.md) cover each topic in depth and the
[API reference](../reference/index.md) lists every function.
