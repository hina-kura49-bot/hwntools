---
description: A locked-down simulated board hides a flag. Stop it, dump it, unpack it and find the flag.
---

# 8. Capture the flag

![](../art/hero.svg){ .hwn-lesson-art }

<div class="hwn-lesson-meta" markdown>

**Goal:** use everything from lessons 1 to 5 on a board you have not seen before.

**You will practise**

- stopping a U-Boot that ignores Ctrl-C
- reading the boot setup to find the firmware
- dumping, unpacking and searching for a hidden string

**In your terminal:** `hwn learn 8` ([how](terminal.md))

</div>

## The board

`lab.ctf_device()` is a different unit of the same router. The vendor tightened it a bit:

- Autoboot **only stops for a vendor string**. Ctrl-C does nothing. The usual suspects are in
  `lab.STOP_STRING_CANDIDATES`; one of them works.
- The firmware is **not** at the same place in flash as before.
- Somewhere in the firmware is a flag of the form `FLAG{...}`. It may not be stored in
  plain text.

Check your answer with `lab.check_flag("FLAG{...}")`, which returns `True` for the right
flag (it compares hashes, so reading the lab source will not spoil it).

## Start here

```python title="08_start.py"
--8<-- "docs/learn/code/08_start.py"
```

```text title="Output"
[x] Interrupting U-Boot autoboot
[-] Interrupting U-Boot autoboot: Failed
no prompt: no U-Boot prompt within 3s; last output: ...
```

Each failed attempt lets the board boot, so every guess needs a fresh power-on
(`ctf_device()` again), just like on real hardware.

## Hints

??? tip "Hint 1: the stop string"

    `interrupt()` takes `key=`: the bytes it sends repeatedly. Loop over
    `STOP_STRING_CANDIDATES`, power on a fresh device for each, and catch `HwnTimeoutError`.

??? tip "Hint 2: where is the firmware?"

    Lesson 3: `bootcmd` says which flash offset and length `sf read` copies to RAM.

??? tip "Hint 3: the flag is not in plain text"

    Lesson 5 gave you `firmware.unpack()`. Walk the root filesystem, and for each file try
    both a plain search for `FLAG{` and decoding long base64-looking strings.

## Solution

??? success "Full solution"

    ```python title="08_solution.py"
    --8<-- "docs/learn/code/08_solution.py"
    ```

    ```text title="Output"
    [x] Interrupting U-Boot autoboot
    [-] Interrupting U-Boot autoboot: Failed
    not 'stop'
    [x] Interrupting U-Boot autoboot
    [-] Interrupting U-Boot autoboot: Failed
    not 'tpl'
    [x] Interrupting U-Boot autoboot
    [-] Interrupting U-Boot autoboot: Failed
    not 'xyz'
    [x] Interrupting U-Boot autoboot
    [+] Interrupting U-Boot autoboot: got prompt b'=> '
    stop string: 'rxlab'
    sf probe; sf read 0x82000000 0x40000 0x8000; bootm 0x82003000
    [x] Dumping 0x8000 bytes from 0x82000000
    [+] Dumping 0x8000 bytes from 0x82000000: 32768 bytes
    [*] Unpacking ctf.bin with the built-in extractor
    [+] Unpacked with python: 16 files, 1 rootfs, 1 kernel(s), 0 dtb(s), 2 env candidate(s)
    usr/share/rx/support.txt -> FLAG{st0p_dump_unp4ck_gr3p} True
    ```

    The flag was base64-encoded inside a "support code" in `usr/share/rx/support.txt`.
    `root/.ash_history` (`rm /root/flag.txt`) was a decoy: deleted files are gone from this
    image. On real firmware the same search finds API keys, cloud credentials and private
    keys, which is exactly what fwsift automates.

## What next

You have done a whole first day of a hardware assessment, as a script. From here:

- the [guides](../guides/serial.md) go deeper into each topic (serial over TCP, U-Boot
  prompts and stop keys, file uploads, flash writes, firmware backends);
- the [simulator quickstart](../getting-started/simulator.md) shows how to run the same
  scripts over a real pseudo-terminal, and how to write your own simulated device;
- the [CLI reference](../guides/cli.md) lists every `hwn` command.

When you move to real hardware, re-read [Safety and legal](../safety.md) first.
