---
description: Copy the SPI flash out over the serial console with md.b, survive a loose wire and resume.
---

# 4. Dump the flash

![](../art/flash-bin.svg){ .hwn-lesson-art }

<div class="hwn-lesson-meta" markdown>

**Goal:** get the firmware off the board into a file, using nothing but the console.

**You will learn**

- the `sf read` + `md.b` technique
- `UBoot.dump()` and its retries
- resuming a dump that broke halfway

**In your terminal:** `hwn learn 4` ([how](terminal.md))

</div>

## Flash to RAM, RAM to file

U-Boot cannot send a file to you, but it can print memory as hex with `md.b`. So the
classic way to dump a flash chip over a console is:

1. `sf probe` and `sf read <ram> <offset> <length>`: copy the flash into RAM;
2. `md.b <ram> <length>`: print that RAM as hex, chunk by chunk, and turn the hex back into
   bytes on your side.

You learned in lesson 3 that this board's firmware is the first `0x8000` bytes of the
flash (`sf read 0x82000000 0x0 0x8000`). `UBoot.dump()` does step 2 for you, with progress,
retries and a file it appends to as it goes.

```python title="04_dump.py"
--8<-- "docs/learn/code/04_dump.py"
```

```text title="Output"
[x] Interrupting U-Boot autoboot
[+] Interrupting U-Boot autoboot: got prompt b'=> '
SF: Detected w25q128 with page size 256 Bytes, erase size 4 KiB, total 16 MiB
device 0 offset 0x0, size 0x8000
SF: 32768 bytes @ 0x0 Read: OK
[x] Dumping 0x8000 bytes from 0x82000000
[+] Dumping 0x8000 bytes from 0x82000000: 32768 bytes
32768 b'RX-AP100 boot stub (lab)'
```

You now have `flash.bin`. Keep it: the next two lessons use it.

!!! note "Simulator limit"

    The built-in `FakeUBoot` has no `sf` command; `hwntools.learn.lab` adds a minimal one. The image is
    only 32 KiB so the lesson runs in a second. A real 16 MiB flash over a 115200-baud
    console takes hours with `md.b` (each byte travels as about four characters), which is
    why the next part matters, and why lesson 7 shows faster ways.

## When the wire comes loose

Long dumps break: a jumper wire slips, the adapter resets, the laptop sleeps. `dump()`
writes every chunk to the file as soon as it arrives, and when the file already holds part
of the dump it **continues from the end of the file**. `lab.device(unplug_after_md=3)`
simulates a cable that falls off after three `md.b` commands.

```python title="04_resume.py"
--8<-- "docs/learn/code/04_resume.py"
```

```text title="Output"
[x] Interrupting U-Boot autoboot
[+] Interrupting U-Boot autoboot: got prompt b'=> '
[x] Dumping 0x8000 bytes from 0x82000000
[!] md.b at 0x82003000 failed (md.b output has 0 bytes, expected 4096), retry 1/3
[-] Dumping 0x8000 bytes from 0x82000000: Failed
connection lost: device closed
[x] Interrupting U-Boot autoboot
[+] Interrupting U-Boot autoboot: got prompt b'=> '
[*] Resuming dump at offset 0x3000 (12288 bytes on disk)
[x] Dumping 0x8000 bytes from 0x82000000
[+] Dumping 0x8000 bytes from 0x82000000: 32768 bytes
True
```

## What just happened

- Three chunks of `0x1000` bytes (the default `chunk`) reached the file before the console
  went silent. The fourth `md.b` came back empty, `dump()` retried, and then the closed
  console raised `EOFError`.
- The second run used the **same call with the same file name**. hwntools saw 12288 bytes
  on disk and asked only for the rest. The final file matches the clean dump from before.
- While the dump runs, `flash2.bin.hwn-dump.json` next to it records the address and size,
  and it is deleted when the dump is complete. A dump only resumes a file whose record
  shows the same address, so a `flash2.bin` left over from another dump is refused instead
  of being continued into a mix of the two. That is also why both scripts pass
  `resume=False` to their first dump: you can run them again.
- Pass `resume=False` to start over, and remember that resuming only makes sense if the
  RAM still holds the same data: after a power cycle, redo the `sf read` first, as
  `connect()` does here.

## Try it

!!! question "Try it"

    Real serial lines drop characters. `device(corrupt_md_every=3)` damages every third
    `md.b` output. Dump the image from such a device with `chunk=0x2000` and check that the
    result is still identical to `flash.bin`.

??? success "Solution"

    ```python title="04_try.py"
    --8<-- "docs/learn/code/04_try.py"
    ```

    ```text title="Output"
    [x] Interrupting U-Boot autoboot
    [+] Interrupting U-Boot autoboot: got prompt b'=> '
    [x] Dumping 0x8000 bytes from 0x82000000
    [!] md.b at 0x82004000 failed (md.b address jump: expected 0x82004000, got 0x82004010), retry 1/3
    [+] Dumping 0x8000 bytes from 0x82000000: 32768 bytes
    True
    ```

    The parser checks every `md.b` line's address and byte count. A damaged line fails the
    whole chunk, which is read again (up to `retries=3` times), so bad bytes never reach
    the file.

[Next: Analyze the firmware :octicons-arrow-right-24:](05-analyze-the-firmware.md){ .md-button .md-button--primary }
