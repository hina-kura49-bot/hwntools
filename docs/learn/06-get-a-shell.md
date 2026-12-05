---
description: Log in with an empty root password and look around a Linux console from a script.
---

# 6. Get a shell

![](../art/router.svg){ .hwn-lesson-art }

<div class="hwn-lesson-meta" markdown>

**Goal:** log in on the Linux console and collect information from a script.

**You will learn**

- `LinuxShell.detect()`, `login()` and `try_default_credentials()`
- `run()`, which gives you the output **and** the exit status
- `read_file()`, to copy files out over a plain text console

**In your terminal:** `hwn learn 6` ([how](terminal.md))

</div>

## A console in front of the firmware you extracted

Lesson 5 found that `root` has an empty password. On the real board you would now let
Linux boot and log in on the serial console. Here, `FakeLinuxShell` plays that console: it
shows a `login:` prompt and then runs every command with `/bin/sh` **on your computer**,
inside the folder you give it. Pointing it at the root filesystem you unpacked in lesson 5
makes the files look like the device's.

```python title="06_shell.py"
--8<-- "docs/learn/code/06_shell.py"
```

```text title="Output"
login
[x] Trying default credentials
[+] Trying default credentials: logged in as root:<empty>
('root', '')
root
::sysinit:/etc/init.d/rcS
ttyS0::respawn:-/bin/sh
 status: 0
1:#!/bin/sh
3:telnetd -l /bin/sh

1
```

## What just happened

- `detect()` looked at the prompt and said `login`. After logging in it says `root`
  (a `#` prompt). It can also tell `user` (`$`) and `password` prompts apart.
- `try_default_credentials()` tried a short list of common embedded logins (`root` with an
  empty password comes first) and returned the pair that worked. Only use it with
  permission: failed logins are logged and may lock accounts.
- `run()` returns a string with an extra `.status`: the command's exit code (`1` for the
  missing file). It wraps each command in random markers, so echoed input, prompts and
  kernel messages never end up in the output.

!!! warning "Simulator limits"

    - Paths are **relative** (`etc/inittab`, not `/etc/inittab`): the commands run on your
      computer, and `/etc` would be your own. For the same reason, `ps`, `uname`,
      `ifconfig` or `cat /proc/...` describe your machine, not the router.
    - It needs a POSIX `/bin/sh` (Linux, macOS, or WSL on Windows).
    - On a real device, the first things to run would be `id`, `uname -a`, `cat /proc/mtd`
      (the flash partitions), `ps`, `netstat -lnp` and `ls /dev`. Same calls, same API.

## Try it

!!! question "Try it"

    Log in with `login("root", "")` and copy `etc/shadow` from the "device" to a local file
    `shadow.txt` with a single hwntools call.

??? success "Solution"

    ```python title="06_try.py"
    --8<-- "docs/learn/code/06_try.py"
    ```

    ```text title="Output"
    [x] Reading etc/shadow (79 bytes) via base64
    [+] Reading etc/shadow (79 bytes) via base64: 79 bytes
    root::19700:0:99999:7:::
    admin:$1$rx$Hq0bVhJ6Q3Q2x7mJm0bqH/:19700:0:99999:7:::
    ```

    `read_file()` picks `base64`, `hexdump` or `od` depending on what the device has, reads
    big files in `dd` chunks, and compares an MD5 checksum when `md5sum` exists. The
    `admin` hash starts with `$1$`: MD5-crypt, the weak hash fwsift reported as CRED-003.
    `upload()` does the opposite direction, to push a tool onto the device.

[Next: SPI flash and JTAG :octicons-arrow-right-24:](07-spi-and-jtag.md){ .md-button .md-button--primary }
