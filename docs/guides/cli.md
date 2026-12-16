# CLI reference

Installing hwntools puts the `hwn` command on your `PATH` (`python -m hwntools` works too). It
covers the most common one-shot jobs; everything else is a few lines of Python.

The help texts below are generated from the real argument parser when this site is built.

## Global options

<!-- hwn-help: -->

Global options go **before** the subcommand: `hwn -v uboot env ...`, `hwn --timeout 30 uboot
dump ...`. `--timeout` sets `context.timeout`, the default I/O timeout in seconds.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | success |
| `1` | `hwn fw analyze --fail-on`: a finding at or above the threshold exists; `hwn autobaud`: no output on any rate |
| `2` | an error (device, file, tool or argument), printed as `[-] ...` |
| `3` | `hwn fw analyze --fail-on`: no finding reached the threshold, but part of the image was not scanned (a missing fwsift or bootlint, no root filesystem found) |
| `130` | interrupted with Ctrl-C |

### Ports

`--port` takes a serial device (`/dev/ttyUSB0`, `COM3`), a USB selector
(`usb:VID:PID[:SERIAL]` or `usb:SERIAL`, see `hwn ports`), a
[pyserial URL](https://pyserial.readthedocs.io/en/latest/url_handlers.html)
(`rfc2217://host:port`, `socket://host:port`) or `tcp:HOST:PORT` for a raw TCP console such as
ser2net. Serial ports need `pip install "hwntools[serial]"`. `hwn console` and
`hwn uboot dump` take `--reconnect` to survive the USB adapter being replugged (see
[Survive a replug](serial.md#survive-a-replug-reconnecttrue)).

## hwn console

An interactive serial console, like `miniterm` or `picocom`, with a session log for your
report. Keys go to the target one at a time, so **Ctrl-C reaches U-Boot** instead of closing
the console. See the [console guide](console.md) for the keys and the log format.

```console
$ hwn console /dev/ttyUSB0 -b 115200 --log session.log --timestamps
$ hwn console tcp:10.0.0.5:3001 --log session.log      # ser2net
$ hwn console /dev/ttyUSB0 -b auto                     # run autobaud first
$ hwn console --sim                                    # a simulated U-Boot, no hardware
```

**Ctrl-]** quits. **Ctrl-T** then **b** sends BREAK, **h** toggles the hex view, **e** toggles
local echo, **?** lists the keys.

<!-- hwn-help: console -->

## hwn learn

An interactive tutorial on the built-in simulator: lessons, exercise files, checks, hints
and saved progress. See [Learn in your terminal](../learn/terminal.md).

```console
$ hwn learn                 # lessons and progress
$ hwn learn next            # start the next lesson
$ hwn learn check --watch   # re-check on every save
```

<!-- hwn-help: learn -->

## hwn uboot env

Print the U-Boot environment, sorted, as `key=value` lines or JSON.

```console
$ hwn uboot env --port /dev/ttyUSB0 --interrupt --json
```

With `--interrupt`, `hwn` sends the stop key (`--key`, Ctrl-C by default) until a prompt
appears: start the command, then power-cycle the target. Without it, the console must already be
sitting at a U-Boot prompt.

<!-- hwn-help: uboot env -->

## hwn ports

List the serial ports of this machine with the USB vendor/product ID and serial number of each
adapter, and the `usb:` selector that finds it again under any device name.

```console
$ hwn ports
$ hwn ports --usb --json
```

<!-- hwn-help: ports -->

## hwn uboot dump

Dump memory with `md.b` into a file. Rerun the same command after an interruption and it
resumes where the file ends (unless `--no-resume`); a file left by a dump of another address,
or a finished dump, is refused rather than continued. It only reads memory, so copy flash to RAM
first (`sf probe; sf read ...`); see the [U-Boot guide](uboot.md#dump-memory-and-flash).

```console
$ hwn uboot dump --port /dev/ttyUSB0 --addr 0x82000000 --size 0x1000000 -o spi.bin
$ hwn uboot dump --port tcp:10.0.0.5:3001 --addr 0x82000000 --size 0x1000000 -o spi.bin
```

Numbers accept any Python integer literal (`0x82000000`, `16777216`, `0o100`).

<!-- hwn-help: uboot dump -->

## hwn autobaud

Guess the baud rate of a live UART (experimental). Prints the best candidates with their score
and a sample of what was received; see [Find the baud rate](serial.md#find-the-baud-rate).

```console
$ hwn autobaud --port /dev/ttyUSB0
$ hwn autobaud --port /dev/ttyUSB0 --bauds 115200,57600,1500000 --listen --time 3
```

<!-- hwn-help: autobaud -->

## hwn hexdump

```console
$ hwn hexdump firmware.bin -s 0x40 -n 0x100
$ head -c 64 /dev/urandom | hwn hexdump -
```

Repeated lines are collapsed to `*` unless you pass `--all`.

<!-- hwn-help: hexdump -->

## hwn entropy

```console
$ hwn entropy firmware.bin --plot
$ hwn entropy firmware.bin --block 0x10000
```

Without `--plot`, one line per block: offset, entropy (0 to 8 bits per byte) and `high` (above
7.5, compressed or encrypted) or `low` (below 1.0, padding or erased flash).

<!-- hwn-help: entropy -->

## hwn sigs

```console
$ hwn sigs firmware.bin
0x00001140  uimage     uImage "Linux-4.4.60", data size 200, load 0x80008000, compression none
0x000015c1  fdt        Flattened device tree / FIT, size 91, version 17
$ hwn sigs firmware.bin --align 4 --json
```

<!-- hwn-help: sigs -->

## hwn fw unpack

Extract a firmware image with the best available backend; see
[Unpack](firmware.md#unpack).

```console
$ hwn fw unpack firmware.bin -o out/ --backend python --json
$ hwn fw unpack firmware.bin --force                  # redo an earlier unpack
$ hwn -q fw unpack firmware.bin --backend python --tree
backend: python  outdir: /work/firmware.bin.extracted  files: 13
  rootfs   00001348.uimage-ramdisk/tar-root
  kernel   00001140.uimage-kernel/kernel.bin
  dtb      000015d5.fit.dtb
  env      00000040.uboot-env.bin
  kconfig  ikconfig.config
info: U-Boot env (single, 0x1000 bytes) found at 0x40
warning: cpio: skipped unsafe member: path traversal in member name '../cpio-escape'
00001140.uimage-kernel/
  kernel.bin
  uimage-name.txt
00001348.uimage-ramdisk/
  tar-root/
    bin/
      busybox
      sh -> busybox
    etc/
      inittab
      passwd
      shadow
    sbin/
      init
  uimage-name.txt
...
```

`info:` lines are plain information; `warning:` lines are problems worth a look (missing
tools, skipped data). The output directory must be new or empty; `--force` empties it first,
but only if an earlier `hwn fw unpack` created it.

<!-- hwn-help: fw unpack -->

## hwn fw analyze

Unpack, then run fwsift and bootlint on what was found; see
[Findings with fwsift and bootlint](firmware.md#findings-with-fwsift-and-bootlint).

```console
$ hwn fw analyze firmware.bin
$ hwn fw analyze firmware.bin --json > triage.json
$ hwn fw analyze firmware.bin --fail-on high          # exit 1 on high or critical findings, 3 if not fully scanned
$ hwn fw analyze ./squashfs-root                      # an already extracted tree, scanned in place
```

<!-- hwn-help: fw analyze -->
