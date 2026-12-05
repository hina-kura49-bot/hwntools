<p align="center">
  <img src="docs/art/hero.svg" alt="A circuit board wired through a USB-UART adapter to a laptop" width="760">
</p>

<h1 align="center">hwntools</h1>

<p align="center">
  <b>pwntools for hardware.</b><br>
  UART, U-Boot, JTAG, SPI flash and firmware triage, scripted from one Python file.
</p>

<p align="center">
  <a href="https://pypi.org/project/hwntools/"><img src="https://img.shields.io/pypi/v/hwntools?color=5b4ddb&label=PyPI" alt="PyPI"></a>
  <a href="https://pypi.org/project/hwntools/"><img src="https://img.shields.io/pypi/pyversions/hwntools?color=5b4ddb" alt="Python versions"></a>
  <a href="https://github.com/reflex-hs/hwntools/actions/workflows/ci.yml"><img src="https://github.com/reflex-hs/hwntools/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/reflex-hs/hwntools/actions/workflows/codeql.yml"><img src="https://github.com/reflex-hs/hwntools/actions/workflows/codeql.yml/badge.svg" alt="CodeQL"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/reflex-hs/hwntools"><img src="https://api.scorecard.dev/projects/github.com/reflex-hs/hwntools/badge" alt="OpenSSF Scorecard"></a>
  <a href="https://hwntools.reflex-hs.jp"><img src="https://img.shields.io/badge/docs-hwntools.reflex--hs.jp-5b4ddb" alt="Documentation"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/reflex-hs/hwntools?color=17172b" alt="MIT license"></a>
  <img src="https://img.shields.io/badge/core-zero%20dependencies-17172b" alt="Zero dependencies">
  <a href="https://github.com/reflex-hs/hwntools/discussions"><img src="https://img.shields.io/github/discussions/reflex-hs/hwntools?color=17172b" alt="GitHub Discussions"></a>
</p>

<p align="center">
  <a href="https://hwntools.reflex-hs.jp"><b>Documentation</b></a> ·
  <a href="#install"><b>Install</b></a> ·
  <a href="#quickstart"><b>Quickstart</b></a> ·
  <a href="#try-everything-without-hardware"><b>Simulator</b></a> ·
  <a href="#learn-in-your-terminal"><b>Learn</b></a> ·
  <a href="#safety"><b>Safety</b></a> ·
  <a href="https://reflex-hs.jp"><b>Reflex Hardware Security</b></a>
</p>

---

Every hardware assessment starts the same way: find the UART, stop U-Boot, dump the flash by
hand, unpack it, grep for passwords. **hwntools** turns that first day into a script, with the
same `recvuntil` / `sendline` feel as pwntools, for IoT, embedded Linux and edge-AI devices.

Stop U-Boot and dump the SPI flash over the serial console, in three lines:

```python
from hwntools import *

ub = UBoot(serial("/dev/ttyUSB0", 115200)); ub.interrupt()    # now power-cycle the target
ub.run("sf probe; sf read 0x82000000 0x0 0x1000000")          # flash -> RAM
ub.dump(0x82000000, 0x1000000, out="flash.bin")               # RAM -> file, resumable md.b dump
```

No board on your desk yet? The same calls run against the built-in simulator, in-process and
without any extra packages:

```python
from hwntools import UBoot
from hwntools.sim import FakeUBoot, SimTube

ub = UBoot(SimTube(FakeUBoot(memory=bytes(range(256)) * 16)))
ub.interrupt()
print(ub.printenv()["bootcmd"], ub.dump(0x80000000, 0x1000)[:16].hex())
```

<p align="center">
  <img src="https://raw.githubusercontent.com/reflex-hs/hwntools/main/docs/assets/demo.gif" alt="hwn fw analyze unpacking a firmware image and listing findings" width="820">
</p>

## What it covers

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/art/uart-adapter.svg" width="96" align="right" alt=""><b>Serial consoles</b><br>
      pwntools-style tubes over serial, TCP (ser2net) and processes. Auto-detect the baud rate.
    </td>
    <td width="50%" valign="top">
      <img src="docs/art/pcb.svg" width="96" align="right" alt=""><b>U-Boot</b><br>
      Stop autoboot, read and audit the environment, resumable <code>md.b</code> flash dumps, one-shot <code>init=/bin/sh</code>.
    </td>
  </tr>
  <tr>
    <td valign="top">
      <img src="docs/art/router.svg" width="96" align="right" alt=""><b>Linux shells</b><br>
      Classify the prompt, log in, run commands with exit codes, pull files out and push tools in, all over UART.
    </td>
    <td valign="top">
      <img src="docs/art/jtag-debugger.svg" width="96" align="right" alt=""><b>JTAG / SWD and SPI flash</b><br>
      OpenOCD TCL RPC (halt, registers, memory, flash banks) and flashrom with double-read verification.
    </td>
  </tr>
  <tr>
    <td valign="top">
      <img src="docs/art/flash-bin.svg" width="96" align="right" alt=""><b>Firmware triage</b><br>
      <code>hwn fw analyze</code>: unpack with unblob / binwalk / a safe built-in extractor, then find credentials, open shells and weak boot settings.
    </td>
    <td valign="top">
      <img src="docs/art/laptop.svg" width="96" align="right" alt=""><b>Simulator</b><br>
      A fake U-Boot and Linux shell on a real pseudo-terminal, so you can write the script before the board arrives.
    </td>
  </tr>
</table>

<p align="center">
  <sub><b>UART</b> → <b>U-Boot</b> → <b>flash dump</b> → <b>unpack</b> → <b>findings</b>, &nbsp;in one script or one <code>hwn</code> command.</sub>
</p>

> [!WARNING]
> **Authorized use only.** hwntools is meant for testing devices you own or are explicitly
> permitted to assess. Flash writes and environment changes can permanently damage
> hardware. Read the [Safety](#safety) section before connecting anything.

## Learn in your terminal

New to hardware hacking? `hwn learn` is an interactive tutorial in the spirit of rustlings
and vimtutor: nine short lessons on a simulated router (read a UART, find the baud rate,
stop U-Boot, dump the flash, analyze the firmware, get a shell, JTAG, and a final CTF).
Each lesson creates an exercise file with TODOs, and `hwn learn check` grades it against
the simulator. No hardware, no network.

```console
pip install hwntools && hwn learn
```

<p align="center">
  <img src="https://raw.githubusercontent.com/reflex-hs/hwntools/main/docs/assets/learn.gif" alt="hwn learn: the lesson list, lesson 1 and a passing check" width="820">
</p>

The same lessons, with more detail, are on the [Learn](https://hwntools.reflex-hs.jp/learn/)
pages of the documentation.

## Install

```console
pip install hwntools            # core: zero third-party dependencies
pip install "hwntools[serial]"  # + pyserial for real serial ports
pip install "hwntools[tools]"   # + prebuilt Rust tools (fwsift, bootlint, ...)
```

Python 3.10 or newer. The core (tubes over TCP/processes, U-Boot/Linux helpers, OpenOCD,
firmware analysis, util) imports without any extra packages.

| Extra | Pulls in | Needed for |
|---|---|---|
| `serial` | `pyserial` | `serial()` / `serialtube`, `hwn uboot ...`, `hwn autobaud`, `hwn console` on a port |
| `all` | `pyserial` | everything that is pip-installable and light |
| `dev` | pytest, ruff, mypy, build, twine, ... | development |
| `docs` | MkDocs Material, mkdocstrings | building the [documentation site](https://hwntools.reflex-hs.jp) |

External programs are optional and used when present: `flashrom`, `openocd` (you run it),
`unblob` (native or Docker image), `binwalk`, `unsquashfs`, `ubireader_extract_files`,
`jefferson`, and the Reflex Rust tools (see below).

## Quickstart

### Interrupt U-Boot and dump flash over UART

```python
from hwntools import *

io = serial("/dev/ttyUSB0", 115200)        # or remote("ser2net-host", 3001)
ub = UBoot(io)
ub.interrupt(key=b"\x03", timeout=60)       # spam Ctrl-C until "=> " (power-cycle now)
print(ub.version())

env = ub.printenv()
ub.run("sf probe 0")
ub.run("sf read 0x82000000 0x0 0x1000000", timeout=120)
ub.dump(0x82000000, 0x1000000, out="spi.bin", chunk=0x1000)   # Ctrl-C and rerun to resume
```

Get a root shell on the next boot (RAM only, nothing is saved):

```python
ub.inject_bootargs("init=/bin/sh", boot=True)
```

The same from the command line:

```console
$ hwn uboot env  --port /dev/ttyUSB0 --interrupt --json
$ hwn uboot dump --port /dev/ttyUSB0 --addr 0x82000000 --size 0x1000000 -o spi.bin
$ hwn uboot dump --port tcp:10.0.0.5:3001 --addr 0x82000000 --size 0x1000000 -o spi.bin
$ hwn console /dev/ttyUSB0 -b 115200 --log session.log -t   # interactive, logged; Ctrl-] quits
$ hwn console --sim                                          # the same against a simulated U-Boot
```

### Read memory over OpenOCD (JTAG/SWD)

```python
from hwntools import OpenOCD

# openocd -f interface/ftdi/ft232h.cfg -f target/stm32f1x.cfg   (TCL RPC on :6666)
with OpenOCD("127.0.0.1", 6666) as ocd:
    ocd.halt()
    print(hex(ocd.reg("pc")))
    vectors = ocd.read_memory(0x08000000, 0x100, width=32)
    ocd.dump(0x08000000, 0x10000, out="internal-flash.bin")
    ocd.flash_read_bank(0, "/tmp/bank0.bin")      # written on the OpenOCD host, fast
```

### Exfiltrate a file from a root shell

```python
from hwntools import *

sh = LinuxShell(serial("/dev/ttyUSB0", 115200))
state = sh.detect()                       # "root", "user", "login", "password" or "unknown"
if state == "login":
    sh.try_default_credentials()          # only when you call it explicitly
print(sh.run("id"))                       # output framed by markers; .status = exit code
shadow = sh.read_file("/etc/shadow")      # base64 -> hexdump -> od fallback, chunked, md5-checked
sh.upload(open("busybox-armv7l", "rb").read(), "/tmp/bb", mode="755")
```

### Firmware: one-line extraction and audit

```python
from hwntools import firmware

res = firmware.unpack("firmware.bin")     # unblob -> unblob in Docker -> binwalk -> built-in
print(res.rootfs, res.kernels, res.dtbs, res.env_candidates, res.kconfigs)

report = firmware.analyze("firmware.bin") # unpack + fwsift per rootfs + bootlint on env/DTB/config
print(report.report())
```

```console
$ hwn fw analyze firmware.bin
Image:    /work/firmware.bin
Unpacked: /work/firmware.bin.extracted (backend unblob-docker, 11 files)
Found:    1 rootfs, 1 kernel(s), 1 DTB/FIT, 1 U-Boot env, 1 kernel config(s)
Findings: critical 2, high 2, medium 2, low 3
  CRITICAL BL-CMD-002   init replaced with a shell  .../00000040.uboot-env.bin [bootargs]
  CRITICAL CRED-001     Account without password  .../squashfs_v4_le_extract/etc/shadow:1
  HIGH     SVC-001      Telnet daemon started at boot  .../etc/init.d/rcS:2
  ...
$ hwn fw analyze firmware.bin --json --fail-on high     # CI-friendly
$ hwn fw unpack firmware.bin --tree
$ hwn sigs firmware.bin ; hwn entropy firmware.bin --plot ; hwn hexdump firmware.bin -n 0x100
```

### Try everything without hardware

`hwntools.sim` ships a fake U-Boot console and a fake Linux shell. They run in-process
(`SimTube`, as in the example at the top) or on a real pseudo-terminal, so scripts written for a
serial port can be developed before the board arrives. `PtyBridge` goes through `serial()`, so it
needs the `serial` extra:

```python
from hwntools import serial, UBoot
from hwntools.sim import FakeUBoot, PtyBridge

with PtyBridge(FakeUBoot(memory=open("flash.bin", "rb").read())) as bridge:
    ub = UBoot(serial(bridge.port))
    ub.interrupt()
    print(ub.md(0x80000000, 64).hex())
```

## Module overview

<details>
<summary>Every module and what it does</summary>

| Module | What it does |
|---|---|
| `hwntools.context` | log level, timeouts (`timeout`, `tool_timeout`), arch/bits/endianness, default serial settings; `with context.local(...)` |
| `hwntools.log` | pwntools-style `info`/`success`/`warn`/`failure`/`progress()` |
| `hwntools.tubes` | `Tube` API (`send`, `sendline`, `recv`, `recvn`, `recvuntil`, `recvline`, `recvregex`, `sendlineafter`, `clean`, `interactive`) with `serial`, `remote` (TCP, optional telnet IAC stripping) and `process` |
| `hwntools.uboot` | stop autoboot, prompt detection, `run`, `printenv`/`setenv`/`saveenv(force=True)`, `md.b` dump with retries and resume, `inject_bootargs`, `audit_env()` (bootlint) |
| `hwntools.linux_shell` | prompt classification, login, explicit default-credential check, marker-framed `run`, `read_file` (base64/hexdump/od), `upload` (base64/printf) |
| `hwntools.uart` *(experimental)* | `autobaud()` on a live port (pure-Python scoring), `autobaud_from_capture()` via baudhound |
| `hwntools.openocd` *(experimental)* | TCL RPC client: halt/resume/reset/step, registers, read/write memory, chunked dumps, `dump_image`, `load_image`, flash bank read, `flash_write_image(force=True)` |
| `hwntools.spiflash` *(experimental)* | `Flashrom`: detect, read with double-read verification, `write(force=True)`, `erase(force=True)`, verify |
| `hwntools.firmware` | entropy map/plot, signature scan (uImage, FIT/DTB, SquashFS, gzip, xz, lzma, ELF, ...), `carve`, `unpack()`, `analyze()`, `scan()` (fwsift) |
| `hwntools.tools` *(experimental)* | wrappers for the Reflex Rust CLIs (fwsift, bootlint, baudhound, mcpwarden) |
| `hwntools.sim` | fake U-Boot / Linux shell devices, `SimTube`, `PtyBridge` |
| `hwntools.util` | `p8..p64`, `u8..u64`, `flat`, `hexdump`, `xor`, `cyclic`/`cyclic_find`, `crc32`, `crc16_*`, `crc8`, `crc_generic`, `enhex`/`unhex`, `b64e`/`b64d` |

> **Experimental modules.** `uart`, `openocd`, `spiflash` and `tools` are tested only against
> simulated devices and recorded tool output so far, not real hardware. Their APIs may change
> in minor releases until they have been validated on real targets.

</details>

## Firmware extraction backends

<details>
<summary>How <code>firmware.unpack()</code> picks an extractor, and how it stays safe</summary>

`firmware.unpack(image, outdir=None, backend="auto")` tries, in order:

1. **native `unblob`** if it is on `PATH`. If it reports missing extractors or failed chunks
   for filesystem formats (for example SquashFS without `sasquatch` on macOS), the Docker
   image is tried next.
2. **`unblob` in Docker** (`ghcr.io/onekey-sec/unblob:latest`, never pulled automatically):
   `docker run --rm --network none -v <input dir>:/data/input:ro -v <outdir>:/data/output ...`.
   Only the input's directory (read-only) and the output directory are mounted.
3. **`binwalk`** (v2 and v3 flag sets are detected).
4. **built-in pure-Python extractor**: uImage (header and data CRC check), gzip/xz/lzma/bzip2,
   FIT/DTB carving, kernel `IKCFG` configs, CRC-verified U-Boot environments, tar and cpio,
   and SquashFS/UBI/JFFS2 through `unsquashfs`/`ubireader_extract_files`/`jefferson` when
   installed (otherwise it tells you what to install).

Use `backend="docker"` or `HWNTOOLS_UNBLOB_DOCKER=1` to start with Docker. After an external
extractor runs, hwntools post-scans the files it left unidentified to find U-Boot environments,
uImage kernels, DTBs and embedded kernel configs. The built-in extractor never writes outside
the output directory (no `..`, no absolute paths, no writing through symlinks) and bounds every
decompression (stream size, ratio, total size, file count, depth) against decompression bombs.

</details>

## Using with the Reflex Rust tools

hwntools can drive four standalone Rust CLIs from Reflex Hardware Security. Each is its own
project, published on PyPI as prebuilt binaries (like ruff and uv), so no Rust is needed:

```console
pip install "hwntools[tools]"   # fwsift, bootlint, baudhound and mcpwarden
```

Wheels cover Linux (x86_64/aarch64, glibc and musl), macOS (arm64/x86_64) and Windows
(x86_64). Elsewhere, build from source with Cargo:

```console
cargo install --git https://github.com/reflex-hs/fwsift
cargo install --git https://github.com/reflex-hs/bootlint
cargo install --git https://github.com/reflex-hs/baudhound
cargo install --git https://github.com/reflex-hs/mcpwarden
```

| Tool | Python | What it does |
|---|---|---|
| [fwsift](https://github.com/reflex-hs/fwsift) | `tools.fwsift.scan(rootfs_or_image, osv=False)` | rootfs triage: credentials, keys, services, components (SBOM), ELF hardening |
| [bootlint](https://github.com/reflex-hs/bootlint) | `tools.bootlint.audit(paths)` | U-Boot env, FIT/DTB/DTS and kernel config audit |
| [baudhound](https://github.com/reflex-hs/baudhound) | `tools.baudhound.analyze(capture)` | find the UART, baud rate and framing in a logic-analyzer capture |
| [mcpwarden](https://github.com/reflex-hs/mcpwarden) | `tools.mcpwarden.scan(paths=, tools=, source=)` | audit MCP server configs and tool metadata on edge-AI devices |

```python
from hwntools import UBoot, serial
from hwntools.tools import fwsift, baudhound

rep = fwsift.scan("rootfs/")
for f in rep.at_least("high"):
    print(f.severity, f.rule_id, f.path, f.line, f.message)

uart = baudhound.analyze("boot.sr").best.uart      # .baudrate, .framing, .inverted
env_report = UBoot(serial("/dev/ttyUSB0")).audit_env()   # live U-Boot env -> bootlint
```

The binaries are located through `$HWNTOOLS_<NAME>` (path to the executable), then `PATH`,
then `~/.cargo/bin`. Every report exposes normalised `Finding` objects (`rule_id`, `severity`,
`title`, `message`, `path`, `line`, `location`, `evidence`, and `raw` for the original JSON);
the full tool output stays available as `report.raw`. "Findings above threshold" exit codes are
not treated as errors; real tool failures raise `ToolError`. Timeouts come from
`context.tool_timeout`. `mcpwarden.scan()` refuses to run without explicit inputs, so it never
scans your own workstation's MCP configs by accident (pass `discover=True` to allow that).

## Safety

<img src="docs/art/shield-lock.svg" width="128" align="right" alt="">

**Destructive operations need an explicit opt-in.** `UBoot.saveenv()`, `Flashrom.write()`,
`Flashrom.erase()` and `OpenOCD.flash_write_image()` raise `SafetyError`
unless called with `force=True`. Always take and verify a full backup first (`Flashrom.read()`
reads twice and compares).

**Wiring and voltage levels.**

- Connect ground first, and keep a common ground between the target, your adapter and any
  logic analyzer.
- Measure the UART/JTAG/SPI pins with a multimeter before connecting. Embedded boards use
  **1.8 V, 3.3 V or 5 V** logic. A 5 V USB-UART adapter can destroy a 1.8 V or 3.3 V SoC. Use a
  level shifter or an adapter that matches the target's I/O voltage.
- Connect the adapter's RX to the target's TX first and listen. Only connect TX after you have
  confirmed the voltage level.
- Do not power the target from the adapter's VCC pin unless you know the board's power
  requirements. Leave it disconnected.
- In-circuit SPI flash reads (clip on a powered-off board) can back-power the SoC through the
  flash's VCC. If reads are unstable or the board heats up, stop: hold the SoC in reset or
  desolder the chip.
- RS-232 ports swing to +/-12 V and must never be wired to logic-level UART pins.

## Roadmap

- Optional accelerated backend: heavy, side-effect-free functions (entropy and signature
  scanning, FDT/U-Boot env parsing, capture/UART decoding) are kept as pure functions with
  plain types (`bytes` in, lists/dataclasses out) in their own modules (`firmware.analysis`,
  `parsing`). `hwntools._backend` looks for an optional compiled `hwntools._native` module
  (for example PyO3 bindings to the Reflex Rust libraries) and falls back to Python when it is
  missing. No compiled code ships today.
- `md.l`/`md.q` dumps for faster U-Boot reads, `loady`/`loadb` uploads over the console.
- SWD/JTAG helpers beyond OpenOCD RPC; more U-Boot vendor prompt profiles.

## Development

<details>
<summary>Set up a dev environment and run the checks</summary>

```console
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest --cov            # pty-based tests are skipped on Windows
ruff check src tests examples && ruff format --check src tests examples && mypy
python -m build && twine check dist/*
```

Optional integration tests: `HWNTOOLS_TEST_BIN_DIRS=<dirs with the Rust binaries>` and
`HWNTOOLS_TEST_DOCKER=1` (needs the unblob Docker image and `mksquashfs`).

</details>

## Community

- Questions, ideas and scripts to share: [GitHub Discussions](https://github.com/reflex-hs/hwntools/discussions)
- Want to help? Read [CONTRIBUTING.md](https://github.com/reflex-hs/hwntools/blob/main/CONTRIBUTING.md) and pick a
  [good first issue](https://github.com/reflex-hs/hwntools/labels/good%20first%20issue).
  Reports from real hardware are especially welcome.
- Found a vulnerability in hwntools? Please report it privately, see [SECURITY.md](https://github.com/reflex-hs/hwntools/blob/main/SECURITY.md).
- Everyone taking part follows the [Code of Conduct](https://github.com/reflex-hs/hwntools/blob/main/CODE_OF_CONDUCT.md).

## License

The code is MIT licensed. Copyright (c) 2026 Reflex Hardware Security.

The illustrations in [`docs/art/`](docs/art/) are not covered by the MIT license: they come from
[Reflex Design](https://github.com/reflex-hs/reflex-design) by Reflex Hardware Security and are licensed under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). See [`docs/art/LICENSE-ART.md`](docs/art/LICENSE-ART.md).

<p align="center">
  <a href="https://reflex-hs.jp"><img src="https://img.shields.io/badge/built%20by-Reflex%20Hardware%20Security-5b4ddb" alt="Built by Reflex Hardware Security"></a><br>
  <sub>Hardware security assessments for robots, drones, edge AI and IoT devices. If hwntools saves you a day, a ⭐ helps others find it.</sub>
</p>
