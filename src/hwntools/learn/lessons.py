"""The lessons of ``hwn learn``: texts, hints and the checks that grade an exercise file.

Every exercise is a Python file with a ``solve(...)`` function. A check builds a fresh
simulated device (with random details where that stops hard-coded answers), calls
``solve`` and compares what comes back with what the device really holds. Checks run in a
child process (see :mod:`hwntools.learn.runner`), so a hanging ``recvuntil`` or a crash in
the exercise cannot take ``hwn learn`` down with it.
"""

from __future__ import annotations

import hashlib
import os
import random
import secrets
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from types import ModuleType
from typing import Any

__all__ = ["LESSONS", "CheckResult", "Lesson", "get_lesson"]


@dataclass
class CheckResult:
    """The outcome of one check.

    Attributes:
        ok: the exercise is solved.
        message: one line for the learner (what was expected, what came back).
        skipped: the lesson cannot run on this system (counts as done).
    """

    ok: bool
    message: str
    skipped: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {"ok": self.ok, "message": self.message, "skipped": self.skipped}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CheckResult:
        return cls(bool(data["ok"]), str(data["message"]), bool(data.get("skipped", False)))


@dataclass
class Lesson:
    """One lesson: what to read, which file to edit, and how to check it."""

    number: int
    title: str
    filename: str
    goal: str
    intro: str
    hints: list[str]
    check: Callable[[ModuleType, Path], CheckResult]
    docs: str
    timeout: float = 60.0
    interactive: str = ""
    extra: dict[str, Any] = field(default_factory=dict)


def _short(value: object, limit: int = 70) -> str:
    text = repr(value)
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _text(value: object) -> str | None:
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    if isinstance(value, str):
        return value.strip()
    return None


def _solve(module: ModuleType) -> Callable[..., Any]:
    fn = getattr(module, "solve", None)
    if not callable(fn):
        raise AttributeError("the file has no solve() function")
    return fn  # type: ignore[no-any-return]


def _todo(value: object) -> CheckResult | None:
    if value is None:
        return CheckResult(False, "solve() returned None: fill in the TODO and return the answer")
    return None


# ----------------------------------------------------------------------------- checks
def _check_setup(module: ModuleType, workdir: Path) -> CheckResult:
    from . import lab

    if getattr(module, "I_WILL_ONLY_TEST_DEVICES_I_AM_AUTHORIZED_TO_TEST", False) is not True:
        return CheckResult(
            False,
            "read the rules in `hwn learn 0`, then set "
            "I_WILL_ONLY_TEST_DEVICES_I_AM_AUTHORIZED_TO_TEST = True",
        )
    got = _solve(module)()
    if (bad := _todo(got)) is not None:
        return bad
    want = len(lab.firmware())
    if got != want:
        return CheckResult(False, f"expected the image size in bytes ({want}), got {_short(got)}")
    return CheckResult(True, f"the lab firmware is {want} bytes. Setup works")


def _check_uart(module: ModuleType, workdir: Path) -> CheckResult:
    from . import lab

    io = lab.device(autoboot_delay=1.0)
    try:
        got = _solve(module)(io)
    finally:
        io.close()
    if (bad := _todo(got)) is not None:
        return bad
    want = lab.LIVE_ENV["bootargs"]
    text = _text(got)
    if text != want:
        return CheckResult(False, f"expected the kernel command line {want!r}, got {_short(got)}")
    return CheckResult(True, f"kernel command line: {want}")


def _check_baud(module: ModuleType, workdir: Path) -> CheckResult:
    from . import lab

    true_baud = random.choice([9600, 19200, 38400, 57600, 115200, 230400])
    got = _solve(module)(partial(lab.uart_at, true_baud=true_baud))
    if (bad := _todo(got)) is not None:
        return bad
    if getattr(got, "baud", None) is not None:  # returned the whole BaudResult
        got = got.baud
    if got != true_baud:
        return CheckResult(
            False, f"this board runs at {true_baud} baud, solve() said {_short(got)}"
        )
    return CheckResult(True, f"found {true_baud} baud")


def _check_uboot(module: ModuleType, workdir: Path) -> CheckResult:
    from ..sim import SimTube
    from . import lab

    dev = lab.LabUBoot(autoboot_delay=3.0)
    io = SimTube(dev)
    try:
        got = _solve(module)(io)
    finally:
        io.close()
    if not dev.commands and dev.state == "linux":
        return CheckResult(False, "the board booted on its own: autoboot was never interrupted")
    if dev.saved_env is not None:
        return CheckResult(False, "saveenv was called: the change must stay in RAM")
    if (bad := _todo(got)) is not None:
        return bad
    text = _text(got) or ""
    if "init=/bin/sh" not in dev.env.get("bootargs", ""):
        return CheckResult(False, "bootargs on the board do not contain init=/bin/sh")
    if dev.state != "linux":
        return CheckResult(False, "the board is still at the U-Boot prompt: boot it")
    if text != dev.env["bootargs"]:
        return CheckResult(
            False, f"expected what the kernel printed ({dev.env['bootargs']!r}), got {_short(got)}"
        )
    return CheckResult(True, f"kernel sees: {text}")


def _check_dump(module: ModuleType, workdir: Path) -> CheckResult:
    from . import lab

    io = lab.device()
    try:
        got = _solve(module)(io)
    finally:
        io.close()
    if (bad := _todo(got)) is not None:
        return bad
    if not isinstance(got, (bytes, bytearray)):
        return CheckResult(False, f"expected bytes, got {type(got).__name__}")
    want = lab.firmware()
    if len(got) != len(want):
        return CheckResult(False, f"expected {len(want)} bytes, got {len(got)}")
    if hashlib.sha256(got).digest() != hashlib.sha256(want).digest():
        first = next(i for i, (a, b) in enumerate(zip(got, want, strict=False)) if a != b)
        return CheckResult(False, f"the bytes differ from the flash, first at offset {first:#x}")
    return CheckResult(True, f"{len(got)} bytes, sha256 {hashlib.sha256(got).hexdigest()[:16]}...")


def _check_analyze(module: ModuleType, workdir: Path) -> CheckResult:
    from . import lab

    image = workdir / "flash.bin"
    image.write_bytes(lab.firmware())
    outdir = workdir / "flash.bin.extracted"
    got = _solve(module)(str(image), str(outdir))
    if (bad := _todo(got)) is not None:
        return bad
    want = lab.FACTORY_ENV["bootargs"]
    if _text(got) == lab.LIVE_ENV["bootargs"]:
        return CheckResult(False, "that is the copy the board boots with; look at the other one")
    if _text(got) != want:
        return CheckResult(False, f"expected the bootargs with init=/bin/sh, got {_short(got)}")
    return CheckResult(True, f"backup env boots into a shell: {want}")


def _check_shell(module: ModuleType, workdir: Path) -> CheckResult:
    if os.name == "nt":
        return CheckResult(
            True,
            "skipped: the simulated Linux console runs commands with /bin/sh, which Windows "
            "does not have (try it in WSL)",
            skipped=True,
        )
    from ..sim import FakeLinuxShell, SimTube

    serial = "RX" + secrets.token_hex(5).upper()
    root = workdir / "rootfs"
    (root / "etc" / "rx").mkdir(parents=True)
    (root / "etc" / "rx" / "serial").write_text(serial + "\n")
    (root / "etc" / "hostname").write_text("rx-ap100\n")
    (root / "etc" / "shadow").write_text("root::19700:0:99999:7:::\n")
    dev = FakeLinuxShell(credentials={"root": ""}, cwd=str(root), hostname="rx-ap100")
    io = SimTube(dev)
    try:
        got = _solve(module)(io)
    finally:
        io.close()
    if dev.state != "shell":
        return CheckResult(False, "you are not logged in (the console still shows a login prompt)")
    if (bad := _todo(got)) is not None:
        return bad
    if _text(got) != serial:
        return CheckResult(False, f"expected the serial number {serial!r}, got {_short(got)}")
    return CheckResult(True, f"logged in as root with an empty password; serial {serial}")


def _check_jtag(module: ModuleType, workdir: Path) -> CheckResult:
    from . import lab

    reset = 0x08000101 + 2 * random.randrange(0x40, 0x800)  # odd: Thumb code
    with lab.OpenOCDStandIn(reset_handler=reset) as server:
        got = _solve(module)(server.port)
    if (bad := _todo(got)) is not None:
        return bad
    if got != reset:
        hint = " (that is the initial stack pointer)" if got == 0x20005000 else ""
        return CheckResult(False, f"expected the reset handler {reset:#x}, got {_short(got)}{hint}")
    return CheckResult(True, f"reset handler at {reset:#010x}")


def _check_ctf(module: ModuleType, workdir: Path) -> CheckResult:
    from . import lab

    got = _solve(module)()
    if (bad := _todo(got)) is not None:
        return bad
    text = _text(got)
    if text is None or not lab.check_flag(text):
        return CheckResult(False, f"{_short(got)} is not the flag")
    return CheckResult(True, "that is the flag. You finished the track!")


# ----------------------------------------------------------------------------- texts
_DOCS = "https://hwntools.reflex-hs.jp/learn/"

LESSONS: list[Lesson] = [
    Lesson(
        0,
        "Before you start",
        "00_setup.py",
        "Know the rules, and check that your setup works.",
        """\
Routers, cameras and drones are small Linux computers. Makers leave debug interfaces on the
board: a UART serial console, a JTAG/SWD port, and a SPI flash chip that holds the firmware.
An assessment uses them to answer: if an attacker holds the device, what can they get?

This track does the first day of such an assessment on a SIMULATED router, on your own
computer. Nothing here touches real hardware or the network.

THE RULES (authorized use only)
  * Only test devices you own, or devices whose owner gave you written permission to test,
    within that permission. Pulling firmware, passwords or keys out of a device can be
    restricted by contract and by law, even for hardware you bought.
  * Report what you find to the vendor responsibly.
  * Read before you write: dumping is safe; saveenv, flash writes and erases are not.
    hwntools refuses them unless you pass force=True.
  * Check the voltage (3.3 V vs 1.8 V) before you connect an adapter to a real board.""",
        [
            "Open the file, change False to True on the I_WILL_ONLY_TEST_... line once you "
            "agree with the rules.",
            "In solve(), `lab.firmware()` returns the image as bytes. len() of bytes is its size.",
            "return len(lab.firmware())",
        ],
        _check_setup,
        "00-before-you-start/",
    ),
    Lesson(
        1,
        "Talk to a UART",
        "01_uart.py",
        "Read the boot log of the simulated router from Python.",
        """\
On a real board you clip a USB-UART adapter to the TX, RX and GND pins and open the port
with serial("/dev/ttyUSB0", 115200). hwntools gives you a *tube*: an object you can read
bytes from and send bytes to. Serial ports, TCP, local programs and the simulator all give
you the same kind of object.

  io.recvuntil(b"text")   read up to and including "text"
  io.recvline()           read up to the next newline
  io.recvline_contains(b"Net:")   read lines until one contains b"Net:"

Everything is bytes: use .decode() to get a str. The boot log already tells you a lot: the
bootloader version, the flash size, that autoboot can be interrupted, and the kernel
command line.""",
        [
            "The kernel prints `Kernel command line: ...` on one line. Read up to the label.",
            'io.recvuntil(b"Kernel command line: ") then io.recvline(): the second call '
            "returns just the rest of the line.",
            'io.recvuntil(b"Kernel command line: ")\n    return io.recvline().decode().strip()',
        ],
        _check_uart,
        "01-talk-to-a-uart/",
    ),
    Lesson(
        2,
        "Find the baud rate",
        "02_baud.py",
        "The console prints garbage. Find the baud rate that makes it readable.",
        """\
A UART has no clock line: both sides must agree on the speed (the baud rate). At the wrong
rate you see random-looking bytes. The usual rates are 115200, 57600, 38400, 9600...

autobaud() opens the port at each rate, sends Enter, reads for a moment and scores how
much the output looks like text. It stops early once a rate gives clean console text.

  results = autobaud(opener=open_uart, sample_time=0.3)
  results[0].baud, results[0].score    # best first

On real hardware: `hwn autobaud -p /dev/ttyUSB0`, or `hwn console /dev/ttyUSB0 -b auto`.""",
        [
            "Pass the function you got as `opener=`: autobaud calls it with each baud rate.",
            "The return value is a list sorted best first; each item has `.baud`.",
            "return autobaud(opener=open_uart, sample_time=0.3)[0].baud",
        ],
        _check_baud,
        "02-find-the-baud-rate/",
    ),
    Lesson(
        3,
        "Stop U-Boot",
        "03_uboot.py",
        "Interrupt autoboot and boot once with init=/bin/sh.",
        """\
U-Boot is the bootloader: it sets up RAM, loads Linux from flash and starts it. During
"Hit any key to stop autoboot" you can stop it and get its own prompt (=> ), from which you
can read and change almost anything:

  bootcmd    what runs when the countdown ends (where the firmware is in flash)
  bootargs   the Linux kernel command line
  bootdelay  the countdown in seconds

init= tells Linux which program to start first. With init=/bin/sh the kernel hands you a
root shell before any login runs. UBoot.inject_bootargs() changes bootargs in RAM only:
the next power cycle boots normally. saveenv would write it to flash (hwntools refuses
without force=True).""",
        [
            'Three calls on `ub`, in order: interrupt(), inject_bootargs("init=/bin/sh"), boot().',
            "After ub.boot() the board prints the kernel command line, exactly like in lesson 1: "
            "use io.recvuntil and io.recvline.",
            'ub.interrupt()\n    ub.inject_bootargs("init=/bin/sh")\n    ub.boot()\n'
            '    io.recvuntil(b"Kernel command line: ")\n'
            "    return io.recvline().decode().strip()",
        ],
        _check_uboot,
        "03-stop-u-boot/",
        interactive="Stop autoboot by hand in a real terminal session: `hwn learn console`. "
        "Press a key within 5 s, then type `printenv bootcmd`. Ctrl-] quits.",
    ),
    Lesson(
        4,
        "Dump the flash",
        "04_dump.py",
        "Copy the SPI flash out over the serial console.",
        """\
The firmware lives in a SPI flash chip. From the U-Boot prompt you can copy it out without
opening anything:

  sf probe                       find the flash chip
  sf read 82000000 0 8000        copy 0x8000 bytes from flash offset 0 to RAM
  md.b 82000000 100              print RAM as hex (UBoot.dump() does this in chunks)

ub.dump(addr, size, out="flash.bin") parses the md.b output, retries chunks that arrive
garbled, and with out= it resumes where it stopped if the cable falls off.
A real 16 MiB flash takes about half an hour at 115200 baud; the lab flash is 32 KiB.""",
        [
            "Before dumping, the data must be in RAM: run `sf probe` then `sf read` with ub.run().",
            "ub.dump(RAM_ADDR, FLASH_SIZE) returns the bytes it read.",
            'ub.run("sf probe")\n    ub.run(f"sf read {RAM_ADDR:x} 0 {FLASH_SIZE:x}")\n'
            "    return ub.dump(RAM_ADDR, FLASH_SIZE)",
        ],
        _check_dump,
        "04-dump-the-flash/",
        timeout=90.0,
    ),
    Lesson(
        5,
        "Analyze the firmware",
        "05_analyze.py",
        "Unpack the dump and find a forgotten init=/bin/sh in a backup environment.",
        """\
Firmware is a few known formats glued together. Look first, then unpack:

  hwn sigs flash.bin           headers it recognises (uImage, gzip, squashfs...)
  hwn entropy flash.bin --plot compressed (high) vs empty or erased (low) areas
  hwn fw unpack flash.bin      extract everything into flash.bin.extracted/

firmware.unpack() sorts what it found: root filesystems, kernels, device trees and U-Boot
environments (res.env_candidates). U-Boot often keeps TWO copies of its environment; a
stale backup copy can hold settings you would never see with printenv.
`hwn fw analyze` goes further with the fwsift and bootlint audit tools (optional).""",
        [
            "Each env file is: 4 bytes CRC32, then key=value pairs separated by NUL bytes (\\0).",
            'raw.decode().split("\\0") gives the pairs; split each on the first "=".',
            'env = dict(v.split("=", 1) for v in raw.decode().split("\\0") if "=" in v)\n'
            '        if "init=/bin/sh" in env.get("bootargs", ""):\n'
            '            return env["bootargs"]',
        ],
        _check_analyze,
        "05-analyze-the-firmware/",
    ),
    Lesson(
        6,
        "Get a shell",
        "06_shell.py",
        "Log in with a default account and read a file over the console.",
        """\
Lesson 5 showed that root has an empty password in /etc/shadow. On the device, the serial
console asks for a login. LinuxShell drives it from a script:

  sh.detect()                  "login", "root", "user"...
  sh.try_default_credentials() try common user/password pairs, explicitly
  sh.run("cat /etc/passwd")    run a command, get its output (and .status)
  sh.read_file("/etc/shadow")  copy a file out over the console (base64, checked)

The simulated console runs commands with /bin/sh on your own computer, inside a throwaway
folder (so it needs macOS, Linux or WSL).""",
        [
            "Log in first: sh.try_default_credentials() returns the pair that worked.",
            'sh.run("cat etc/rx/serial") returns the file contents; strip the newline.',
            'sh.try_default_credentials()\n    return sh.run("cat etc/rx/serial").strip()',
        ],
        _check_shell,
        "06-get-a-shell/",
    ),
    Lesson(
        7,
        "SPI flash and JTAG",
        "07_jtag.py",
        "Read a chip's memory over JTAG with OpenOCD.",
        """\
No console? Two other ways in:

  * a SPI flash clip (CH341A) and flashrom read the chip directly:
      Flashrom("ch341a_spi").read("dump.bin")   reads twice and compares
  * a JTAG/SWD debugger and OpenOCD halt the CPU and read its memory. hwntools talks to
    OpenOCD's TCL port (6666):
      ocd = OpenOCD(port=6666); ocd.halt(); ocd.read_u32(0x08000000)

On a Cortex-M the flash at 0x08000000 starts with the vector table: initial stack pointer,
then the reset handler. Here a lab stand-in answers like OpenOCD on 127.0.0.1.""",
        [
            "The reset handler is the second 32-bit word: 0x08000000 + 4.",
            "ocd.read_u32(address) returns one little-endian word as an int.",
            "return ocd.read_u32(0x08000004)",
        ],
        _check_jtag,
        "07-spi-and-jtag/",
    ),
    Lesson(
        8,
        "Capture the flag",
        "08_ctf.py",
        "A locked-down board hides a flag. Stop it, dump it, unpack it, find the flag.",
        """\
Put lessons 1 to 5 together on a board you have not seen before:

  * autoboot only stops for a vendor string (Ctrl-C does nothing);
  * the firmware is not at the same place in flash as before;
  * the flag FLAG{...} may not be stored as plain text.

lab.check_flag(flag) returns True for the right flag. It compares hashes, so reading the
lab source will not spoil it. Use `hwn learn hint` if you get stuck.""",
        [
            "The stop string: loop over lab.STOP_STRING_CANDIDATES with ub.interrupt(key=..., "
            "timeout=3), a fresh lab.ctf_device() per guess, catching HwnTimeoutError.",
            'Where is the firmware? ub.printenv()["bootcmd"] says which flash offset and '
            "length `sf read` copies. Dump that, then firmware.unpack(...).rootfs[0].",
            "Not plain text: look for base64 in the rootfs files "
            '(re.findall(rb"[A-Za-z0-9+/]{16,}={0,2}", data)) and base64.b64decode() each.',
        ],
        _check_ctf,
        "08-capture-the-flag/",
        timeout=120.0,
    ),
]


def get_lesson(number: int) -> Lesson:
    """Return lesson *number* (0 to 8); raise ``ValueError`` for an unknown number."""
    for lesson in LESSONS:
        if lesson.number == number:
            return lesson
    raise ValueError(f"no lesson {number}; lessons are 0 to {LESSONS[-1].number}")


def docs_url(lesson: Lesson) -> str:
    """The docs page with the long version of *lesson*."""
    return _DOCS + lesson.docs
