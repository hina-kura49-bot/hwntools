"""The practice device for the hwntools Learn track (``hwn learn`` and the docs lessons).

Import it with ``from hwntools.learn.lab import device``. It builds a small, synthetic
router firmware image and wires it into the simulator that ships with hwntools
(``hwntools.sim.FakeUBoot``). Nothing here talks to real hardware or the network.

What this file adds on top of the built-in simulator, so you know what is real and
what is lab scaffolding:

* ``firmware()`` builds a 32 KiB firmware image (the start of a 16 MiB SPI flash):
  a boot stub, two U-Boot environment copies, a legacy uImage kernel stub and a
  gzip'd tar root filesystem.
* ``LabUBoot`` is ``FakeUBoot`` plus a tiny ``sf probe`` / ``sf read`` command (the
  built-in fake does not implement ``sf``), and an optional "loose cable" that
  closes the console after a number of ``md.b`` commands.
* ``uart_at(baud)`` returns a console that only prints readable text at the right
  baud rate, for the autobaud lesson.
* ``OpenOCDStandIn`` answers like OpenOCD's TCL port, for the JTAG lesson.
* ``ctf_device()`` and ``check_flag()`` are for the final lesson.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import io
import random
import re
import socket
import struct
import tarfile
import threading
import zlib

from hwntools.sim import FakeUBoot, SimDevice, SimTube

__all__ = [
    "FACTORY_ENV",
    "FLASH_SIZE",
    "LIVE_ENV",
    "RAM_ADDR",
    "STOP_STRING_CANDIDATES",
    "LabUBoot",
    "OpenOCDStandIn",
    "check_flag",
    "ctf_device",
    "device",
    "firmware",
    "uart_at",
]

RAM_ADDR = 0x82000000  # where `sf read` copies the flash to
FLASH_SIZE = 0x8000  # 32 KiB: tiny, so dumps take seconds
ENV_OFFSET, ENV_SIZE = 0x1000, 0x1000

#: The environment the device boots with (the primary copy in flash).
LIVE_ENV = {
    "baudrate": "115200",
    "bootargs": "console=ttyS0,115200 root=/dev/ram0 rw",
    "bootcmd": "sf probe; sf read 0x82000000 0x0 0x8000; bootm 0x82003000",
    "bootdelay": "3",
    "ethaddr": "02:00:5e:10:00:01",
    "ipaddr": "192.168.1.1",
    "serverip": "192.168.1.100",
    "board": "rx-ap100",
}

#: A stale backup copy the "factory" left behind. U-Boot keeps a redundant env copy.
FACTORY_ENV = {
    **LIVE_ENV,
    "bootargs": "console=ttyS0,115200 root=/dev/ram0 rw init=/bin/sh",
    "bootdelay": "10",
}


# --------------------------------------------------------------------------- image builders
def _uboot_env(env: dict[str, str], redundant_flag: int | None = None) -> bytes:
    body = b"".join(f"{k}={v}".encode() + b"\x00" for k, v in sorted(env.items())) + b"\x00"
    hdr = 4 if redundant_flag is None else 5
    body += b"\x00" * (ENV_SIZE - hdr - len(body))
    crc = struct.pack("<I", zlib.crc32(body) & 0xFFFFFFFF)
    flag = b"" if redundant_flag is None else bytes([redundant_flag])
    return crc + flag + body


def _uimage(payload: bytes, img_type: int, comp: int, name: bytes) -> bytes:
    hdr = struct.pack(
        ">7I4B32s",
        0x27051956,  # magic
        0,  # header CRC, filled in below
        0x67000000,  # timestamp
        len(payload),
        0x80008000,  # load address
        0x80008000,  # entry point
        zlib.crc32(payload) & 0xFFFFFFFF,
        5,  # OS: Linux
        2,  # arch: ARM
        img_type,
        comp,
        name,
    )
    hcrc = zlib.crc32(hdr) & 0xFFFFFFFF
    return hdr[:4] + struct.pack(">I", hcrc) + hdr[8:] + payload


def _tar(files: dict[str, bytes], links: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        dirs = sorted({p.rsplit("/", 1)[0] for p in [*files, *links] if "/" in p})
        for d in dirs:
            info = tarfile.TarInfo(d)
            info.type, info.mode, info.mtime = tarfile.DIRTYPE, 0o755, 0x67000000
            tf.addfile(info)
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(data), 0o644, 0x67000000
            if name.startswith(("bin/", "sbin/", "etc/init.d/")):
                info.mode = 0o755
            tf.addfile(info, io.BytesIO(data))
        for name, target in links.items():
            info = tarfile.TarInfo(name)
            info.type, info.linkname, info.mtime = tarfile.SYMTYPE, target, 0x67000000
            tf.addfile(info)
    return buf.getvalue()


def _rootfs(extra: dict[str, bytes] | None = None) -> dict[str, bytes]:
    files = {
        "etc/passwd": b"root:x:0:0:root:/root:/bin/sh\nadmin:x:1000:1000::/home/admin:/bin/sh\n",
        "etc/shadow": (
            b"root::19700:0:99999:7:::\nadmin:$1$rx$Hq0bVhJ6Q3Q2x7mJm0bqH/:19700:0:99999:7:::\n"
        ),
        "etc/inittab": b"::sysinit:/etc/init.d/rcS\nttyS0::respawn:-/bin/sh\n",
        "etc/init.d/rcS": b"#!/bin/sh\nmount -a\ntelnetd -l /bin/sh\n/usr/sbin/httpd\n",
        "etc/hostname": b"rx-ap100\n",
        "etc/banner": b"Welcome to RX-AP100 (lab firmware)\n",
        "bin/busybox": b"\x7fELF\x01\x01\x01" + b"\x00" * 57 + b"BusyBox v1.24.1 (2016-03-04)",
        "usr/sbin/httpd": b"\x7fELF\x01\x01\x01" + b"\x00" * 57 + b"mini_httpd/1.19",
    }
    files.update(extra or {})
    return files


_LINKS = {"bin/sh": "busybox", "sbin/init": "../bin/busybox"}


def firmware(
    extra_files: dict[str, bytes] | None = None, env: dict[str, str] | None = None
) -> bytes:
    """Return the 32 KiB lab flash image (always the same bytes for the same arguments)."""
    live = env or LIVE_ENV
    image = bytearray(b"\xff" * FLASH_SIZE)
    stub = b"RX-AP100 boot stub (lab)\x00" + bytes(range(256)) * 8
    image[0 : len(stub)] = stub
    image[ENV_OFFSET : ENV_OFFSET + ENV_SIZE] = _uboot_env(live)
    image[0x2000 : 0x2000 + ENV_SIZE] = _uboot_env(FACTORY_ENV)
    kernel = _uimage(b"Linux version 4.4.60 (lab)\x00" + b"\x00" * 64, 2, 0, b"Linux-4.4.60")
    image[0x3000 : 0x3000 + len(kernel)] = kernel
    rootfs = _uimage(gzip.compress(_tar(_rootfs(extra_files), _LINKS), mtime=0), 3, 1, b"rootfs")
    if 0x3400 + len(rootfs) > FLASH_SIZE:
        raise ValueError("rootfs does not fit")
    image[0x3400 : 0x3400 + len(rootfs)] = rootfs
    return bytes(image)


# --------------------------------------------------------------------------- the device
class LabUBoot(FakeUBoot):
    """``FakeUBoot`` with a SPI flash behind ``sf probe`` / ``sf read``.

    Args:
        flash: the SPI flash contents (default: :func:`firmware`).
        unplug_after_md: close the console after this many ``md.b`` commands, like a loose
            jumper wire (``0`` = never).
        **kwargs: passed to ``FakeUBoot`` (``autoboot_delay``, ``stop_string``, ...).
    """

    def __init__(self, flash: bytes | None = None, unplug_after_md: int = 0, **kwargs: object):
        self.flash = flash if flash is not None else firmware()
        self.unplug_after_md = unplug_after_md
        self._probed = False
        kwargs.setdefault("env", dict(LIVE_ENV))
        kwargs.setdefault("autoboot_delay", 3.0)
        super().__init__(
            memory=b"\x00" * 0x100000,
            mem_base=RAM_ADDR,
            **kwargs,  # type: ignore[arg-type]
        )

    def _run(self, cmd: str) -> None:  # extends FakeUBoot's command table
        argv = cmd.split()
        if argv[:2] == ["sf", "probe"]:
            self._probed = True
            self._say(
                "SF: Detected w25q128 with page size 256 Bytes, erase size 4 KiB, total 16 MiB"
            )
        elif argv[:2] == ["sf", "read"] and len(argv) == 5:
            if not self._probed:
                self._say("No SPI flash selected. Please run `sf probe'")
                return
            addr, off, size = (int(a, 16) for a in argv[2:])
            data = self.flash[off : off + size].ljust(size, b"\xff")  # erased past the image
            start = addr - self.mem_base
            self.memory[start : start + len(data)] = data
            self._say(f"device 0 offset 0x{off:x}, size 0x{size:x}")
            self._say(f"SF: {size} bytes @ {off:#x} Read: OK")
        elif argv[:1] == ["sf"]:
            self._say("Usage: sf probe | sf read addr offset len")
        else:
            is_md = argv[:1] in (["md.b"], ["md"])
            if is_md and self.unplug_after_md and self.md_calls >= self.unplug_after_md:
                self.close()  # the console goes silent mid-dump
                return
            super()._run(cmd)


def device(**kwargs: object) -> SimTube:
    """A fresh lab device on an in-process tube. It is "powered on" when you call this."""
    return SimTube(LabUBoot(**kwargs))  # type: ignore[arg-type]


# --------------------------------------------------------------------------- autobaud lesson
class _UartAtBaud(SimDevice):
    """A console sitting at a Linux prompt: readable at 115200 baud, line noise otherwise."""

    def __init__(self, baud: int, true_baud: int = 115200) -> None:
        super().__init__()
        self.ok = baud == true_baud
        self.rng = random.Random(baud)  # a wrong rate turns bits into random-looking bytes

    def on_input(self, data: bytes) -> None:  # the host pressed Enter
        if self.ok:
            self.emit("\r\nRX-AP100 Linux 4.4.60 (BusyBox v1.24.1)\r\nrx-ap100 login: ")
        else:
            self.emit(bytes(self.rng.choice(b"\x00\x80\xf8\xfe\xff\xe0x~") for _ in range(40)))


def uart_at(baud: int, true_baud: int = 115200) -> SimTube:
    """Open the lab UART at *baud*. Pass this as ``autobaud(opener=uart_at)``.

    *true_baud* is the rate the simulated board really uses.
    """
    return SimTube(_UartAtBaud(baud, true_baud))


# --------------------------------------------------------------------------- JTAG lesson
class OpenOCDStandIn:
    """A few lines that answer like OpenOCD's TCL RPC port (6666), for a Cortex-M target.

    It knows ``version``, ``halt``, ``reg pc`` and ``read_memory`` on a 1 KiB flash at
    ``0x08000000`` whose first two words are a vector table (initial stack pointer and
    *reset_handler*). Use it as a context manager; ``.port`` is the TCP port to pass to
    ``OpenOCD(port=...)``. It only listens on ``127.0.0.1``.
    """

    FLASH_BASE = 0x08000000

    def __init__(self, reset_handler: int = 0x08000135) -> None:
        self.reset_handler = reset_handler
        vectors = struct.pack("<II", 0x20005000, reset_handler)  # initial SP, reset handler
        self.flash = vectors + bytes(range(256)) * 4
        self.srv = socket.create_server(("127.0.0.1", 0))
        self.port = self.srv.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _answer(self, tcl: str) -> str:
        m = re.search(r"catch \{(.*)\} _hwn_res", tcl)
        cmd = (m.group(1) if m else tcl).split()
        if cmd == ["version"]:
            return "0 Open On-Chip Debugger 0.12.0 (lab stand-in)"
        if cmd[:1] == ["halt"]:
            return "0 "
        if cmd == ["reg", "pc"]:
            return f"0 pc (/32): {self.reset_handler & ~1:#010x}"
        if cmd[:1] == ["read_memory"]:
            addr, width, count = int(cmd[1], 0), int(cmd[2]), int(cmd[3])
            step = width // 8
            off = addr - self.FLASH_BASE
            words = [self.flash[off + i * step : off + (i + 1) * step] for i in range(count)]
            return "0 " + " ".join(hex(int.from_bytes(w, "little")) for w in words)
        return f'1 invalid command name "{cmd[0] if cmd else ""}"'

    def _serve(self) -> None:
        try:
            conn, _ = self.srv.accept()
            with conn:
                buf = b""
                while data := conn.recv(4096):
                    buf += data
                    while b"\x1a" in buf:
                        req, _, buf = buf.partition(b"\x1a")
                        conn.sendall(self._answer(req.decode()).encode() + b"\x1a")
        except OSError:  # closed before or while a client was connected
            return

    def __enter__(self) -> OpenOCDStandIn:
        return self

    def __exit__(self, *exc: object) -> None:
        self.srv.close()


# --------------------------------------------------------------------------- final lesson
_K = b"reflex-lab"
_SECRET = bytes(
    a ^ b
    for a, b in zip(base64.b64decode("NCknKx4LWVwRPRYQCxw6DUMcVQEZOgEeVghQ"), _K * 4, strict=False)
)
_STOP = bytes(a ^ b for a, b in zip(base64.b64decode("AB0KDQc="), _K, strict=False)).decode()


def ctf_device() -> SimTube:
    """The final-lesson board: it only stops for a vendor string, and hides a flag."""
    flag = _SECRET.decode()
    env = {
        **LIVE_ENV,
        "bootdelay": "1",
        "bootcmd": "sf probe; sf read 0x82000000 0x40000 0x8000; bootm 0x82003000",
    }
    image = firmware(
        extra_files={
            "etc/rx/factory.conf": b"# factory test mode\nmode=release\n",
            "root/.ash_history": b"cat /etc/rx/factory.conf\nrm /root/flag.txt\n",
            "usr/share/rx/support.txt": (
                b"Support code: " + base64.b64encode(flag.encode()) + b"\n"
            ),
        },
        env=env,
    )
    flash = b"\xff" * 0x40000 + image  # this board keeps its image at 256 KiB into the flash
    return SimTube(LabUBoot(flash=flash, env=env, stop_string=_STOP, autoboot_delay=2.0))


#: Stop strings vendors use, to try one by one. One of them opens the CTF board.
STOP_STRING_CANDIDATES = ("stop", "tpl", "xyz", "rxlab", "\x1b")


def check_flag(flag: str) -> bool:
    """Return True if *flag* is the CTF flag (compares hashes, so it is no spoiler)."""
    return hashlib.sha256(flag.strip().encode()).hexdigest() == hashlib.sha256(_SECRET).hexdigest()
