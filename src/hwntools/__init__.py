"""hwntools: pwntools for hardware.

A scripting toolkit for authorized hardware security assessments: UART consoles, U-Boot,
Linux shells over serial, OpenOCD/JTAG, SPI flash via flashrom, and firmware triage.

``from hwntools import *`` brings the common names into scope, like ``from pwn import *``::

    from hwntools import *

    io = serial("/dev/ttyUSB0", 115200)
    ub = UBoot(io)
    ub.interrupt()
    ub.dump(0x82000000, 0x100000, out="kernel.bin")

The data processing runs in a Rust core (``hwntools._native``); there are no third-party Python
dependencies. Serial support needs ``hwntools[serial]``.
"""

from __future__ import annotations

from . import firmware, linux_shell, openocd, sim, spiflash, uart, uboot, util
from .__about__ import __version__
from .context import context
from .exceptions import (
    BufferLimitError,
    HwnError,
    HwnTimeoutError,
    ParseError,
    ReconnectedError,
    SafetyError,
    ToolNotFoundError,
)
from .linux_shell import LinuxShell
from .log import log
from .openocd import OpenOCD
from .spiflash import Flashrom
from .tubes import Tube, find_port, list_ports, process, remote, serial, serialtube
from .uart import autobaud
from .uboot import UBoot
from .util import *
from .util import __all__ as _util_all

__all__ = [
    "BufferLimitError",
    "Flashrom",
    "HwnError",
    "HwnTimeoutError",
    "LinuxShell",
    "OpenOCD",
    "ParseError",
    "ReconnectedError",
    "SafetyError",
    "ToolNotFoundError",
    "Tube",
    "UBoot",
    "__version__",
    "autobaud",
    "context",
    "find_port",
    "firmware",
    "linux_shell",
    "list_ports",
    "log",
    "openocd",
    "process",
    "remote",
    "serial",
    "serialtube",
    "sim",
    "spiflash",
    "uart",
    "uboot",
    "util",
    *_util_all,
]
