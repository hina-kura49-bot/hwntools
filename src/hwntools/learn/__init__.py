"""``hwn learn``: an interactive terminal tutorial for hwntools on the built-in simulator.

Nine short lessons (0 to 8), the same as the Learn track of the documentation: read a UART,
find the baud rate, stop U-Boot, dump the flash, analyze the firmware, get a shell, use
JTAG, and capture a flag. Each lesson creates an exercise file with TODOs in a workspace
folder; ``hwn learn check`` runs it against a simulated device and grades the result.

* :mod:`hwntools.learn.lab`: the practice device (synthetic router firmware and
  simulator glue), also used by the documentation lessons.
* :mod:`hwntools.learn.lessons`: lesson texts, hints and checks.
* :mod:`hwntools.learn.app`: the terminal commands.
"""

from __future__ import annotations

__all__ = ["main"]


def main(argv: list[str] | None = None) -> int:
    """Run ``hwn learn`` with *argv* (for example ``["check", "1"]``)."""
    from ..cli import main as hwn_main

    return hwn_main(["learn", *(argv or [])])
