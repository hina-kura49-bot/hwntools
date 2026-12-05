"""Benchmark how long U-Boot command round trips take on the simulator.

Measures wall-clock and CPU time of ``UBoot.dump()`` and of many short commands, in-process
(``SimTube``), through a real pseudo-terminal with pyserial (``PtyBridge``, POSIX only) and
through a tube that paces the output like a real UART at a given baud rate.

Usage::

    python benchmarks/bench_waits.py            # all scenarios
    python benchmarks/bench_waits.py --quick    # smaller sizes, for a quick look
    python benchmarks/bench_waits.py --repeat 5 # best of 5

The numbers are a guide to the per-command overhead of the library, not to real hardware:
on a 115200 bps line the line itself is the bottleneck (see the "paced" rows).
"""

from __future__ import annotations

import argparse
import os
import random
import sys
import time
from collections.abc import Callable

from hwntools import UBoot, context
from hwntools.sim import FakeUBoot, SimTube


class PacedTube(SimTube):
    """A SimTube that delivers device output no faster than a UART at *baud* (8N1)."""

    def __init__(self, device: FakeUBoot, baud: int) -> None:
        super().__init__(device)
        self.byte_time = 10.0 / baud
        self._next = time.monotonic()

    def _recv_raw(self, numb: int, timeout: float | None) -> bytes:
        burst = max(1, int(0.002 / self.byte_time))  # about 2 ms worth of bytes per read
        data = self.device.read(min(numb, burst), timeout)
        if data:
            now = time.monotonic()
            self._next = max(self._next, now) + len(data) * self.byte_time
            delay = self._next - now
            if delay > 0:
                time.sleep(delay)
        return data


def _ub(tube_factory: Callable[[FakeUBoot], object], mem: bytes) -> tuple[UBoot, object]:
    dev = FakeUBoot(memory=mem, autoboot_delay=5)
    tube = tube_factory(dev)
    ub = UBoot(tube)  # type: ignore[arg-type]
    ub.interrupt()
    return ub, tube


def _measure(fn: Callable[[], object], repeat: int) -> tuple[float, float]:
    best = (float("inf"), 0.0)
    for _ in range(repeat):
        t0, c0 = time.perf_counter(), time.process_time()
        fn()
        wall, cpu = time.perf_counter() - t0, time.process_time() - c0
        if wall < best[0]:
            best = (wall, cpu)
    return best


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--quick", action="store_true", help="use smaller sizes")
    ap.add_argument("--repeat", type=int, default=3, help="best of N runs (default 3)")
    args = ap.parse_args(argv)
    context.log_level = "error"
    rng = random.Random(2)
    size = 0x10000 if args.quick else 0x40000
    mem = rng.randbytes(size)
    rows: list[tuple[str, float, float, str]] = []

    def add(name: str, fn: Callable[[], object], unit: str) -> None:
        wall, cpu = _measure(fn, args.repeat)
        rows.append((name, wall, cpu, unit))

    ub, _ = _ub(SimTube, mem)
    add(
        f"sim: dump {size // 1024} KiB, chunk 0x1000",
        lambda: ub.dump(0x80000000, size, chunk=0x1000),
        f"{size / 1024:.0f} KiB",
    )
    n_cmds = 50 if args.quick else 200
    add(f"sim: {n_cmds} x version", lambda: [ub.version() for _ in range(n_cmds)], "")

    if os.name == "posix":
        from hwntools import serial
        from hwntools.sim import PtyBridge

        psize = size // 4
        bridge = PtyBridge(FakeUBoot(memory=mem, autoboot_delay=5))
        io = serial(bridge.port, 115200, quiet=True)
        pub = UBoot(io)
        pub.interrupt()
        add(
            f"pty+pyserial: dump {psize // 1024} KiB, chunk 0x400",
            lambda: pub.dump(0x80000000, psize, chunk=0x400),
            "",
        )
        add(
            f"pty+pyserial: {n_cmds} x version",
            lambda: [pub.version() for _ in range(n_cmds)],
            "",
        )
        io.close()
        bridge.close()

    for baud, psize in ((921600, 0x2000), (115200, 0x800)):
        pt_ub, _ = _ub(lambda d, b=baud: PacedTube(d, b), mem)  # type: ignore[misc]
        add(
            f"paced {baud} bps: dump {psize // 1024} KiB, chunk 0x400",
            lambda u=pt_ub, s=psize: u.dump(0x80000000, s, chunk=0x400),  # type: ignore[misc]
            "",
        )

    width = max(len(r[0]) for r in rows)
    print(f"{'scenario':<{width}}  {'wall':>9}  {'cpu':>9}")
    for name, wall, cpu, _unit in rows:
        print(f"{name:<{width}}  {wall * 1000:7.0f}ms  {cpu * 1000:7.0f}ms")
    print(f"\npython {sys.version.split()[0]}, {sys.platform}, best of {args.repeat}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
