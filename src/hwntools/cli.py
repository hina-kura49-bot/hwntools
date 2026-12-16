"""``hwn`` command line interface."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING

from .__about__ import __version__
from .context import context
from .exceptions import HwnError
from .log import log
from .tubes.tube import Tube
from .util.misc import safe_text

if TYPE_CHECKING:
    from .sim import FakeUBoot


def _int(text: str) -> int:
    return int(text, 0)


def _open_tube(args: argparse.Namespace) -> Tube:
    if args.port.startswith("tcp:"):
        from .tubes.remote import remote

        host, _, port = args.port[4:].rpartition(":")
        return remote(host, int(port))
    from .tubes.serialtube import serialtube

    return serialtube(
        args.port,
        baudrate=args.baud,
        reconnect=getattr(args, "reconnect", False),
        reconnect_timeout=getattr(args, "reconnect_timeout", 60.0),
    )


_PORT_HELP = "serial device, usb:VID:PID[:SERIAL], pyserial URL, or tcp:HOST:PORT (ser2net)"


def _add_reconnect(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "--reconnect",
        action="store_true",
        help="if the USB adapter disappears, wait for it (found by VID/PID/serial) and go on",
    )
    p.add_argument(
        "--reconnect-timeout",
        type=float,
        default=60.0,
        metavar="SECONDS",
        help="how long --reconnect waits for the adapter (default 60)",
    )


def _add_port(p: argparse.ArgumentParser) -> None:
    p.add_argument("--port", "-p", required=True, help=_PORT_HELP)
    p.add_argument("--baud", "-b", type=int, default=115200)
    p.add_argument("--prompt", default=None, help="U-Boot prompt (auto-detected by default)")
    p.add_argument(
        "--interrupt",
        action="store_true",
        help="spam the stop key until a prompt appears (power-cycle the target)",
    )
    p.add_argument("--key", default="\x03", help="autoboot stop key or string (default Ctrl-C)")


def _uboot(args: argparse.Namespace):  # type: ignore[no-untyped-def]
    from .uboot import UBoot

    tube = _open_tube(args)
    ub = UBoot(tube, prompt=args.prompt)
    if args.interrupt:
        ub.interrupt(key=args.key, timeout=args.interrupt_timeout)
    return ub


def cmd_uboot_dump(args: argparse.Namespace) -> int:
    ub = _uboot(args)
    try:
        ub.dump(args.addr, args.size, out=args.out, chunk=args.chunk, resume=not args.no_resume)
    finally:
        ub.tube.close()
    log.success("Saved to %s", args.out)
    return 0


def cmd_uboot_env(args: argparse.Namespace) -> int:
    ub = _uboot(args)
    try:
        env = ub.printenv()
    finally:
        ub.tube.close()
    if args.json:
        print(json.dumps(env, indent=2, sort_keys=True))
    else:
        for k in sorted(env):
            print(safe_text(f"{k}={env[k]}"))
    return 0


def cmd_autobaud(args: argparse.Namespace) -> int:
    from .uart.autobaud import COMMON_BAUDS, autobaud

    bauds = [int(b) for b in args.bauds.split(",")] if args.bauds else list(COMMON_BAUDS)
    results = autobaud(
        args.port,
        bauds=bauds,
        sample_time=args.time,
        probe=None if args.listen else b"\r\n",
        stop_score=None if args.all else 0.95,
        stop_on_clean=not args.all,
    )
    for r in results[: args.top]:
        print(f"{r.baud:>8}  score {r.score:.3f}  {r.sample[:60]!r}")
    return 0 if results and results[0].score > 0 else 1


def _sim_device() -> FakeUBoot:
    """The device behind ``hwn console --sim``: a router-like U-Boot with a little flash."""
    from .sim import FakeUBoot

    header = b"\x27\x05\x19\x56" + b"hwntools simulated router".ljust(60, b"\x00")
    return FakeUBoot(memory=header + b"\xff" * 0x3C0, autoboot_delay=5.0)


def cmd_console(args: argparse.Namespace) -> int:
    from .console import Console

    port = args.port_opt or args.port
    if args.sim:
        if port:
            raise HwnError("give either a port or --sim, not both")
        from .sim import SimTube

        tube: Tube = SimTube(_sim_device())
        label = "simulated U-Boot (--sim)"
        log.info("Simulated U-Boot: press a key within 5 s to stop autoboot, Ctrl-] to quit")
    else:
        if not port:
            raise HwnError("a port is required (e.g. hwn console /dev/ttyUSB0), or use --sim")
        baud_text = str(args.baud).lower()
        if baud_text == "auto":
            if port.startswith("tcp:"):
                raise HwnError("-b auto needs a serial port, not tcp:")
            from .uart.autobaud import autobaud

            results = autobaud(port)
            if not results or results[0].score <= 0:
                raise HwnError("autobaud found no output; pass -b explicitly")
            baud = results[0].baud
        else:
            baud = int(baud_text)
        if port.startswith("tcp:"):
            args.port = port
            tube = _open_tube(args)
            label = port
        else:
            from .tubes.serialtube import serialtube

            st = serialtube(
                port,
                baudrate=baud,
                reconnect=args.reconnect,
                reconnect_timeout=args.reconnect_timeout,
            )
            tube = st
            label = f"{port} @ {baud}" if st.port == port else f"{port} ({st.port}) @ {baud}"
        log.info("Connected to %s. Ctrl-] quits, Ctrl-T ? shows the keys", label)
    if args.log:
        log.info("Logging received data to %s", args.log)
    try:
        return Console(
            tube,
            log_path=args.log,
            timestamps=args.timestamps,
            echo=args.echo,
            eol=args.eol,
            hex_view=args.hex,
            label=label,
        ).run()
    finally:
        tube.close()


def cmd_ports(args: argparse.Namespace) -> int:
    from .tubes.serialtube import list_ports

    ports = list_ports()
    if args.usb:
        ports = [p for p in ports if p.vid is not None]
    if args.json:
        rows = [
            {
                "device": p.device,
                "description": p.description,
                "vid": f"{p.vid:04x}" if p.vid is not None else None,
                "pid": f"{p.pid:04x}" if p.pid is not None else None,
                "serial_number": p.serial_number,
                "location": p.location,
                "manufacturer": p.manufacturer,
                "selector": p.selector,
            }
            for p in ports
        ]
        print(json.dumps(rows, indent=2))
        return 0
    if not ports:
        log.info("No serial ports found")
        return 1
    for p in ports:
        print(safe_text(f"{p.device:<28} {p.selector or '-':<34} {p.description}"))
    return 0


def _read_input(path: str) -> bytes:
    if path == "-":
        return sys.stdin.buffer.read()
    return Path(path).read_bytes()


def cmd_hexdump(args: argparse.Namespace) -> int:
    from .util.misc import hexdump

    data = _read_input(args.file)
    data = data[args.offset :]
    if args.length is not None:
        data = data[: args.length]
    print(hexdump(data, base=args.offset, width=args.width, skip_repeats=not args.all))
    return 0


def cmd_entropy(args: argparse.Namespace) -> int:
    from .firmware import entropy_map, entropy_plot

    data = _read_input(args.file)
    if args.plot:
        print(entropy_plot(data, args.block, args.width))
        return 0
    for b in entropy_map(data, args.block):
        flag = " high" if b.entropy > 7.5 else (" low" if b.entropy < 1.0 else "")
        print(f"{b.offset:#010x}  {b.entropy:5.3f}{flag}")
    return 0


def cmd_sigs(args: argparse.Namespace) -> int:
    from .firmware import find_signatures

    data = _read_input(args.file)
    matches = find_signatures(data, alignment=args.align)
    if matches.truncated:
        log.warn(
            "Showing the first %d matches only (up to %#x); the file has more",
            len(matches),
            matches[-1].offset,
        )
    if args.json:
        print(
            json.dumps(
                [
                    {
                        "offset": m.offset,
                        "name": m.name,
                        "description": m.description,
                        "size": m.size,
                    }
                    for m in matches
                ],
                indent=2,
            )
        )
    else:
        for m in matches:
            print(f"{m.offset:#010x}  {m.name:<10} {safe_text(m.description)}")
    return 0


def cmd_fw_unpack(args: argparse.Namespace) -> int:
    from .firmware import unpack

    res = unpack(args.image, args.outdir, backend=args.backend, force=args.force)
    if args.json:
        print(json.dumps(res.to_dict(), indent=2))
        return 0
    print(safe_text(f"backend: {res.backend}  outdir: {res.outdir}  files: {len(res.files)}"))
    for label, items in (
        ("rootfs", res.rootfs),
        ("kernel", res.kernels),
        ("dtb", res.dtbs),
        ("env", res.env_candidates),
        ("kconfig", res.kconfigs),
    ):
        for p in items:
            print(safe_text(f"  {label:<8} {p.relative_to(res.outdir)}"))
    for n in res.notes:
        print(safe_text(f"info: {n}"))
    for w in res.warnings:
        print(safe_text(f"warning: {w}"))
    if args.tree:
        print(res.tree())
    return 0


def cmd_fw_analyze(args: argparse.Namespace) -> int:
    from .firmware import analyze
    from .tools._common import severity_rank

    res = analyze(args.image, args.outdir, backend=args.backend, osv=args.osv, force=args.force)
    if args.json:
        print(json.dumps(res.to_dict(), indent=2))
    else:
        print(res.report(limit=args.limit))
    if args.fail_on:
        floor = severity_rank(args.fail_on)
        if any(severity_rank(f.severity) >= floor for f in res.findings):
            return 1
        if not res.scanned:  # "no findings" here would only mean "not looked at"
            return 3
    return 0


def cmd_learn(args: argparse.Namespace) -> int:
    from .learn.app import run

    return run(
        args.action,
        args.lesson,
        directory=args.dir,
        watch=args.watch,
        yes=args.yes,
        color=False if args.no_color else None,
    )


_FORCE_HELP = "replace an earlier hwn unpack in the output directory (other dirs are refused)"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hwn",
        description="hwntools: scripting toolkit for authorized hardware security assessments",
    )
    parser.add_argument("--version", action="version", version=f"hwntools {__version__}")
    parser.add_argument("-v", "--verbose", action="store_true", help="debug logging")
    parser.add_argument("-q", "--quiet", action="store_true", help="only warnings and errors")
    parser.add_argument("--timeout", type=float, default=None, help="default I/O timeout (s)")
    sub = parser.add_subparsers(dest="command", required=True)

    ub = sub.add_parser("uboot", help="U-Boot console helpers")
    ubsub = ub.add_subparsers(dest="uboot_command", required=True)
    dump = ubsub.add_parser("dump", help="dump memory with md.b (resumable)")
    _add_port(dump)
    dump.add_argument("--addr", type=_int, required=True)
    dump.add_argument("--size", type=_int, required=True)
    dump.add_argument("--out", "-o", required=True)
    dump.add_argument("--chunk", type=_int, default=0x1000)
    dump.add_argument("--no-resume", action="store_true")
    dump.add_argument("--interrupt-timeout", type=float, default=60.0)
    _add_reconnect(dump)
    dump.set_defaults(func=cmd_uboot_dump)
    env = ubsub.add_parser("env", help="print the U-Boot environment")
    _add_port(env)
    env.add_argument("--json", action="store_true")
    env.add_argument("--interrupt-timeout", type=float, default=60.0)
    env.set_defaults(func=cmd_uboot_env)

    co = sub.add_parser(
        "console",
        help="interactive serial console with session logging",
        description="Interactive serial console. Ctrl-] quits; Ctrl-T then b sends BREAK, "
        "h toggles the hex view, e toggles local echo, ? lists the keys.",
    )
    co.add_argument(
        "port",
        nargs="?",
        default=None,
        help=_PORT_HELP,
    )
    co.add_argument("--port", "-p", dest="port_opt", default=None, help="same as PORT")
    co.add_argument(
        "--baud", "-b", default="115200", help="baud rate, or 'auto' to run autobaud first"
    )
    co.add_argument("--sim", action="store_true", help="connect to a simulated U-Boot instead")
    co.add_argument("--log", "-l", default=None, help="append everything received to this file")
    co.add_argument(
        "--timestamps", "-t", action="store_true", help="timestamp every line in the log"
    )
    co.add_argument("--echo", "-e", action="store_true", help="local echo of typed characters")
    co.add_argument(
        "--eol", choices=["cr", "lf", "crlf"], default="cr", help="what Enter sends (default cr)"
    )
    co.add_argument("--hex", action="store_true", help="start in hex view")
    _add_reconnect(co)
    co.set_defaults(func=cmd_console)

    po = sub.add_parser("ports", help="list serial ports with USB VID/PID/serial number")
    po.add_argument("--usb", action="store_true", help="only USB adapters")
    po.add_argument("--json", action="store_true")
    po.set_defaults(func=cmd_ports)

    ab = sub.add_parser("autobaud", help="guess the baud rate of a live UART")
    ab.add_argument("--port", "-p", required=True)
    ab.add_argument("--bauds", help="comma separated list (default: common rates)")
    ab.add_argument("--time", type=float, default=1.5, help="seconds to sample per rate")
    ab.add_argument("--listen", action="store_true", help="do not send a probe CRLF")
    ab.add_argument("--top", type=int, default=5)
    ab.add_argument(
        "--all", action="store_true", help="try every rate instead of stopping at clean output"
    )
    ab.set_defaults(func=cmd_autobaud)

    hd = sub.add_parser("hexdump", help="hexdump a file ('-' for stdin)")
    hd.add_argument("file")
    hd.add_argument("--offset", "-s", type=_int, default=0)
    hd.add_argument("--length", "-n", type=_int, default=None)
    hd.add_argument("--width", "-w", type=int, default=16)
    hd.add_argument("--all", "-a", action="store_true", help="do not collapse repeated lines")
    hd.set_defaults(func=cmd_hexdump)

    en = sub.add_parser("entropy", help="entropy map of a firmware image")
    en.add_argument("file")
    en.add_argument("--block", type=_int, default=4096)
    en.add_argument("--plot", action="store_true", help="one-line sparkline")
    en.add_argument("--width", type=int, default=64)
    en.set_defaults(func=cmd_entropy)

    sg = sub.add_parser("sigs", help="scan a firmware image for known signatures")
    sg.add_argument("file")
    sg.add_argument("--align", type=_int, default=1)
    sg.add_argument("--json", action="store_true")
    sg.set_defaults(func=cmd_sigs)

    fw = sub.add_parser("fw", help="firmware extraction and analysis")
    fwsub = fw.add_subparsers(dest="fw_command", required=True)
    backends = ["auto", "unblob", "docker", "binwalk", "python"]
    fu = fwsub.add_parser("unpack", help="extract a firmware image")
    fu.add_argument("image")
    fu.add_argument("--outdir", "-o", default=None, help="default: <image>.extracted")
    fu.add_argument("--backend", choices=backends, default="auto")
    fu.add_argument("--tree", action="store_true", help="print the extracted tree")
    fu.add_argument("--json", action="store_true")
    fu.add_argument("--force", "-f", action="store_true", help=_FORCE_HELP)
    fu.set_defaults(func=cmd_fw_unpack)
    fa = fwsub.add_parser("analyze", help="unpack, then run fwsift and bootlint")
    fa.add_argument("image", help="firmware image, or an already extracted directory")
    fa.add_argument("--outdir", "-o", default=None, help="default: <image>.extracted")
    fa.add_argument("--backend", choices=backends, default="auto")
    fa.add_argument("--osv", action="store_true", help="query OSV for known CVEs (network)")
    fa.add_argument("--json", action="store_true")
    fa.add_argument("--force", "-f", action="store_true", help=_FORCE_HELP)
    fa.add_argument("--limit", type=int, default=40, help="findings shown in the text report")
    fa.add_argument(
        "--fail-on",
        choices=["info", "low", "medium", "high", "critical"],
        help="exit 1 if a finding at or above this severity exists, "
        "3 if part of the image could not be scanned (missing tool, no rootfs found)",
    )
    fa.set_defaults(func=cmd_fw_analyze)

    from .learn.app import USAGE as LEARN_USAGE

    le = sub.add_parser(
        "learn",
        help="interactive tutorial: hardware hacking on the built-in simulator",
        description="Learn hwntools in your terminal, lesson by lesson, on a simulated "
        "router. No hardware and no network needed.",
        epilog=LEARN_USAGE,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    le.add_argument(
        "action",
        nargs="?",
        default=None,
        help="list | next | N | start | check | verify | watch | hint | solution | reset | console",
    )
    le.add_argument("lesson", nargs="?", default=None, help="lesson number (0 to 8)")
    le.add_argument("--dir", "-d", default=None, help="workspace folder (default ./hwn-learn)")
    le.add_argument("--watch", "-w", action="store_true", help="with check: re-check on save")
    le.add_argument("--yes", "-y", action="store_true", help="do not ask before solution/reset")
    le.add_argument("--no-color", action="store_true", help="plain output")
    le.set_defaults(func=cmd_learn)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.verbose:
        context.log_level = "debug"
    elif args.quiet:
        context.log_level = "warn"
    if args.timeout is not None:
        context.timeout = args.timeout
    try:
        return int(args.func(args))
    except (HwnError, OSError, ValueError) as exc:
        log.failure(str(exc))
        return 2
    except KeyboardInterrupt:
        log.failure("Interrupted")
        return 130


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
