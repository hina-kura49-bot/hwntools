from __future__ import annotations

import json
import os
from collections.abc import Iterator
from pathlib import Path

import pytest

from hwntools import HwnError, HwnTimeoutError, ParseError, SafetyError, UBoot, serial
from hwntools.parsing import parse_env, parse_md_b
from hwntools.sim import FakeUBoot, PtyBridge, SimTube

from .conftest import posix_only

MEM = bytes(range(256)) * 16 + b"  ab cd  hex-looking ascii 12 34 " * 8  # 4096 + 264 bytes
BASE = 0x80000000


def make(**kw: object) -> tuple[FakeUBoot, UBoot]:
    dev = FakeUBoot(memory=MEM, mem_base=BASE, autoboot_delay=kw.pop("delay", 5.0), **kw)  # type: ignore[arg-type]
    tube = SimTube(dev, timeout=2)
    return dev, UBoot(tube)


@pytest.fixture
def ub() -> Iterator[UBoot]:
    _, u = make()
    u.interrupt(timeout=3)
    yield u
    u.tube.close()


# ---------------------------------------------------------------- parsers


def md_text(data: bytes, base: int) -> str:
    lines = []
    for off in range(0, len(data), 16):
        row = data[off : off + 16]
        hexs = " ".join(f"{b:02x}" for b in row)
        asc = "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in row)
        lines.append(f"{base + off:08x}: {hexs}{' ' * ((16 - len(row)) * 3)}    {asc}")
    return "\r\n".join(lines)


def test_parse_md_b_roundtrip_with_hexlike_ascii() -> None:
    data = b"12 34 56 78 9a bc de f0 " * 3 + b"\x00\xff"
    assert parse_md_b(md_text(data, 0x1000), 0x1000, len(data)) == data


def test_parse_md_b_errors() -> None:
    text = md_text(bytes(32), 0x100)
    with pytest.raises(ParseError, match="address jump"):
        parse_md_b(text, 0x110, 16)
    with pytest.raises(ParseError, match="expected 48"):
        parse_md_b(text, 0x100, 48)
    broken = text.replace("00000110: 00", "00000110: 0", 1)
    with pytest.raises(ParseError):
        parse_md_b(broken, 0x100, 32)
    # A short line where more bytes are expected.
    with pytest.raises(ParseError, match="has 2 bytes"):
        parse_md_b("00000100: 01 02    ..", 0x100, 4)
    # Extra lines after the requested length are ignored, also 64-bit addresses work.
    assert parse_md_b(md_text(b"\x01" * 32, 0xFFFF00000000), 0xFFFF00000000, 16) == b"\x01" * 16
    assert parse_md_b(b"", 0, 0) == b""


def test_parse_env() -> None:
    env = parse_env(
        b"bootcmd=run a; run b\r\nempty=\r\n## Error: x\r\nnot a pair\r\n weird key=1\r\n\r\n"
        b"Environment size: 10/100 bytes\r\n"
    )
    assert env == {"bootcmd": "run a; run b", "empty": ""}


# ---------------------------------------------------------------- console


def test_interrupt_detects_prompt(ub: UBoot) -> None:
    assert ub.prompt == b"=> "
    assert "U-Boot 2020.04" in ub.version()


def test_interrupt_with_stop_string_and_banner_wait() -> None:
    dev, u = make(stop_string="tpl")
    assert u.interrupt(key="tpl", timeout=3, wait_banner=True) == b"=> "
    assert dev.state == "prompt"


def test_interrupt_times_out_when_autoboot_passes() -> None:
    dev, u = make(delay=0.0)
    with pytest.raises(HwnTimeoutError, match="no U-Boot prompt"):
        u.interrupt(timeout=0.5)
    assert dev.state == "linux"


def test_wait_banner_timeout() -> None:
    _dev, u = make()
    u.tube.clean(0.1)  # banner consumed
    with pytest.raises(HwnTimeoutError, match="banner"):
        u.interrupt(timeout=0.3, wait_banner=True)


def test_custom_prompt_regex() -> None:
    dev = FakeUBoot(prompt="ath> ", autoboot_delay=5)
    u = UBoot(SimTube(dev, timeout=2))
    assert u.interrupt(timeout=3) == b"ath> "


def test_run_strips_echo_and_errors(ub: UBoot) -> None:
    assert ub.run("echo hello") == "hello\n"
    assert "Unknown command 'bogus'" in ub.run("bogus")
    with pytest.raises(ValueError):
        ub.run("a\nb")


def test_run_syncs_prompt_lazily() -> None:
    dev, u = make()
    dev._stop_autoboot()
    u.tube.clean(0.05)
    assert u.prompt is None
    assert u.run("echo lazy") == "lazy\n"
    assert u.prompt == b"=> "


def test_sync_failure_and_hint() -> None:
    dev, u = make()
    dev.state = "linux"
    u.tube.clean(0.05)
    with pytest.raises(HwnTimeoutError):
        u.sync(timeout=0.2)
    assert u.sync(b"=> ", timeout=0.2) == b"=> "


def test_run_timeout(ub: UBoot) -> None:
    ub.tube.device.state = "linux"  # type: ignore[attr-defined]
    with pytest.raises(HwnTimeoutError):
        ub.run("echo x", timeout=0.2)


def test_env_roundtrip(ub: UBoot) -> None:
    env = ub.printenv()
    assert env["bootdelay"] == "1"
    assert ub.getenv("ipaddr") == "192.168.1.10"
    assert ub.getenv("missing") is None
    ub.setenv("myvar", "a; b")
    assert ub.getenv("myvar") == "a; b"
    ub.setenv("quoted", "it's")
    assert ub.getenv("quoted") == "it's"
    ub.setenv("myvar", None)
    assert "myvar" not in ub.printenv()
    with pytest.raises(ValueError):
        ub.setenv("bad name", "x")
    with pytest.raises(ValueError):
        ub.setenv("ok", "a\nb")


def test_saveenv_requires_force(ub: UBoot) -> None:
    dev: FakeUBoot = ub.tube.device  # type: ignore[attr-defined]
    with pytest.raises(SafetyError):
        ub.saveenv()
    assert dev.saved_env is None
    assert "OK" in ub.saveenv(force=True)
    assert dev.saved_env is not None


def test_inject_bootargs_and_boot(ub: UBoot) -> None:
    dev: FakeUBoot = ub.tube.device  # type: ignore[attr-defined]
    dev.env["bootargs"] = "console=ttyS0 init=/linuxrc"
    new = ub.inject_bootargs()
    assert new == "console=ttyS0 init=/bin/sh"
    assert ub.inject_bootargs("init=/bin/sh") == new  # idempotent
    ub.inject_bootargs("single", boot=True)
    out = ub.tube.recvuntil(b"Kernel command line", timeout=2)
    assert out
    assert "single" in dev.env["bootargs"]
    assert dev.saved_env is None  # never persisted


def test_md_and_dump_in_memory(ub: UBoot) -> None:
    assert ub.md(BASE + 0x10, 5) == MEM[0x10:0x15]
    assert ub.md(BASE, 0) == b""
    data = ub.dump(BASE, len(MEM), chunk=0x400)
    assert data == MEM
    with pytest.raises(ValueError):
        ub.dump(BASE, 10, chunk=0)


def _partial(out: Path, data: bytes, addr: int, size: int) -> None:
    """What an interrupted dump leaves behind: the data so far and the job record."""
    out.write_bytes(data)
    Path(f"{out}.hwn-dump.json").write_text(json.dumps({"addr": addr, "size": size}))


def test_dump_resume(tmp_path: Path, ub: UBoot) -> None:
    out = tmp_path / "dump.bin"
    _partial(out, MEM[:0x500], BASE, 0x1000)
    dev: FakeUBoot = ub.tube.device  # type: ignore[attr-defined]
    before = dev.md_calls
    data = ub.dump(BASE, 0x1000, out=out, chunk=0x400)
    assert data == MEM[:0x1000]
    assert out.read_bytes() == MEM[:0x1000]
    # 0x500 already on disk: 0xb00 left = 3 chunks (0x400, 0x400, 0x300).
    assert dev.md_calls - before == 3
    # no-resume truncates; too-large file refuses to resume
    ub.dump(BASE, 0x20, out=out, resume=False)
    assert out.read_bytes() == MEM[:0x20]
    _partial(out, bytes(0x100), BASE, 0x10)
    with pytest.raises(HwnError, match="larger"):
        ub.dump(BASE, 0x10, out=out)


def test_dump_does_not_resume_another_job(tmp_path: Path, ub: UBoot) -> None:
    """#50: a file from another address must not be continued into a mix of two dumps."""
    out = tmp_path / "d.bin"
    sidecar = Path(f"{out}.hwn-dump.json")
    assert ub.dump(BASE, 0x200, out=out) == MEM[:0x200]
    assert not sidecar.exists()  # removed once the dump is complete
    with pytest.raises(HwnError, match="no record of what was dumped"):
        ub.dump(BASE + 0x800, 0x400, out=out)  # a complete dump of another region
    assert out.read_bytes() == MEM[:0x200]  # left alone
    assert ub.dump(BASE + 0x800, 0x400, out=out, resume=False) == MEM[0x800:0xC00]

    _partial(out, MEM[:0x100], BASE, 0x400)  # an interrupted dump of BASE
    with pytest.raises(HwnError, match=r"0x80000000.*not 0x80000800.*resume=False"):
        ub.dump(BASE + 0x800, 0x400, out=out)
    assert out.read_bytes() == MEM[:0x100]
    # the same address with a larger size continues the same data
    assert ub.dump(BASE, 0x800, out=out) == MEM[:0x800]
    assert not sidecar.exists()


def test_dump_leaves_the_job_record_when_interrupted(tmp_path: Path, ub: UBoot) -> None:
    out = tmp_path / "d.bin"
    dev: FakeUBoot = ub.tube.device  # type: ignore[attr-defined]
    dev.corrupt_md_every = 1  # every md.b reply is corrupted from now on
    with pytest.raises(HwnError):
        ub.dump(BASE, 0x400, out=out, chunk=0x100, retries=0)
    record = json.loads(Path(f"{out}.hwn-dump.json").read_text())
    assert record["addr"] == BASE
    assert record["size"] == 0x400


def test_dump_retries_corrupted_chunks(ub: UBoot) -> None:
    dev: FakeUBoot = ub.tube.device  # type: ignore[attr-defined]
    dev.corrupt_md_every = 2
    assert ub.dump(BASE, 0x200, chunk=0x80) == MEM[:0x200]


def test_dump_gives_up(ub: UBoot) -> None:
    dev: FakeUBoot = ub.tube.device  # type: ignore[attr-defined]
    dev.corrupt_md_every = 1
    with pytest.raises(HwnError, match="failed after 1 retries"):
        ub.dump(BASE, 0x20, retries=1)


@posix_only
def test_uboot_over_pty_serial(tmp_path: Path) -> None:
    dev = FakeUBoot(memory=MEM, mem_base=BASE, autoboot_delay=5)
    with PtyBridge(dev) as bridge:
        io = serial(bridge.port, 115200, timeout=3)
        u = UBoot(io)
        u.interrupt(timeout=5)
        assert u.printenv()["baudrate"] == "115200"
        out = tmp_path / "pty.bin"
        assert u.dump(BASE, 0x300, out=out, chunk=0x100) == MEM[:0x300]
        assert os.path.getsize(out) == 0x300
        io.close()


# ---------------------------------------------------------------- waiting (0.4)


class SpyTube(SimTube):
    def __init__(self, device: FakeUBoot, baudrate: int | None = None) -> None:
        super().__init__(device, timeout=2)
        self.cleans: list[float] = []
        if baudrate is not None:
            self.baudrate = baudrate

    def clean(self, timeout: float = 0.05) -> bytes:
        self.cleans.append(timeout)
        return super().clean(timeout)


def test_commands_after_a_clean_prompt_do_not_wait() -> None:
    tube = SpyTube(FakeUBoot(memory=MEM, mem_base=BASE, autoboot_delay=5))
    ub = UBoot(tube)
    ub.interrupt(timeout=3)
    tube.cleans.clear()
    for _ in range(5):
        assert ub.version().startswith("U-Boot 2020.04")
    assert tube.cleans == [0, 0, 0, 0, 0]


def test_unexpected_output_after_the_prompt_waits_for_quiet() -> None:
    dev = FakeUBoot(memory=MEM, mem_base=BASE, autoboot_delay=5)
    tube = SpyTube(dev)
    ub = UBoot(tube, settle=0.03)
    ub.interrupt(timeout=3)
    ub.version()
    tube.cleans.clear()
    dev.emit("[  12.3] async kernel-ish noise\r\n")
    assert ub.version().startswith("U-Boot")
    assert tube.cleans == [0, 0.03]


def test_always_settle_and_after_timeout() -> None:
    tube = SpyTube(FakeUBoot(memory=MEM, mem_base=BASE, autoboot_delay=5))
    ub = UBoot(tube, settle=0.01, always_settle=True)
    ub.interrupt(timeout=3)
    tube.cleans.clear()
    ub.version()
    ub.version()
    assert tube.cleans == [0.01, 0.01]
    ub.always_settle = False
    tube.cleans.clear()
    with pytest.raises(HwnTimeoutError):
        ub.run("boot", timeout=0.2)  # no prompt comes back
    assert tube.cleans == [0]
    assert ub._at_prompt is False


def test_settle_follows_the_baud_rate() -> None:
    dev = FakeUBoot(autoboot_delay=5)
    assert UBoot(SpyTube(dev)).settle == 0.02  # no baud rate known
    assert UBoot(SpyTube(dev, 115200)).settle == 0.02
    assert UBoot(SpyTube(dev, 1200)).settle == pytest.approx(20 * 10 / 1200)
    ub = UBoot(SpyTube(dev, 1200), settle=0.5)
    assert ub.settle == 0.5
    ub.settle = None
    assert ub.settle == pytest.approx(20 * 10 / 1200)


def test_md_timeout_grows_on_slow_lines(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[float | None] = []

    def fake_run_raw(self: UBoot, cmd: str, timeout: float | None = None) -> bytes:
        seen.append(timeout)
        raise HwnTimeoutError("stop")

    monkeypatch.setattr(UBoot, "run_raw", fake_run_raw)
    dev = FakeUBoot(autoboot_delay=5)
    for baud in (115200, 9600):
        with pytest.raises(HwnTimeoutError):
            UBoot(SpyTube(dev, baud)).md(0, 0x1000)
    fast, slow = seen
    assert fast == pytest.approx(max(5.0, 2.0 + 0x1000 / 400))
    assert slow == pytest.approx(2.0 + 1.5 * 5 * 0x1000 * 10 / 9600)  # about 34 s


def test_prompt_inside_md_ascii_column_is_not_the_end() -> None:
    blob = (b"U-Boot> => hello => " + b"\x00" * 12) * 8  # prompts in the ASCII column
    dev = FakeUBoot(memory=blob, mem_base=BASE, autoboot_delay=5)
    ub = UBoot(SimTube(dev, timeout=2))
    ub.interrupt(timeout=3)
    assert ub.prompt == b"=> "
    assert ub.dump(BASE, len(blob), chunk=0x40) == blob
    assert dev.md_calls == len(blob) // 0x40  # no retries were needed
