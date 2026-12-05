"""Tests for ``hwn learn``: every reference solution passes, templates and wrong answers fail
with a helpful message, and the terminal commands keep progress correctly."""

from __future__ import annotations

import io
import json
import os
import sys
import types
from pathlib import Path

import pytest

from hwntools.cli import main
from hwntools.exceptions import HwnError
from hwntools.learn import app as learn_app
from hwntools.learn import lab
from hwntools.learn.app import PROGRESS_FILE, Learn, Progress, find_workspace, solution, template
from hwntools.learn.lessons import LESSONS, CheckResult, docs_url, get_lesson
from hwntools.learn.runner import check_in_process, run_check
from hwntools.learn.runner import main as runner_main

SRC = Path(learn_app.__file__).parent


def _write(tmp_path: Path, name: str, text: str) -> Path:
    path = tmp_path / name
    path.write_text(text)
    return path


def _module(**attrs: object) -> types.ModuleType:
    mod = types.ModuleType("exercise")
    for key, value in attrs.items():
        setattr(mod, key, value)
    return mod


def _learn(tmp_path: Path, answer: bool = False) -> tuple[Learn, io.StringIO]:
    out = io.StringIO()
    return Learn(tmp_path / "ws", out=out, color=False, confirm=lambda q: answer), out


# --------------------------------------------------------------------------- lessons
def test_lessons_are_numbered_and_have_files() -> None:
    assert [lesson.number for lesson in LESSONS] == list(range(9))
    for lesson in LESSONS:
        assert (SRC / "exercises" / lesson.filename).is_file()
        assert (SRC / "solutions" / lesson.filename).is_file()
        assert len(lesson.hints) == 3
        assert docs_url(lesson).startswith("https://hwntools.reflex-hs.jp/learn/0")
    with pytest.raises(ValueError, match="no lesson 9"):
        get_lesson(9)


@pytest.mark.parametrize("lesson", LESSONS, ids=lambda lesson: lesson.filename)
def test_reference_solution_passes(lesson, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    result = check_in_process(lesson, SRC / "solutions" / lesson.filename, tmp_path)
    assert result.ok, result.message
    assert result.skipped == (lesson.number == 6 and os.name == "nt")


@pytest.mark.parametrize("lesson", LESSONS, ids=lambda lesson: lesson.filename)
def test_untouched_template_fails(lesson, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    if lesson.number == 6 and os.name == "nt":
        pytest.skip("lesson 6 is skipped on Windows")
    monkeypatch.chdir(tmp_path)
    result = check_in_process(lesson, SRC / "exercises" / lesson.filename, tmp_path)
    assert not result.ok
    assert result.message


def test_check_in_child_process(tmp_path: Path) -> None:
    lesson = get_lesson(1)
    assert run_check(lesson, SRC / "solutions" / "01_uart.py").ok
    missing = run_check(lesson, tmp_path / "nope.py")
    assert not missing.ok
    assert "does not exist" in missing.message


def test_child_process_timeout_and_crash(tmp_path: Path) -> None:
    lesson = get_lesson(0)
    slow = _write(tmp_path, "slow.py", "import time\ntime.sleep(30)\n")
    res = run_check(lesson, slow, timeout=1.0)
    assert not res.ok
    assert "no answer within 1 s" in res.message
    boom = _write(
        tmp_path,
        "boom.py",
        "I_WILL_ONLY_TEST_DEVICES_I_AM_AUTHORIZED_TO_TEST = True\n"
        "def solve():\n    raise RuntimeError('kaput')\n",
    )
    res = run_check(lesson, boom)
    assert not res.ok
    assert res.message == "RuntimeError: kaput"
    dies = _write(tmp_path, "dies.py", "import os\nos._exit(3)\n")
    res = run_check(lesson, dies)
    assert "stopped before" in res.message


def test_runner_main(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    out = tmp_path / "r.json"
    assert runner_main(["0", str(SRC / "solutions" / "00_setup.py"), str(out)]) == 0
    assert json.loads(out.read_text())["ok"] is True
    assert runner_main([]) == 2


def test_no_solve_function(tmp_path: Path) -> None:
    path = _write(tmp_path, "x.py", "I_WILL_ONLY_TEST_DEVICES_I_AM_AUTHORIZED_TO_TEST = True\n")
    res = check_in_process(get_lesson(0), path, tmp_path)
    assert "no solve() function" in res.message


# --------------------------------------------------------------------------- wrong answers
def test_setup_wrong_size(tmp_path: Path) -> None:
    mod = _module(I_WILL_ONLY_TEST_DEVICES_I_AM_AUTHORIZED_TO_TEST=True, solve=lambda: 1)
    res = get_lesson(0).check(mod, tmp_path)
    assert not res.ok
    assert "32768" in res.message


def test_uart_wrong_line(tmp_path: Path) -> None:
    def solve(io_: object) -> bytes:
        return b"console=ttyS0,9600\r\n"

    res = get_lesson(1).check(_module(solve=solve), tmp_path)
    assert not res.ok
    assert "root=/dev/ram0" in res.message
    ok = get_lesson(1).check(_module(solve=lambda t: lab.LIVE_ENV["bootargs"].encode()), tmp_path)
    assert ok.ok  # bytes are accepted too


def test_baud_wrong_and_result_object(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("random.choice", lambda seq: 57600)
    res = get_lesson(2).check(_module(solve=lambda opener: 115200), tmp_path)
    assert not res.ok
    assert "57600" in res.message
    best = types.SimpleNamespace(baud=57600, score=1.0)
    assert get_lesson(2).check(_module(solve=lambda opener: best), tmp_path).ok


def test_uboot_checks(tmp_path: Path) -> None:
    from hwntools import UBoot

    def no_interrupt(io_):
        io_.recvuntil(b"Kernel command line: ")
        return io_.recvline().decode()

    res = get_lesson(3).check(_module(solve=no_interrupt), tmp_path)
    assert "never interrupted" in res.message

    def saves(io_):
        ub = UBoot(io_)
        ub.interrupt()
        ub.inject_bootargs("init=/bin/sh")
        ub.saveenv(force=True)
        return "x"

    assert "saveenv" in get_lesson(3).check(_module(solve=saves), tmp_path).message

    def no_inject(io_):
        UBoot(io_).interrupt()
        return "x"

    assert "do not contain" in get_lesson(3).check(_module(solve=no_inject), tmp_path).message

    def no_boot(io_):
        ub = UBoot(io_)
        ub.interrupt()
        ub.inject_bootargs("init=/bin/sh")
        return "x"

    assert (
        "still at the U-Boot prompt"
        in get_lesson(3).check(_module(solve=no_boot), tmp_path).message
    )

    def wrong_text(io_):
        ub = UBoot(io_)
        ub.interrupt()
        ub.inject_bootargs("init=/bin/sh")
        ub.boot()
        return "init=/bin/sh"

    assert (
        "expected what the kernel"
        in get_lesson(3).check(_module(solve=wrong_text), tmp_path).message
    )


def test_dump_checks(tmp_path: Path) -> None:
    lesson = get_lesson(4)
    assert "expected bytes" in lesson.check(_module(solve=lambda t: "x"), tmp_path).message
    assert "expected 32768 bytes" in lesson.check(_module(solve=lambda t: b"x"), tmp_path).message
    bad = bytearray(lab.firmware())
    bad[0x123] ^= 1
    res = lesson.check(_module(solve=lambda t: bytes(bad)), tmp_path)
    assert "offset 0x123" in res.message


def test_analyze_checks(tmp_path: Path) -> None:
    lesson = get_lesson(5)
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    live = lesson.check(_module(solve=lambda i, o: lab.LIVE_ENV["bootargs"]), tmp_path / "a")
    assert "other one" in live.message
    other = lesson.check(_module(solve=lambda i, o: "nope"), tmp_path / "b")
    assert "init=/bin/sh" in other.message


def test_jtag_and_ctf_checks(tmp_path: Path) -> None:
    res = get_lesson(7).check(_module(solve=lambda port: 0x20005000), tmp_path)
    assert "initial stack pointer" in res.message
    res = get_lesson(8).check(_module(solve=lambda: "FLAG{nope}"), tmp_path)
    assert "is not the flag" in res.message
    assert not lab.check_flag("FLAG{nope}")


@pytest.mark.skipif(os.name == "nt", reason="the simulated Linux shell needs /bin/sh")
def test_shell_checks(tmp_path: Path) -> None:
    from hwntools import LinuxShell

    def wrong(io_):
        sh = LinuxShell(io_)
        sh.login("root", "")
        return "RX0000"

    (tmp_path / "a").mkdir()
    assert "serial number" in get_lesson(6).check(_module(solve=wrong), tmp_path / "a").message


def test_check_result_roundtrip() -> None:
    res = CheckResult(True, "fine", skipped=True)
    assert CheckResult.from_dict(res.to_dict()) == res


# --------------------------------------------------------------------------- app
def test_overview_start_and_check(tmp_path: Path) -> None:
    app, out = _learn(tmp_path)
    assert app.overview() == 0
    text = out.getvalue()
    assert "progress: 0/9" in text
    assert "▶ 0  Before you start" in text or "> 0  Before you start" in text

    assert app.start("1") == 0
    path = app.workspace / "01_uart.py"
    assert path.read_text() == template(get_lesson(1))
    assert "(created)" in out.getvalue()
    path.write_text(solution(get_lesson(1)))
    assert app.start("1") == 0
    assert "already there, kept" in out.getvalue()
    assert app.check(None) == 0  # the current lesson
    assert "Lesson 1 passed" in out.getvalue()
    assert "Next: hwn learn next (lesson 2)" in out.getvalue()

    progress = json.loads((app.workspace / PROGRESS_FILE).read_text())
    assert list(progress["done"]) == ["1"]
    assert progress["current"] == 1

    app.start("2")
    assert app.check("2") == 1
    assert "Not yet" in out.getvalue()

    again, out2 = _learn(tmp_path)
    again.overview()
    assert "✓ 1  Talk to a UART" in out2.getvalue() or "+ 1  Talk to a UART" in out2.getvalue()


def test_start_next_and_all_done(tmp_path: Path) -> None:
    app, out = _learn(tmp_path)
    app.start("next")
    assert (app.workspace / "00_setup.py").exists()
    for lesson in LESSONS:
        app.progress.done[str(lesson.number)] = "x"
    app.progress.save()
    assert app.start("next") == 0
    assert "All lessons are done" in out.getvalue()
    app.overview()
    assert "All lessons done" in out.getvalue()
    with pytest.raises(HwnError, match="unknown lesson"):
        app.start("abc")


def test_next_lesson_order(tmp_path: Path) -> None:
    progress = Progress(tmp_path / PROGRESS_FILE)
    assert progress.next_lesson() == 0
    progress.current = 3
    assert progress.next_lesson() == 3
    progress.done = {"3": "x", "4": "x"}
    assert progress.next_lesson() == 5
    progress.done = {str(n): "x" for n in range(3, 9)}
    assert progress.next_lesson() == 0


def test_hints_are_progressive(tmp_path: Path) -> None:
    app, out = _learn(tmp_path)
    app.hint("4")
    assert "Hint 1/3" in out.getvalue()
    assert "Hint 2/3" not in out.getvalue()
    app.hint("4")
    app.hint("4")
    app.hint("4")
    assert out.getvalue().count("Hint 3/3") == 2
    assert "hwn learn solution 4" in out.getvalue()
    assert app.progress.hints == {"4": 3}


def test_solution_needs_confirmation(tmp_path: Path) -> None:
    app, out = _learn(tmp_path, answer=False)
    assert app.solution("2") == 1
    assert "Not shown" in out.getvalue()
    yes, out2 = _learn(tmp_path, answer=True)
    assert yes.solution("2") == 0
    assert "autobaud(opener=open_uart" in out2.getvalue()
    assert yes.progress.solutions == [2]
    assert yes.solution("2", yes=True) == 0
    assert Progress.load(yes.workspace).solutions == [2]


def test_reset(tmp_path: Path) -> None:
    app, _out = _learn(tmp_path, answer=True)
    app.start("1")
    path = app.workspace / "01_uart.py"
    path.write_text("# my work\n")
    app.progress.done["1"] = "x"
    app.progress.hints["1"] = 2
    app.progress.solutions.append(1)
    app.progress.save()
    assert app.reset("1") == 0
    assert path.read_text() == template(get_lesson(1))
    assert (app.workspace / "01_uart.py.bak").read_text() == "# my work\n"
    assert app.progress.done == {}
    assert app.progress.solutions == []
    assert app.reset(None) == 0
    assert app.progress.current == 0

    no, out2 = _learn(tmp_path, answer=False)
    assert no.reset(None) == 1
    assert "Nothing changed" in out2.getvalue()


def test_console_hands_on(tmp_path: Path) -> None:
    app, out = _learn(tmp_path)
    term = io.BytesIO()
    assert app.console(stdin=io.BytesIO(b"x\rprintenv bootcmd\r"), stdout=term) == 0
    assert b"bootcmd=sf probe" in term.getvalue()
    assert "You stopped autoboot" in out.getvalue()
    assert "You read the environment" in out.getvalue()
    assert "3" in Progress.load(app.workspace).hands_on

    app2, out2 = _learn(tmp_path / "other")
    assert app2.console(stdin=io.BytesIO(b"x"), stdout=io.BytesIO()) == 0
    assert "also try `printenv bootcmd`" in out2.getvalue()

    app3, out3 = _learn(tmp_path / "third")
    assert app3.console(stdin=io.BytesIO(b""), stdout=io.BytesIO()) == 1
    assert "quit before the countdown" in out3.getvalue()


def test_watch_moves_on(tmp_path: Path) -> None:
    app, out = _learn(tmp_path)
    app.start("1")
    (app.workspace / "01_uart.py").write_text(solution(get_lesson(1)))
    assert app.watch(None, interval=0.01, max_checks=2) == 0
    text = out.getvalue()
    assert "Lesson 1 passed" in text
    assert "Lesson 2/8" in text  # moved on and scaffolded lesson 2
    assert (app.workspace / "02_baud.py").exists()
    assert "Waiting for you to save 02_baud.py" in text


def test_watch_stops_when_all_done(tmp_path: Path) -> None:
    app, out = _learn(tmp_path)
    for n in range(1, 9):
        app.progress.done[str(n)] = "x"
    app.start("0")
    (app.workspace / "00_setup.py").write_text(solution(get_lesson(0)))
    assert app.watch("0", interval=0.01) == 0
    assert "You finished every lesson" in out.getvalue()


def test_find_workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("HWN_LEARN_DIR", raising=False)
    assert find_workspace() == tmp_path / "hwn-learn"
    assert find_workspace("x") == Path("x")
    (tmp_path / PROGRESS_FILE).write_text("{}")
    assert find_workspace() == tmp_path
    monkeypatch.setenv("HWN_LEARN_DIR", str(tmp_path / "env"))
    assert find_workspace() == tmp_path / "env"


def test_corrupt_progress(tmp_path: Path) -> None:
    (tmp_path / PROGRESS_FILE).write_text("{not json")
    with pytest.raises(HwnError, match="delete it to start over"):
        Progress.load(tmp_path)


def test_style_fallbacks() -> None:
    class Ascii(io.StringIO):
        encoding = "ascii"

        def isatty(self) -> bool:
            return True

    style = learn_app._Style(Ascii())
    assert (style.ok, style.next) == ("+", ">")
    colored = learn_app._Style(io.StringIO(), color=True)
    assert colored("hi", "green") == "\x1b[32mhi\x1b[0m"
    assert colored("hi") == "hi"


# --------------------------------------------------------------------------- CLI
def test_cli_learn(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    ws = str(tmp_path / "ws")
    assert main(["learn", "--dir", ws, "--no-color"]) == 0
    assert "progress: 0/9" in capsys.readouterr().out
    assert main(["learn", "--dir", ws, "3"]) == 0
    out = capsys.readouterr().out
    assert "Lesson 3/8 · Stop U-Boot" in out
    assert "hwn learn console" in out
    assert main(["learn", "--dir", ws, "next"]) == 0
    assert main(["learn", "--dir", ws, "hint"]) == 0
    assert "Hint 1/3" in capsys.readouterr().out
    Path(ws, "00_setup.py").write_text(solution(get_lesson(0)))
    assert main(["learn", "--dir", ws, "verify", "0"]) == 0
    assert main(["learn", "--dir", ws, "solution", "0", "--yes"]) == 0
    assert main(["learn", "--dir", ws, "reset", "0", "--yes"]) == 0
    assert main(["learn", "--dir", ws, "start", "1"]) == 0
    capsys.readouterr()
    assert main(["learn", "--dir", ws, "verify"]) == 2
    assert main(["learn", "--dir", ws, "solution"]) == 2
    assert main(["learn", "--dir", ws, "frobnicate"]) == 2
    assert main(["learn", "--dir", ws, "list"]) == 0


def test_cli_learn_watch_and_console(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    monkeypatch.setattr(Learn, "watch", lambda self, value: calls.append(f"watch {value}") or 0)
    monkeypatch.setattr(Learn, "console", lambda self: calls.append("console") or 0)
    ws = str(tmp_path / "ws")
    assert main(["learn", "--dir", ws, "check", "--watch"]) == 0
    assert main(["learn", "--dir", ws, "watch", "2"]) == 0
    assert main(["learn", "--dir", ws, "console"]) == 0
    assert calls == ["watch None", "watch 2", "console"]


def test_learn_main_wrapper(tmp_path: Path) -> None:
    from hwntools.learn import main as learn_main

    assert learn_main(["--dir", str(tmp_path), "--no-color", "list"]) == 0
    assert sys.modules["hwntools.learn.app"] is learn_app
