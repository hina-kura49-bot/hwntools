from __future__ import annotations

import random
import time

import pytest

from hwntools import autobaud
from hwntools.sim import SimDevice, SimTube
from hwntools.uart import looks_like_console, score_output

BOOT = (
    b"U-Boot 2020.04\r\nDRAM: 128 MiB\r\nHit any key to stop autoboot: 1\r\nStarting kernel ...\r\n"
)


class BaudDevice(SimDevice):
    """Prints a boot log at the right baud rate and garbage at any other."""

    def __init__(self, baud: int, real: int = 115200, text: bytes = BOOT) -> None:
        super().__init__()
        rng = random.Random(baud)
        self.data = text if baud == real else bytes(rng.randrange(256) for _ in range(len(text)))
        self.start = time.monotonic()
        self.sent = False

    def tick(self) -> None:
        # Output starts a little after opening, like a board being reset. The delay
        # must clear autobaud's initial clean() but stay well inside sample_time,
        # with margin for slow CI runners.
        if not self.sent and time.monotonic() - self.start > 0.25:
            self.sent = True
            self.emit(self.data)


def test_score_output() -> None:
    assert score_output(b"") == 0.0
    good = score_output(BOOT)
    rng = random.Random(1)
    garbage = score_output(bytes(rng.randrange(256) for _ in range(200)))
    assert good > 0.9 > 0.5 > garbage
    assert score_output(b"ab") < score_output(b"ab" * 40)


def test_autobaud_with_opener() -> None:
    opened: list[int] = []

    def opener(baud: int) -> SimTube:
        opened.append(baud)
        return SimTube(BaudDevice(baud))

    res = autobaud(
        bauds=[9600, 57600, 115200, 230400],
        sample_time=1.0,
        opener=opener,
        stop_score=None,
        stop_on_clean=False,
    )
    assert res[0].baud == 115200
    assert res[0].sample.startswith(b"U-Boot")
    assert opened == [9600, 57600, 115200, 230400]
    res2 = autobaud(bauds=[115200, 9600], sample_time=1.0, opener=opener, probe=None)
    assert [r.baud for r in res2] == [115200]  # stopped early


def test_autobaud_silent_and_eof() -> None:
    class Dead(SimDevice):
        def __init__(self) -> None:
            super().__init__()
            self.close()

    res = autobaud(bauds=[9600], sample_time=0.1, opener=lambda b: SimTube(SimDevice()))
    assert res[0].score == 0.0
    res = autobaud(bauds=[9600], sample_time=0.1, opener=lambda b: SimTube(Dead()), probe=None)
    assert res[0].score == 0.0
    with pytest.raises(ValueError):
        autobaud()


def test_autobaud_on_loop_url() -> None:
    res = autobaud("loop://", bauds=[115200], sample_time=0.1, probe=b"U-Boot login: root\r\n" * 3)
    assert res[0].score > 0.9


# A short, clean reply at the right rate whose score lands just under the default
# stop_score of 0.95 (digits and punctuation lower the letter ratio).
SHORT_PROMPT = b"U-Boot 2020.04-00123 (Jan 01 2020)\r\n=> "


def test_looks_like_console() -> None:
    assert 0.8 < score_output(SHORT_PROMPT) < 0.95
    assert looks_like_console(SHORT_PROMPT)
    assert looks_like_console(BOOT)
    assert not looks_like_console(b"=> ")  # too short to trust
    assert not looks_like_console(b"no line break here at all")
    assert not looks_like_console(b"\r\n12345678.90 / # \r\n")  # hardly any letters
    rng = random.Random(7)
    garbage = [bytes(rng.randrange(256) for _ in range(64)) for _ in range(200)]
    assert not any(looks_like_console(g) for g in garbage)
    # Mostly clean text with a burst of framing errors is not "clean".
    assert not looks_like_console(b"U-Boot 2020.04\r\n" + b"\x00\xf8\x80" * 4)


def test_autobaud_stops_on_clean_output_below_stop_score() -> None:
    """Regression: a correct rate scoring 0.94xx used to keep the scan going over all rates."""
    opened: list[int] = []

    def opener(baud: int) -> SimTube:
        opened.append(baud)
        return SimTube(BaudDevice(baud, text=SHORT_PROMPT))

    res = autobaud(bauds=[115200, 57600, 9600, 230400], sample_time=1.0, opener=opener)
    assert opened == [115200]
    assert res[0].baud == 115200
    assert res[0].score < 0.95
    # Garbage at the wrong rates is never taken as clean: the scan reaches the right one.
    opened.clear()
    res = autobaud(bauds=[9600, 57600, 115200, 230400], sample_time=1.0, opener=opener)
    assert opened == [9600, 57600, 115200]
    assert res[0].baud == 115200
