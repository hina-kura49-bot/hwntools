"""The compiled Rust core (hwntools._native) is present and matches the Python package."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

import hwntools
from hwntools import _native

ROOT = Path(__file__).resolve().parent.parent


def test_native_module_is_loaded() -> None:
    assert _native.crc32(b"123456789") == 0xCBF43926
    from hwntools.firmware import analysis

    assert _native.MAX_MATCHES == analysis.MAX_MATCHES


@pytest.mark.skipif(
    not (ROOT / "crates" / "hwntools-py" / "Cargo.toml").exists(),
    reason="needs the source tree",
)
def test_version_matches_the_rust_crates() -> None:
    for crate in ("hwntools-py", "hwntools-core"):
        text = (ROOT / "crates" / crate / "Cargo.toml").read_text()
        m = re.search(r'^version = "(.+?)"', text, re.M)
        assert m, crate
        assert m.group(1) == hwntools.__version__, crate


def test_custom_signature_parser_runs_in_python() -> None:
    from hwntools.firmware import Signature, find_signatures

    seen: list[int] = []

    def parse(data: bytes, off: int) -> tuple[str, int | None, dict[str, object]] | None:
        seen.append(off)
        if data[off + 4 : off + 5] != b"!":
            return None
        return ("custom thing", 5, {"flag": True})

    sig = Signature("custom", b"MAGI", parse, "custom")
    hits = find_signatures(b"xxMAGI!yyMAGI?", [sig])
    assert seen == [2, 9]
    assert [(m.offset, m.description, m.size, m.info) for m in hits] == [
        (2, "custom thing", 5, {"flag": True})
    ]

    def boom(data: bytes, off: int) -> None:
        raise RuntimeError("parser failed")

    with pytest.raises(RuntimeError, match="parser failed"):
        find_signatures(b"MAGI", [Signature("x", b"MAGI", boom)])
    with pytest.raises(ValueError, match="unknown built-in parser"):
        find_signatures(b"MAGI", [Signature("x", b"MAGI", "nope")])


def test_bytes_like_inputs() -> None:
    from hwntools.firmware import find_signatures, shannon_entropy
    from hwntools.parsing import parse_md_b

    data = bytearray(b"\x00" * 16 + b"\x1f\x8b\x08\x00" + b"\x00" * 16)
    assert [m.name for m in find_signatures(memoryview(data))] == ["gzip"]
    assert shannon_entropy(bytearray(b"\x00\x01")) == 1.0
    assert parse_md_b("80000000: 41 42", 0x80000000, 2) == b"AB"
