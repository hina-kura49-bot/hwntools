from __future__ import annotations

import zlib

import pytest

from hwntools import context
from hwntools.util import (
    b64d,
    b64e,
    chunks,
    crc8,
    crc16,
    crc16_ccitt,
    crc16_modbus,
    crc16_xmodem,
    crc32,
    crc32c,
    crc_generic,
    cyclic,
    cyclic_find,
    enhex,
    flat,
    hexdump,
    p8,
    p16,
    p32,
    p64,
    pack,
    printable_ratio,
    u8,
    u16,
    u32,
    u64,
    unhex,
    unpack,
    xor,
)

CHECK = b"123456789"


def test_packing_little_and_big() -> None:
    assert p8(0x41) == b"A"
    assert p16(0x4142) == b"BA"
    assert p32(0x41424344) == b"DCBA"
    assert p32(0x41424344, endian="big") == b"ABCD"
    assert p64(1) == b"\x01" + b"\x00" * 7
    assert u8(b"A") == 0x41
    assert u16(b"BA") == 0x4142
    assert u32(b"DCBA") == 0x41424344
    assert u64(p64(0xDEADBEEFCAFEBABE)) == 0xDEADBEEFCAFEBABE


def test_packing_negative_and_signed() -> None:
    assert p32(-1) == b"\xff" * 4
    assert u32(b"\xff" * 4, signed=True) == -1
    assert p16(-2, signed=True) == b"\xfe\xff"
    with pytest.raises(OverflowError):
        p8(-200)
    with pytest.raises(OverflowError):
        p8(256)


def test_packing_respects_context() -> None:
    with context.local(endian="big"):
        assert p32(1) == b"\x00\x00\x00\x01"
    with context.local(arch="mips"):
        assert pack(1) == b"\x00\x00\x00\x01"
    with context.local(arch="aarch64"):
        assert len(pack(1)) == 8


def test_pack_errors() -> None:
    with pytest.raises(ValueError, match="multiple of 8"):
        pack(1, 12)
    with pytest.raises(ValueError, match="expected 4"):
        unpack(b"abc", 32)
    with pytest.raises(ValueError, match="endian"):
        p32(1, endian="middle")
    assert unpack(b"\x01\x02") == 0x0201


def test_flat() -> None:
    assert flat(0x41424344, b"!", {8: b"X"}, word_size=32, endian="big") == b"ABCD!\x00\x00\x00X"
    assert flat([1, [2]], "hi", word_size=8) == b"\x01\x02hi"
    assert flat(b"A", length=4, filler=b"B") == b"ABBB"
    assert flat({0: b"AA", 4: b"BB"}, filler=b"-") == b"AA--BB"


def test_flat_errors() -> None:
    with pytest.raises(ValueError, match="overlaps"):
        flat(b"AAAA", {2: b"B"})
    with pytest.raises(ValueError, match="exceed"):
        flat(b"AAAA", length=2)
    with pytest.raises(TypeError):
        flat(True)
    with pytest.raises(TypeError):
        flat(1.5)
    with pytest.raises(TypeError):
        flat({"a": 1})
    with pytest.raises(ValueError, match="filler"):
        flat(b"", filler=b"")


def test_hexdump_format_and_repeats() -> None:
    out = hexdump(b"hello world" * 2)
    assert out.splitlines()[0] == (
        "00000000  68 65 6c 6c 6f 20 77 6f  72 6c 64 68 65 6c 6c 6f  |hello worldhello|"
    )
    rep = hexdump(b"\x00" * 64, base=0x1000)
    assert rep.splitlines() == [
        "00001000  00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00  |................|",
        "*",
        "00001040",
    ]
    assert len(hexdump(b"\x00" * 64, skip_repeats=False).splitlines()) == 5
    assert hexdump(b"AB", width=4).startswith("00000000  41 42")
    with pytest.raises(ValueError):
        hexdump(b"", width=0)


def test_hexdump_widths_short_row_and_base() -> None:
    # Short last row: hex column stays padded to the full width.
    assert hexdump(bytes(range(20))).splitlines() == [
        "00000000  00 01 02 03 04 05 06 07  08 09 0a 0b 0c 0d 0e 0f  |................|",
        "00000010  10 11 12 13                                       |....|",
        "00000014",
    ]
    assert hexdump(b"AB\x00", width=1).splitlines() == [
        "00000000  41  |A|",
        "00000001  42  |B|",
        "00000002  00  |.|",
        "00000003",
    ]
    assert hexdump(b"hello world", width=8).splitlines() == [
        "00000000  68 65 6c 6c 6f 20 77 6f  |hello wo|",
        "00000008  72 6c 64                 |rld|",
        "0000000b",
    ]
    assert hexdump(b"\x00\xffAB", width=16, base=0x100).splitlines() == [
        "00000100  00 ff 41 42                                       |..AB|",
        "00000104",
    ]
    wide = hexdump(bytes(range(36)), width=32).splitlines()
    assert wide[0] == (
        "00000000  00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f  "
        "10 11 12 13 14 15 16 17 18 19 1a 1b 1c 1d 1e 1f  "
        "|................................|"
    )
    assert wide[1].endswith('| !"#|')
    assert wide[2] == "00000024"
    # skip_repeats=False prints every repeated row; non-zero base shifts addresses.
    assert hexdump(b"\x00" * 32, skip_repeats=False).splitlines() == [
        "00000000  00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00  |................|",
        "00000010  00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00  |................|",
        "00000020",
    ]
    assert hexdump(b"AB", base=0xDEAD).splitlines() == [
        "0000dead  41 42                                             |AB|",
        "0000deaf",
    ]


def test_xor() -> None:
    assert xor(b"abc", b"\x01") == b"`cb"
    assert xor(b"ab", b"\x01\x02\x03", cut="min") == b"``"
    assert xor(b"ab", b"\x01\x02\x03") == b"``b"
    assert xor("AB", 0x20) == b"ab"
    assert xor(b"abcd", b"\x00", cut="left") == b"abcd"
    assert xor(b"abcd", b"\x00", cut="right") == b"a"
    with pytest.raises(ValueError):
        xor()
    with pytest.raises(ValueError):
        xor(b"", b"a")
    with pytest.raises(ValueError):
        xor(b"a", cut="bogus")


def test_cyclic_roundtrip() -> None:
    pat = cyclic(400)
    assert pat[:16] == b"aaaabaaacaaadaaa"
    assert len({pat[i : i + 4] for i in range(len(pat) - 3)}) == len(pat) - 3
    assert cyclic_find(pat[123:127]) == 123
    assert cyclic_find(int.from_bytes(pat[44:48], "little")) == 44
    assert cyclic_find(b"AAAA") == -1
    assert cyclic_find(b"baaacaaa", n=4) == 4
    assert len(cyclic(alphabet=b"ab", n=3)) == 8
    with pytest.raises(ValueError):
        cyclic(10**9)
    with pytest.raises(ValueError):
        cyclic(4, n=0)


def test_crc_check_values() -> None:
    assert crc32(CHECK) == 0xCBF43926 == zlib.crc32(CHECK)
    assert crc32c(CHECK) == 0xE3069283
    assert crc16_ccitt(CHECK) == 0x29B1
    assert crc16(CHECK) == 0x29B1
    assert crc16_xmodem(CHECK) == 0x31C3
    assert crc16_modbus(CHECK) == 0x4B37
    assert crc8(CHECK) == 0xF4
    assert crc_generic(CHECK, 5, 0x05, 0x1F, True, True, 0x1F) == 0x19  # CRC-5/USB
    with pytest.raises(ValueError):
        crc_generic(b"", 0, 1)


def test_hex_base64_chunks_printable() -> None:
    assert enhex(b"\x01\xab") == "01ab"
    assert unhex("01 ab") == b"\x01\xab"
    assert unhex(b"abc") == b"\x0a\xbc"
    assert b64d(b64e(b"hello")) == b"hello"
    assert b64d(b"aGVs\nbG8=") == b"hello"
    assert list(chunks(b"abcde", 2)) == [b"ab", b"cd", b"e"]
    with pytest.raises(ValueError):
        list(chunks(b"a", 0))
    assert printable_ratio(b"") == 0.0
    assert printable_ratio(b"ab\x00\xff") == 0.5


def test_native_backend_hook(monkeypatch: pytest.MonkeyPatch) -> None:
    from hwntools import _backend

    _backend._module.cache_clear()
    monkeypatch.setenv("HWNTOOLS_NO_NATIVE", "1")
    assert _backend.native("entropy_map") is None
    _backend._module.cache_clear()
    monkeypatch.delenv("HWNTOOLS_NO_NATIVE")
    assert _backend.native("entropy_map") is None  # no compiled module ships yet
    _backend._module.cache_clear()
