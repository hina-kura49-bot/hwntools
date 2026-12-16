"""Type stubs for the compiled extension built from crates/hwntools-py."""

from collections.abc import Callable, Sequence

MAX_MATCHES: int

def shannon_entropy(data: bytes) -> float: ...
def entropy_map(data: bytes, block_size: int) -> list[tuple[int, int, float]]: ...
def crc32(data: bytes, init: int = 0) -> int: ...
def crc_generic(
    data: bytes, width: int, poly: int, init: int, refin: bool, refout: bool, xorout: int
) -> int: ...
def find_signatures(
    data: bytes,
    signatures: Sequence[
        tuple[
            str,
            bytes,
            str | Callable[[bytes, int], tuple[str, int | None, dict[str, object]] | None] | None,
            str,
            bool,
        ]
    ],
    names: list[str] | None,
    alignment: int,
    limit: int,
) -> tuple[list[tuple[int, str, str, int | None, dict[str, object]]], bool]: ...
def parse_md_b(text: bytes, start: int, length: int) -> tuple[bytes | None, str | None]: ...
def parse_env(text: str) -> list[tuple[str, str]]: ...
