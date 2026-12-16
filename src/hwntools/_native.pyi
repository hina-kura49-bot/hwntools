"""Type stubs for the compiled extension built from crates/hwntools-py."""

from collections.abc import Callable, Sequence
from pathlib import Path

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
def safe_join(base: Path, name: bytes) -> Path: ...
def safe_dir(root: Path, path: Path) -> Path: ...

class Extractor:
    written: int
    files: int
    decompressed: int
    failed_streams: int
    env_candidates: int
    def __init__(
        self,
        outdir: Path,
        limits: tuple[int, int, int, int, int, int, float | None, int, int, int],
        timeout: float,
    ) -> None: ...
    def extract(
        self, data: bytes, dirpath: Path, depth: int, which: Callable[[str], str | None]
    ) -> None: ...
    def write(self, dirpath: Path, name: bytes, data: bytes) -> Path: ...
    def take_messages(self) -> tuple[list[str], list[str], list[str]]: ...
