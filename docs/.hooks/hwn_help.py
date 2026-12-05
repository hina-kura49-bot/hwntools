"""MkDocs hook: replace ``<!-- hwn-help: SUBCOMMAND ... -->`` with live ``hwn --help`` output.

The CLI reference is rendered from the real argparse parser at build time, so it cannot
drift from the code.
"""

from __future__ import annotations

import contextlib
import io
import os
import re
from typing import Any

_MARKER = re.compile(r"<!--\s*hwn-help:([^>]*?)-->")


def _help(words: list[str]) -> str:
    from hwntools.cli import build_parser

    parser = build_parser()
    out = io.StringIO()
    old = os.environ.get("COLUMNS")
    os.environ["COLUMNS"] = "88"
    try:
        with contextlib.redirect_stdout(out), contextlib.suppress(SystemExit):
            parser.parse_args([*words, "--help"])
    finally:
        if old is None:
            os.environ.pop("COLUMNS", None)
        else:
            os.environ["COLUMNS"] = old
    return out.getvalue().rstrip()


def on_page_markdown(markdown: str, **kwargs: Any) -> str:
    def repl(m: re.Match[str]) -> str:
        words = m.group(1).split()
        return "```text\n$ hwn " + " ".join([*words, "--help"]) + "\n" + _help(words) + "\n```"

    return _MARKER.sub(repl, markdown)
