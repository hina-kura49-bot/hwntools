"""Griffe extension: render the reStructuredText bits used in hwntools docstrings as Markdown.

The docstrings are written for both ``help()`` and the docs site, so they keep a little RST:
``:class:`Tube``` style roles and ``Example::`` literal blocks. This turns roles into inline
code and literal blocks into fenced Python code before mkdocstrings renders them.
"""

from __future__ import annotations

import re
import textwrap
from typing import Any

import griffe

_ROLE = re.compile(r":(?:class|meth|func|data|mod|attr|exc|obj):`~?([^`]+)`")


def _role(m: re.Match[str]) -> str:
    target = m.group(1)
    if m.group(0).split("`", 1)[1].startswith("~"):
        target = target.rsplit(".", 1)[-1]
    return f"``{target}``"


def _literal_blocks(text: str) -> str:
    lines = text.splitlines()
    out: list[str] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.rstrip().endswith("::") and not line.strip().startswith(".."):
            lead = line.rstrip()[:-2].rstrip()
            if lead.strip() in ("Example", "Examples"):
                # A bare "Example:" line would be parsed as a Google-style section.
                lead = lead.replace(lead.strip(), f"**{lead.strip()}**")
                out.append(lead)
            else:
                out.append(f"{lead}:" if lead else "")
            i += 1
            block: list[str] = []
            while i < len(lines) and (not lines[i].strip() or lines[i].startswith((" ", "\t"))):
                block.append(lines[i])
                i += 1
            while block and not block[-1].strip():
                block.pop()
            while block and not block[0].strip():
                block.pop(0)
            indent = len(line) - len(line.lstrip())
            pad = " " * indent
            out += ["", pad + "```python"]
            out += [pad + b if b.strip() else "" for b in textwrap.dedent("\n".join(block)).split("\n")]
            out += [pad + "```", ""]
            continue
        out.append(line)
        i += 1
    return "\n".join(out)


class RstToMarkdown(griffe.Extension):
    """Convert RST roles and ``::`` literal blocks in every docstring."""

    def on_instance(self, *, obj: griffe.Object, **kwargs: Any) -> None:
        if obj.docstring is not None:
            text = _ROLE.sub(_role, obj.docstring.value)
            obj.docstring.value = _literal_blocks(text)
