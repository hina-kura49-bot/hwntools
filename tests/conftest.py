from __future__ import annotations

import os
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

from hwntools import context
from hwntools.tools import _common

posix_only = pytest.mark.skipif(
    sys.platform == "win32" or not os.path.exists("/bin/sh"), reason="needs POSIX pty and /bin/sh"
)


@pytest.fixture(autouse=True)
def _reset_context(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    for name in ("FWSIFT", "BOOTLINT", "BAUDHOUND", "MCPWARDEN", "UNBLOB_DOCKER"):
        monkeypatch.delenv(f"HWNTOOLS_{name}", raising=False)
    context.reset()
    context.timeout = 5.0
    yield
    context.reset()


@pytest.fixture(scope="session")
def _empty_scripts_dir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return tmp_path_factory.mktemp("no-scripts")


@pytest.fixture(autouse=True)
def _hide_installed_tools(
    request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch, _empty_scripts_dir: Path
) -> None:
    """Keep the real Rust tools out of tool discovery.

    fwsift, bootlint, baudhound and mcpwarden are dependencies of hwntools, so the test
    environment has the real binaries next to python. The tests drive fake tools through
    ``PATH``; without this, ``find_tool()`` would pick the real ones from the environment's
    scripts directory first. Mark a test with ``real_script_dirs`` to opt out.
    """
    if request.node.get_closest_marker("real_script_dirs"):
        return
    monkeypatch.setattr(_common, "_script_dirs", lambda: [_empty_scripts_dir])
    # ~/.cargo/bin comes before PATH in find_tool(): a developer's `cargo install`ed tools
    # must not take the place of the fakes either.
    monkeypatch.setenv("CARGO_HOME", str(_empty_scripts_dir))
