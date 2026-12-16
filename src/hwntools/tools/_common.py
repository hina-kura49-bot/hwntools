"""Shared plumbing for the external Reflex Rust tool wrappers."""

from __future__ import annotations

import contextlib
import json
import os
import platform
import shutil
import subprocess
import sys
import sysconfig
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from ..context import context
from ..exceptions import HwnError, HwnTimeoutError, ToolNotFoundError
from ..log import log

__all__ = [
    "SEVERITIES",
    "Finding",
    "Report",
    "Severity",
    "ToolError",
    "find_tool",
    "run_json",
    "severity_rank",
    "which",
]

Severity = Literal["info", "low", "medium", "high", "critical"]
SEVERITIES: tuple[Severity, ...] = ("info", "low", "medium", "high", "critical")

#: Where the tools' sources live (a Cargo workspace under ``crates/``).
_REPO = "https://github.com/reflex-hs/hwntools"

#: PyPI distributions that ship each tool as a prebuilt binary. They are dependencies of hwntools
#: on the platforms listed in :data:`PREBUILT_PLATFORMS`.
PYPI_PACKAGES: dict[str, str] = {
    "fwsift": "fwsift",
    "bootlint": "bootlint",
    "baudhound": "baudhound",
    "mcpwarden": "hwntools-mcpwarden",  # "mcpwarden" is too close to an existing PyPI project
}


#: ``(sys.platform, platform.machine())`` pairs with prebuilt wheels of the tools on PyPI.
#: Keep in sync with the environment marker on the dependencies in pyproject.toml.
PREBUILT_PLATFORMS: frozenset[tuple[str, str]] = frozenset(
    {
        ("linux", "x86_64"),
        ("linux", "aarch64"),
        ("darwin", "x86_64"),
        ("darwin", "arm64"),
        ("win32", "AMD64"),
    }
)


def prebuilt_tools_expected() -> bool:
    """Whether ``pip install hwntools`` installs the Rust tools on this platform."""
    return (sys.platform, platform.machine()) in PREBUILT_PLATFORMS


def _install_hint(name: str) -> str:
    package = PYPI_PACKAGES.get(name, name)
    build = (
        f"`cargo install --git {_REPO} {name}` (needs Rust: https://rustup.rs), "
        f"or set HWNTOOLS_{name.upper()} to its path."
    )
    if prebuilt_tools_expected():
        return (
            f"{name} is not installed. It normally comes with hwntools as the `{package}` "
            f"package: reinstall it with `pip install {package}` (or "
            f"`pip install --force-reinstall hwntools`), or build it with {build}"
        )
    return (
        f"{name} is not installed. hwntools installs it automatically only where prebuilt "
        f"binaries exist (Linux x86_64/aarch64, macOS, Windows x86_64). Build it here with "
        f'`pip install {package}` or `pip install "hwntools[tools]"` (both need Rust), or with '
        f"{build}"
    )


def _script_dirs() -> list[Path]:
    """Where pip puts executables for this interpreter: the environment, then ``--user``."""
    dirs: list[Path] = []
    candidates = [sysconfig.get_path("scripts")]
    user_scheme = f"{os.name}_user" if os.name == "nt" else "posix_user"
    if sys.platform == "darwin" and "osx_framework_user" in sysconfig.get_scheme_names():
        user_scheme = "osx_framework_user"
    with contextlib.suppress(KeyError):  # unusual Python builds
        candidates.append(sysconfig.get_path("scripts", user_scheme))
    for c in candidates:
        if c and Path(c) not in dirs:
            dirs.append(Path(c))
    return dirs


def _executable(directory: Path, name: str) -> str | None:
    for candidate in (directory / name, directory / f"{name}.exe"):
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


class ToolError(HwnError):
    """An external tool failed (bad input, I/O error, invalid output)."""

    def __init__(self, message: str, returncode: int | None = None, stderr: str = "") -> None:
        super().__init__(message)
        self.returncode = returncode
        self.stderr = stderr


def severity_rank(sev: str) -> int:
    """Position of *sev* in ``info < low < medium < high < critical`` (-1 if unknown)."""
    try:
        return SEVERITIES.index(sev.lower())  # type: ignore[arg-type,unused-ignore]
    except ValueError:
        return -1


@dataclass(frozen=True)
class Finding:
    """One finding from any tool, normalised to common fields. ``raw`` keeps the original."""

    tool: str
    rule_id: str
    severity: str
    message: str
    title: str = ""
    path: str | None = None
    line: int | None = None
    offset: int | None = None
    location: str | None = None
    evidence: str | None = None
    raw: Mapping[str, Any] = field(default_factory=dict, compare=False, repr=False)

    def to_dict(self) -> dict[str, Any]:
        """The normalised fields as a dict (without ``raw``)."""
        return {
            "tool": self.tool,
            "rule_id": self.rule_id,
            "severity": self.severity,
            "title": self.title,
            "message": self.message,
            "path": self.path,
            "line": self.line,
            "offset": self.offset,
            "location": self.location,
            "evidence": self.evidence,
        }


@dataclass
class Report:
    """Common report shape. Tool-specific subclasses add more fields."""

    tool: str
    version: str
    findings: list[Finding]
    raw: dict[str, Any] = field(repr=False)
    exit_code: int = 0

    def counts(self) -> dict[str, int]:
        """Findings per severity (all five keys present)."""
        c = Counter(f.severity for f in self.findings)
        return {s: c.get(s, 0) for s in reversed(SEVERITIES)}

    @property
    def max_severity(self) -> str | None:
        """The highest severity among the findings, or ``None`` without findings."""
        if not self.findings:
            return None
        return max(self.findings, key=lambda f: severity_rank(f.severity)).severity

    def at_least(self, severity: str) -> list[Finding]:
        """Findings at or above *severity*."""
        floor = severity_rank(severity)
        if floor < 0:
            raise ValueError(f"unknown severity {severity!r}")
        return [f for f in self.findings if severity_rank(f.severity) >= floor]


def which(cmd: str) -> str | None:
    """Like :func:`shutil.which`, but a bare command name is never found through the
    current working directory.

    hwntools is often run from a directory full of extracted firmware. Windows looks for
    programs in the working directory first, and a ``PATH`` entry such as ``.`` or an empty
    one does the same elsewhere; a file called ``unblob`` or ``fwsift.exe`` in the firmware
    must not run because of that. Only absolute ``PATH`` entries are searched. A *cmd* with a
    directory part (``./flashrom``, ``/opt/x/flashrom``) is the caller's explicit choice.
    """
    if os.path.dirname(cmd):
        return shutil.which(cmd)
    for entry in os.environ.get("PATH", os.defpath).split(os.pathsep):
        if not entry or not os.path.isabs(entry):
            continue
        found = shutil.which(cmd, path=entry)
        if found and _same_dir(os.path.dirname(found), entry):
            return found
        if sys.platform == "win32":  # pragma: no cover - the working directory hid *entry*
            direct = _executable(Path(entry), cmd)
            if direct:
                return direct
    return None


def _same_dir(a: str, b: str) -> bool:
    return os.path.normcase(os.path.realpath(a)) == os.path.normcase(os.path.realpath(b))


def find_tool(name: str) -> str:
    """Locate the *name* binary.

    Order: ``$HWNTOOLS_<NAME>`` (path to the executable), the scripts directory of the running
    Python environment (where ``pip install hwntools`` puts the prebuilt binaries, also
    when the environment is not activated, e.g. under pipx), pip's ``--user`` scripts
    directory, ``~/.cargo/bin``, then ``PATH`` (see :func:`which`: never the working
    directory). The places an install puts the tools come before ``PATH`` so that a
    same-named program elsewhere cannot take their place. Raises :class:`ToolNotFoundError`
    with an install hint.
    """
    override = os.environ.get(f"HWNTOOLS_{name.upper()}")
    if override:
        if Path(override).is_file() and os.access(override, os.X_OK):
            return override
        found = shutil.which(override)
        if found:
            return found
        raise ToolNotFoundError(f"HWNTOOLS_{name.upper()}={override!r} is not an executable")
    cargo_bin = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo")) / "bin"
    for directory in (*_script_dirs(), cargo_bin):
        found = _executable(directory, name)
        if found:
            return found
    on_path = which(name)
    if on_path:
        return on_path
    raise ToolNotFoundError(_install_hint(name))


def run_json(
    name: str,
    args: Sequence[str],
    ok_codes: Iterable[int] = (0, 1),
    json_on_codes: Iterable[int] = (),
    timeout: float | None = None,
    cwd: str | os.PathLike[str] | None = None,
) -> tuple[Any, int, str]:
    """Run tool *name* with *args* and parse its JSON stdout.

    *ok_codes* are exit codes that mean success (for these tools, ``1`` means "findings at or
    above the threshold", which is not an error). *json_on_codes* are additional codes whose
    stdout still carries a usable JSON report (e.g. per-file errors). Returns
    ``(data, returncode, stderr)``.
    """
    exe = find_tool(name)
    argv = [exe, *args]
    log.debug("Running %s", " ".join(argv))
    t = context.tool_timeout if timeout is None else timeout
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=t,
            check=False,
            cwd=cwd,
            encoding="utf-8",
            errors="replace",
        )
    except subprocess.TimeoutExpired as exc:
        raise HwnTimeoutError(f"{name} did not finish within {t:.0f}s") from exc
    ok = set(ok_codes)
    usable = ok | set(json_on_codes)
    stderr = proc.stderr.strip()
    if proc.returncode not in usable or not proc.stdout.strip():
        detail = stderr.splitlines()[-1] if stderr else proc.stdout.strip()[-300:]
        raise ToolError(
            f"{name} failed (exit {proc.returncode}): {detail}", proc.returncode, stderr
        )
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise ToolError(f"{name} returned invalid JSON: {exc}", proc.returncode, stderr) from exc
    return data, proc.returncode, stderr


def opt_int(value: Any) -> int | None:
    return int(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def opt_str(value: Any) -> str | None:
    return value if isinstance(value, str) else None
