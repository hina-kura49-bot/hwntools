"""Run one exercise file against its check, in a child process.

``hwn learn check`` starts ``python -m hwntools.learn.runner LESSON FILE RESULT_JSON`` in a
fresh temporary folder. The exercise's own ``print()`` output goes to the terminal as
usual; the verdict is written to *RESULT_JSON*. A separate process means a ``recvuntil``
that waits forever is cut off by a timeout and a crash shows a normal traceback.
"""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import traceback
from pathlib import Path
from types import ModuleType

from .lessons import CheckResult, Lesson, get_lesson

__all__ = ["check_in_process", "load_exercise", "run_check"]


def load_exercise(path: str | os.PathLike[str]) -> ModuleType:
    """Import the exercise file at *path* as a fresh module named ``exercise``."""
    spec = importlib.util.spec_from_file_location("exercise", path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def check_in_process(lesson: Lesson, path: str | os.PathLike[str], workdir: Path) -> CheckResult:
    """Load *path* and run *lesson*'s check on it in this process. Errors become a failure."""
    try:
        module = load_exercise(path)
        return lesson.check(module, workdir)
    except Exception as exc:
        traceback.print_exc()
        name = type(exc).__name__
        return CheckResult(False, f"{name}: {exc}".strip().rstrip(":")[:300])


def run_check(
    lesson: Lesson, path: str | os.PathLike[str], timeout: float | None = None
) -> CheckResult:
    """Run *lesson*'s check on the file at *path* in a child process, with a timeout."""
    path = Path(path).resolve()
    if not path.is_file():
        return CheckResult(False, f"{path} does not exist; run `hwn learn {lesson.number}`")
    limit = lesson.timeout if timeout is None else timeout
    with tempfile.TemporaryDirectory(prefix="hwn-learn-", ignore_cleanup_errors=True) as tmp:
        result_file = Path(tmp) / "result.json"
        workdir = Path(tmp) / "work"
        workdir.mkdir()
        cmd = [sys.executable, "-m", "hwntools.learn.runner"]
        cmd += [str(lesson.number), str(path), str(result_file)]
        env = dict(os.environ, PYTHONUNBUFFERED="1", PYTHONDONTWRITEBYTECODE="1")
        try:
            subprocess.run(cmd, cwd=workdir, env=env, timeout=limit, check=False)
        except subprocess.TimeoutExpired:
            return CheckResult(
                False,
                f"no answer within {limit:.0f} s. Is a recvuntil() waiting for text that "
                "never comes?",
            )
        if not result_file.exists():
            return CheckResult(False, "the exercise stopped before it could be checked")
        return CheckResult.from_dict(json.loads(result_file.read_text()))


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 3:
        print("usage: python -m hwntools.learn.runner LESSON FILE RESULT_JSON", file=sys.stderr)
        return 2
    lesson = get_lesson(int(args[0]))
    sys.path.insert(0, str(Path(args[1]).resolve().parent))  # helpers next to the file
    result = check_in_process(lesson, args[1], Path.cwd())
    Path(args[2]).write_text(json.dumps(result.to_dict()))
    return 0


if __name__ == "__main__":  # pragma: no cover - run as a child process
    sys.exit(main())
