"""The ``hwn learn`` terminal tutorial: lesson list, exercise files, checks, hints, progress.

The learner's files live in a *workspace* folder (``--dir``, ``$HWN_LEARN_DIR``, the current
folder if it already is a workspace, or ``./hwn-learn``). Progress is a small JSON file in
it, so deleting the folder starts over. Nothing here uses the network.
"""

from __future__ import annotations

import datetime as _dt
import json
import os
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import IO, Any, ClassVar

from ..exceptions import HwnError
from .lessons import LESSONS, CheckResult, Lesson, docs_url, get_lesson
from .runner import run_check

__all__ = ["PROGRESS_FILE", "Learn", "Progress", "find_workspace"]

#: Name of the progress file inside the workspace.
PROGRESS_FILE = ".hwn-learn.json"
_LAST = LESSONS[-1].number


def _now() -> str:
    return _dt.datetime.now().replace(microsecond=0).isoformat()


def find_workspace(directory: str | os.PathLike[str] | None = None) -> Path:
    """The workspace folder: *directory*, ``$HWN_LEARN_DIR``, the current folder if it holds
    a progress file, else ``./hwn-learn``."""
    if directory:
        return Path(directory)
    env = os.environ.get("HWN_LEARN_DIR")
    if env:
        return Path(env)
    cwd = Path.cwd()
    if (cwd / PROGRESS_FILE).exists():
        return cwd
    return cwd / "hwn-learn"


@dataclass
class Progress:
    """What the learner has done, stored as JSON in the workspace."""

    path: Path
    current: int = 0
    done: dict[str, str] = field(default_factory=dict)  # lesson -> when
    hints: dict[str, int] = field(default_factory=dict)  # lesson -> hints shown
    solutions: list[int] = field(default_factory=list)  # solutions shown
    hands_on: dict[str, str] = field(default_factory=dict)  # lesson -> when

    @classmethod
    def load(cls, workspace: Path) -> Progress:
        path = workspace / PROGRESS_FILE
        try:
            data: dict[str, Any] = json.loads(path.read_text())
        except FileNotFoundError:
            return cls(path)
        except (OSError, ValueError) as exc:
            raise HwnError(f"cannot read {path}: {exc}; delete it to start over") from exc
        return cls(
            path,
            current=int(data.get("current", 0)),
            done={str(k): str(v) for k, v in dict(data.get("done", {})).items()},
            hints={str(k): int(v) for k, v in dict(data.get("hints", {})).items()},
            solutions=[int(n) for n in data.get("solutions", [])],
            hands_on={str(k): str(v) for k, v in dict(data.get("hands_on", {})).items()},
        )

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        data = {
            "version": 1,
            "current": self.current,
            "done": self.done,
            "hints": self.hints,
            "solutions": sorted(set(self.solutions)),
            "hands_on": self.hands_on,
        }
        self.path.write_text(json.dumps(data, indent=2) + "\n")

    def is_done(self, number: int) -> bool:
        return str(number) in self.done

    def next_lesson(self) -> int | None:
        """The lesson to do next, or ``None`` when all are done.

        That is the current lesson if it is unfinished, else the first unfinished one after
        it, else the first unfinished one overall.
        """
        todo = [lesson.number for lesson in LESSONS if not self.is_done(lesson.number)]
        later = [n for n in todo if n >= self.current]
        if later:
            return later[0]
        return todo[0] if todo else None


class _Style:
    """ANSI colors when writing to a terminal (and ``NO_COLOR`` is unset), plain otherwise."""

    CODES: ClassVar[dict[str, str]] = {
        "bold": "1",
        "dim": "2",
        "red": "31",
        "green": "32",
        "yellow": "33",
        "cyan": "36",
    }

    def __init__(self, stream: IO[str], color: bool | None = None) -> None:
        if color is None:
            isatty = getattr(stream, "isatty", None)
            color = bool(isatty and isatty()) and "NO_COLOR" not in os.environ
            color = color and os.environ.get("TERM") != "dumb"
            if color and os.name == "nt":  # pragma: no cover - Windows only
                os.system("")  # enables ANSI escape handling in the classic console
        self.color = color
        encoding = getattr(stream, "encoding", None) or "ascii"
        try:
            "✓▶✗━·".encode(encoding)
            self.ok, self.next, self.fail, self.rule, self.dot = "✓", "▶", "✗", "━", "·"
        except (UnicodeEncodeError, LookupError):
            self.ok, self.next, self.fail, self.rule, self.dot = "+", ">", "x", "=", "-"

    def __call__(self, text: str, *styles: str) -> str:
        if not self.color or not styles:
            return text
        codes = ";".join(self.CODES[s] for s in styles)
        return f"\x1b[{codes}m{text}\x1b[0m"


class Learn:
    """The ``hwn learn`` commands, bound to one workspace.

    Args:
        workspace: the folder that holds the exercise files and the progress file.
        out: where to print (default: ``sys.stdout``).
        color: force colors on or off (default: only on a terminal).
        confirm: asks a yes/no question; defaults to ``input()`` on a terminal and "no"
            otherwise.
    """

    def __init__(
        self,
        workspace: Path,
        out: IO[str] | None = None,
        color: bool | None = None,
        confirm: Callable[[str], bool] | None = None,
    ) -> None:
        self.workspace = workspace
        self.out = out if out is not None else sys.stdout
        self.s = _Style(self.out, color)
        self.confirm = confirm if confirm is not None else _ask
        self.progress = Progress.load(workspace)

    # ------------------------------------------------------------------ helpers
    def say(self, text: str = "") -> None:
        print(text, file=self.out, flush=True)

    def path_of(self, lesson: Lesson) -> Path:
        return self.workspace / lesson.filename

    def _shown(self, path: Path) -> str:
        try:
            return str(path.relative_to(Path.cwd()))
        except ValueError:
            return str(path)

    def _lesson_arg(self, value: str | None) -> Lesson:
        if value is None:
            return get_lesson(self.progress.current)
        if value == "next":
            nxt = self.progress.next_lesson()
            return get_lesson(_LAST if nxt is None else nxt)
        try:
            return get_lesson(int(value))
        except ValueError:
            raise HwnError(f"unknown lesson {value!r}; lessons are 0 to {_LAST}") from None

    def _header(self, lesson: Lesson) -> None:
        title = f" Lesson {lesson.number}/{_LAST} {self.s.dot} {lesson.title} "
        self.say(self.s(self.s.rule * 2 + title + self.s.rule * max(2, 60 - len(title)), "bold"))

    # ------------------------------------------------------------------ commands
    def overview(self) -> int:
        """Print the lessons with progress marks."""
        done = sum(self.progress.is_done(lesson.number) for lesson in LESSONS)
        nxt = self.progress.next_lesson()
        self.say(
            self.s("hwn learn", "bold")
            + ": hardware hacking on a simulated router, in your terminal"
        )
        self.say(f"workspace: {self._shown(self.workspace)}   progress: {done}/{len(LESSONS)}")
        self.say()
        for lesson in LESSONS:
            n = lesson.number
            if self.progress.is_done(n):
                mark = self.s(self.s.ok, "green")
                title = lesson.title
            elif n == nxt:
                mark = self.s(self.s.next, "cyan", "bold")
                title = self.s(lesson.title, "bold")
            else:
                mark, title = " ", self.s(lesson.title, "dim")
            extra = ""
            if lesson.interactive:
                hands = str(n) in self.progress.hands_on
                extra = self.s(f"  (+ hands-on{': done' if hands else ''})", "dim")
            self.say(f"  {mark} {n}  {title}{extra}")
        self.say()
        if nxt is None:
            self.say(self.s("All lessons done. Well done!", "green", "bold"))
        else:
            self.say(
                f"Start: {self.s('hwn learn next', 'cyan')}   "
                f"Check: {self.s('hwn learn check', 'cyan')}   "
                f"Hint: {self.s('hwn learn hint', 'cyan')}   "
                f"Help: {self.s('hwn learn --help', 'cyan')}"
            )
        return 0

    def start(self, value: str | None) -> int:
        """Show a lesson and create its exercise file (an existing file is kept)."""
        if value == "next" and self.progress.next_lesson() is None:
            self.say(self.s("All lessons are done. `hwn learn <n>` repeats one.", "green"))
            return 0
        lesson = self._lesson_arg(value)
        path = self.path_of(lesson)
        created = self._scaffold(lesson)
        self.progress.current = lesson.number
        self.progress.save()
        self._header(lesson)
        self.say(self.s("Goal: ", "bold") + lesson.goal)
        self.say()
        self.say(lesson.intro)
        self.say()
        state = "created" if created else "already there, kept"
        self.say(self.s("Your exercise: ", "bold") + f"{self._shown(path)} ({state})")
        self.say("Fill in the TODOs, then:")
        self.say(f"  {self.s('hwn learn check', 'cyan')}          check your answer")
        self.say(f"  {self.s('hwn learn check --watch', 'cyan')}  re-check every time you save")
        self.say(
            f"  {self.s('hwn learn hint', 'cyan')}           a hint ({len(lesson.hints)} in all)"
        )
        if lesson.interactive:
            self.say(self.s("Hands-on: ", "bold") + lesson.interactive)
        self.say(self.s(f"Longer version: {docs_url(lesson)}", "dim"))
        return 0

    def _scaffold(self, lesson: Lesson, overwrite: bool = False) -> bool:
        path = self.path_of(lesson)
        if path.exists() and not overwrite:
            return False
        self.workspace.mkdir(parents=True, exist_ok=True)
        path.write_text(template(lesson), encoding="utf-8")
        return True

    def check(self, value: str | None) -> int:
        """Check the exercise file of a lesson (default: the current one)."""
        lesson = self._lesson_arg(value)
        result = self._run(lesson)
        return 0 if result.ok else 1

    def _run(self, lesson: Lesson) -> CheckResult:
        path = self.path_of(lesson)
        self.say(self.s(f"Checking {self._shown(path)} (lesson {lesson.number})...", "dim"))
        result = run_check(lesson, path)
        self.progress.current = lesson.number
        if result.ok:
            first_time = not self.progress.is_done(lesson.number)
            self.progress.done.setdefault(str(lesson.number), _now())
            self.progress.save()
            word = "skipped" if result.skipped else "passed"
            self.say(
                self.s(f"{self.s.ok} Lesson {lesson.number} {word}: ", "green", "bold")
                + result.message
            )
            nxt = self.progress.next_lesson()
            if nxt is None:
                if first_time:
                    self.say(self.s("You finished every lesson of hwn learn.", "green", "bold"))
            else:
                self.say(f"Next: {self.s('hwn learn next', 'cyan')} (lesson {nxt})")
        else:
            self.progress.save()
            self.say(self.s(f"{self.s.fail} Not yet: ", "red", "bold") + result.message)
            self.say(self.s("Stuck? `hwn learn hint`", "dim"))
        return result

    def watch(self, value: str | None, interval: float = 0.5, max_checks: int | None = None) -> int:
        """Re-check on every save; when a lesson passes, move on to the next one.

        Stops with Ctrl-C, when every lesson is done, or after *max_checks* checks.
        """
        lesson = self._lesson_arg(value)
        if not self.path_of(lesson).exists():
            self.start(str(lesson.number))
        checks = 0
        seen: float | None = None
        self.say(self.s("Watching for changes. Ctrl-C stops.", "dim"))
        try:
            while max_checks is None or checks < max_checks:
                path = self.path_of(lesson)
                try:
                    mtime = path.stat().st_mtime
                except FileNotFoundError:
                    mtime = -1.0
                if mtime != seen:
                    seen = mtime
                    checks += 1
                    result = self._run(lesson)
                    if result.ok:
                        nxt = self.progress.next_lesson()
                        if nxt is None:
                            return 0
                        self.say()
                        self.start(str(nxt))
                        lesson, seen = get_lesson(nxt), None
                        continue
                    self.say(self.s(f"Waiting for you to save {path.name}...", "dim"))
                time.sleep(interval)
        except KeyboardInterrupt:
            self.say()
        return 0

    def hint(self, value: str | None) -> int:
        """Show the hints of a lesson seen so far, plus one more."""
        lesson = self._lesson_arg(value)
        key = str(lesson.number)
        shown = min(self.progress.hints.get(key, 0) + 1, len(lesson.hints))
        self.progress.hints[key] = shown
        self.progress.save()
        self.say(self.s(f"Lesson {lesson.number} {self.s.dot} {lesson.title}: hints", "bold"))
        for i, text in enumerate(lesson.hints[:shown], 1):
            self.say(self.s(f"Hint {i}/{len(lesson.hints)}:", "yellow") + " " + text)
        if shown < len(lesson.hints):
            self.say(self.s("Run `hwn learn hint` again for the next one.", "dim"))
        else:
            self.say(
                self.s(
                    f"That was the last hint. `hwn learn solution {lesson.number}` "
                    "shows a full solution.",
                    "dim",
                )
            )
        return 0

    def solution(self, value: str | None, yes: bool = False) -> int:
        """Print the reference solution of a lesson, after a confirmation."""
        lesson = self._lesson_arg(value)
        if not yes and not self.confirm(
            f"Show the solution of lesson {lesson.number} ({lesson.title})? Trying first "
            "teaches more. [y/N] "
        ):
            self.say("Not shown. (`--yes` skips this question.)")
            return 1
        if lesson.number not in self.progress.solutions:
            self.progress.solutions.append(lesson.number)
            self.progress.save()
        self.say(self.s(f"# Solution of lesson {lesson.number}: {lesson.filename}", "dim"))
        self.say(solution(lesson).rstrip())
        return 0

    def reset(self, value: str | None, yes: bool = False) -> int:
        """Restore exercise files to their starting state and forget progress.

        With a lesson number, only that lesson. The old file is kept as ``*.py.bak``.
        """
        lessons = LESSONS if value is None else [self._lesson_arg(value)]
        what = "all progress and exercise files" if value is None else f"lesson {value}"
        if not yes and not self.confirm(f"Reset {what} in {self._shown(self.workspace)}? [y/N] "):
            self.say("Nothing changed. (`--yes` skips this question.)")
            return 1
        for lesson in lessons:
            path = self.path_of(lesson)
            if path.exists():
                path.replace(path.with_name(path.name + ".bak"))
                self._scaffold(lesson)
                self.say(f"restored {self._shown(path)} (old file: {path.name}.bak)")
            key = str(lesson.number)
            for table in (self.progress.done, self.progress.hints, self.progress.hands_on):
                table.pop(key, None)
            if lesson.number in self.progress.solutions:
                self.progress.solutions.remove(lesson.number)
        if value is None:
            self.progress.current = 0
        self.progress.save()
        self.say("Reset done.")
        return 0

    def console(self, stdin: IO[bytes] | None = None, stdout: IO[bytes] | None = None) -> int:
        """Hands-on part of lesson 3: stop the lab router's autoboot in ``hwn console``."""
        from ..console import Console
        from ..sim import SimTube
        from .lab import LabUBoot

        self.say(self.s("Hands-on: stop U-Boot by hand", "bold"))
        self.say(
            "The lab router powers on now and boots after 5 seconds. Press any key before\n"
            "that to stop autoboot, then type `printenv bootcmd` and Enter. Ctrl-] quits."
        )
        dev = LabUBoot(autoboot_delay=5.0)
        tube = SimTube(dev)
        try:
            Console(tube, label="lab router (hwn learn)", stdin=stdin, stdout=stdout).run()
        finally:
            tube.close()
        self.say()
        stopped = dev.state == "prompt" or bool(dev.commands)
        printed = any(c.split()[:1] == ["printenv"] for c in dev.commands)
        if stopped:
            self.progress.hands_on["3"] = _now()
            self.progress.save()
            self.say(self.s(f"{self.s.ok} You stopped autoboot.", "green", "bold"))
            if printed:
                self.say(self.s(f"{self.s.ok} You read the environment with printenv.", "green"))
            else:
                self.say("Next time, also try `printenv bootcmd` at the => prompt.")
            self.say("The same thing from a script: lesson 3 (`hwn learn 3`).")
            return 0
        if dev.state == "linux":
            self.say(self.s(f"{self.s.fail} The countdown ran out and the board booted.", "red"))
        else:
            self.say(self.s(f"{self.s.fail} You quit before the countdown ended.", "red"))
        self.say("Run `hwn learn console` again and press a key within 5 seconds.")
        return 1


def _ask(question: str) -> bool:
    if not sys.stdin.isatty():
        return False
    try:
        return input(question).strip().lower() in ("y", "yes")
    except EOFError:
        return False


def _read(kind: str, lesson: Lesson) -> str:
    return (
        resources.files("hwntools.learn")
        .joinpath(kind)
        .joinpath(lesson.filename)
        .read_text("utf-8")
    )


def template(lesson: Lesson) -> str:
    """The starting exercise file of *lesson*."""
    return _read("exercises", lesson)


def solution(lesson: Lesson) -> str:
    """The reference solution of *lesson*."""
    return _read("solutions", lesson)


USAGE = """\
hwn learn                    list the lessons and your progress
hwn learn next               start the next unfinished lesson
hwn learn N                  start lesson N (0 to 8); same as `hwn learn start N`
hwn learn check [N]          check your exercise (default: the current lesson)
hwn learn check --watch      re-check on every save and move on when it passes
hwn learn verify N           same as `hwn learn check N`
hwn learn hint [N]           one more hint for the lesson
hwn learn solution N         show the reference solution (asks first; --yes skips)
hwn learn reset [N]          restore exercise files and forget progress (asks first)
hwn learn console            lesson 3 hands-on: stop the lab router's U-Boot by hand

Exercise files and progress live in the workspace: --dir DIR, $HWN_LEARN_DIR, the current
folder if it already is one, or ./hwn-learn. Everything runs on the built-in simulator,
offline."""


def run(
    action: str | None,
    lesson: str | None,
    directory: str | None = None,
    watch: bool = False,
    yes: bool = False,
    color: bool | None = None,
) -> int:
    """Entry point of ``hwn learn`` (see :data:`USAGE`)."""
    app = Learn(find_workspace(directory), color=color)
    action = action or "list"
    if action.isdigit():
        action, lesson = "start", action
    if action == "next" and lesson is None:
        action, lesson = "start", "next"
    if action == "watch":
        action, watch = "check", True
    if action in ("check", "verify"):
        if action == "verify" and lesson is None:
            raise HwnError("usage: hwn learn verify N")
        return app.watch(lesson) if watch else app.check(lesson)
    if action == "list":
        return app.overview()
    if action == "start":
        return app.start(lesson if lesson is not None else "next")
    if action == "hint":
        return app.hint(lesson)
    if action == "solution":
        if lesson is None:
            raise HwnError("usage: hwn learn solution N")
        return app.solution(lesson, yes=yes)
    if action == "reset":
        return app.reset(lesson, yes=yes)
    if action == "console":
        return app.console()
    raise HwnError(f"unknown learn command {action!r}\n{USAGE}")
