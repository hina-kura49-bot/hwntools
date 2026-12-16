"""Local process tube (picocom/minicom wrappers, qemu-system with -serial stdio, ...)."""

from __future__ import annotations

import contextlib
import os
import subprocess
from collections.abc import Mapping, Sequence

from .. import _native
from ..log import log
from .tube import Tube

__all__ = ["process"]


class process(Tube):  # noqa: N801 - pwntools naming
    """Spawn *argv* with pipes for stdin/stdout (stderr merged into stdout by default).

    The child's output is read by a background thread in the Rust core, so reading works the
    same on POSIX and Windows and does not hold the GIL.
    """

    def __init__(
        self,
        argv: str | Sequence[str],
        cwd: str | os.PathLike[str] | None = None,
        env: Mapping[str, str] | None = None,
        stderr_to_stdout: bool = True,
        timeout: float | None = None,
        newline: bytes | None = None,
        shell: bool = False,
        quiet: bool = False,
    ) -> None:
        super().__init__(timeout=timeout, newline=newline)
        if isinstance(argv, str) and not shell:
            argv = [argv]
        self.argv = argv
        self.proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT if stderr_to_stdout else subprocess.DEVNULL,
            cwd=cwd,
            env=dict(env) if env is not None else None,
            shell=shell,
            bufsize=0,
        )
        self.pid = self.proc.pid
        assert self.proc.stdout is not None
        fd = self.proc.stdout.fileno()
        if os.name == "nt":  # pragma: no cover - Windows only
            import msvcrt  # type: ignore[import-not-found,unused-ignore]

            handle = msvcrt.get_osfhandle(fd)  # type: ignore[attr-defined,unused-ignore]
        else:
            handle = fd
        self._reader = _native.PipeReader(handle, "process output closed")
        if not quiet:
            log.info("Started process %r (pid %d)", argv, self.pid)

    def _recv_raw(self, numb: int, timeout: float | None) -> bytes:
        return self._reader.recv(numb, timeout)

    def _send_raw(self, data: bytes) -> None:
        if self.proc.stdin is None or self.proc.stdin.closed:
            raise EOFError("process stdin closed")
        try:
            self.proc.stdin.write(data)
            self.proc.stdin.flush()
        except (BrokenPipeError, OSError) as exc:
            raise EOFError(str(exc)) from exc

    def shutdown_stdin(self) -> None:
        """Close the child's stdin (sends EOF)."""
        if self.proc.stdin is not None and not self.proc.stdin.closed:
            self.proc.stdin.close()

    def poll(self) -> int | None:
        """Return the exit code, or ``None`` if still running."""
        return self.proc.poll()

    def wait(self, timeout: float | None = None) -> int:
        """Wait for the process to exit and return its exit code."""
        return self.proc.wait(timeout)

    def kill(self) -> None:
        """Kill the process immediately."""
        self.proc.kill()

    def _close(self) -> None:
        self._reader.close()
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=2)
            except subprocess.TimeoutExpired:  # pragma: no cover
                self.proc.kill()
                self.proc.wait()
        for f in (self.proc.stdin, self.proc.stdout):
            if f is not None:
                with contextlib.suppress(OSError):
                    f.close()
