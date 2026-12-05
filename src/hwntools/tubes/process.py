"""Local process tube (picocom/minicom wrappers, qemu-system with -serial stdio, ...)."""

from __future__ import annotations

import contextlib
import os
import queue
import subprocess
import threading
from collections.abc import Mapping, Sequence

from ..log import log
from .tube import Tube

__all__ = ["process"]


class process(Tube):  # noqa: N801 - pwntools naming
    """Spawn *argv* with pipes for stdin/stdout (stderr merged into stdout by default).

    Reading uses a background thread, so it works the same on POSIX and Windows.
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
        self._q: queue.Queue[bytes | None] = queue.Queue()
        self._eof = False
        self._leftover = b""
        self._reader = threading.Thread(target=self._pump, name=f"hwn-proc-{self.pid}", daemon=True)
        self._reader.start()
        if not quiet:
            log.info("Started process %r (pid %d)", argv, self.pid)

    def _pump(self) -> None:
        assert self.proc.stdout is not None
        fd = self.proc.stdout.fileno()
        while True:
            try:
                data = os.read(fd, 4096)
            except OSError:
                data = b""
            if not data:
                self._q.put(None)
                return
            self._q.put(data)

    def _recv_raw(self, numb: int, timeout: float | None) -> bytes:
        if self._leftover:
            blob, self._leftover = self._leftover[:numb], self._leftover[numb:]
            return blob
        if self._eof:
            raise EOFError("process output closed")
        try:
            data = (
                self._q.get(timeout=timeout)
                if timeout is None or timeout > 0
                else self._q.get_nowait()
            )
        except queue.Empty:
            return b""
        if data is None:
            self._eof = True
            raise EOFError("process output closed")
        # Coalesce whatever else is already queued.
        parts = [data]
        size = len(data)
        while size < numb:
            try:
                more = self._q.get_nowait()
            except queue.Empty:
                break
            if more is None:
                self._q.put(None)
                break
            parts.append(more)
            size += len(more)
        blob = b"".join(parts)
        if len(blob) > numb:
            self._leftover = blob[numb:]
            blob = blob[:numb]
        return blob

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
