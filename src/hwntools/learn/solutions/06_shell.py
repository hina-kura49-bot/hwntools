"""Lesson 6: get a shell (reference solution)."""

from hwntools import LinuxShell


def solve(io):
    sh = LinuxShell(io)
    sh.try_default_credentials()
    return sh.run("cat etc/rx/serial").strip()
