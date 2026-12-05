"""Lesson 6: get a shell.

`io` is a Linux serial console that shows a login prompt. One account has no password.
Log in, then return the device's serial number: the contents of the file `etc/rx/serial`
(relative to the shell's current folder), as a str without the line ending. The checker
makes a new serial number every run.
"""

from hwntools import LinuxShell


def solve(io):
    sh = LinuxShell(io)
    # TODO 1: log in. sh.try_default_credentials() tries common user/password pairs
    #         (root with an empty password is one of them).

    # TODO 2: read the file: sh.run("cat etc/rx/serial") returns the output (a str
    #         subclass). Return it .strip()ped.
    return None
