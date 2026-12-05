"""Lesson 5: analyze the firmware.

`image` is the path of a flash dump like the one from lesson 4, and `outdir` is an empty
folder you may extract into. U-Boot keeps two copies of its environment in this flash.
One of them would boot straight into a root shell. Return the `bootargs` of that copy,
as a str.
"""

from hwntools import firmware


def solve(image, outdir):
    res = firmware.unpack(image, outdir, backend="python")
    for env_file in res.env_candidates:
        raw = env_file.read_bytes()[4:]  # an env starts with a 4-byte CRC32
        # The rest is "key=value\0key=value\0...".
        # TODO: split it into a dict, and return env["bootargs"] if it contains
        #       "init=/bin/sh".
        pass
    return None
