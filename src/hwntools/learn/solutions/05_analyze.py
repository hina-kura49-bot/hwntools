"""Lesson 5: analyze the firmware (reference solution)."""

from hwntools import firmware


def solve(image, outdir):
    res = firmware.unpack(image, outdir, backend="python")
    for env_file in res.env_candidates:
        raw = env_file.read_bytes()[4:]
        env = dict(v.split("=", 1) for v in raw.decode().split("\0") if "=" in v)
        if "init=/bin/sh" in env.get("bootargs", ""):
            return env["bootargs"]
    return None
