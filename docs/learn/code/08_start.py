from hwntools import HwnTimeoutError, UBoot
from hwntools.learn.lab import ctf_device

ub = UBoot(ctf_device())
try:
    ub.interrupt(timeout=3)  # Ctrl-C, the default key
except HwnTimeoutError as exc:
    print("no prompt:", str(exc)[:40], "...")
