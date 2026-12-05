"""Lesson 8: capture the flag.

lab.ctf_device() powers on a locked-down unit of the router:

* autoboot only stops for a vendor string (Ctrl-C does nothing); the usual suspects are in
  lab.STOP_STRING_CANDIDATES, and every failed guess lets the board boot, so power it on
  again (call ctf_device() again) for each guess;
* the firmware is not at the same place in flash as before;
* somewhere in the firmware is a flag of the form FLAG{...}. It may not be plain text.

Return the flag as a str. lab.check_flag(flag) tells you if it is right.
`hwn learn hint` gives up to three hints.
"""

from hwntools import HwnTimeoutError, UBoot, firmware
from hwntools.learn import lab


def solve():
    for key in lab.STOP_STRING_CANDIDATES:
        ub = UBoot(lab.ctf_device())
        try:
            ub.interrupt(key=key, timeout=3)
            break
        except HwnTimeoutError:
            continue
    # TODO: you have a prompt (if one of the keys worked). Now find the firmware, dump it,
    #       unpack it and search it.
    return None
