"""Lesson 2: find the baud rate.

`open_uart(baud)` opens the board's UART at a baud rate and returns a tube. At the wrong
rate you only get garbage. The checker picks a different board (and rate) every run, so
guessing a number will not work. Return the right baud rate as an int.
"""

from hwntools import autobaud


def solve(open_uart):
    # TODO: call autobaud(opener=open_uart, sample_time=0.3). It tries the common rates,
    #       scores what comes back and returns a list of results, best first.
    #       Each result has a .baud and a .score. Return the best .baud.
    return None
