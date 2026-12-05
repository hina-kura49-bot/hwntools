"""Lesson 2: find the baud rate (reference solution)."""

from hwntools import autobaud


def solve(open_uart):
    results = autobaud(opener=open_uart, sample_time=0.3)
    return results[0].baud
