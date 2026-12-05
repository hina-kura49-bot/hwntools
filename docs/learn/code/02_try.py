from functools import partial

from hwntools import autobaud
from hwntools.learn.lab import uart_at

board = partial(uart_at, true_baud=57600)
best = autobaud(opener=board, sample_time=0.3)[0]
print(best.baud, best.score)
