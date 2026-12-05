from hwntools import autobaud
from hwntools.learn.lab import uart_at

results = autobaud(opener=uart_at, bauds=[9600, 57600, 115200, 230400], sample_time=0.3)
for r in results:
    print(f"{r.baud:>7}  score {r.score:.2f}  {r.sample[:24]!r}")
