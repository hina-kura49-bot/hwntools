from hwntools import UBoot
from hwntools.learn.lab import device

io = device()
ub = UBoot(io)
ub.interrupt()

ub.inject_bootargs("init=/bin/sh")  # RAM only, nothing is saved
ub.boot()
io.recvuntil(b"Kernel command line: ")
print("kernel sees:", io.recvline().decode().strip())
