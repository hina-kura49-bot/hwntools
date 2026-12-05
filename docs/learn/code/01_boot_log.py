from hwntools.learn.lab import device

io = device()  # "power on" the lab board

banner = io.recvuntil(b"Hit any key to stop autoboot:")
print(banner.decode().strip())

# We press nothing, so the countdown runs out and the board boots Linux.
io.recvuntil(b"Kernel command line: ")
print("kernel cmdline:", io.recvline().decode().strip())
