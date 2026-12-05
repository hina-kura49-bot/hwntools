from hwntools.learn.lab import device

io = device()
line = io.recvline_contains(b"Net:")
print(line.decode().strip())
