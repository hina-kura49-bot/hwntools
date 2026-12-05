from hwntools import firmware

res = firmware.unpack("flash.bin", backend="python")
for env_file in res.env_candidates:
    raw = env_file.read_bytes()[4:]  # skip the CRC32
    env = dict(v.split("=", 1) for v in raw.decode().split("\0") if "=" in v)
    print(env_file.name, "->", env["bootargs"])
