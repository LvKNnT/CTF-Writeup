from pathlib import Path

HERE = Path(__file__).parent

ct = bytes.fromhex((HERE / "output.txt").read_text().strip())


def step(s):
    fb = (s >> 7 ^ s >> 5 ^ s >> 4 ^ s >> 3) & 1
    return fb << 7 | s >> 1


for seed in range(256):
    s, out = seed, bytearray()
    for b in ct:
        s = step(s)
        out.append(b ^ s)
    if b"academy{" in out:
        print(seed, out.decode())
