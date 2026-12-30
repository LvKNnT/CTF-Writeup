from itertools import product
from pathlib import Path

ct = bytes.fromhex((Path(__file__).parent / "output.txt").read_text().strip())
strs = [b"my encryption method", b"is absolutely impenetrable", b"and you will never", b"ever", b"break it"]


def xor(a, k):
    return bytes(v ^ k[i % len(k)] for i, v in enumerate(a))


# XOR is commutative and self-inverse: only the parity of each string's use matters
for prefix in (b"academy{", b"picoCTF{"):
    for use in product((0, 1), repeat=5):
        x = ct
        for u, s in zip(use, strs):
            if u:
                x = xor(x, s)
        for size in range(1, len(prefix) + 1):
            key = xor(x[:size], prefix)
            pt = xor(x, key)
            if pt.startswith(prefix) and pt.endswith(b"}") and pt.isascii() and pt.decode().isprintable():
                print(use, key, pt.decode())
