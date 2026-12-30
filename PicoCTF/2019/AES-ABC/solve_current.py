from collections import Counter
from pathlib import Path

from PIL import Image

HERE = Path(__file__).parent
body = (HERE / "body.enc.ppm").read_bytes()
magic, size, depth, body = body.split(b"\n", 3)
w, h = map(int, size.split())

# Undo the chaining: ECB block i = C[i] - C[i-1] mod 2^128
blocks = [int.from_bytes(body[i:i + 16], "big") for i in range(0, len(body), 16)]
ecb = b"".join(((b - a) % (1 << 128)).to_bytes(16, "big") for a, b in zip(blocks, blocks[1:]))
Image.frombytes("RGB", (w, h), ecb[:w * h * 3]).save(HERE / "ecb.png")

# The background repeats under ECB: paint that one block white, the rest black
chunks = [ecb[i:i + 16] for i in range(0, len(ecb), 16)]
common = {c for c, _ in Counter(chunks).most_common(1)}
mask = b"".join((b"\xff" if c in common else b"\0") * 16 for c in chunks)
Image.frombytes("RGB", (w, h), mask[:w * h * 3]).save(HERE / "flag.png")
print("wrote ecb.png and flag.png", w, h)
