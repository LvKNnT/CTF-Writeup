from Crypto.Util.number import long_to_bytes
from gmpy2 import iroot
from pathlib import Path

HERE = Path(__file__).parent

data = {k.strip(): v.strip() for k, v in (l.split(":", 1) for l in (HERE / "values").read_text().splitlines() if ":" in l)}
n, c = int(data["N"]), int(data["ciphertext (c)"])
for k in range(100000):
    root, exact = iroot(c + k * n, 3)
    if exact:
        print(k, long_to_bytes(int(root)).decode().strip())
        break
