from math import gcd

from Crypto.Util.number import long_to_bytes
from pathlib import Path

HERE = Path(__file__).parent

data = {k.strip(): v.strip() for k, v in (l.split(": ", 1) for l in (HERE / "public-key.txt").read_text().splitlines() if ": " in l)}
n1, n2, n3, e, c = (int(data[k]) for k in ("n1", "n2", "n3", "e", "c"))
p, q, r = gcd(n1, n2), gcd(n1, n3), gcd(n2, n3)
for a, b in ((q, r), (p, r), (p, q)):  # undo n3, n2, n1 in reverse order
    c = pow(c, pow(e, -1, (a - 1) * (b - 1)), a * b)
print(long_to_bytes(c).decode())
