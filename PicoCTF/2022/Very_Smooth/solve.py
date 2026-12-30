from math import gcd

from Crypto.Util.number import long_to_bytes
from sympy import primerange
from pathlib import Path

HERE = Path(__file__).parent

data = {k.strip(): v.strip() for k, v in (l.split(" = ", 1) for l in (HERE / "output.txt").read_text().splitlines() if " = " in l)}
n, c = int(data["n"], 16), int(data["c"], 16)

a = 3
for r in primerange(2, 1 << 20):
    a = pow(a, r, n)
    g = gcd(a - 1, n)
    if 1 < g < n:
        break
p, q = g, n // g
print("split after prime", r)
print(long_to_bytes(pow(c, pow(65537, -1, (p - 1) * (q - 1)), n)).decode())
