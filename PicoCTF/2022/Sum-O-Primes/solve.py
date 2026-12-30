from math import isqrt

from Crypto.Util.number import long_to_bytes
from pathlib import Path

HERE = Path(__file__).parent

data = {k.strip(): v.strip() for k, v in (l.split(" = ", 1) for l in (HERE / "output.txt").read_text().splitlines() if " = " in l)}
x, n, c = (int(data[k], 16) for k in "xnc")
diff = isqrt(x * x - 4 * n)
p, q = (x + diff) // 2, (x - diff) // 2
assert p * q == n
print(long_to_bytes(pow(c, pow(65537, -1, (p - 1) * (q - 1)), n)).decode())
