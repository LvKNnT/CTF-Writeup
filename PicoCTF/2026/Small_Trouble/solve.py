from Crypto.Util.number import long_to_bytes
from pathlib import Path

HERE = Path(__file__).parent

data = {k.strip(): v.strip() for k, v in (l.split(" = ", 1) for l in (HERE / "message.txt").read_text().splitlines() if " = " in l)}
n, e, c = (int(data[k]) for k in "nec")

# Wiener: d is the denominator of a convergent of e/n
a, b, d0, d1 = e, n, 1, 0
while b:
    q, (a, b) = a // b, (b, a % b)
    d0, d1 = d1, q * d1 + d0
    m = long_to_bytes(pow(c, d1, n))
    if m.startswith(b"academy{"):
        print(d1.bit_length(), "bit d")
        print(m.decode())
        break
