from math import gcd

from Crypto.Util.number import long_to_bytes
from sympy import primerange
from sympy.ntheory.modular import crt
from pathlib import Path

HERE = Path(__file__).parent

data = {k.strip(): v.strip() for k, v in (l.split(" = ", 1) for l in (HERE / "output.txt").read_text().splitlines() if " = " in l)}
n, c = int(data["n"], 16), int(data["c"], 16)
primes = list(primerange(2, 1 << 20))

# Pollard p-1 splits n because p-1 is a product of 16-bit primes
a = 3
for r in primes:
    a = pow(a, r, n)
    g = gcd(a - 1, n)
    if 1 < g < n:
        break
p = g


def dlog(g, h, order, p):
    """Baby-step giant-step in a subgroup of small prime order."""
    m = int(order ** 0.5) + 1
    table, x = {}, 1
    for j in range(m):
        table.setdefault(x, j)
        x = x * g % p
    step = pow(g, -m, p)
    for i in range(m):
        if h in table:
            return (i * m + table[h]) % order
        h = h * step % p
    raise ValueError("no log")


# Pohlig-Hellman modulo each prime; print whichever residue is the flag
for prime in (p, n // p):
    residues, moduli = [], []
    for r in primes:
        if (prime - 1) % r == 0:
            k = (prime - 1) // r
            g = pow(3, k, prime)
            if g != 1:
                residues.append(dlog(g, pow(c, k, prime), r, prime))
                moduli.append(r)
    m = long_to_bytes(int(crt(moduli, residues)[0]))
    if m.startswith(b"academy{"):
        print(m.decode())
        break
