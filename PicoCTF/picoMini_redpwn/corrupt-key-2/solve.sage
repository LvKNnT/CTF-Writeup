# ==================== LIBRARIES ====================

from pathlib import Path

from sage.all import *
import base64
from itertools import product

# ==================== CHALLENGE MODULES ====================

# None.


# ==================== HOST / PORT ====================

# Offline challenge.
HOST = None
PORT = None

HERE = Path(__file__).parent


# ==================== SUB ====================

def read_key(path):
    """Walk the DER by hand: the zeroed key is not a valid RSA key."""
    der = base64.b64decode("".join(l for l in path.read_text().splitlines() if "-----" not in l))
    pos, out = 4, []
    while pos < len(der):
        size, head = der[pos + 1], 2
        if size & 128:
            k = size & 127
            size, head = int.from_bytes(der[pos + 2:pos + 2 + k], "big"), 2 + k
        out.append(int.from_bytes(der[pos + head:pos + head + size], "big"))
        pos += head + size
    return out  # version, n, e, d, p, q, dp, dq, qinv


def decrypt(n, p, e=65537):
    """Textbook decryption, then drop the PKCS#1 v1.5 padding if present."""
    q = n // p
    c = int.from_bytes((HERE / "msg.enc").read_bytes(), "big")
    m = int(power_mod(c, inverse_mod(e, (p - 1) * (q - 1)), n)).to_bytes(128, "big")
    return m[m.index(b"\0", 2) + 1:] if m.startswith(b"\0\2") else m.lstrip(b"\0")


# ==================== ATTACK ====================

# (shift, width) of the zeroed windows of p, read off the hex dump
WINDOWS = [(352, 40), (240, 32), (16, 40)]


def attack(n, known, m=6, t=1):
    """Herrmann-May: known + sum(2^shift * x_i) = 0 mod p, all x_i small."""
    R = PolynomialRing(ZZ, "x,y,z")
    xs = R.gens()
    bounds = [2 ** w for _, w in WINDOWS]
    lead = inverse_mod(2 ** WINDOWS[0][0], n)             # make f monic in x
    f = xs[0] + sum((2 ** s * lead % n) * v for (s, _), v in list(zip(WINDOWS, xs))[1:]) + known * lead % n
    polys = [xs[1] ** a * xs[2] ** b * f ** k * n ** max(t - k, 0)
             for k in range(m + 1) for a, b in product(range(m + 1), repeat=2) if a + b + k <= m]
    monos = sorted({mo for g in polys for mo in g.monomials()})
    scale = [mo(*bounds) for mo in monos]
    M = matrix(ZZ, len(polys), len(monos), lambda i, j: polys[i].monomial_coefficient(monos[j]) * scale[j])
    M = M.LLL()
    short = [sum(ZZ(v // s) * mo for v, s, mo in zip(row, scale, monos)) for row in M]
    # The shortest vectors vanish at the root over the integers. A field larger
    # than every bound keeps the root unique and the Groebner basis cheap.
    F = GF(next_prime(2 ** 60))
    for count in (4, 8, 16, 32):
        G = R.change_ring(F).ideal(short[:count]).groebner_basis()
        if len(G) == 3 and all(g.degree() == 1 for g in G):
            vals = [int(-g.constant_coefficient()) for g in G]
            p = int(known + sum(v << s for v, (s, _) in zip(vals, WINDOWS)))
            if n % p == 0:
                return p


# ==================== CORE ====================

def main():
    key = read_key(HERE / "private.key")
    p = attack(key[1], key[4])
    print("p =", hex(p))
    print(decrypt(key[1], p).decode())


if __name__ == "__main__":
    main()
