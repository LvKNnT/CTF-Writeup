# ==================== LIBRARIES ====================

from pathlib import Path

from sage.all import *


# ==================== CHALLENGE MODULES ====================

# None. The generator script only documents the challenge.


# ==================== HOST / PORT ====================

# Offline challenge.
HOST = None
PORT = None

HERE = Path(__file__).parent


# ==================== SUB ====================

def poly_gcd(a, b):
    """Euclid over Zmod(N); a failed inversion would itself factor N."""
    while b:
        a, b = b, a % b.monic()
    return a.monic()


# ==================== ATTACK ====================

def attack(c1, c2, delta, n, e=17):
    """Franklin-Reiter: m1 = m2 + delta is a shared root of two polynomials."""
    x = polygen(Zmod(n))
    g = poly_gcd((x + delta) ** e - c1, x ** e - c2)
    assert g.degree() == 1
    m2 = int(-g[0])
    return m2 + delta, m2


# ==================== CORE ====================

def main():
    c1, c2, delta, n = map(int, (HERE / "output.txt").read_text().split())
    for m in attack(c1, c2, delta, n):
        m = int(m)
        print(m.to_bytes((m.bit_length() + 7) // 8, "big"))


if __name__ == "__main__":
    main()
