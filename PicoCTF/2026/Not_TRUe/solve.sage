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

def centre(v, m):
    """Lift to the symmetric range (-m/2, m/2]."""
    v = int(v) % m
    return v - m if v > m // 2 else v


def conv(a, b, n):
    """Multiply in Z[x]/(x^n - 1)."""
    out = [0] * n
    for i, u in enumerate(a):
        for j, v in enumerate(b):
            out[(i + j) % n] += int(u) * int(v)
    return out


# ==================== ATTACK ====================

def attack(N, p, q, h, cts):
    """f*h = 3g mod q with f, g ternary, so (3f, 3g) is unusually short."""
    M = matrix(ZZ, 2 * N, 2 * N)
    for i in range(N):
        M[i, i] = p
        M[N + i, N + i] = q
        for j in range(N):
            M[i, N + (i + j) % N] = h[j]
    R = PolynomialRing(GF(p), "x")
    x = R.gen()
    for row in M.BKZ(block_size=20):
        f = [v // p for v in row[:N]]
        d, finv, _ = xgcd(R(f), x ** N - 1)
        if d != 1:
            continue
        finv = [int(finv[i]) for i in range(N)]
        bits = ""
        for c in cts:
            a = [centre(v, q) for v in conv(f, c, N)]
            m = [centre(v, p) for v in conv(finv, a, N)]
            bits += "".join(str(v % 3) for v in m)
        if set(bits) <= {"0", "1"}:
            return bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))


# ==================== CORE ====================

def main():
    lines = (HERE / "public.txt").read_text().splitlines()
    v = {k: sage_eval(s) for k, s in (l.split(" = ") for l in lines)}
    print(attack(v["N"], v["p"], v["q"], v["h"], v["ct"]).rstrip(b"\0").decode())


if __name__ == "__main__":
    main()
