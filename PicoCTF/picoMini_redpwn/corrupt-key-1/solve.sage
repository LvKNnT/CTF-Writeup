# ==================== LIBRARIES ====================

from pathlib import Path

from sage.all import *
import base64
from multiprocessing import Pool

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

GUESS, UNKNOWN = 4, 256   # the low 256 bits of p are missing


def try_guess(args):
    """Howgrave-Graham on p = base + 2y with |y| < X; the top GUESS bits are fixed."""
    n, high, g, h, dim = args
    width = UNKNOWN - GUESS
    base = high + (g << width) + (1 << (width - 1)) + 1   # centred, and p is odd
    X = 1 << (width - 2)
    a = int(base * inverse_mod(2, n) % n)                 # y + a = 0 mod p
    R = PolynomialRing(ZZ, "y")
    y = R.gen()
    polys = [n ** (h - i) * (y + a) ** i for i in range(h)]
    polys += [y ** j * (y + a) ** h for j in range(dim - h)]
    M = matrix(ZZ, dim, dim, lambda i, j: polys[i][j] * X ** j)
    v = M.LLL()[0]
    f = R([v[j] // X ** j for j in range(dim)])
    for r, _ in f.roots():
        p = int(base + 2 * r)
        if 1 < p < n and n % p == 0:
            return p


def attack(n, high, h=22, dim=45):
    jobs = [(n, high, g, h, dim) for g in range(2 ** GUESS)]
    with Pool(12) as pool:
        for p in pool.imap_unordered(try_guess, jobs):
            if p:
                pool.terminate()
                return p


# ==================== CORE ====================

def main():
    key = read_key(HERE / "private.key")
    p = attack(key[1], key[4])
    print("p =", hex(p))
    print(decrypt(key[1], p).decode())


if __name__ == "__main__":
    main()
