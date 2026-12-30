# ==================== LIBRARIES ====================

from pathlib import Path

from sage.all import *
import hashlib

from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

# ==================== CHALLENGE MODULES ====================

# None. The generator script only documents the challenge.


# ==================== HOST / PORT ====================

# Offline challenge.
HOST = None
PORT = None

HERE = Path(__file__).parent


# ==================== SUB ====================

def parse(path):
    """Evaluate the three `name = literal` lines."""
    out = {}
    for line in path.read_text().splitlines():
        if " = " in line:
            k, v = line.split(" = ", 1)
            out[k] = sage_eval(v)
    return out


# ==================== ATTACK ====================

def attack(p, pairs, used=10, ncoef=30, bits=256):
    """Each y = sum c_i x^(29-i) mod p; the c_i are 256-bit, tiny next to p.

    Rows: one per coefficient, one per modulus, one Kannan row for the targets.
    """
    pairs = pairs[:used]
    W = 2 ** 300  # forces the modular relations to hold exactly
    B = 2 ** (bits - 1)
    M = matrix(ZZ, ncoef + used + 1, ncoef + used + 1)
    for i in range(ncoef):
        M[i, i] = 1
        for j, (x, _) in enumerate(pairs):
            M[i, ncoef + 1 + j] = W * power_mod(x, ncoef - 1 - i, p)
        M[ncoef + used, i] = -B  # centre the coefficients
    for j, (_, y) in enumerate(pairs):
        M[ncoef + j, ncoef + 1 + j] = W * p
        M[ncoef + used, ncoef + 1 + j] = -W * y
    M[ncoef + used, ncoef] = B
    for row in M.LLL():
        if abs(row[ncoef]) == B and all(v == 0 for v in row[ncoef + 1:]):
            s = sign(row[ncoef])
            return [int(s * v + B) for v in row[:ncoef]]


# ==================== CORE ====================

def main():
    data = parse(HERE / "output.txt")
    coeffs = attack(data["p"], data["pairs"])
    key = coeffs[0].to_bytes(32, "big")
    assert hashlib.sha256(key).digest() == coeffs[1].to_bytes(32, "big")
    iv, ct = map(bytes.fromhex, data["enc_flag"])
    print(unpad(AES.new(key, AES.MODE_CBC, iv).decrypt(ct), 16).decode())


if __name__ == "__main__":
    main()
