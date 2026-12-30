import hashlib
import re
import sys
from pathlib import Path

from gmpy2 import mpz

sys.set_int_max_str_digits(0)
src = (Path(__file__).parent / "sequences.py").read_text()
ENC = bytes.fromhex(re.search(r'fromhex\("(\w+)"\)', src)[1])
VERIF = re.search(r'VERIF_KEY = "(\w+)"', src)[1]
MOD = mpz(10) ** 10000
REC = [55692, -9549, 301, 21]  # x^4 = 21x^3 + 301x^2 - 9549x + 55692


def mul(a, b):
    """Multiply two polynomials modulo the characteristic polynomial and MOD."""
    r = [mpz(0)] * 7
    for i in range(4):
        for j in range(4):
            r[i + j] += a[i] * b[j]
    for i in (6, 5, 4):
        for j in range(4):
            r[i - 4 + j] += r[i] * REC[j]
    return [x % MOD for x in r[:4]]


result, base, n = [mpz(1), mpz(0), mpz(0), mpz(0)], [mpz(0), mpz(1), mpz(0), mpz(0)], int(2e7)
while n:
    if n & 1:
        result = mul(result, base)
    base = mul(base, base)
    n >>= 1
sol = str(sum(c * v for c, v in zip(result, (1, 2, 3, 4))) % MOD)
assert hashlib.md5(sol.encode()).hexdigest() == VERIF
key = hashlib.sha256(sol.encode()).digest()
print(bytes(a ^ b for a, b in zip(ENC, key)).decode())
