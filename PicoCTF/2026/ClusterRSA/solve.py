import re
import subprocess
from math import prod
from pathlib import Path

from Crypto.Util.number import isPrime, long_to_bytes

HERE = Path(__file__).parent

data = {k: int(v) for k, v in (l.split(" = ") for l in (HERE / "message.txt").read_text().splitlines() if " = " in l)}
n, e, ct = data["n"], data["e"], data["ct"]


def split(n):
    """Factor n with GMP-ECM; the prime factors are only about 25 digits."""
    if isPrime(n):
        return [n]
    while True:
        out = subprocess.run(["ecm", "-one", "-c", "20", "50000"], input=str(n), text=True, capture_output=True).stdout
        for f in map(int, re.findall(r"Factor found in step \d: (\d+)", out)):
            if 1 < f < n:
                return split(f) + split(n // f)


primes = split(n)
print(primes)
phi = prod(p - 1 for p in primes)
print(long_to_bytes(pow(ct, pow(e, -1, phi), n)).decode())
