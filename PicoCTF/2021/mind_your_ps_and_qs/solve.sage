# ==================== LIBRARIES ====================

from pathlib import Path

from sage.all import *


# ==================== CHALLENGE MODULES ====================

# None.


# ==================== HOST / PORT ====================

# Offline challenge.
HOST = None
PORT = None


# ==================== SUB ====================

def parse(path):
    """Read the `name: value` lines of the values file."""
    lines = (line.split(": ") for line in path.read_text().splitlines())
    return {k: Integer(v) for k, v in (x for x in lines if len(x) == 2)}


# Found once by the quadratic sieve below, which took 6 minutes on one core.
KNOWN = Integer(2460411243986209591807298359973702975011)


def factor_modulus(n):
    """Return a prime factor of n, sieving only if the stored one does not fit."""
    if n % KNOWN == 0:
        return KNOWN
    return qsieve(n)[0][0]


# ==================== ATTACK ====================

def attack(n, e, c):
    """n has only 82 digits, so it can simply be factored."""
    p = factor_modulus(n)
    q = n // p
    assert p * q == n and is_prime(p) and is_prime(q)
    print(p, q)
    m = int(power_mod(c, inverse_mod(e, (p - 1) * (q - 1)), n))
    return m.to_bytes((m.bit_length() + 7) // 8, "big")[::-1].strip()  # stored backwards


# ==================== CORE ====================

def main():
    v = parse(Path(__file__).parent / "values")
    print(attack(v["n"], v["e"], v["c"]).decode())


if __name__ == "__main__":
    main()
