import socket
import sys
import re
import signal
from sympy import factorint, isprime


class Timeout(Exception):
    pass

# SRA: the server leaks the private exponent d (envy) and ciphertext c (anger) but
# not the modulus n. Recover n from (e, d): ed-1 = k*(p-1)*(q-1). Factor ed-1,
# build p-1 as a subset-product near 2^128, derive q-1 via the small cofactor k,
# then decrypt c^d mod n. Keys regenerate per connection, so it is all one session.
HOST, PORT = (sys.argv[1], int(sys.argv[2])) if len(sys.argv) > 2 else ("chatelaine.cylabacademy.net", 37940)
E = 65537


def recv_until_prompt(s):
    s.settimeout(5)
    buf = b""
    try:
        while b">" not in buf.split(b"\n")[-1]:
            x = s.recv(65536)
            if not x:
                break
            buf += x
    except socket.timeout:
        pass
    return buf.decode(errors="replace")


def subset_products(factors, lo, hi):
    """Divisors in [lo, hi] from the prime-power factor list, pruning products > hi."""
    items = []
    for p, e in factors.items():
        items.extend([p] * e)
    items.sort(reverse=True)
    results = set()

    def rec(i, prod):
        if prod > hi:
            return
        if lo <= prod <= hi:
            results.add(prod)
        if i == len(items):
            return
        rec(i + 1, prod * items[i])
        rec(i + 1, prod)

    rec(0, 1)
    return results


def recover_n(c, d, budget=45):
    M = E * d - 1                      # k * (p-1) * (q-1)
    signal.signal(signal.SIGALRM, lambda *a: (_ for _ in ()).throw(Timeout()))
    signal.alarm(budget)
    try:
        fac = factorint(M)
    finally:
        signal.alarm(0)
    lo, hi = 1 << 126, 1 << 129
    for pm1 in subset_products(fac, lo, hi):   # candidate p-1
        p = pm1 + 1
        if not isprime(p):
            continue
        R = M // pm1                   # k * (q-1)
        for k in range(1, 1 << 14):
            if R % k:
                continue
            qm1 = R // k
            if not (lo <= qm1 <= hi) or not isprime(qm1 + 1):
                continue
            n = int(p) * (int(qm1) + 1)
            if n <= c:
                continue
            m = int(pow(c, d, n))
            h = f"{m:x}"
            b = bytes.fromhex("0" + h if len(h) % 2 else h)
            if b and all(32 <= x < 127 for x in b):
                return n, b
    return None, None


def main():
    for attempt in range(12):
        s = socket.create_connection((HOST, PORT), timeout=10)
        banner = recv_until_prompt(s)
        c = int(re.search(r"anger = (\d+)", banner).group(1))
        d = int(re.search(r"envy = (\d+)", banner).group(1))
        try:
            n, pride = recover_n(c, d)
        except Timeout:
            print(f"attempt {attempt}: ed-1 slow to factor, reconnecting")
            s.close()
            continue
        if pride is None:
            s.close()
            continue
        break
    else:
        print("no luck"); return
    print("recovered pride:", pride.decode())
    s.sendall(pride + b"\n")
    s.settimeout(5)
    out = b""
    try:
        while True:
            x = s.recv(65536)
            if not x:
                break
            out += x
    except socket.timeout:
        pass
    s.close()
    print(out.decode(errors="replace"))


if __name__ == "__main__":
    main()
