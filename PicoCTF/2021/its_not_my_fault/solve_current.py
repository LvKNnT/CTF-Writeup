import hashlib
import math
import re
import socket
import sys

# It's Not My Fault 1: CRT-RSA where the CRT exponent d_p is small (<= 2^20).
# Since e*d ≡ 1 (mod phi) and d ≡ d_p (mod p-1), we get e*d_p ≡ 1 (mod p-1),
# so for any base a: a^(e*d_p) ≡ a (mod p). Thus for the true d_p,
# gcd(a^(e*d_p) - a, n) = p. We iterate d_p = 1..2^20 by keeping a running power
# b^k (b = a^e) and batch the gcd. First a PoW must be solved.
HOST, PORT = (sys.argv[1], int(sys.argv[2])) if len(sys.argv) > 2 else ("chatelaine.cylabacademy.net", 46206)
A = 2
MAXDP = 1 << 20
BATCH = 4096


def recv_until(s, marker):
    s.settimeout(60)
    buf = b""
    while marker not in buf:
        x = s.recv(65536)
        if not x:
            break
        buf += x
    return buf


def recv_regex(s, pattern):
    s.settimeout(60)
    buf = b""
    while not re.search(pattern, buf.decode(errors="replace")):
        x = s.recv(65536)
        if not x:
            break
        buf += x
    return buf.decode(errors="replace")


def solve_pow(prefix, suffix):
    i = 0
    while True:
        attempt = f"{prefix}{i}"
        if hashlib.md5(attempt.encode()).hexdigest().endswith(suffix):
            return attempt
        i += 1


def factor(n, e):
    b = pow(A, e, n)
    cur = 1
    prod = 1
    batch = []
    for dp in range(1, MAXDP + 1):
        cur = cur * b % n
        diff = (cur - A) % n
        if diff == 0:
            return math.gcd(cur - A, n)
        prod = prod * diff % n
        batch.append(cur)
        if len(batch) == BATCH:
            g = math.gcd(prod, n)
            if 1 < g < n:
                for c in batch:                     # re-scan to pin the exact one
                    gg = math.gcd((c - A) % n, n)
                    if 1 < gg < n:
                        return gg
            prod = 1
            batch = []
    g = math.gcd(prod, n)
    return g if 1 < g < n else None


def main():
    s = socket.create_connection((HOST, PORT), timeout=30)
    prompt = recv_until(s, b"\n").decode(errors="replace")
    prefix = re.search(r'starts with "([^"]+)"', prompt).group(1)
    suffix = re.search(r"hex digits:\s*([0-9a-f]{6})", prompt).group(1)
    print(f"PoW: prefix={prefix} suffix={suffix}")
    s.sendall(solve_pow(prefix, suffix).encode() + b"\n")

    text = recv_regex(s, r"Clue\s*:\s*\d+\s")
    n = int(re.search(r"Public Modulus\s*:\s*(\d+)", text).group(1))
    e = int(re.search(r"Clue\s*:\s*(\d+)", text).group(1))
    print(f"n has {n.bit_length()} bits; factoring...")

    p = factor(n, e)
    if not p:
        print("factor failed")
        return
    q = n // p
    print(f"p+q = {p + q}")
    s.sendall(str(p + q).encode() + b"\n")
    resp = recv_until(s, b"}").decode(errors="replace")
    m = re.search(r"(academy|picoCTF)\{[^}]*\}", resp)
    print("FLAG:", m.group(0) if m else resp)
    s.close()


if __name__ == "__main__":
    main()
