import hashlib
import re
import socket
import sys

from sage.all import Integer, Zmod, PolynomialRing, gcd

# It's Not My Fault 2: same small-CRT-exponent RSA as part 1, but d_p is up to
# 2^36 -- too large for a linear scan. We know e*d_p ≡ 1 (mod p-1), so with
# b = a^e, b^{d_p} ≡ a (mod p). Write d_p = i*M + j (M = 2^18) and search both
# halves with baby-step/giant-step: the baby values L_j = b^j and giant values
# R_i = a*(b^M)^{-i} satisfy L_j ≡ R_i (mod p) at the collision. We detect it by
# multipoint-evaluating P(x) = prod_j (x - L_j) at every R_i and gcd'ing with n.
HOST, PORT = (sys.argv[1], int(sys.argv[2])) if len(sys.argv) > 2 else ("chatelaine.cylabacademy.net", 23539)
A = 2
M = 1 << 18


def recv_regex(s, pattern):
    s.settimeout(90)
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
    n = Integer(n)
    Zn = Zmod(n)
    b = Zn(A) ** Integer(e)
    L = [Zn(1)] * M
    for j in range(1, M):
        L[j] = L[j - 1] * b
    bMinv = (b ** M) ** (-1)
    R = [Zn(A)] * M
    for i in range(1, M):
        R[i] = R[i - 1] * bMinv

    P = PolynomialRing(Zn, "x")
    x = P.gen()
    poly = P.prod([x - Lj for Lj in L])

    # subproduct tree over the giant points, then remainder-tree evaluation
    level = [x - pt for pt in R]
    tree = [level]
    while len(level) > 1:
        level = [level[k] * level[k + 1] if k + 1 < len(level) else level[k]
                 for k in range(0, len(level), 2)]
        tree.append(level)
    cur = [poly % tree[-1][0]]
    for depth in range(len(tree) - 2, -1, -1):
        below = tree[depth]
        nxt = []
        for k, rem in enumerate(cur):
            nxt.append(rem % below[2 * k])
            if 2 * k + 1 < len(below):
                nxt.append(rem % below[2 * k + 1])
        cur = nxt

    for v in cur:
        g = gcd(Integer(v), n)
        if 1 < g < n:
            return int(g)
    return None


def main():
    s = socket.create_connection((HOST, PORT), timeout=30)
    prompt = recv_regex(s, r"hex digits:\s*[0-9a-f]{6}")
    prefix = re.search(r'starts with "([^"]+)"', prompt).group(1)
    suffix = re.search(r"hex digits:\s*([0-9a-f]{6})", prompt).group(1)
    print(f"PoW: prefix={prefix} suffix={suffix}", flush=True)
    s.sendall(solve_pow(prefix, suffix).encode() + b"\n")

    text = recv_regex(s, r"Clue\s*:\s*\d+\s")
    n = int(re.search(r"Public Modulus\s*:\s*(\d+)", text).group(1))
    e = int(re.search(r"Clue\s*:\s*(\d+)", text).group(1))
    print(f"n={n.bit_length()} bits; BSGS factoring...", flush=True)

    p = factor(n, e)
    if not p:
        print("factor failed")
        return
    q = n // p
    print(f"p+q computed", flush=True)
    s.sendall(str(p + q).encode() + b"\n")
    resp = recv_regex(s, r"\}|oops")
    m = re.search(r"(academy|picoCTF)\{[^}]*\}", resp)
    print("FLAG:", m.group(0) if m else resp)
    s.close()


if __name__ == "__main__":
    main()
