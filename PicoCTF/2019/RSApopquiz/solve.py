import re
import socket
import sys

# rsa-pop-quiz: interactive. Each problem gives some RSA values and asks whether a
# target quantity is POSSIBLE and FEASIBLE (Y/N); if Y, send the value. Factoring a
# large n (or breaking RSA without the private key) is treated as NOT feasible.
HOST, PORT = (sys.argv[1], int(sys.argv[2])) if len(sys.argv) > 2 else ("xebec.cylabacademy.net", 47451)
FEASIBLE_FACTOR_BITS = 60  # n small enough to factor -> feasible


def recv_until(s, markers):
    s.settimeout(8)
    buf = b""
    while not any(m in buf for m in markers):
        try:
            x = s.recv(65536)
        except socket.timeout:
            break
        if not x:
            break
        buf += x
    return buf.decode(errors="replace")


def small_factor(n):
    import math
    import random
    if n % 2 == 0:
        return 2
    for p in range(3, 1 << 16, 2):
        if n % p == 0:
            return p
    while True:
        x = random.randrange(2, n); y = x; c = random.randrange(1, n); d = 1
        while d == 1:
            x = (x * x + c) % n
            y = (y * y + c) % n; y = (y * y + c) % n
            d = math.gcd(abs(x - y), n)
        if d != n:
            return d


def isqrt(x):
    import math
    return math.isqrt(x)


def derive(v):
    """Fixpoint: derive p,q,n,phi,d,e from the given values (feasibly)."""
    v = dict(v)
    for _ in range(8):
        p, q, n, e, d, phi = (v.get(k) for k in ("p", "q", "n", "e", "d", "phi"))
        if p and q and "n" not in v:
            v["n"] = p * q
        if n and p and q is None and n % p == 0:
            v["q"] = n // p
        if n and q and p is None and n % q == 0:
            v["p"] = n // q
        if p and q and "phi" not in v:
            v["phi"] = (p - 1) * (q - 1)
        # recover p,q from n and phi: p+q = n - phi + 1, pq = n
        if n and phi and "p" not in v:
            s = n - phi + 1
            disc = s * s - 4 * n
            if disc >= 0:
                r = isqrt(disc)
                if r * r == disc and (s + r) % 2 == 0:
                    v["p"], v["q"] = (s + r) // 2, (s - r) // 2
        # factor a SMALL n to get p
        if n and "p" not in v and n.bit_length() <= FEASIBLE_FACTOR_BITS:
            f = small_factor(n)
            v["p"], v["q"] = f, n // f
        ph = v.get("phi")
        if e and ph and "d" not in v:
            v["d"] = pow(e, -1, ph)
        if d and ph and "e" not in v:
            v["e"] = pow(d, -1, ph)
        if len(v) == len({**v}):  # (no structural change tracker; loop bounded)
            pass
    return v


def compute(v, target):
    w = derive(v)
    g = w.get
    n, e, d = g("n"), g("e"), g("d")
    c = g("ciphertext") or g("c")
    if target in w and target not in ("plaintext", "ciphertext"):  # directly derivable param
        return True, w[target]
    if target in ("phi", "totient") and g("phi") is not None:
        return True, w["phi"]
    if target == "plaintext":
        if c and d and n:
            return True, pow(c, d, n)
        return False, None
    if target == "ciphertext":
        m = g("plaintext") or g("m")
        if m and e and n:
            return True, pow(m, e, n)
        return False, None
    return False, None


def main():
    s = socket.create_connection((HOST, PORT), timeout=10)
    buf = ""
    while True:
        chunk = recv_until(s, [b"(Y/N):", b"academy{", b"picoCTF{", b"PICOCTF{", b"rong"])
        buf += chunk
        print(chunk, end="")
        m = re.search(r"(academy|picoCTF|PICOCTF)\{[^}]*\}", chunk)
        if m:
            print("\nFLAG:", m.group(0))
            break
        if "(Y/N):" not in chunk:
            break
        block = buf.split("#### NEW PROBLEM ####")[-1]
        v = {}
        for name, val in re.findall(r"^\s*([A-Za-z()]+)\s*:\s*(\d+)\s*$", block, re.M):
            key = {"totient": "phi"}.get(name.lower(), name.lower())
            v[key] = int(val)
        tgt_m = re.search(r"PRODUCE THE FOLLOWING ####\s*\n\s*(.+)", block)
        traw = tgt_m.group(1).strip().lower() if tgt_m else ""
        target = {"totient(n)": "phi", "the private key, d": "d",
                  "the private key d": "d"}.get(traw, traw)
        ok, value = compute(v, target)
        print(f"  [target={traw!r} -> {'Y' if ok else 'N'} {value if ok else ''}]")
        s.sendall((b"Y" if ok else b"N") + b"\n")
        if ok:
            recv_until(s, [b":"])
            s.sendall(str(value).encode() + b"\n")
    s.close()


if __name__ == "__main__":
    main()
