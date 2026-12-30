import math
import re
import socket
import sys

# b00tl3gRSA2 -- "why don't we use d to encrypt instead of e?". The server encrypts
# with the large exponent d, publishing it as e. The true decryption exponent is
# then small, so Wiener's continued-fraction attack recovers it.
HOST, PORT = (sys.argv[1], int(sys.argv[2])) if len(sys.argv) > 2 else ("xebec.cylabacademy.net", 38407)


def recv_all(s):
    s.settimeout(5)
    buf = b""
    try:
        while True:
            x = s.recv(65536)
            if not x:
                break
            buf += x
    except socket.timeout:
        pass
    return buf.decode(errors="replace")


def continued_fraction(a, b):
    while b:
        q = a // b
        yield q
        a, b = b, a - q * b


def convergents(seq):
    n0, n1, d0, d1 = 0, 1, 1, 0
    for q in seq:
        n0, n1 = n1, q * n1 + n0
        d0, d1 = d1, q * d1 + d0
        yield n0, d0


def wiener(e, n):
    for k, g in convergents(continued_fraction(e, n)):
        if k == 0 or (e * g - 1) % k:
            continue
        phi = (e * g - 1) // k
        s = n - phi + 1
        disc = s * s - 4 * n
        if disc >= 0:
            t = math.isqrt(disc)
            if t * t == disc and (s + t) % 2 == 0:
                return g
    return None


def main():
    s = socket.create_connection((HOST, PORT), timeout=10)
    banner = recv_all(s)
    s.close()
    c = int(re.search(r"c:\s*(\d+)", banner).group(1))
    n = int(re.search(r"n:\s*(\d+)", banner).group(1))
    e = int(re.search(r"e:\s*(\d+)", banner).group(1))

    d = wiener(e, n)                      # the small true decryption exponent
    m = pow(c, d, n)
    h = f"{m:x}"
    print(bytes.fromhex("0" + h if len(h) % 2 else h).decode(errors="replace").strip())


if __name__ == "__main__":
    main()
