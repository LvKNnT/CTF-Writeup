import re
import socket
import sys

# b00tl3gRSA3 -- "Why use p and q when I can use more?". n is a product of many
# small primes (here 34 ~34-bit primes), so factoring is trivial with PARI. Run
# under Sage: sage -python solve.py <host> <port>  (PARI factors it in ~1s).
from sage.all import Integer, factor  # noqa: E402

HOST, PORT = (sys.argv[1], int(sys.argv[2])) if len(sys.argv) > 2 else ("chatelaine.cylabacademy.net", 23884)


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


def main():
    s = socket.create_connection((HOST, PORT), timeout=10)
    banner = recv_all(s)
    s.close()
    c = int(re.search(r"c:\s*(\d+)", banner).group(1))
    n = int(re.search(r"n:\s*(\d+)", banner).group(1))
    e = int(re.search(r"e:\s*(\d+)", banner).group(1))

    phi = 1
    for p, k in factor(Integer(n)):
        p = int(p)
        phi *= (p - 1) * p ** (int(k) - 1)       # Euler phi for each prime power
    d = pow(e, -1, phi)
    m = int(pow(c, d, n))
    h = f"{m:x}"
    print(bytes.fromhex("0" + h if len(h) % 2 else h).decode(errors="replace").strip())


if __name__ == "__main__":
    main()
