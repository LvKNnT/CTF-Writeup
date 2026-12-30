import re
import socket
import sys

from Crypto.Util.number import inverse, long_to_bytes

# nc host port printed at launch; the service sends N, e and the ciphertext, then closes
HOST, PORT = (sys.argv[1], int(sys.argv[2])) if len(sys.argv) > 2 else ("chatelaine.cylabacademy.net", 22657)


def get_values():
    s = socket.create_connection((HOST, PORT), timeout=10)
    s.settimeout(4)
    data = b""
    try:
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
    except socket.timeout:
        pass
    text = data.decode(errors="replace")
    n = int(re.search(r"N:\s*(\d+)", text)[1])
    e = int(re.search(r"e:\s*(\d+)", text)[1])
    c = int(re.search(r"cyphertext:\s*(\d+)", text)[1])
    return n, e, c


def attack(n, e, c):
    """get_primes returns 2 as one prime, so N is even: p = 2, q = N / 2."""
    assert n % 2 == 0, "N is odd; the even-prime trick does not apply"
    p, q = 2, n // 2
    d = inverse(e, (p - 1) * (q - 1))
    return long_to_bytes(pow(c, d, n))


def main():
    n, e, c = get_values()
    print(attack(n, e, c).decode())


if __name__ == "__main__":
    main()
