import re
import socket
import sys

# No Padding No Problem. The server prints n, e and the flag ciphertext, and its
# oracle decrypts anything except that ciphertext. Textbook RSA is multiplicative,
# so decrypt c*2^e to get 2*m mod n, then multiply by the inverse of 2 mod n.
HOST, PORT = (sys.argv[1], int(sys.argv[2])) if len(sys.argv) > 2 else ("xebec.cylabacademy.net", 40077)


def long_to_bytes(m):
    h = f"{m:x}"
    return bytes.fromhex("0" + h if len(h) % 2 else h)


def recv_all(s):
    s.settimeout(3)
    buf = b""
    try:
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
    except socket.timeout:
        pass
    return buf.decode(errors="replace")


def main():
    s = socket.create_connection((HOST, PORT), timeout=10)
    banner = recv_all(s)
    n = int(re.search(r"n:\s*(\d+)", banner).group(1))
    e = int(re.search(r"e:\s*(\d+)", banner).group(1))
    c = int(re.search(r"ciphertext:\s*(\d+)", banner).group(1))

    blinded = (c * pow(2, e, n)) % n           # c * 2^e
    s.sendall(str(blinded).encode() + b"\n")
    resp = recv_all(s)
    s.close()

    two_m = int(re.search(r"Here you go:\s*(\d+)", resp).group(1))  # 2*m mod n
    m = (two_m * pow(2, -1, n)) % n            # multiply by inverse of 2 mod n
    print(long_to_bytes(m).decode(errors="replace"))


if __name__ == "__main__":
    main()
