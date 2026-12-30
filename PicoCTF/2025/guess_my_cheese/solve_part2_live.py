import hashlib
import re
import socket
import sys

# Guess My Cheese (Part 2). nc host port printed at launch.
# Each connection shows sha256(cheese_lowercase + one random salt byte) as a hex
# digest. The hash is per-connection, so read it, crack it, and guess in the same
# session. Guess = cheese name, then the salt as a two-hex-digit byte.
HOST, PORT = (sys.argv[1], int(sys.argv[2])) if len(sys.argv) > 2 else ("xebec.cylabacademy.net", 23010)

CHEESES = [c.strip() for c in open("cheese_list.txt") if c.strip()]


def recv_all(s):
    s.settimeout(2.0)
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


def crack(target):
    """Find (cheese, salt_byte) with sha256(cheese.lower() + bytes([salt])) == target."""
    for cheese in CHEESES:
        base = cheese.lower().encode()
        for i in range(256):
            if hashlib.sha256(base + bytes([i])).hexdigest() == target:
                return cheese, i
    return None


def main():
    s = socket.create_connection((HOST, PORT), timeout=10)
    banner = recv_all(s)
    target = re.search(r"guess it:\s*([0-9a-f]{64})", banner).group(1)

    hit = crack(target)
    if not hit:
        print("no match in cheese list")
        return
    cheese, salt = hit

    s.sendall(b"g\n")
    recv_all(s)
    s.sendall(cheese.encode() + b"\n")   # the cheese name
    recv_all(s)
    s.sendall(f"{salt:02x}".encode() + b"\n")  # the salt as a hex byte
    res = recv_all(s)
    s.close()

    m = re.search(r"academy\{[^}]*\}", res)
    print(f"cheese={cheese!r} salt={salt:#04x}")
    print(m.group(0) if m else res.strip()[-200:])


if __name__ == "__main__":
    main()
