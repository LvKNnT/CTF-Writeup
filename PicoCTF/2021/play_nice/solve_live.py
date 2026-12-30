import re
import socket
import sys

# Play Nice: a Playfair-style cipher over a 6x6 square (36-char alphabet). The
# server prints the alphabet (key square) and the encrypted message, then wants
# the decrypted plaintext within 18s to reveal the flag. Decryption is the inverse
# of the rule set: same row -> shift col -1, same col -> shift row -1, else swap
# columns. If the original message had odd length it was padded with alphabet[0],
# so we try both the full decryption and the one with the final pad char stripped.
HOST, PORT = (sys.argv[1], int(sys.argv[2])) if len(sys.argv) > 2 else ("xebec.cylabacademy.net", 0)
SIZE = 6


def square(alphabet):
    return [list(alphabet[i:i + SIZE]) for i in range(0, SIZE * SIZE, SIZE)]


def idx(ch, m):
    for r in range(SIZE):
        for c in range(SIZE):
            if m[r][c] == ch:
                return r, c


def dec_pair(a, b, m):
    (r1, c1), (r2, c2) = idx(a, m), idx(b, m)
    if r1 == r2:
        return m[r1][(c1 - 1) % SIZE] + m[r2][(c2 - 1) % SIZE]
    if c1 == c2:
        return m[(r1 - 1) % SIZE][c1] + m[(r2 - 1) % SIZE][c2]
    return m[r1][c2] + m[r2][c1]


def decrypt(s, m):
    return "".join(dec_pair(s[i], s[i + 1], m) for i in range(0, len(s), 2))


def recv_until(s, marker):
    buf = b""
    while marker not in buf:
        x = s.recv(4096)
        if not x:
            break
        buf += x
    return buf


def attempt(resp_builder):
    s = socket.create_connection((HOST, PORT), timeout=30)
    s.settimeout(30)
    head = recv_until(s, b"plaintext message? ")
    txt = head.decode(errors="replace")
    alphabet = re.search(r"alphabet:\s*(\S+)", txt).group(1)
    enc = re.search(r"encrypted message:\s*(\S+)", txt).group(1)
    m = square(alphabet)
    plain = decrypt(enc, m)
    resp = resp_builder(plain, alphabet)
    s.sendall(resp.encode() + b"\n")
    tail = recv_until(s, b"}") if True else b""
    try:
        tail += s.recv(4096)
    except Exception:
        pass
    s.close()
    out = tail.decode(errors="replace")
    mo = re.search(r"flag:\s*(.+)", out)
    return plain, (mo.group(1).strip() if mo else None), out


def main():
    # Try the full decryption first, then with the trailing pad char removed.
    for builder in (lambda p, a: p, lambda p, a: p[:-1]):
        plain, flag, out = attempt(builder)
        print("decrypted:", repr(plain), "sent-variant flag:", flag, flush=True)
        if flag:
            print("FLAG:", flag)
            return
    print("No flag; last server output:\n", out)


if __name__ == "__main__":
    main()
