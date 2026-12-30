import re
import socket
import sys

# Guess My Cheese (Part 1). nc host port printed at launch.
HOST, PORT = (sys.argv[1], int(sys.argv[2])) if len(sys.argv) > 2 else ("chatelaine.cylabacademy.net", 21711)

CHEESES = [c.strip() for c in open("cheese_list.txt") if c.strip()]


def norm(c):
    return "".join(ch for ch in c.upper() if ch.isalpha())


# Two probe cheeses that together cover as many distinct letters as possible.
# Each session allows only 3 actions total, so we spend at most 2 on encryption
# and keep one for the guess.
def pick_probes():
    probes, have = [], set()
    for _ in range(2):
        best = max(CHEESES, key=lambda c: len(set(norm(c)) - have))
        probes.append(best)
        have |= set(norm(best))
    return probes


PROBES = pick_probes()


def recv_all(s):
    s.settimeout(1.8)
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


def attempt():
    """One connection: learn the substitution, decrypt the secret, guess it.

    The cipher is a random monoalphabetic substitution, fresh each session, that
    leaves spaces in place. The secret shown is encrypt(cheese + 3 random chars);
    the winning guess is that whole decrypted plaintext, not just the cheese name.
    """
    s = socket.create_connection((HOST, PORT), timeout=10)
    banner = recv_all(s)
    secret = re.search(r"guess it:\s*([A-Z][A-Z ]*?)\s*\nHint", banner).group(1)

    sub = {}  # plaintext letter -> cipher letter, for this session

    def encrypt(pt):
        s.sendall(b"e\n")
        recv_all(s)
        s.sendall(pt.encode() + b"\n")
        r = recv_all(s)
        m = re.search(r"encrypted cheese:\s*([A-Z][A-Z ]*?)\s*\nNot sure", r)
        if m:
            for p, c in zip(pt.upper(), m.group(1)):
                if p.isalpha():
                    sub[p] = c

    need = set(ch for ch in secret if ch.isalpha())
    encrypt(PROBES[0])
    if need - set(sub):
        encrypt(PROBES[1])
    if need - set(sub):            # a secret letter went uncovered; retry fresh
        s.close()
        return None

    inv = {v: k for k, v in sub.items()}
    plaintext = "".join(inv[ch] if ch.isalpha() else ch for ch in secret)

    s.sendall(b"g\n")
    recv_all(s)
    s.sendall(plaintext.encode() + b"\n")
    res = recv_all(s)
    s.close()
    m = re.search(r"academy\{[^}]*\}", res)
    return m.group(0) if m else None


def main():
    for _ in range(12):
        flag = attempt()
        if flag:
            print(flag)
            return
    print("no luck in 12 attempts; rerun")


if __name__ == "__main__":
    main()
