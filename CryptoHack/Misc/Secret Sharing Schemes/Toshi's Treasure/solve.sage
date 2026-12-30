#!/usr/bin/env sage
from sage.all import GF, Integer
import ast
import json
import os
import re
import socket
import time


HOST = "socket.cryptohack.org"
PORT = 13384

PRIME = 2**521 - 1
F = GF(PRIME)

# The server's first ceremony uses mpeg/codecrafting/RichGirlOnLSD/pogo/hyper:
# x = 2, 3, 4, 5, 6.
PARTICIPANT_XS = [2, 3, 4, 5, 6]

PRIVKEY_FILE = "hyper_privkey_1eee27d16c969fba26d706ffcb33b2f5.txt"

# Change this if the server asks for a different encoding.
# Common useful values: "tuple" -> "(x, y)", "list" -> "[x, y]",
# "json" -> '{"x": x, "y": y}', "csv" -> "x,y", "y" -> "y".
WIRE_FORMAT = "json"


def load_target_secret(path):
    with open(path, "r") as f:
        data = f.read()
    m = re.search(r'"([0-9a-fA-F]+)"', data)
    if not m:
        raise ValueError("Could not find hex private key in %s" % path)
    return Integer(int(m.group(1), 16))


def recv_some(sock, delay=0.25):
    time.sleep(float(delay))
    sock.setblocking(False)
    chunks = []
    while True:
        try:
            chunk = sock.recv(int(4096))
        except BlockingIOError:
            break
        if not chunk:
            break
        chunks.append(chunk)
    sock.setblocking(True)
    return b"".join(chunks).decode(errors="replace")


def parse_share(text):
    """
    Accepts tuple/list/dict-ish text and falls back to the largest integers in
    the banner. A share is expected to be (x, y).
    """
    for match in re.finditer(r"(\[[^\[\]]+\]|\([^\(\)]+\)|\{[^\{\}]+\})", text):
        blob = match.group(1)
        try:
            obj = ast.literal_eval(blob)
        except Exception:
            continue
        if isinstance(obj, dict):
            if "x" in obj and "y" in obj:
                return Integer(obj["x"]), Integer(obj["y"])
            if "share" in obj:
                obj = obj["share"]
        if isinstance(obj, (tuple, list)) and len(obj) >= 2:
            return Integer(obj[0]), Integer(obj[1])

    nums = [Integer(n) for n in re.findall(r"\d+", text)]
    if len(nums) < 2:
        raise ValueError("Could not parse share from server text:\n%s" % text)
    return nums[-2], nums[-1]


def parse_secret(text):
    """
    Parse a combined private key/secret from server output. Hex private keys
    are preferred; otherwise this uses the last large decimal integer.
    """
    hexes = re.findall(r"\b[0-9a-fA-F]{32,}\b", text)
    if hexes:
        return Integer(int(hexes[-1], 16))

    nums = [Integer(n) for n in re.findall(r"\d+", text)]
    big = [n for n in nums if n > 10**20]
    if big:
        return big[-1]
    if nums:
        return nums[-1]
    raise ValueError("Could not parse a combined secret from:\n%s" % text)


def lagrange_coefficient_at_zero(xi, xs):
    xi = F(xi)
    coeff = F(1)
    for xj in xs:
        if xj == xi:
            continue
        coeff *= F(-xj) / F(xi - xj)
    return coeff


def encode_share(x, y):
    x = int(Integer(x))
    y = int(Integer(y) % PRIME)
    if WIRE_FORMAT == "tuple":
        return "(%d, %d)\n" % (x, y)
    if WIRE_FORMAT == "list":
        return "[%d, %d]\n" % (x, y)
    if WIRE_FORMAT == "json":
        return json.dumps({"x": x, "y": hex(y)}) + "\n"
    if WIRE_FORMAT == "csv":
        return "%d,%d\n" % (x, y)
    if WIRE_FORMAT == "y":
        return "%d\n" % y
    raise ValueError("Unknown WIRE_FORMAT %r" % WIRE_FORMAT)


def encode_privkey(secret):
    return json.dumps({"privkey": "%064x" % Integer(secret)}) + "\n"


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    target_secret = F(load_target_secret(os.path.join(here, PRIVKEY_FILE)))

    sock = socket.create_connection((HOST, int(PORT)))
    banner = recv_some(sock, delay=0.5)
    print(banner)

    my_x, my_y = parse_share(banner)
    if my_x not in PARTICIPANT_XS:
        raise ValueError(
            "My x-coordinate %s is not in PARTICIPANT_XS=%s; update the list."
            % (my_x, PARTICIPANT_XS)
        )

    lam = lagrange_coefficient_at_zero(my_x, PARTICIPANT_XS)
    print("[+] my share: (%s, %s)" % (my_x, my_y))
    print("[+] lambda for my share at x=0: %s" % Integer(lam))

    # Round 1: send a harmless fake share to deliberately spoil the ceremony.
    fake_y_1 = F(my_y) + 1
    sock.sendall(encode_share(my_x, fake_y_1).encode())
    round1 = recv_some(sock, delay=0.8)
    print(round1)

    # The honest shares are unchanged, so:
    #   secret(fake_y_2) = secret(fake_y_1) + lambda * (fake_y_2 - fake_y_1)
    leaked_bad_secret = F(parse_secret(round1))
    real_secret = leaked_bad_secret - lam * (fake_y_1 - F(my_y))
    fake_y_2 = fake_y_1 + (target_secret - leaked_bad_secret) / lam

    print("[+] forged y for the $1k wallet: %s" % Integer(fake_y_2))
    sock.sendall(encode_share(my_x, fake_y_2).encode())
    round2 = recv_some(sock, delay=0.8)
    print(round2)

    # Final step: the wallet asks for the actual private key, not another share.
    print("[+] real wallet private key: %064x" % Integer(real_secret))
    sock.sendall(encode_privkey(real_secret).encode())
    final = recv_some(sock, delay=1.0)
    print(final)

    sock.close()


if __name__ == "__main__":
    main()
