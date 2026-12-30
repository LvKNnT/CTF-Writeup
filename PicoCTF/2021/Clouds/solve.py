import os
import socket
import sys

import numpy as np

from attack import D, dec_block, enc_block, recover_keys

# Clouds: 5-round Nimbus-style cipher (xor key, reverse bits, multiply by key|1).
# Differential attack (see attack.py): send 2048 chosen pairs (P, P ^ D), recover
# the round keys from the outermost round inwards, then decrypt note 0 (the flag).
HOST, PORT = sys.argv[1], int(sys.argv[2])
NPAIRS = 2048
BLOCKS_PER_NOTE = 64           # MAX_NOTE_LEN = 512 bytes = 64 blocks


class Conn:
    def __init__(self):
        self.s = socket.create_connection((HOST, PORT), timeout=30)
        self.s.settimeout(30)
        self.buf = b""
        self.until(b"Selection? ")

    def until(self, marker):
        while marker not in self.buf:
            x = self.s.recv(65536)
            if not x:
                raise ConnectionError("closed")
            self.buf += x
        out, self.buf = self.buf.split(marker, 1)
        return out.decode(errors="replace")

    def store_many(self, notes_hex):
        self.s.sendall(b"".join(b"1\n" + h.encode() + b"\n" for h in notes_hex))
        for _ in notes_hex:
            self.until(b"Selection? ")

    def retrieve(self, idx):
        self.s.sendall(b"2\n%d\n" % idx)
        self.until(b"What index would you like to read? ")
        return self.until(b"Selection? ").strip().splitlines()[0].strip()


def blocks(hexstr):
    return [int(hexstr[i:i + 16], 16) for i in range(0, len(hexstr), 16)]


def main():
    c = Conn()
    flag_ct = c.retrieve(0)
    print("flag ct:", flag_ct, flush=True)

    ps = [int.from_bytes(os.urandom(8), "big") for _ in range(NPAIRS)]
    plain = []
    for p in ps:
        plain += [p, p ^ D]
    notes = []
    for i in range(0, len(plain), BLOCKS_PER_NOTE):
        notes.append("".join(f"{x:016x}" for x in plain[i:i + BLOCKS_PER_NOTE]))
    for i in range(0, len(notes), 16):
        c.store_many(notes[i:i + 16])
    ct = []
    for i in range(len(notes)):
        ct += blocks(c.retrieve(i + 1))
    print("collected", len(ct), "blocks", flush=True)

    c1 = np.array(ct[0::2], dtype=np.uint64)
    c2 = np.array(ct[1::2], dtype=np.uint64)
    got = recover_keys(c1, c2)
    keys = None
    for k0 in got[0]:
        cand = [k0] + [g[0] for g in got[1:]]
        if all(enc_block(x, cand) == y for x, y in zip(plain, ct)):
            keys = cand
            break
    if keys is None:
        print("no key option reproduces all pairs")
        return
    print("keys:", [f"{k:016x}" for k in keys])
    pt = b"".join(dec_block(b, keys).to_bytes(8, "big") for b in blocks(flag_ct))
    print("FLAG:", pt.rstrip(b"\0").decode(errors="replace"))


if __name__ == "__main__":
    main()
