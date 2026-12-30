import re
import socket
import string
import sys

# Scrambled RSA
# - The flag "ciphertext" is ~27 RSA blocks concatenated (8321 digits vs ~308 per
#   block under the 1024-bit n), i.e. one block per flag character.
# - Encryption is deterministic, but the same input encrypts differently each time:
#   the blocks are concatenated in a random (shuffled) order.
# - "aaaa" contains E("a") only once: block i depends on the characters before it.
# So keep the exact block strings already explained by the known prefix. For a
# candidate c, E(known + c) = those blocks + exactly one new block, in random order.
# Remove the known blocks; what is left is the new block. flag[i] = c iff that block
# occurs in the flag ciphertext. The key is per connection, so use one connection.
sys.set_int_max_str_digits(0)
HOST, PORT = sys.argv[1], int(sys.argv[2])
CHARSET = "_{}" + string.ascii_lowercase + string.digits + string.ascii_uppercase + "!@#$%^&*()-+=?.,:;'\"<>/\\|~`[] "
PROMPT = b"encrypt whatever you give me:"


class Conn:
    def __init__(self):
        self.s = socket.create_connection((HOST, PORT), timeout=20)
        self.s.settimeout(20)
        self.flag = re.search(r"flag:\s*(\d+)", self._recv()).group(1)

    def _recv(self):
        buf = b""
        while PROMPT not in buf:
            x = self.s.recv(65536)
            if not x:
                raise ConnectionError("closed")
            buf += x
        return buf.decode(errors="replace")

    def enc(self, p):
        self.s.sendall(p.encode() + b"\n")
        return re.search(r"Here you go:\s*(\d+)", self._recv()).group(1)


def new_block(full, known_blocks):
    rest = full
    for b in known_blocks:
        if b not in rest:
            return None
        rest = rest.replace(b, "", 1)
    return rest


def main():
    c = Conn()
    flag_ct = c.flag
    known, blocks = "", []
    while True:
        found = None
        for ch in CHARSET:
            blk = new_block(c.enc(known + ch), blocks)
            if blk and blk in flag_ct:
                found = (ch, blk)
                break
        if found is None:
            print("no candidate at position", len(known), flush=True)
            break
        known += found[0]
        blocks.append(found[1])
        print(f"[{len(known) - 1}] {found[0]!r} -> {known}", flush=True)
        if found[0] == "}":
            break
    covered = flag_ct
    for b in blocks:
        covered = covered.replace(b, "", 1)
    print("unexplained flag digits:", len(covered))
    print("FLAG:", known)


if __name__ == "__main__":
    main()
