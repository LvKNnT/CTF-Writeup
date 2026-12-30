import re
import socket
import string
import sys

# Compress and Attack: server returns len(Salsa20(zlib.compress(flag + user_input))).
# Salsa20 is a stream cipher so ciphertext length == compressed length -> a CRIME
# compression oracle. Guess the flag byte-by-byte: when user_input = known + c and
# c is the real next flag char, "known+c" matches a longer prefix of the flag, so
# zlib emits fewer bytes. Pick the candidate giving the shortest length.
HOST, PORT = (sys.argv[1], int(sys.argv[2])) if len(sys.argv) > 2 else ("xebec.cylabacademy.net", 27871)
CHARSET = string.ascii_lowercase + string.digits + "_}" + string.ascii_uppercase + "{" + "!?.-@#$%&*+=()[]/:;,<>^~"
PROMPT = b"Enter your text to be encrypted: "


class Oracle:
    def __init__(self):
        self._connect()

    def _connect(self):
        self.s = socket.create_connection((HOST, PORT), timeout=30)
        self.s.settimeout(30)
        self._recv_until(PROMPT)

    def _recv_until(self, marker):
        buf = b""
        while marker not in buf:
            x = self.s.recv(65536)
            if not x:
                raise ConnectionError("closed")
            buf += x
        return buf

    def length(self, text):
        for _ in range(6):
            try:
                self.s.sendall(text.encode() + b"\n")
                buf = self._recv_until(PROMPT)
                nums = re.findall(rb"\n(\d+)\s*(?:\n|$)", buf)
                return int(nums[-1])
            except (ConnectionError, OSError):
                import time
                time.sleep(2)
                self._connect()
        raise RuntimeError("oracle unreachable")


def main():
    o = Oracle()
    known = sys.argv[3] if len(sys.argv) > 3 else "academy{"
    while True:
        # guard chars around the guess keep Huffman cost uniform and isolate the
        # LZ77 match-length effect of the single candidate char.
        best_c, best_len = None, None
        scores = {}
        for c in CHARSET:
            probe = known + c
            L = o.length(probe + probe)      # double -> amplify the match difference
            scores[c] = L
            if best_len is None or L < best_len:
                best_len, best_c = L, c
        # resolve ties deterministically: smallest length wins; among ties prefer the
        # first in CHARSET (handled by strict <).
        known += best_c
        print(f"known = {known!r}  (len {best_len})", flush=True)
        if best_c == "}":
            break
    print("FLAG:", known)


if __name__ == "__main__":
    main()
