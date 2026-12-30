"""Clean reimplementation of the challenge StreamCipher (no debug prints)."""

T = [0, 1, 2, 7]
P = [0, 16, 32, 64, 96, 127]
F = [[0,1,2,3],[0,1,2,4,5],[0,1,2,5],[0,1,2],[0,1,3,4,5],[0,1,3,5],[0,1,3],[0,1,4],[0,1,5],
     [0,2,3,4,5],[0,2,3],[0,3,5],[1,2,3,4,5],[1,2,3,4],[1,2,3,5],[1,2],[1,3,5],[1,3],[1,4],
     [1],[2,4,5],[2,4],[2],[3,4],[4,5],[4],[5]]
B = 1


class StreamCipher:
    def __init__(self, key, skip=-1):
        assert len(key) == 128
        self._s = list(key)
        if skip == -1:
            skip = 2 * len(key)
        for _ in range(skip):
            self._clock()

    def _clock(self):
        s = self._s
        x = [s[p] for p in P]
        fb = s[T[0]] ^ s[T[1]] ^ s[T[2]] ^ s[T[3]]
        self._s = s[1:] + [fb]
        out = B
        for m in F:
            p = 1
            for v in m:
                p &= x[v]
            out ^= p
        return out

    def keystream_bits(self, n):
        return [self._clock() for _ in range(n)]

    def encrypt(self, data):
        c = []
        for p in data:
            b = 0
            for _ in range(8):
                b = (b << 1) | self._clock()
            c.append(p ^ b)
        return bytes(c)


def key_int_to_bits(k):
    return list(map(int, f"{k:0128b}"))


def bits_to_key_int(bits):
    return int("".join(str(b) for b in bits), 2)
