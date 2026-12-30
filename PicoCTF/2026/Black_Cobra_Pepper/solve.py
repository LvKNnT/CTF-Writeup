from pathlib import Path

HERE = Path(__file__).parent

# Without SubBytes every round is linear, so C1 ^ C2 = L(P1 ^ P2) and the key drops out.
P1 = bytes.fromhex("72616e646f6d64617461313131313131")
C1, C2 = (bytes.fromhex(l) for l in (HERE / "output.txt").read_text().split())


def gmul(a, b):
    p = 0
    while b:
        if b & 1:
            p ^= a
        a = a << 1 ^ (0x11B if a & 0x80 else 0)
        b >>= 1
    return p


def inv_shift_rows(s):
    return bytes(s[(c - r) % 4 * 4 + r] for c in range(4) for r in range(4))


def inv_mix_columns(s):
    coef = (14, 11, 13, 9)
    out = []
    for c in range(4):
        col = s[4 * c:4 * c + 4]
        for r in range(4):
            v = 0
            for j in range(4):
                v ^= gmul(col[j], coef[(j - r) % 4])
            out.append(v)
    return bytes(out)


d = bytes(a ^ b for a, b in zip(C1, C2))
d = inv_shift_rows(d)                      # round 10
for _ in range(9):                         # rounds 9..1
    d = inv_shift_rows(inv_mix_columns(d))
pt = bytes(a ^ b for a, b in zip(d, P1))
print(pt.hex(), pt)
