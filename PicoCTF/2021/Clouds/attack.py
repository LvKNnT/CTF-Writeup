"""Differential key recovery for the Clouds (Nimbus-style) cipher.

Round: r ^= k ; r = rev64(r) ; r = r * (k | 1) mod 2^64.
Differential D = 0x7FFFFFFFFFFFFFFE: xor and rev keep it; for an odd input x,
x ^ D == 2^63 - x, so multiplying by an odd key maps it to (xK) ^ D. So D passes
each round with probability 1/2 (input to the multiply must be odd).

Peel rounds from the end. With r rounds left, a pair (C, C') whose characteristic
holds through the first r-1 rounds has multiply-input difference D in round r, so
  (C * b) ^ (C' * b) == D,  b = (k_r | 1)^-1.
Low t bits of that only depend on low t bits of b: recover b bit by bit, keeping
a beam of candidates ranked by how many pairs satisfy the low-bit condition.
"""
import numpy as np

MASK = (1 << 64) - 1
D = 0x7FFFFFFFFFFFFFFE
BEAM = 48


def rev64(x):
    return int(format(x, "064b")[::-1], 2)


def enc_block(x, keys):
    for k in keys:
        x = (rev64(x ^ k) * (k | 1)) & MASK
    return x


def dec_block(c, keys):
    for k in reversed(keys):
        c = rev64((c * pow(k | 1, -1, 1 << 64)) & MASK) ^ k
    return c


def rev_np(a):
    a = a.copy()
    for s, m in ((1, 0x5555555555555555), (2, 0x3333333333333333), (4, 0x0F0F0F0F0F0F0F0F),
                 (8, 0x00FF00FF00FF00FF), (16, 0x0000FFFF0000FFFF)):
        m = np.uint64(m); s = np.uint64(s)
        a = ((a >> s) & m) | ((a & m) << s)
    return (a >> np.uint64(32)) | (a << np.uint64(32))


def recover_mult_inverse(c1, c2):
    """Return (b, count) where b = (k|1)^-1 for the outermost remaining round."""
    cands = [1]
    for t in range(1, 64):
        mask = np.uint64((1 << (t + 1)) - 1)
        dm = np.uint64(D) & mask
        scored = []
        for b in cands:
            for bit in (0, 1):
                nb = b | (bit << t)
                bb = np.uint64(nb)
                cnt = int(np.count_nonzero((((c1 * bb) ^ (c2 * bb)) & mask) == dm))
                scored.append((cnt, nb))
        scored.sort(reverse=True)
        cands = [nb for _, nb in scored[:BEAM]]
    best = cands[0]
    bb = np.uint64(best)
    cnt = int(np.count_nonzero(((c1 * bb) ^ (c2 * bb)) == np.uint64(D)))
    return best, cnt


def peel(c1, c2, b, k):
    """Undo one round (multiply by b, reverse, xor k) on numpy arrays."""
    bb = np.uint64(b); kk = np.uint64(k)
    return rev_np(c1 * bb) ^ kk, rev_np(c2 * bb) ^ kk


def recover_keys(c1, c2, rounds=5, verbose=True):
    """c1, c2: numpy uint64 ciphertexts of pairs (P, P ^ D). Returns list of key
    candidate lists [round1..roundR], each round having the two lsb options."""
    with np.errstate(over="ignore"):
        keys_rev = []
        for r in range(rounds, 0, -1):
            b, cnt = recover_mult_inverse(c1, c2)
            a = pow(b, -1, 1 << 64)
            if verbose:
                print(f"round {r}: k|1 = {a:016x}  (pairs matching: {cnt}/{len(c1)})", flush=True)
            # Bit 63 of b (so of a) and the lsb of k are not fixed by the differential:
            # both pair members have the same parity, so they flip together. Try all 4
            # and keep the one under which the next round recovers the most pairs.
            opts = [(a ^ hi) & ~1 | lo for hi in (0, 1 << 63) for lo in (0, 1)]
            if r > 1:
                best = None
                for k in opts:
                    bk = pow(k | 1, -1, 1 << 64)
                    n1, n2 = peel(c1, c2, bk, k)
                    _, nc = recover_mult_inverse(n1, n2)
                    if verbose:
                        print(f"    option k={k:016x}: next-round pairs {nc}", flush=True)
                    if best is None or nc > best[0]:
                        best = (nc, k, n1, n2)
                _, k, c1, c2 = best
                keys_rev.append([k])
            else:
                keys_rev.append(opts)
        return list(reversed(keys_rev))


def recover_mult_inverse_quick(c1, c2, bits=16):
    """Cheap score of how well the next round's low bits fit (for lsb choice)."""
    cands = [1]
    best_cnt = 0
    for t in range(1, bits):
        mask = np.uint64((1 << (t + 1)) - 1)
        dm = np.uint64(D) & mask
        scored = []
        for b in cands:
            for bit in (0, 1):
                nb = b | (bit << t)
                bb = np.uint64(nb)
                scored.append((int(np.count_nonzero((((c1 * bb) ^ (c2 * bb)) & mask) == dm)), nb))
        scored.sort(reverse=True)
        cands = [nb for _, nb in scored[:8]]
        best_cnt = scored[0][0]
    return cands[0], best_cnt


if __name__ == "__main__":
    import os
    import random
    import time
    keys = [int.from_bytes(os.urandom(8), "big") for _ in range(5)]
    N = 2048
    ps = [random.getrandbits(64) for _ in range(N)]
    c1 = np.array([enc_block(p, keys) for p in ps], dtype=np.uint64)
    c2 = np.array([enc_block(p ^ D, keys) for p in ps], dtype=np.uint64)
    t0 = time.time()
    got = recover_keys(c1, c2)
    print("time", round(time.time() - t0, 1), "s")
    ok = False
    for k0 in got[0]:
        cand = [k0] + [g[0] for g in got[1:]]
        if all(enc_block(p, cand) == enc_block(p, keys) for p in ps[:4]):
            ok = True
            print("recovered keys match (as a cipher):", cand == keys)
    print("SIM OK" if ok else "SIM FAILED", "true keys:", [hex(k) for k in keys])
