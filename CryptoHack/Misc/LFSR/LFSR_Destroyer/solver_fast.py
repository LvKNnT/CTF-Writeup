"""
Fast algebraic-attack solve using precomputed rows + bit-packed GF(2) elimination.

solve_fast(ks_bits) -> list of candidate keys (ints), best-effort (kernel dim
should be 1, giving a single candidate).
"""
import os
import numpy as np
from layout import N_LFSR, NCOLS, W, ONE, col_bit

_ROWS = None


def _load_rows():
    global _ROWS
    if _ROWS is None:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rows.npy")
        _ROWS = np.load(path)
    return _ROWS


def _ref(M):
    """REF over GF(2). Returns (M, pivot_cols, free_cols). Pivot rows are M[0:rank].

    Only XORs rows that carry the pivot bit, and periodically drops rows that have
    collapsed to zero so the working set shrinks as elimination proceeds.
    """
    pivot_cols = []
    free_cols = []
    row = 0
    next_compact = 512
    for c in range(NCOLS):
        if row >= M.shape[0]:
            free_cols.append(c)
            continue
        w, bit = col_bit(c)
        colbits = (M[row:, w] >> bit) & ONE
        nz = np.nonzero(colbits)[0]
        if nz.size == 0:
            free_cols.append(c)
            continue
        pr = row + int(nz[0])
        if pr != row:
            M[[row, pr]] = M[[pr, row]]
        # eliminate bit c only from the rows below that actually carry it
        sub = (M[row + 1:, w] >> bit) & ONE
        sel = np.nonzero(sub)[0]
        if sel.size:
            M[row + 1 + sel] ^= M[row]
        pivot_cols.append(c)
        row += 1
        if c >= next_compact:
            tail = M[row:]
            keep = np.any(tail, axis=1)
            if not keep.all():
                M = np.concatenate([M[:row], tail[keep]], axis=0)
            next_compact += 512
    return M, pivot_cols, free_cols


def _popcount_parity(words):
    p = 0
    for x in words.tolist():
        p ^= bin(x).count("1") & 1
    return p


def _kernel_vector(M, pivot_cols, free_col):
    """Back-substitute one kernel vector with x[free_col]=1, others-free=0."""
    x = np.zeros(W, dtype=np.uint64)
    fw, fb = col_bit(free_col)
    x[fw] |= (ONE << fb)
    for i in range(len(pivot_cols) - 1, -1, -1):
        pc = pivot_cols[i]
        if _popcount_parity(M[i] & x):
            w, bit = col_bit(pc)
            x[w] |= (ONE << bit)
    return x


def _x_to_key_bits(x):
    bits = []
    for c in range(N_LFSR):
        w, bit = col_bit(c)
        bits.append(int((x[w] >> bit) & ONE))
    return bits


def solve_fast(ks_bits):
    rows = _load_rows()
    n = min(len(ks_bits), rows.shape[0])
    sel = np.fromiter((ks_bits[k] == 1 for k in range(n)), dtype=bool, count=n)
    M = rows[:n][sel].copy()                            # equations from z==1 bits
    M, pivot_cols, free_cols = _ref(M)
    cands = []
    for f in free_cols:
        x = _kernel_vector(M, pivot_cols, f)
        bits = _x_to_key_bits(x)
        if any(bits):
            cands.append(int("".join(map(str, bits)), 2))
    # dedup, preserve order
    seen = set(); out = []
    for c in cands:
        if c not in seen:
            seen.add(c); out.append(c)
    return out, len(pivot_cols), len(free_cols)


if __name__ == "__main__":
    import time
    from cipher import StreamCipher, key_int_to_bits
    key = int.from_bytes(os.urandom(16), "big")
    sc = StreamCipher(key_int_to_bits(key))
    ks = sc.keystream_bits(2500 * 8)
    t0 = time.time()
    cands, rank, kd = solve_fast(ks)
    dt = time.time() - t0
    print(f"[*] true key  = {key}")
    print(f"[*] rank={rank} kernel_dim={kd} solve_time={dt:.2f}s candidates={len(cands)}")
    ok = key in cands
    print(f"[{'+' if ok else '-'}] recovered match = {ok}")
    if not ok:
        for c in cands:
            print("   cand:", c)
