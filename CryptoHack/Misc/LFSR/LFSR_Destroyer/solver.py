"""
Algebraic attack on the LFSR nonlinear filter generator.

f+1 has the unique degree-2 annihilator
   g = x2 + x5 + x0x1 + x0x2 + x0x5 + x1x2 + x1x4 + x1x5 + x2x4 + x4x5
Since keystream bit z = 1 ^ f, every bit with z==1 (=> f==0) gives g(taps)=0,
a degree-2 equation in the 128 initial state bits.  We linearize all degree<=2
monomials (128 linear + C(128,2)=8128 quadratic = 8256 unknowns) and solve the
homogeneous GF(2) system for the structured kernel vector -> the key.
"""
import numpy as np
import itertools

N_LFSR = 128
T = [0, 1, 2, 7]
P = [0, 16, 32, 64, 96, 127]
SKIP = 256

# annihilator g of (f+1):  g(taps)=0 whenever z==1
G_LIN = [2, 5]
G_QUAD = [(0, 1), (0, 2), (0, 5), (1, 2), (1, 4), (1, 5), (2, 4), (4, 5)]

# column layout: 0..127 = y_i ; 128.. = pairs (i<j) in np.triu order
TRIU = np.triu_indices(N_LFSR, k=1)            # arrays (rows, cols)
NPAIRS = TRIU[0].shape[0]                       # 8128
NCOLS = N_LFSR + NPAIRS                         # 8256
# map (i,j) i<j -> column index
PAIR_COL = {}
for idx in range(NPAIRS):
    PAIR_COL[(int(TRIU[0][idx]), int(TRIU[1][idx]))] = N_LFSR + idx


def state_taps_stream(n_out):
    """Yield, for each output clock after SKIP, the 6 tap vectors (each a length-128
    GF(2) vector over the initial state bits), as a (6,128) uint8 array."""
    S = np.eye(N_LFSR, dtype=np.uint8)          # S[i] = linear form of state bit i
    def shift(S):
        fb = (S[T[0]] ^ S[T[1]] ^ S[T[2]] ^ S[T[3]])
        return np.vstack([S[1:], fb[None, :]])
    for _ in range(SKIP):
        S = shift(S)
    for _ in range(n_out):
        taps = S[P]                              # (6,128) before shift
        yield taps
        S = shift(S)


def build_equation(taps):
    """Return a length-NCOLS uint8 row encoding g(taps)=0."""
    vlin = (taps[2] ^ taps[5]).astype(np.uint8)            # length 128
    Q = np.zeros((N_LFSR, N_LFSR), dtype=np.uint8)
    for a, b in G_QUAD:
        Q ^= np.outer(taps[a], taps[b])
    # y_i*y_i = y_i  -> diagonal folds into the linear part
    vlin ^= np.diag(Q)
    Pmat = Q ^ Q.T                                         # symmetric; upper tri = pair coeffs
    row = np.empty(NCOLS, dtype=np.uint8)
    row[:N_LFSR] = vlin & 1
    row[N_LFSR:] = Pmat[TRIU] & 1
    return row


def row_to_int(row):
    return int.from_bytes(np.packbits(row).tobytes(), "big")


def solve(keystream_bits, verbose=True):
    bits = keystream_bits
    rows = []
    taps_gen = state_taps_stream(len(bits))
    for k, taps in enumerate(taps_gen):
        if bits[k] == 1:                                   # f==0 -> g(taps)=0
            rows.append(row_to_int(build_equation(taps)))
    if verbose:
        print(f"[*] collected {len(rows)} equations for {NCOLS} unknowns")

    # GF(2) Gaussian elimination (RREF) on big-int rows.
    # bit position in the int: column c -> bit (NCOLS-1-c)  (np.packbits is big-endian)
    def colbit(c):
        return NCOLS - 1 - c
    pivot_row_for_col = {}                                 # col -> reduced row int
    rows = [r for r in rows if r]
    used = [False] * len(rows)
    # we eliminate column by column
    pivots = []
    cur = rows
    # Standard forward elimination producing a set of pivot rows in RREF.
    basis = []          # list of (pivot_col, row_int)
    for r in cur:
        # reduce r against current basis
        rr = r
        for pc, brow in basis:
            if (rr >> colbit(pc)) & 1:
                rr ^= brow
        if rr == 0:
            continue
        # find leading column (highest column index = lowest bit pos? we want smallest col)
        # pick the smallest column index present
        # find highest set bit -> corresponds to smallest column index
        hb = rr.bit_length() - 1
        pc = NCOLS - 1 - hb
        # back-reduce existing basis rows that have this column
        for i in range(len(basis)):
            if (basis[i][1] >> colbit(pc)) & 1:
                basis[i] = (basis[i][0], basis[i][1] ^ rr)
        basis.append((pc, rr))

    pivot_cols = set(pc for pc, _ in basis)
    rank = len(basis)
    free_cols = [c for c in range(NCOLS) if c not in pivot_cols]
    if verbose:
        print(f"[*] rank = {rank}, kernel dim = {len(free_cols)}")

    # Build kernel basis vectors; collect their degree-1 (columns 0..127) parts.
    # basis rows in RREF: pivot col pc, row expresses pc = sum of free cols in row.
    pivot_map = {pc: brow for pc, brow in basis}
    lin_parts = []
    for f in free_cols:
        # kernel vector: free var f =1, others free =0; pivot p = coeff of f in its row
        vec_lin = np.zeros(N_LFSR, dtype=np.uint8)
        if f < N_LFSR:
            vec_lin[f] ^= 1
        for pc, brow in basis:
            if (brow >> colbit(f)) & 1:
                if pc < N_LFSR:
                    vec_lin[pc] ^= 1
        if vec_lin.any():
            lin_parts.append(vec_lin)

    # The structured solution's linear part should be the unique nonzero pattern (up to
    # scalar). Collect distinct nonzero linear parts.
    uniq = []
    for v in lin_parts:
        if not any(np.array_equal(v, u) for u in uniq):
            uniq.append(v)
    if verbose:
        print(f"[*] distinct nonzero degree-1 kernel patterns: {len(uniq)}")
    return uniq, rank, len(free_cols)


if __name__ == "__main__":
    import sys, json
    from cipher import StreamCipher, key_int_to_bits, bits_to_key_int
    import os
    # self-test with a random key
    key = int.from_bytes(os.urandom(16), "big")
    kb = key_int_to_bits(key)
    sc = StreamCipher(kb)
    ks = sc.keystream_bits(2500 * 8)
    print(f"[*] true key = {key}")
    uniq, rank, kd = solve(ks)
    found = None
    for v in uniq:
        cand = bits_to_key_int(list(v))
        # verify
        sc2 = StreamCipher(key_int_to_bits(cand))
        ks2 = sc2.keystream_bits(len(ks))
        if ks2 == ks:
            found = cand
            break
    if found is not None:
        print(f"[+] RECOVERED key = {found}")
        print(f"[+] match = {found == key}")
    else:
        print("[-] no candidate verified")
        for v in uniq:
            print("   candidate:", bits_to_key_int(list(v)))
