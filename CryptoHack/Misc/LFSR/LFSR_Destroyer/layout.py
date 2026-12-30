"""Shared linearization layout + bit-packing helpers (must match precompute & solver)."""
import numpy as np

N_LFSR = 128
NPAIRS = N_LFSR * (N_LFSR - 1) // 2      # 8128
NCOLS = N_LFSR + NPAIRS                   # 8256
assert NCOLS % 64 == 0
W = NCOLS // 64                           # 129 uint64 words per row

TRIU = np.triu_indices(N_LFSR, k=1)       # column order for pair monomials

ALLONES = np.uint64(0xFFFFFFFFFFFFFFFF)
ONE = np.uint64(1)


def pack_row(row_u8):
    """uint8 row of length NCOLS (MSB-first) -> (W,) uint64 array (big-endian words)."""
    b = np.packbits(row_u8).tobytes()                 # NCOLS/8 bytes, MSB-first
    return np.frombuffer(b, dtype=">u8").astype(np.uint64)


def col_bit(c):
    """word index, in-word shift for column c (MSB-first within the big-endian word)."""
    return c // 64, np.uint64(63 - (c % 64))
