"""
Precompute all (key-independent) equation rows, one per output clock.

The equation for clock k encodes g(taps_k)=0 in the degree<=2 monomials of the
initial state.  taps_k depends only on the LFSR structure, not the key, so this
can be done once offline.  At attack time we just pick the rows where z_k==1.

Output: rows.npy  ->  uint64 array of shape (N_OUT, W)
"""
import numpy as np
from solver import state_taps_stream, build_equation
from layout import pack_row, W

N_OUT = 2500 * 8     # 20000 keystream bits available (LIMIT=2500 bytes)


def main():
    rows = np.empty((N_OUT, W), dtype=np.uint64)
    for k, taps in enumerate(state_taps_stream(N_OUT)):
        rows[k] = pack_row(build_equation(taps))
        if (k + 1) % 2000 == 0:
            print(f"  built {k+1}/{N_OUT}")
    np.save("rows.npy", rows)
    print(f"[+] saved rows.npy  shape={rows.shape}  ({rows.nbytes/1e6:.1f} MB)")


if __name__ == "__main__":
    main()
