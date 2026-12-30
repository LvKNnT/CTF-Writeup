# LFSR_Destroyer — Writeup

Crypto / Misc — **nonlinear filter generator**, broken by an **algebraic attack**
(Meier–Pasalic–Carlet) using a degree-2 annihilator of the filter function.

---

## 1. The challenge

Server (`13404_…py` + `local_utils/listener.py`) is a JSON-over-TCP service. On
each connection it picks a fresh random 128-bit key and exposes two options:

- `encrypt`  — XOR your hex plaintext with the keystream (up to `LIMIT = 2500` bytes total).
- `get_flag` — returns the flag iff you send back the integer key.

The keystream comes from a `StreamCipher`:

- **State**: 128-bit LFSR `s`, initial state = the key (`s[0]` = MSB).
- **Feedback** (taps `T = [0,1,2,7]`): on each clock the new last bit is
  `s[0]^s[1]^s[2]^s[7]`, and the register shifts left.
- **Filter taps** `P = [0,16,32,64,96,127]`: 6 state bits `x0..x5` are read
  *before* the shift.
- **Output bit** = `b ^ f(x0..x5)` with constant `b = 1` and `f` a degree-5
  Boolean function given by the monomial list `_f`.
- **Warm-up**: `skip = 2*128 = 256` clocks are discarded before output.

So it is a textbook *filter generator*: linear LFSR + fixed nonlinear filter `f`.

Two PDFs are dropped as hints:
- Golić–Clark–Dawson, *Generalized Inversion Attack* — cost ≈ `2^M`, here
  `M = γ_n − γ_1 = 127 − 0 = 127` → **infeasible**.
- Meier–Pasalic–Carlet, *Algebraic attacks and decomposition of Boolean
  functions* → **the intended path**.

---

## 2. Key idea: algebraic immunity of the filter

Each keystream bit is `z = 1 ⊕ f(x)`. With the LFSR being linear, every tap
`x_i` at time `t` is a fixed **linear form** in the 128 unknown initial-state
bits. So each keystream bit yields one polynomial equation in those 128 unknowns,
of degree = `deg f = 5`. Degree-5 linearization needs `~C(128,5) ≈ 2.7e8`
monomials → hopeless.

The fix is the **algebraic attack**: find a low-degree *annihilator*.
Computing over GF(2) (`ai_check.py`) gives the **algebraic immunity = 2**:

- `f` has **no** degree-1 or degree-2 annihilator.
- `f+1` has **exactly one** degree-2 annihilator:

```
g = x2 + x5 + x0x1 + x0x2 + x0x5 + x1x2 + x1x4 + x1x5 + x2x4 + x4x5
```

`g·(f+1) = 0` means `g(x) = 0` whenever `f(x) = 0`. Since `z = 1 ⊕ f`:

> **For every keystream bit with `z = 1` (⇒ `f = 0`), we get `g(taps) = 0`,
> a degree-2 equation in the initial state.**

(`z = 0` bits would need a degree-3 annihilator of `f`; we just discard them.)

### Why the data limit is exactly 2500 bytes
- Degree-≤2 monomials in 128 vars: `128 + C(128,2) = 8256` unknowns.
- `LIMIT = 2500` bytes = `20000` keystream bits; `f` is balanced, so `~10000`
  have `z = 1` → `~10000` degree-2 equations > 8256 unknowns. Just enough.
- A degree-3 attack (350k+ monomials) would need far more data than allowed —
  the cap is tuned to force the degree-2 solution.

---

## 3. The attack

1. Send `encrypt` with plaintext `00 * 2500`; the ciphertext **is** the keystream.
2. Model the LFSR symbolically: state-bit `i` starts as unit vector `e_i`; clock
   it through the 256-skip and then each output step, recording the six tap
   linear-forms `l_0..l_5` (each a vector in `GF(2)^128`).
3. For each bit with `z = 1`, substitute `x_i = l_i` into `g` and **linearize**:
   - linear part `l_2 ⊕ l_5` (plus the diagonals of the quadratic terms, since
     `y_i² = y_i`);
   - quadratic part `Σ l_a ⊗ l_b` over `g`'s quadratic pairs → coefficients of
     the pair-monomials `y_i y_j`.
   This gives one row over the 8256 monomial columns.
4. Solve the homogeneous GF(2) system. Expected result: **rank 8255, kernel
   dim 1**; the unique non-zero kernel vector's degree-1 part is the key.
5. Reconstruct the integer key and send `get_flag` **on the same connection**
   (the key is re-randomised per connection).

Verified end-to-end locally: `rank = 8255, kernel_dim = 1`, key recovered exactly.

---

## 4. Performance (the 15-second timeout)

The "original" server has `TIMEOUT = 15` s, and the whole
collect → solve → submit must happen in one connection. Two engineering moves:

- **Precompute the equation rows offline.** A row depends only on the LFSR taps
  (key-independent); only *which* rows are kept (`z = 1`) depends on the
  keystream. So all 20000 candidate rows are built once into `rows.npy`.
- **Bit-packed `uint64` GF(2) elimination** (not Python big-ints): sparse
  fancy-indexed XOR (only touch rows carrying the pivot bit) + periodic dropping
  of zeroed rows so the working matrix shrinks. (First naive version was 19 s;
  this brings it down. If still marginal, M4RI in Sage solves it sub-second.)

---

## 5. Files

| File | Purpose |
|------|---------|
| `13404_…py` | Original challenge (with extra debug prints added for analysis). |
| `local_utils/listener.py` | CryptoHack-style JSON/TCP server harness. |
| `ai_check.py` | Computes the filter's annihilators / algebraic immunity (= 2). |
| `cipher.py` | Clean reimplementation of `StreamCipher` (no debug prints). |
| `layout.py` | Linearization layout (8256 cols) + bit-packing helpers. |
| `solver.py` | Reference attack: builds equations, big-int nullspace (slow, clear). |
| `precompute.py` | Builds the key-independent `rows.npy` (run once, offline). |
| `solver_fast.py` | Fast solve: load `rows.npy`, select `z=1`, packed REF, recover key. |
| `pwn.py` | End-to-end exploit: one connection, collect → `solve_fast` → `get_flag`. |

## 6. How to run

```bash
# one-time, offline (slow is fine) -> rows.npy
python precompute.py

# sanity/benchmark on a random local key
python solver_fast.py

# against the live server (collect + solve + get_flag in one connection)
python pwn.py HOST PORT
```

Requires `numpy`. The annihilator `g` and the degree-2 linearization are the
whole trick; everything else is plumbing and speed.
