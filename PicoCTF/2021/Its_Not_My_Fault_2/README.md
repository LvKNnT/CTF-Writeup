# It's Not My Fault 2 Writeup

## Summary

Same interactive CRT-RSA service as part 1 ([`not_my_fault_again.py`](not_my_fault_again.py), `nc chatelaine.cylabacademy.net <port>`): it gives `n` and a clue `e`, and wants `p + q` in 15 minutes. The only change is `BITS = 36`, so the small CRT exponent `d_p ≤ 2³⁶` is now too large for a linear scan. It falls to a **baby-step/giant-step meet-in-the-middle** factorization, with the collision detected by multipoint-evaluating a product polynomial and taking a gcd.

Flag:

```text
academy{p0lyn0m14l_4r17hm371c_73chn1qu35_4r3_u53ful_1n_m4ny_f13ld5!!!}
```

## Triage

Identical to [part 1](../its_not_my_fault/README.md) except:

```python
get_clue(p, q, 36)     # was 20
```

So `d_p = random.randint(1, 2**36)`. As before, `e·d_p ≡ 1 (mod p−1)`, hence for `b = a^e`:

```
b^{d_p} = a^{e·d_p} ≡ a (mod p)
```

Part 1's loop over `2²⁰` candidates would now need `2³⁶ ≈ 6.9·10¹⁰` iterations — far too slow in 15 minutes. Time to meet in the middle.

## Solve Path

### Baby-step / giant-step split

Write `d_p = i·M + j` with `M = 2¹⁸`, so `i, j ∈ [0, 2¹⁸)`. The collision condition becomes:

```
b^{iM+j} ≡ a (mod p)   ⇔   b^{j} ≡ a·(b^{M})^{-i} (mod p)
```

- Baby values: `L_j = b^j mod n`, `j = 0 … M−1`  (M modular mults)
- Giant values: `R_i = a·(b^{M})^{-i} mod n`, `i = 0 … M−1`

For the true `(i, j)`: `L_j ≡ R_i (mod p)`, i.e. `p | (L_j − R_i)`.

### Detecting the collision mod an unknown p

`p` is unknown, so we can't hash values mod `p`. Instead, build the polynomial whose roots are the baby values and evaluate it at every giant point:

```
P(x) = ∏_j (x − L_j)      ⇒   P(R_i) = ∏_j (R_i − L_j)
```

If any `L_j ≡ R_i (mod p)`, then `p | P(R_i)`, so `gcd(P(R_i), n) = p`. Evaluating a degree-`2¹⁸` polynomial at `2¹⁸` points naively is `2³⁶` ops, so use **fast multipoint evaluation**: a subproduct tree over the giant points plus a remainder tree (both built from Sage/NTL polynomial arithmetic over `Z/nZ`).

```python
poly = prod(x - L_j for j in range(M))          # product (fast, ~9s)
# subproduct tree over the giant points R_i
level = [x - pt for pt in R]; tree = [level]
while len(level) > 1:
    level = [level[k]*level[k+1] for k in range(0, len(level), 2)]
    tree.append(level)
# remainder tree: push poly down, reducing mod each subtree product
cur = [poly % tree[-1][0]]
for depth in range(len(tree)-2, -1, -1):
    cur = [r % tree[depth][2*k+b] for k, r in enumerate(cur) for b in (0, 1)]
# leaves are P(R_i); gcd with n reveals p
```

Timing (1024-bit `n`, `M = 2¹⁸`): baby/giant ~0.5s, product poly ~9s, point tree ~8s, multipoint eval ~23s, gcd scan ~1s — about 40s total, comfortably inside the 15-minute window.

## Exploit

[`solve.py`](solve.py) runs under Sage (for fast `Z/nZ` polynomial arithmetic). It solves the PoW, reads `n` and `e`, performs the BSGS multipoint factorization, and sends `p + q`:

```bash
sage -python solve.py chatelaine.cylabacademy.net 23539
```

Key functions: `solve_pow` (MD5 suffix brute force), `recv_regex` (robust field reads), `factor` (baby/giant tables + product polynomial + remainder-tree multipoint evaluation + gcd).

## Verification

```text
$ sage -python solve.py chatelaine.cylabacademy.net 23539
PoW: prefix=80365 suffix=cb1cf4
n=1024 bits; BSGS factoring...
p+q computed
FLAG: academy{p0lyn0m14l_4r17hm371c_73chn1qu35_4r3_u53ful_1n_m4ny_f13ld5!!!}
```

Captured from the live instance.

## Flag

```text
academy{p0lyn0m14l_4r17hm371c_73chn1qu35_4r3_u53ful_1n_m4ny_f13ld5!!!}
```

## Lessons Learned

- A small CRT exponent that's too big to brute-force linearly still falls to baby-step/giant-step: split `d_p = iM + j` and search two `√`-sized halves.
- When the modulus `p` is unknown, detect a BSGS collision by making one side the roots of a polynomial and multipoint-evaluating at the other side, then `gcd` the results with `n` — no hashing mod `p` required.
- Fast multipoint evaluation (subproduct tree + remainder tree) turns a `2³⁶`-op evaluation into `~2¹⁸ polylog` — the flag spells out the point: polynomial arithmetic techniques are broadly useful.
