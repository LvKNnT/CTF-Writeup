# rsa-pop-quiz Writeup

## Summary

An interactive "pop quiz" (`nc <host> <port>`) presents a series of RSA problems. Each gives some RSA values (`p`, `q`, `n`, `e`, `d`, `phi`, `plaintext`, `ciphertext`) and asks whether a target quantity is **possible AND feasible** to compute; if yes, answer `Y` then send the value, else `N`. Answer every problem correctly and the final plaintext decodes (hex → ASCII) to the flag.

Flag:

```text
academy{wA8_th4t$_ill3aGal..o73e0c01c}
```

## Triage

```text
#### NEW PROBLEM ####
p : 76753
q : 60413
##### PRODUCE THE FOLLOWING ####
n
IS THIS POSSIBLE and FEASIBLE? (Y/N):
```

The whole challenge is understanding which RSA values can be derived from which, and — crucially — the difference between *possible* and *feasible*: factoring a large `n` is mathematically possible but **not feasible**, so the answer is `N`.

## Solve Path

### Derivation fixpoint

The solver parses the given values, then derives everything obtainable, to a fixpoint:

- `n = p·q`; `q = n/p`, `p = n/q`
- `phi = (p-1)(q-1)`
- recover `p,q` from `n` and `phi` via the quadratic `x² − (n−phi+1)x + n = 0`
- `d = e⁻¹ mod phi`; `e = d⁻¹ mod phi`
- factor a **small** `n` (≤ ~60 bits) to get `p,q`

```python
if n and phi and "p" not in v:                  # p,q from n, phi
    s = n - phi + 1; disc = s*s - 4*n
    r = isqrt(disc)
    if r*r == disc: v["p"], v["q"] = (s+r)//2, (s-r)//2
if e and phi: v["d"] = pow(e, -1, phi)
```

### Possible vs feasible

- Asked for `p` given only a large `n`: possible but not feasible → **N**.
- Asked for `plaintext` given only `c, e, n` (large, no private key): not feasible → **N**.
- Asked for `plaintext` given `p, n, e, c`: derive `q=n/p → phi → d`, then `m = c^d mod n` → **Y**.

Two bugs surfaced and were fixed while running live: the `plaintext` case initially ignored a given `p` (so it couldn't derive `d`), and a key-name mismatch (`ciphertext` value read as `c`).

### Flag

The final problem's recovered plaintext, converted hex → ASCII, is the flag:

```python
m = 12398954807676569242017981049973013411282548937863661020322858792013936854680410434378490749
bytes.fromhex(format(m, "x")).decode()   # -> academy{wA8_th4t$_ill3aGal..o73e0c01c}
```

## Exploit

[`solve.py`](solve.py) connects, parses each problem, and answers via the derivation logic:

```bash
python solve.py chatelaine.cylabacademy.net <port>
```

Key functions: `derive` (RSA-value fixpoint), `compute` (decide Y/N + value for the target), `small_factor` (Pollard rho for small `n`), and the main loop that reads problems, answers Y/N, and sends values.

## Verification

```text
[target='n' -> Y 4636878989]            Outstanding move!!!
[target='q' -> Y 93089]                 Outstanding move!!!
[target='p' -> N ]                      Outstanding move!!!
[target='totient(n)' -> Y 836623060]    Outstanding move!!!
[target='ciphertext' -> Y ...]          Outstanding move!!!
[target='plaintext' -> N ]              Outstanding move!!!
[target='d' -> Y ...]                   Outstanding move!!!
[target='plaintext' -> Y ...]           Outstanding move!!!
"If you convert the last plaintext to a hex number, then ascii, you'll find what you need! ;)"
-> academy{wA8_th4t$_ill3aGal..o73e0c01c}
```

## Flag

```text
academy{wA8_th4t$_ill3aGal..o73e0c01c}
```

## Lessons Learned

- RSA value interdependence: `(p,q) ⇒ n, phi ⇒ d`; and `(n, phi)` alone recovers the factorization via a quadratic — knowing the totient is equivalent to knowing the private key.
- Security rests on *feasibility*: factoring a large modulus (or decrypting without the private key) is possible in principle but computationally infeasible — so the correct answer is "no".
- Given any one of `p`, a small `n`, or `phi` alongside `n`, the whole private key falls out; RSA leaks nothing only when you have just the public key and a hard-to-factor modulus.
