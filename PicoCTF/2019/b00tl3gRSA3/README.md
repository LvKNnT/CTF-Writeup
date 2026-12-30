# b00tl3gRSA3 Writeup

## Summary

An RSA service (`nc chatelaine.cylabacademy.net <port>`) prints `c`, `n`, `e=65537`, with the hint "Why use p and q when I can use more?". The modulus is multi-prime — a product of many small primes — so it factors instantly. With all primes known, `φ(n)` and `d` follow and the ciphertext decrypts.

Flag:

```text
academy{too_many_fact0rs_4434476}
```

## Triage

The banner gives `c`, `n` (~362 bits), and `e = 65537`. The hint and the modest modulus size point to multi-prime RSA: instead of two ~181-bit primes, `n` is a product of many ~34-bit primes, each trivially findable.

## Solve Path

Factor `n` (PARI does it in under a second — here 34 distinct ~34-bit primes), then compute Euler's totient as the product over the prime powers and invert `e`:

```python
phi = 1
for p, k in factor(Integer(n)):
    p = int(p)
    phi *= (p - 1) * p ** (int(k) - 1)
d = pow(e, -1, phi)
m = pow(c, d, n)
```

```text
factored in 0.7s: 34 primes, e.g. 8742617069, 9039679741, ... 16020484873
```

Note: Python's `sympy.factorint` stalled on this (it is slow to pull many medium factors), while PARI via Sage factored it immediately — so the solver runs under Sage.

## Exploit

[`solve.py`](solve.py) connects, parses `c, n, e`, factors `n` with PARI, builds `φ`, and decrypts. Run it under Sage (WSL, `sage` conda env):

```bash
sage -python solve.py chatelaine.cylabacademy.net 23884
```

## Verification

```text
$ sage -python solve.py chatelaine.cylabacademy.net 23884
academy{too_many_fact0rs_4434476}
```

Captured from the live instance during this session.

## Flag

```text
academy{too_many_fact0rs_4434476}
```

## Lessons Learned

- Multi-prime RSA is only as strong as its smallest primes: many ~34-bit factors make `n` factor in milliseconds regardless of its total bit length.
- `φ(n)` for a multi-prime modulus is `∏ p_i^{k_i-1}(p_i − 1)` over its prime-power factorization.
- Pick the right tool: PARI's factoring (via Sage) crushed a case where `sympy.factorint` hung — for medium factors, general-purpose ECM/MPQS implementations matter.
