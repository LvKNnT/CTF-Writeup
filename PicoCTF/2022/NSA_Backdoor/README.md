# NSA Backdoor Writeup

## Summary

The flag is an exponent: `c = 3^FLAG mod n`. The modulus is a product of two primes with smooth `p - 1`, so it can be factored and the discrete logarithm solved in small pieces.

Flag:

```text
academy{b3w4r3_0f_c0mp0s1t3_m0dul1_4014976d}
```

## Triage

`gen.py` uses the same smooth prime generator as Very Smooth, but the last lines differ:

```python
c = pow(3, FLAG, n)
```

Factoring `n` alone is not enough here; a discrete logarithm remains.

## Solve Path

### Stage 1: factor n

Pollard's p-1 works exactly as in Very Smooth.

### Stage 2: Pohlig-Hellman

Modulo `p`, the order of 3 divides `p - 1`, a product of small primes. For each prime `r`, raising both sides to `(p - 1) / r` leaves a logarithm in a group of order `r`, solved with baby-step giant-step in about `sqrt(r)` steps:

```python
k = (prime - 1) // r
dlog(pow(3, k, prime), pow(c, k, prime), r, prime)
```

The Chinese remainder theorem joins the residues. The flag is far shorter than 1024 bits, so the logarithm modulo one prime already determines it.

## Exploit

[`solve.py`](solve.py) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
python solve.py
```

Key helpers:

- `dlog`: Baby-step giant-step in a subgroup of small prime order.

## Verification

```text
$ python solve.py
academy{b3w4r3_0f_c0mp0s1t3_m0dul1_4014976d}
```

## Flag

```text
academy{b3w4r3_0f_c0mp0s1t3_m0dul1_4014976d}
```

## Lessons Learned

- A discrete logarithm is only as hard as the largest prime factor of the group order.
- A composite Diffie-Hellman modulus can hide a trapdoor for whoever knows its factors.
