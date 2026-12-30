# Small Trouble Writeup

## Summary

RSA with a 2096-bit modulus and a private exponent of only 256 bits. Wiener's attack recovers `d` from the public key.

Flag:

```text
academy{sm4ll_d_073cf0e5}
```

## Triage

`encryption.py` picks `d` first and derives `e` from it:

```python
d = getPrime(256)
e = inverse(d, phi)
```

The public exponent is therefore as large as `n`, a visible sign of a small `d`.

## Solve Path

From `e*d = 1 + k*phi(n)` it follows that `e/n` is very close to `k/d`. When `d` is below about `n^(1/4) / 3`, `k/d` is a convergent of the continued fraction of `e/n`. Here the limit is about 522 bits, so 256 is well inside.

The solver computes only the denominators and tests each one by decrypting:

```python
while b:
    q, (a, b) = a // b, (b, a % b)
    d0, d1 = d1, q * d1 + d0
```

## Exploit

[`solve.py`](solve.py) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
python solve.py
```

## Verification

```text
$ python solve.py
256 bit d
academy{sm4ll_d_073cf0e5}
```

## Flag

```text
academy{sm4ll_d_073cf0e5}
```

## Lessons Learned

- An unusually large `e` signals a small `d`.
- Never choose `d` for speed; use the CRT instead.
