# Sum-O-Primes Writeup

## Summary

RSA where the sum of the primes is published along with their product. Two equations in two unknowns give the factorisation.

Flag:

```text
academy{pl33z_n0_g1v3_c0ngru3nc3_0f_5qu4r35_2d179eaa}
```

## Triage

`gen.py` prints `x = p + q` as well as `n = p * q` and `c`, all in hexadecimal.

## Solve Path

`p` and `q` are the roots of `t^2 - x*t + n`, whose discriminant is a perfect square:

```python
diff = isqrt(x * x - 4 * n)      # p - q
p, q = (x + diff) // 2, (x - diff) // 2
```

Normal RSA decryption follows. The sum also gives `phi(n) = n - x + 1` directly, without factoring.

## Exploit

[`solve.py`](solve.py) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
python solve.py
```

## Verification

```text
$ python solve.py
academy{pl33z_n0_g1v3_c0ngru3nc3_0f_5qu4r35_2d179eaa}
```

## Flag

```text
academy{pl33z_n0_g1v3_c0ngru3nc3_0f_5qu4r35_2d179eaa}
```

## Lessons Learned

- `p + q`, `p - q` and `phi(n)` are each as sensitive as the primes themselves.
