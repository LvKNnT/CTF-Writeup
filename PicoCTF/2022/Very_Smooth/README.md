# Very Smooth Writeup

## Summary

A 2048-bit RSA modulus whose primes were built so that `p - 1` has only small factors. Pollard's p-1 method factors it in seconds.

Flag:

```text
academy{p0ll4rd_f4ct0r1z4at10n_FTW_48d4cbdf}
```

## Triage

`get_smooth_prime` in `gen.py` multiplies many 16-bit primes (17-bit for `q`) and adds 1. The result is a large prime `p` with a very smooth `p - 1`.

## Solve Path

If `E` is a multiple of `p - 1`, then `a^E = 1 mod p`, and `gcd(a^E - 1, n)` reveals `p`. Raising `a` to every small prime in turn builds such an `E`:

```python
for r in primerange(2, 1 << 20):
    a = pow(a, r, n)
    g = gcd(a - 1, n)
    if 1 < g < n:
        break
```

The split occurs at 65371, the largest factor of `p - 1`. The factors of `q - 1` are one bit larger, which is why the two primes separate instead of appearing together.

## Exploit

[`solve.py`](solve.py) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
python solve.py
```

## Verification

```text
$ python solve.py
split after prime 65371
academy{p0ll4rd_f4ct0r1z4at10n_FTW_48d4cbdf}
```

## Flag

```text
academy{p0ll4rd_f4ct0r1z4at10n_FTW_48d4cbdf}
```

## Lessons Learned

- Large primes are not enough; `p - 1` must have a large factor too.
- Checking the GCD at every step prevents overshooting to `g = n`.
