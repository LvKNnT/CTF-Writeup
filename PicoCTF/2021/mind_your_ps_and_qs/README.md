# Mind your Ps and Qs Writeup

## Summary

Standard RSA with `e = 65537`, but the modulus has only 82 digits (about 270 bits). It can be factored directly.

Flag:

```text
academy{sma11_N_n0_g0od_a5fdb509}
```

## Triage

The `values` file gives `c`, `n` and `e`. The exponent is sound, so root and small-`d` attacks do not apply. The description asks "what about N?", and at 82 digits `n` is well within reach of a quadratic sieve.

## Solve Path

First attempts were too short: neither PARI nor FLINT finished within 100 seconds, and Fermat's method found nothing in three million steps, so the primes are not close together. With more time, Sage's quadratic sieve factored `n` in 6 minutes on one core:

```python
qsieve(n)
```

```text
[(2460411243986209591807298359973702975011, 1), (467982294375465765692231785555830876934747, 1)]
```

The solver stores this factor and checks it, sieving again only if `n` changes. Normal RSA decryption follows. The decrypted bytes come out reversed, starting with `}` and ending with `{ymedaca`, so the last step is `[::-1]`.

## Exploit

[`solve.sage`](solve.sage) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
sage solve.sage
```

Key helpers:

- `parse`: Read the `name: value` lines of the values file.
- `factor_modulus`: Return a prime factor of n, sieving only if the stored one does not fit.
- `attack`: n has only 82 digits, so it can simply be factored.

## Verification

```text
$ sage solve.sage
2460411243986209591807298359973702975011 467982294375465765692231785555830876934747
academy{sma11_N_n0_g0od_a5fdb509}
```

## Flag

```text
academy{sma11_N_n0_g0od_a5fdb509}
```

## Lessons Learned

- RSA strength depends on the size of `n`; 270 bits is minutes of work on a laptop.
- Balanced 40-digit primes call for a sieve, not ECM.
- If output looks scrambled but contains `}` first, try reversing it.
