# ClusterRSA Writeup

## Summary

Multi-prime RSA. The modulus has 100 digits but is the product of four 25-digit primes, which the elliptic curve method finds quickly.

Flag:

```text
academy{mul71_rsa_e3dfe4d9}
```

## Triage

`message.txt` gives `n`, `e = 65537` and `ct`. A two-prime modulus of this size would call for a sieve, but the description says things are "more crowded than usual", suggesting more than two primes.

## Solve Path

ECM's cost depends on the size of the factor rather than of `n`, so it suits this case. GMP-ECM with `B1 = 50000` finds a 25-digit factor in seconds, and the solver repeats until everything left is prime:

```bash
echo "$n" | ecm -one -c 20 50000
```

The four primes share their leading digits (`9671406556917033397...` and `...398...`), which is the cluster in the title. With `k` primes the totient is the product of all `p_i - 1`:

```python
phi = prod(p - 1 for p in primes)
```

## Exploit

[`solve.py`](solve.py) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
python solve.py
```

Key helpers:

- `split`: Factor n with GMP-ECM; the prime factors are only about 25 digits.

## Verification

```text
$ python solve.py
[9671406556917033398454847, 9671406556917033398314601, 9671406556917033398439721, 9671406556917033397931773]
academy{mul71_rsa_e3dfe4d9}
```

## Flag

```text
academy{mul71_rsa_e3dfe4d9}
```

## Lessons Learned

- More primes in an RSA modulus of fixed size make each one smaller and easier to find.
- Use ECM when factors may be small, and a sieve when they are balanced.
