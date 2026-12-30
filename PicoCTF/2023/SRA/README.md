# SRA Writeup

## Summary

An RSA service (`nc chatelaine.cylabacademy.net <port>`) prints the ciphertext `anger = m^e mod n` and the **private exponent** `envy = d`, then asks you to type the plaintext `pride` (16 random alphanumeric characters). It never reveals the modulus `n`. Since `e·d − 1 = k·(p−1)·(q−1)`, factoring `ed−1` reconstructs `p` and `q`, hence `n`, and `c^d mod n` recovers the plaintext. Source: [`chal.py`](chal.py).

Flag:

```text
academy{7h053_51n5_4r3_n0_m0r3_a6e3a297}
```

## Triage

[`chal.py`](chal.py) (seven-deadly-sins naming):

```python
gluttony = getPrime(128); greed = getPrime(128)
lust  = gluttony * greed          # n
sloth = 65537                     # e
envy  = inverse(sloth, (gluttony-1)*(greed-1))   # d  -- PRINTED
anger = pow(bytes_to_long(pride.encode()), sloth, lust)  # c -- PRINTED
```

The service prints only `anger` (`c`) and `envy` (`d`); `lust` (`n`) stays secret. `e = 65537` is known from the source. So we have `c`, `d`, `e` but not `n`, and `pride` and the primes regenerate every connection.

## Solve Path

### Why leaking `d` without `n` is still fatal

By definition `e·d ≡ 1 (mod φ(n))`, so for some integer `k`:

```text
e·d − 1 = k·φ(n) = k·(p−1)·(q−1)
```

Here `d` is ~251 bits and `e` is 17 bits, so `ed−1` is ~267 bits and `k = (ed−1)/φ` is only ~13 bits. That means `ed−1` is simply `k · (p−1) · (q−1)` with a tiny `k`. **Factoring `ed−1` therefore factors the modulus.**

### Reconstructing `p`, `q`, `n`

Factor `M = ed − 1`, then find the subset of prime factors whose product is `p−1` (a value near `2^128` with `p−1+1` prime). The remaining cofactor is `k·(q−1)`, and `k` is small, so dividing out each small `k` gives `q−1`:

```python
M = e * d - 1
fac = factorint(M)
for pm1 in subset_products(fac, 2**126, 2**129):   # candidate p-1
    p = pm1 + 1
    if not isprime(p): continue
    R = M // pm1                                    # k * (q-1)
    for k in range(1, 1 << 14):
        if R % k: continue
        q = R // k + 1
        if isprime(q):
            n = p * q
            m = pow(c, d, n)                        # candidate plaintext
            ...  # keep it if m decodes to 16 printable ASCII chars
```

The right `(p, q)` is the one whose `c^d mod n` decodes to a 16-character printable string — that is `pride`.

### Handling slow factorizations

`ed−1` contains two random ~127-bit values `p−1`, `q−1`; occasionally one has a large prime factor and the factorization is slow. Because every connection draws fresh primes, the solver simply sets a ~45 s factoring timeout and reconnects for an easier instance — most connections factor in seconds.

## Exploit

[`solve.py`](solve.py) runs end-to-end against the live service: read `c, d`, recover `n` by factoring `ed−1`, decrypt, and submit `pride`. It needs `sympy` (PyCryptodome is not required), so it was run in WSL under the `sage` conda environment:

```bash
python solve.py chatelaine.cylabacademy.net 37940
```

Key functions:

- `recover_n(c, d)`: factors `ed−1` (with a SIGALRM timeout), builds `p−1` via `subset_products`, derives `q−1` from the small cofactor `k`, validates by decrypting to printable ASCII.
- `subset_products(factors, lo, hi)`: enumerates divisors in a range from the prime-power list, pruning products above `hi`.
- `main()`: connection/reconnection loop that abandons an instance whose `ed−1` is slow to factor.

## Verification

```text
$ python solve.py chatelaine.cylabacademy.net 37940
recovered pride: QZtHFsvo7zUdb3KM
QZtHFsvo7zUdb3KM
Conquered!
academy{7h053_51n5_4r3_n0_m0r3_a6e3a297}
```

Captured from the live instance during this session.

## Flag

```text
academy{7h053_51n5_4r3_n0_m0r3_a6e3a297}
```

## Lessons Learned

- The private exponent `d` must stay secret even if `n` looks hidden: `ed − 1` is a multiple of `φ(n)` with a tiny cofactor, so factoring it yields the primes.
- `k = (ed−1)/φ` is bounded by `e`, which is what makes the cofactor small and the factor-and-split reconstruction practical.
- When an instance's parameters happen to be expensive (a large prime factor of `p−1`), and the service reseeds per connection, reconnecting for fresh parameters is cheaper than pushing through one hard factorization.
- Never publish any component of the RSA private key; its relationship to the public key leaks the rest.
