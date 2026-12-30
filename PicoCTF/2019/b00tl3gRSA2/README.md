# b00tl3gRSA2 Writeup

## Summary

An RSA service (`nc xebec.cylabacademy.net <port>`) prints `c`, `n`, `e`, where the hint asks "why don't we use `d` to encrypt instead of `e`?" — so the published exponent `e` is really the large private exponent `d`, which makes the true decryption exponent tiny. Wiener's continued-fraction attack recovers it, then `c^d mod n` is the flag.

Flag:

```text
academy{bad_1d3a5_4209105}
```

## Triage

The banner provides everything:

```text
c: 6772627009924674856695840147332489277748519836631559599072204341657733076423...
n: 1450435144999110796050749006878159347280631960549675093487547620255613307918...
e: 5502123707191799060167183584844884497725527743293936631092958387960206058893...
```

`e` is ~1024 bits — nearly the size of `n`. Encrypting with the large exponent `d` means the matching decryption exponent (the original small `e`, typically 65537) is tiny, which is Wiener's precondition (`d < n^(1/4)`).

## Solve Path

Wiener's attack: the small exponent appears as the denominator of a convergent of the continued fraction expansion of `e/n`. For each convergent `k/g`, test whether `φ = (e·g − 1)/k` yields integer primes `p, q` (perfect-square discriminant of `x² − (n − φ + 1)x + n`):

```python
def wiener(e, n):
    for k, g in convergents(continued_fraction(e, n)):
        if k == 0 or (e * g - 1) % k:
            continue
        phi = (e * g - 1) // k
        s = n - phi + 1
        disc = s * s - 4 * n
        if disc >= 0:
            t = math.isqrt(disc)
            if t * t == disc and (s + t) % 2 == 0:
                return g        # the small decryption exponent
```

With that exponent `d`, decrypt: `m = pow(c, d, n)`.

## Exploit

[`solve.py`](solve.py) connects, parses `c, n, e`, runs Wiener, and prints the flag (pure Python, no dependencies):

```bash
python solve.py xebec.cylabacademy.net 38407
```

## Verification

```text
$ python solve.py xebec.cylabacademy.net 38407
academy{bad_1d3a5_4209105}
```

Captured from the live instance during this session.

## Flag

```text
academy{bad_1d3a5_4209105}
```

## Lessons Learned

- Swapping `e` and `d` ("encrypt with `d`") leaves a small decryption exponent, which Wiener's attack breaks exactly as it breaks a small `d`.
- A public exponent close in magnitude to `n` is the tell-tale sign of a small partner exponent — reach for Wiener.
- RSA security needs the decryption exponent large; "using the bigger exponent to encrypt" guarantees the other one is small and fatal.
