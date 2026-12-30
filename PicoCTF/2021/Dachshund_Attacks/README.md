# Dachshund Attacks Writeup

## Summary

An RSA challenge reached with `nc xebec.cylabacademy.net <port>` that prints `n`, `e`, `c`. The public exponent `e` is almost as large as `n`, the hallmark of a very small private exponent `d`. Wiener's continued-fraction attack recovers `d` directly, then `c^d mod n` is the flag.

Flag:

```text
academy{proving_wiener_8f3dfe5}
```

## Triage

The banner (hint: "What if $d$ is too small?") gives the full public key and ciphertext:

```text
Welcome to my RSA challenge!
e: 41328171865689210678517243555756297626104958514695769904603789547131713330708...
n: 83592605196156116547010071509390806999008127465473469708608879227895753242838...
c: 66196316543935066712557771288066110012648966525701301878196668621217365709741...
```

`e` has essentially the same bit length as `n`. A large `e` implies a small `d` (since `e·d ≡ 1 mod φ(n)`), which is exactly Wiener's precondition: the attack works when `d < (1/3)·n^(1/4)`.

## Solve Path

Wiener's attack uses the fact that `k/d` appears as a convergent of the continued fraction expansion of `e/n`. For each convergent `k/g`:

1. If `k = 0` or `(e·g − 1) mod k ≠ 0`, skip (`g` is not a valid `d`).
2. Otherwise `φ = (e·g − 1)/k` is a candidate for `φ(n)`.
3. Check it by solving `x² − (n − φ + 1)x + n = 0` (whose roots are `p, q`): if the discriminant is a perfect square and the roots are integers, `g` is the real `d`.

```python
def wiener(e, n):
    for k, g in convergents(continued_fraction(e, n)):
        if k == 0 or (e * g - 1) % k:
            continue
        phi = (e * g - 1) // k
        s = n - phi + 1                      # p + q
        disc = s * s - 4 * n
        if disc >= 0:
            t = math.isqrt(disc)
            if t * t == disc and (s + t) % 2 == 0:
                return g                     # g == d
```

With `d` recovered, decrypt normally:

```python
m = pow(c, d, n)   # d = 2923833211246037301995451111878495033587300580589971081920374941960951516189
```

## Exploit

[`solve.py`](solve.py) connects, parses `n, e, c` from the banner, runs Wiener's attack, and prints the decrypted flag. Pure Python, no dependencies. Run with the launched host and port:

```bash
python solve.py xebec.cylabacademy.net 46211
```

Key functions:

- `continued_fraction(a, b)`: yields the quotients of `a/b`.
- `convergents(seq)`: yields successive `(numerator, denominator)` convergents.
- `wiener(e, n)`: tests each convergent's denominator as `d`, validated by factoring `n` via the `φ`-quadratic.

## Verification

```text
$ python solve.py xebec.cylabacademy.net 46211
academy{proving_wiener_8f3dfe5}
```

Captured from the live instance during this session.

## Flag

```text
academy{proving_wiener_8f3dfe5}
```

## Lessons Learned

- A public exponent `e` close in size to `n` is a red flag for a small private exponent — reach for Wiener immediately.
- Wiener's attack works because `k/d` is a convergent of `e/n`; each convergent is validated by reconstructing `φ(n)` and checking that the implied `p, q` are integers.
- The fix is to keep `d` large (e.g. `d > n^0.5`); choosing a small `d` for faster decryption fatally weakens RSA.
