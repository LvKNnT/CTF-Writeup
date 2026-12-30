# Related Messages Writeup

## Summary

Two messages that differ by a known constant are encrypted with textbook RSA under the same key and `e = 17`. This is the Franklin-Reiter related-message attack.

Flag:

```text
academy{m3ssage_w1th_typ0}
```

## Triage

`chall.py` prints both ciphertexts, the difference `Message - Message_fixed`, which is -3, and `N`. With `N` at 2048 bits, factoring is not an option.

## Solve Path

Let `m2` be the corrected message. It is a root of both polynomials modulo `N`:

```text
f(x) = (x - 3)^17 - c1
g(x) = x^17 - c2
```

Their greatest common divisor is almost always the linear factor `x - m2`. Euclid's algorithm works over `Zmod(N)` as long as leading coefficients can be inverted, and a failed inversion would factor `N`:

```python
while b:
    a, b = b, a % b.monic()
```

The two messages end in `z` and `}`, which differ by 3 in ASCII. That was the typo.

## Exploit

[`solve.sage`](solve.sage) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
sage solve.sage
```

Key helpers:

- `poly_gcd`: Euclid over Zmod(N); a failed inversion would itself factor N.
- `attack`: Franklin-Reiter: m1 = m2 + delta is a shared root of two polynomials.

## Verification

```text
$ sage solve.sage
b'academy{m3ssage_w1th_typ0z'
b'academy{m3ssage_w1th_typ0}'
```

## Flag

```text
academy{m3ssage_w1th_typ0}
```

## Lessons Learned

- Textbook RSA is deterministic, so algebraic relations between messages survive encryption.
- Randomised padding such as OAEP removes the relation.
