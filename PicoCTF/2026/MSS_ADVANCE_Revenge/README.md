# MSS_ADVANCE Revenge Writeup

## Summary

A degree-29 secret polynomial is evaluated at 20 points modulo a 1024-bit prime. That is ten points too few for interpolation, but the coefficients are only 256 bits long, so a lattice finds them.

Flag:

```text
academy{MSS_Advance_but_we_brought_it_back_and_made_it_harder!!!}
```

## Triage

In `chall.py` the first coefficient is the AES key, and each later one is the SHA-256 of the one before. There are 30 unknowns and 20 equations, so linear algebra alone fails. Counting information shows the problem is still determined:

```text
unknown: 30 x 256  = 7680 bits
given:   20 x 1024 = 20480 bits
```

## Solve Path

Eight equations would already exceed 7680 bits; the solver uses ten. Each says `sum(c_i * x^(29-i)) - y = 0 mod p`. The lattice has one row per coefficient, one row per modulus, and one row holding the known `y` values. The columns for the equations are multiplied by `2^300`, so a short vector must satisfy them exactly.

```python
M[i, ncoef + 1 + j] = W * power_mod(x, ncoef - 1 - i, p)
M[ncoef + j, ncoef + 1 + j] = W * p
M[ncoef + used, ncoef + 1 + j] = -W * y
```

Subtracting `2^255` centres the coefficients around zero and shortens the target by a bit. LLL returns the coefficients, and the hash chain verifies them:

```python
assert hashlib.sha256(key).digest() == coeffs[1].to_bytes(32, "big")
```

The key then decrypts the AES-CBC ciphertext.

## Exploit

[`solve.sage`](solve.sage) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
sage solve.sage
```

Key helpers:

- `parse`: Evaluate the three `name = literal` lines.
- `attack`: Each y = sum c_i x^(29-i) mod p; the c_i are 256-bit, tiny next to p.

## Verification

```text
$ sage solve.sage
academy{MSS_Advance_but_we_brought_it_back_and_made_it_harder!!!}
```

## Flag

```text
academy{MSS_Advance_but_we_brought_it_back_and_made_it_harder!!!}
```

## Lessons Learned

- Count bits, not equations: small unknowns can make an underdetermined system solvable.
- Heavily weighted columns turn modular relations into hard constraints.
