# Mini RSA Writeup

## Summary

Textbook RSA with `e = 3`, where the description says the padded message cubed is just barely larger than `N`.

Flag:

```text
academy{e_sh0u1d_b3_lArg3r_21058a62}
```

## Triage

`values` holds a large `N`, `e = 3` and `c`. If `m^3` exceeds `N` and is reduced, then `m^3 = c + k*N` for some small `k`. One detail stands out: the given `c` has 1009 digits and `N` only 1006, although a reduced ciphertext must be smaller than its modulus.

## Solve Path

Try `k = 0, 1, 2, ...` until `c + k*N` is a perfect cube:

```python
for k in range(100000):
    root, exact = iroot(c + k * n, 3)
    if exact:
        break
```

The loop stops at `k = 0`. That explains the odd length: the published `c` is `m^3` itself, never reduced modulo `N`, so a plain cube root would do. The loop also covers a properly reduced instance. An earlier instance, kept here as `ciphertext` with the script `test.py`, uses the same loop.

## Exploit

[`solve.py`](solve.py) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
python solve.py
```

## Verification

```text
$ python solve.py
0 academy{e_sh0u1d_b3_lArg3r_21058a62}
```

## Flag

```text
academy{e_sh0u1d_b3_lArg3r_21058a62}
```

## Lessons Learned

- Small `e` stays breakable even when `m^e` wraps a few times.
- Check that `c < N`; a violation means the value was never reduced.
