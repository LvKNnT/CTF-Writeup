# New Caesar Writeup

## Summary

A home-made cipher in `new_caesar.py`: the flag is written in base 16 using the letters `a` to `p`, then each letter is shifted by a one-letter key. The ciphertext is in the description.

Flag:

```text
academy{et_tu?_de23d10e}
```

## Triage

The script asserts `len(key) == 1` and that the key comes from the same 16-letter alphabet, so there are 16 possible keys:

```python
assert all([k in ALPHABET for k in key])
assert len(key) == 1
```

## Solve Path

For each key, subtract it from every symbol modulo 16, join pairs of nibbles into bytes, and keep results that are entirely printable:

```python
nib = [(ALPHABET.index(c) - k) % 16 for c in enc]
out = bytes(16 * a + b for a, b in zip(nib[::2], nib[1::2]))
```

The readable result quotes Caesar. An older `solve.py` in this folder has a previous instance's ciphertext; [`solve_current.py`](solve_current.py) uses the current one.

## Exploit

[`solve_current.py`](solve_current.py) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
python solve_current.py
```

## Verification

```text
$ python solve_current.py
6 academy{et_tu?_de23d10e}
```

## Flag

```text
academy{et_tu?_de23d10e}
```

## Lessons Learned

- An encoding step before a cipher adds no key space; 16 keys remain 16 keys.
- Printability is a strong filter when the output is ASCII.
