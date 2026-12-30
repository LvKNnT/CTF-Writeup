# basic-mod2 Writeup

## Summary

Like basic-mod1, but each number is replaced by its modular inverse modulo 41 before it is mapped to a character.

Flag:

```text
academy{1NV3R53LY_H4RD_471A6111}
```

## Triage

The alphabet here starts at 1: 1-26 are letters, 27-36 are digits, 37 is an underscore. `message.txt` contains 23 integers.

## Solve Path

41 is prime, so every non-zero residue has an inverse, and Python computes it with `pow(n, -1, 41)`. A leading space in the character set handles the 1-based indexing:

```python
charset = " " + string.ascii_uppercase + string.digits + "_"
"".join(charset[pow(n, -1, 41)] for n in nums)
```

## Exploit

[`solve.py`](solve.py) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
python solve.py
```

## Verification

```text
$ python solve.py
academy{1NV3R53LY_H4RD_471A6111}
```

## Flag

```text
academy{1NV3R53LY_H4RD_471A6111}
```

## Lessons Learned

- `pow(a, -1, m)` gives modular inverses in Python 3.8 and later.
- Check whether a character mapping is 0-based or 1-based before debugging anything else.
