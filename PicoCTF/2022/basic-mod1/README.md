# basic-mod1 Writeup

## Summary

A modular arithmetic exercise: numbers in `message.txt` map to characters after reduction modulo 37.

Flag:

```text
academy{R0UND_N_R0UND_65371195}
```

## Triage

The description gives the whole scheme: 0-25 are uppercase letters, 26-35 are digits, 36 is an underscore. `message.txt` contains 22 integers.

## Solve Path

```python
charset = string.ascii_uppercase + string.digits + "_"
"".join(charset[n % 37] for n in nums)
```

The result is wrapped in `academy{}` as instructed.

## Exploit

[`solve.py`](solve.py) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
python solve.py
```

## Verification

```text
$ python solve.py
academy{R0UND_N_R0UND_65371195}
```

## Flag

```text
academy{R0UND_N_R0UND_65371195}
```

## Lessons Learned

- Many different numbers share a residue, so large-looking values can hide a tiny alphabet.
