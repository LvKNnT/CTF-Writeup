# XtraORdinary Writeup

## Summary

Repeating-key XOR with a secret key, followed by a random number of further XORs with five known strings.

Flag:

```text
picoCTF{w41t_s0_1_d1dnt_1nv3nt_x0r???}
```

## Triage

The nested loops in `encrypt.py` look complicated, but each pass only does `ctxt = encrypt(ctxt, random_str)`, which is XOR. XORing twice with the same string cancels out, so only the parity of each count matters. `ever` is listed several times but is still one string.

## Solve Path

Five distinct strings give 2^5 = 32 combinations. For each, remove the chosen strings, then use the flag prefix to recover the secret key for every length up to 8:

```python
key = xor(x[:size], prefix)
pt = xor(x, key)
```

Candidates must decrypt to printable text that ends in `}`. Exactly one does, with the readable key `Africa!`. Its length of 7 means the eighth prefix byte also checks the key.

## Exploit

[`solve.py`](solve.py) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
python solve.py
```

## Verification

```text
$ python solve.py
(0, 0, 1, 1, 1) b'Africa!' picoCTF{w41t_s0_1_d1dnt_1nv3nt_x0r???}
```

## Flag

```text
picoCTF{w41t_s0_1_d1dnt_1nv3nt_x0r???}
```

## Lessons Learned

- XOR is commutative and self-inverse, so any number of repetitions reduces to parity.
- A known prefix at least as long as the key breaks repeating-key XOR.
