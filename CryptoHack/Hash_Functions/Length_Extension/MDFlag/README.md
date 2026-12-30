# MDFlag Writeup

## Summary

The server returns `MD5(data xor repeated_flag)`, which makes the secret flag part of the controllable MD5 input. The solve performs a length-extension-style oracle attack to recover the unknown suffix of the flag byte by byte.

## Triage

`13407_f54e9b0e86fdf85b7ef0ad8762d0cf8e.py` shows the oracle and the known flag prefix:

```text
crypto{i_Th1nk_mdFLAG_is_B3TTER_th4??????????}
```

`solve.sage` implements pure-Python MD5 compression and an oracle loop. Running it with Sage breaks bitwise operators in the preparsed file, so it should be run as plain Python.

## Solve Path

The script first queries a base hash for `L = 183`, chosen so the MD5 padding overlaps useful flag positions. For each guessed byte, it predicts the extended MD5 state:

```python
target_hash = md5_extend(h1, L, append_data)
```

It then crafts an input that XORs with the repeated flag to recreate the required MD5 padding and checks whether the oracle hash matches.

## Exploit

Run as Python, not Sage:

```bash
python solve.sage
```

## Verification

The live run was attempted against `socket.cryptohack.org:13407`, but the oracle loop did not finish before the 180-second verification timeout in this archive pass.

```text
[*] Base Hash for length 183: 1b3640ecb6f1e17a85599620ca728b3d
timeout before final recovered flag
```

## Flag

```text
Not captured in the checked-in artifacts.
```

## Lessons Learned

- Even when a secret is XORed into input, controllable alignment can expose it through hash-extension structure.
- Sage's preparser can silently change Python bitwise expressions; run pure-Python cryptographic code with Python when possible.
