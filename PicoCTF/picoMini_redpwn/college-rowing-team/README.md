# college-rowing-team Writeup

## Summary

Twelve RSA ciphertexts with `e = 3` and different moduli. Four messages, one of them the flag, were each sent three times without padding.

Flag:

```text
picoCTF{1_gu3ss_p30pl3_p4d_m3ss4g3s_f0r_4_r34s0n}
```

## Triage

`encrypt.py` triples the message list and shuffles it, which suggests Hastad's broadcast attack: three encryptions of the same message with `e = 3`. The shuffling would require testing all 220 triples.

## Solve Path

The messages are short compared with a 2048-bit modulus. At about 50 bytes, `m^3` has about 1200 bits and never wraps. An integer cube root of each ciphertext is enough, with no need for the broadcast attack:

```python
root, exact = iroot(c, 3)
```

All four distinct messages come out, including the flag.

## Exploit

[`solve.py`](solve.py) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
python solve.py
```

## Verification

```text
$ python solve.py
I hope we win that big rowing match next week!
I just cannot wait for rowing practice today!
Rowing is such a fun sport!
picoCTF{1_gu3ss_p30pl3_p4d_m3ss4g3s_f0r_4_r34s0n}
```

## Flag

```text
picoCTF{1_gu3ss_p30pl3_p4d_m3ss4g3s_f0r_4_r34s0n}
```

## Lessons Learned

- Try the direct root before a more elaborate attack.
- Hastad's attack is needed only when `m^e` exceeds a single modulus.
