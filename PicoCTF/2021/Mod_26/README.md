# Mod 26 Writeup

## Summary

A ROT13 warm-up. `values.txt` holds the flag with every letter shifted by 13.

Flag:

```text
academy{next_time_I'll_try_2_rounds_of_rot13_ae8b3d33}
```

## Triage

The description names the cipher, and the file already has the flag's shape:

```text
npnqrzl{arkg_gvzr_V'yy_gel_2_ebhaqf_bs_ebg13_nr8o3q33}
```

## Solve Path

ROT13 is its own inverse because 13 + 13 = 26, so applying it once more decrypts:

```python
codecs.decode(text, "rot13")
```

## Exploit

[`solve.py`](solve.py) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
python solve.py
```

## Verification

```text
$ python solve.py
academy{next_time_I'll_try_2_rounds_of_rot13_ae8b3d33}
```

## Flag

```text
academy{next_time_I'll_try_2_rounds_of_rot13_ae8b3d33}
```

## Lessons Learned

- ROT13 has no key; encrypting twice returns the plaintext.
- Letters inside a hex-looking suffix are shifted too, so decode the whole string rather than only the words.
