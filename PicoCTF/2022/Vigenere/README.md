# Vigenere Writeup

## Summary

A Vigenere cipher with the key supplied in the description: `CYLAB`. The ciphertext is in `cipher.txt`.

Flag:

```text
academy{D0NT_US3_V1G3N3R3_C1PH3R_42ccuf9c}
```

## Triage

```text
caldfow{O0NU_WQ3_G1G3O3T3_A1AH3S_42eaff9d}
```

Case is preserved, and digits, underscores and braces are unencrypted.

## Solve Path

The one detail that matters is that the key advances only on letters. Skipping a key letter for each digit or underscore would desynchronise everything after the brace.

```python
if c.isalpha():
    c = chr((ord(c) - base - (ord(key[i % len(key)]) - 65)) % 26 + base)
    i += 1
```

The suffix decrypts to `42ccuf9c`. That `u` is not a hex digit, but the ciphertext suffix `42eaff9d` is itself hex-like, and every letter before it decrypts correctly with the same key stream, so the result is kept as decrypted.

## Exploit

[`solve.py`](solve.py) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
python solve.py
```

## Verification

```text
$ python solve.py
academy{D0NT_US3_V1G3N3R3_C1PH3R_42ccuf9c}
```

## Flag

```text
academy{D0NT_US3_V1G3N3R3_C1PH3R_42ccuf9c}
```

## Lessons Learned

- With mixed text, check whether the key index advances on every character or only on letters.
- The known prefix verifies both the key and the indexing rule.
