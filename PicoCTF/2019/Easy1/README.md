# Easy1 Writeup

## Summary

A Vigenere tableau exercise. The ciphertext `UFJKXQZQUNB` and key `SOLVECRYPTO` are given in the description, along with `table.txt`.

Flag:

```text
academy{CRYPTOISFUN}
```

## Triage

`table.txt` is a 26x26 Vigenere square: each row is the alphabet shifted by one more letter. The key and message are both 11 letters, so no key letter repeats.

## Solve Path

To decrypt with the table, find the key letter's row, locate the ciphertext letter in it, and read the column heading. That is subtraction modulo 26:

```python
chr((ord(c) - ord(k)) % 26 + 65)
```

## Exploit

[`solve.py`](solve.py) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
python solve.py
```

## Verification

```text
$ python solve.py
academy{CRYPTOISFUN}
```

## Flag

```text
academy{CRYPTOISFUN}
```

## Lessons Learned

- A Vigenere square is a lookup table for addition mod 26.
- A key as long as the message gives one-time-pad secrecy only while the key stays secret.
