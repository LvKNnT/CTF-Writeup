# HideToSee Writeup

## Summary

An image, `atbash.jpg`, shows an Atbash cipher wheel. A text file is hidden in it with steghide, encrypted with the cipher in the picture.

Flag:

```text
academy{atbash_crack_b1b5c980}
```

## Triage

The picture names the cipher, but contains no ciphertext, and the title suggests hidden data. JPEG is a format steghide supports.

## Solve Path

### Stage 1: extract the hidden file

The passphrase is empty:

```bash
steghide extract -sf atbash.jpg -p ""
```

```text
zxzwvnb{zgyzhs_xizxp_y1y5x980}
```

### Stage 2: Atbash

Atbash mirrors the alphabet, so `a` swaps with `z`. For lowercase ASCII the two codes always add up to 219:

```python
chr(219 - ord(c))
```

The `encrypted.txt` already in this folder comes from an older version of the image and gives a different flag.

## Exploit

[`solve.py`](solve.py) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
python solve.py
```

## Verification

```text
$ python solve.py
zxzwvnb{zgyzhs_xizxp_y1y5x980}
academy{atbash_crack_b1b5c980}
```

## Flag

```text
academy{atbash_crack_b1b5c980}
```

## Lessons Learned

- Try steghide with an empty passphrase on any suspicious JPEG.
- The cover image often documents the next step.
