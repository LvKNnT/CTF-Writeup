# interencdec Writeup

## Summary

An encoding puzzle with one file, `enc_flag`. The flag is Caesar-shifted, then Base64-encoded twice, with a Python `b'...'` wrapper left in between.

Flag:

```text
academy{caesar_d3cr9pt3d_96c73745}
```

## Triage

The file is one line of Base64 alphabet ending in `==`:

```text
YidhR3BvYTJ4MFpudHFhR3g2YUhsZmF6TnFlVGwzWVROclh6azJhamN6TnpRMWZRPT0nCg==
```

## Solve Path

The first decode does not give raw bytes but the *text* of a Python bytes literal, `b'...'`. The two leading characters and the closing quote must go before decoding again:

```python
data = base64.b64decode((HERE / "enc_flag").read_text().strip())
data = base64.b64decode(data.decode().strip()[2:-1])
```

The result has the shape of a flag with its letters shifted, digits and braces intact, so all 26 Caesar shifts are tried and the one starting with `academy{` is kept.

## Exploit

[`solve.py`](solve.py) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
python solve.py
```

## Verification

```text
$ python solve.py
academy{caesar_d3cr9pt3d_96c73745}
```

## Flag

```text
academy{caesar_d3cr9pt3d_96c73745}
```

## Lessons Learned

- Decode one layer at a time and look at each result; a stray `b'...'` means someone printed bytes instead of decoding them.
- Intact digits and braces around scrambled letters point to a letter-only substitution such as Caesar.
