# The Numbers Writeup

## Summary

An image, `the_numbers.png`, shows numbers and a pair of braces. Each number is a letter's position in the alphabet (A1Z26).

Flag:

```text
PICOCTF{THENUMBERSMASON}
```

## Triage

The numbers read from the image are:

```text
16 9 3 15 3 20 6 { 20 8 5 14 21 13 2 5 18 19 13 1 19 15 14 }
```

All lie between 1 and 26, and seven of them precede the brace.

## Solve Path

Mapping 1 to A, 2 to B and so on turns the first seven into `PICOCTF`, which confirms the encoding. The rest follows the same way:

```python
"".join(chr(64 + n) for n in nums)
```

The image still uses the old `PICOCTF` prefix, so the flag is recorded exactly as drawn.

## Exploit

[`solve.py`](solve.py) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
python solve.py
```

## Verification

```text
$ python solve.py
PICOCTF{THENUMBERSMASON}
```

## Flag

```text
PICOCTF{THENUMBERSMASON}
```

## Lessons Learned

- Numbers limited to 1-26 suggest A1Z26.
- A known flag prefix is a free check of any decoding guess.
