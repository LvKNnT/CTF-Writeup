# shift registers Writeup

## Summary

A stream cipher built from an 8-bit LFSR. The 126-byte random key is cut down to its lowest byte.

Flag:

```text
academy{l1n3ar_f33dback_sh1ft_r3g}
```

## Triage

`chall.py` generates a large key, then discards nearly all of it:

```python
lfsr = key & 0xFF
```

That leaves 256 possible initial states.

## Solve Path

Try every seed, generate the keystream with the same step function, and look for the flag prefix:

```python
fb = (s >> 7 ^ s >> 5 ^ s >> 4 ^ s >> 3) & 1
s = fb << 7 | s >> 1
```

Two seeds work, 162 and 163. The lowest bit is not among the feedback taps and is shifted out before the first output, so it has no effect.

## Exploit

[`solve.py`](solve.py) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
python solve.py
```

## Verification

```text
$ python solve.py
162 academy{l1n3ar_f33dback_sh1ft_r3g}
163 academy{l1n3ar_f33dback_sh1ft_r3g}
```

## Flag

```text
academy{l1n3ar_f33dback_sh1ft_r3g}
```

## Lessons Learned

- Effective key size is what the cipher uses, not what was generated.
- The state is 8 bits, so the keystream repeats after at most 255 bytes.
