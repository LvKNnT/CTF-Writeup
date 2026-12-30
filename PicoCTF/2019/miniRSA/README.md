# miniRSA Writeup

## Summary

Textbook RSA with `e = 3` and a short unpadded message. The ciphertext is a perfect cube.

Flag:

```text
academy{n33d_a_lArg3r_e_2e6826f5}
```

## Triage

The `ciphertext` file gives `N`, `e: 3` and `c`. `c` has far fewer digits than `N`, matching the hint that something "seems a bit small".

## Solve Path

Because `m^3 < N`, no modular reduction happened and the integer cube root is the message:

```python
root, exact = iroot(c, 3)
```

## Exploit

[`solve.py`](solve.py) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
python solve.py
```

## Verification

```text
$ python solve.py
True academy{n33d_a_lArg3r_e_2e6826f5}
```

## Flag

```text
academy{n33d_a_lArg3r_e_2e6826f5}
```

## Lessons Learned

- Compare the lengths of `c` and `N` first; a short `c` with small `e` is an immediate win.
- Padding exists partly to prevent this.
