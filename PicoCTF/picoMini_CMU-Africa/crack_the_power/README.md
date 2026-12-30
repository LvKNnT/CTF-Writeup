# Crack the Power Writeup

## Summary

Textbook RSA with `e = 20` and a short unpadded message. The ciphertext never wrapped around the modulus, so an integer root decrypts it.

Flag:

```text
academy{t1ny_e_d6b18b0b}
```

## Triage

`message.txt` gives `n`, `e = 20` and `c`. The value of `c` is noticeably shorter than `n`. An even exponent is also unusable for real RSA, because `phi(n)` is even and `d` cannot exist.

## Solve Path

A 24-byte message has about 191 bits, and its 20th power about 3820 bits, less than `n`. So `c = m^20` holds over the integers:

```python
root, exact = iroot(c, 20)
```

`exact` is `True`, which proves that no reduction took place. The older `solve.py` in this folder contains a previous instance's numbers; [`solve_current.py`](solve_current.py) reads `message.txt`.

## Exploit

[`solve_current.py`](solve_current.py) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
python solve_current.py
```

## Verification

```text
$ python solve_current.py
True academy{t1ny_e_d6b18b0b}
```

## Flag

```text
academy{t1ny_e_d6b18b0b}
```

## Lessons Learned

- If `m^e < n`, RSA without padding is only a power.
- An exact integer root is its own proof of correctness.
