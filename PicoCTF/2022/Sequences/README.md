# Sequences Writeup

## Summary

A fourth-order linear recurrence must be evaluated at index 20,000,000. The last 10,000 digits of the result form the decryption key.

Flag:

```text
academy{b1g_numb3rs_56b2970a}
```

## Triage

`sequences.py` defines the recurrence recursively, which can never finish:

```text
m(i) = 21 m(i-1) + 301 m(i-2) - 9549 m(i-3) + 55692 m(i-4)
```

`decrypt_flag` reduces the result modulo 10^10000, so every step can be reduced as well. It also checks an MD5 value, which confirms the answer.

## Solve Path

Computing `x^n` modulo the characteristic polynomial `x^4 - 21x^3 - 301x^2 + 9549x - 55692` gives coefficients that express `m(n)` in terms of the first four values. Square-and-multiply needs about 25 squarings:

```python
while n:
    if n & 1:
        result = mul(result, base)
    base = mul(base, base)
    n >>= 1
```

Polynomials with four coefficients are cheaper than 4x4 matrices. Python also limits integer-to-string conversion, so `sys.set_int_max_str_digits(0)` is required.

## Exploit

[`solve.py`](solve.py) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
python solve.py
```

Key helpers:

- `mul`: Multiply two polynomials modulo the characteristic polynomial and MOD.

## Verification

```text
$ python solve.py
academy{b1g_numb3rs_56b2970a}
```

## Flag

```text
academy{b1g_numb3rs_56b2970a}
```

## Lessons Learned

- Linear recurrences can be evaluated in O(log n) steps.
- Reduce modulo the final modulus at every step to keep numbers bounded.
