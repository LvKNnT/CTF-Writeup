# Custom encryption Writeup

## Summary

`custom_encryption.py` XORs the reversed flag with a fixed word, then multiplies each character by a Diffie-Hellman shared key and 311. `enc_flag` publishes both private exponents.

Flag:

```text
academy{custom_d2cr0pt6d_200ccafe}
```

## Triage

`enc_flag` gives `a = 91` and `b = 25`, and the script hard-codes `p = 97`, `g = 31` and the text key `trudeau`. Nothing secret is left.

## Solve Path

Recompute the shared key as `g^(ab) mod p`, then undo the steps in reverse order. Every ciphertext value is an exact multiple of `key * 311`:

```python
key = pow(pow(g, b, p), a, p)
semi = [c // (key * 311) for c in cipher]
"".join(chr(c ^ ord("trudeau"[i % 7])) for i, c in enumerate(semi))[::-1]
```

The final `[::-1]` is needed because the script encrypts `plaintext[::-1]`.

## Exploit

[`solve.py`](solve.py) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
python solve.py
```

## Verification

```text
$ python solve.py
academy{custom_d2cr0pt6d_200ccafe}
```

## Flag

```text
academy{custom_d2cr0pt6d_200ccafe}
```

## Lessons Learned

- Publishing the private exponents removes all security from Diffie-Hellman.
- Invert a layered scheme from the last operation to the first.
