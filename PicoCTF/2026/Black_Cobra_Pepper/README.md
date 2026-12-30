# Black Cobra Pepper Writeup

## Summary

AES-128 with SubBytes, the key schedule S-box and the round constants removed. Without them the cipher is linear, so one known pair decrypts any other block.

Flag:

```text
academy{spi1cy!}
```

## Triage

`chall.py` replaces the nonlinear parts with identity functions:

```python
def sub_bytes(state):
    return state
```

ShiftRows, MixColumns and AddRoundKey are all linear over GF(2). `output.txt` gives the encryption of a known block and of the flag under the same key.

## Solve Path

For a linear cipher `E(P) = L(P) ^ K'`, where `K'` depends only on the key. XORing the two ciphertexts cancels it:

```text
C1 ^ C2 = L(P1 ^ P2)
```

`L` is just the ten rounds with no key, so it can be inverted directly. The last round has no MixColumns:

```python
d = inv_shift_rows(d)
for _ in range(9):
    d = inv_shift_rows(inv_mix_columns(d))
pt = bytes(a ^ b for a, b in zip(d, P1))
```

The key is never recovered, and is not needed.

## Exploit

[`solve.py`](solve.py) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
python solve.py
```

## Verification

```text
$ python solve.py
61636164656d797b737069316379217d b'academy{spi1cy!}'
```

## Flag

```text
academy{spi1cy!}
```

## Lessons Learned

- The S-box is the only nonlinear part of AES; without it the cipher is an affine map.
- Against an affine cipher, a ciphertext difference reveals the plaintext difference.
