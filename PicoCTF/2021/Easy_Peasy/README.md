# Easy Peasy Writeup

## Summary

A "one-time pad" service (`nc xebec.cylabacademy.net <port>`, source [`otp.py`](otp.py)) that fatally reuses its key: the pad is a fixed 50000-byte key used cyclically. The flag is encrypted with `key[0:L]`; by advancing the key position back to 0 and then encrypting known plaintext, the same keystream is recovered and XORed back.

Flag:

```text
academy{2bc71a8de39dc6d21bb5d8e83c6063de}
```

## Triage

From [`otp.py`](otp.py):

- `KEY_LEN = 50000`; the key file is read fresh each call.
- `startup` encrypts the flag with `key[0:len(flag)]` and leaves the position at `len(flag)`.
- `encrypt` XORs user input with the key starting at the current position, **wrapping modulo 50000**, and advances the position.

A one-time pad is only secure if the key is never reused. Here the key cycles, so the keystream at position 0 can be observed twice.

## Solve Path

Let `L = len(flag)`. After startup the key position is `L`. Encrypt `KEY_LEN − L` bytes to push the position to `50000`, which wraps back to `0`:

```python
s.sendall(b"A" * (KEY_LEN - L) + b"\n")   # position: L -> 0
```

Now encrypt `L` known bytes; the service XORs them with `key[0:L]` — the exact keystream used on the flag:

```python
s.sendall(b"A" * L + b"\n")
ks_xor = bytes.fromhex(...)                # "A"*L XOR key[0:L]
key = bytes(k ^ ord("A") for k in ks_xor)  # recover key[0:L]
flag = bytes(f ^ k for f, k in zip(enc_flag, key))
```

## Exploit

[`solve.py`](solve.py) reads the encrypted flag, wraps the key position to 0, encrypts a known block, recovers the keystream, and prints the flag:

```bash
python solve.py xebec.cylabacademy.net 48607
```

## Verification

```text
$ python solve.py xebec.cylabacademy.net 48607
academy{2bc71a8de39dc6d21bb5d8e83c6063de}
```

Captured from the live instance during this session.

## Flag

```text
academy{2bc71a8de39dc6d21bb5d8e83c6063de}
```

## Lessons Learned

- A one-time pad reused even once is broken: `C1 XOR C2 = P1 XOR P2`. Here a cyclic key lets you line up the flag's keystream with a chosen-plaintext query.
- Key position that wraps modulo the key length is the vulnerability — advancing past the end returns to reused bytes.
- Chosen-plaintext against a stream cipher recovers the keystream directly; XOR it onto any ciphertext made with the same offset.
