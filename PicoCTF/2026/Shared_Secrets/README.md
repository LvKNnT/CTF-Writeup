# Shared Secrets Writeup

## Summary

Diffie-Hellman over a 1048-bit prime, where `message.txt` also publishes the client's private exponent `b`. The flag is XORed with a single byte of the shared key.

Flag:

```text
academy{dh_s3cr3t_e3954beb}
```

## Triage

`message.txt` contains `g`, `p`, `A`, `b` and `enc`. In a sound exchange only `g`, `p`, `A` and `B` are public; `b` should never appear.

## Solve Path

The shared key is `A^b mod p`, and `encryption.py` uses only its lowest byte:

```python
enc = bytes([x ^ (shared % 256) for x in flag])
```

So the same two operations decrypt:

```python
key = int(power_mod(A, b, p) % 256)
bytes(x ^^ key for x in enc)
```

Even without `b`, the one-byte key would fall to 256 guesses.

## Exploit

[`solve.sage`](solve.sage) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
sage solve.sage
```

Key helpers:

- `parse`: Read the `name = value` lines of message.txt.
- `attack`: The client secret b is published, so the shared key is A^b mod p.

## Verification

```text
$ sage solve.sage
academy{dh_s3cr3t_e3954beb}
```

## Flag

```text
academy{dh_s3cr3t_e3954beb}
```

## Lessons Learned

- Compare what is published with what the protocol says should be public.
- Reducing a strong shared secret to one byte throws its strength away.
