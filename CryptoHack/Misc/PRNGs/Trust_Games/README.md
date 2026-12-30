# Trust Games Writeup

## Summary

Trust Games derives AES keys and IV bytes from a truncated 48-bit LCG. The solve recovers hidden LCG states from observed high bytes using a lattice attack, rebuilds the AES key, encrypts the challenge plaintext, and validates it for the flag.

Flag:

```text
Not captured in the checked-in artifacts.
```

## Triage

The server gives a plaintext and IV and expects a matching AES-CBC ciphertext. The PRNG constants are fixed:

```text
A = 0x1337deadbeef
B = 0xb
M = 2**48
```

Only the top byte of each LCG state is exposed when bytes are generated.

## Solve Path

The solve extracts eight known plaintext bytes and feeds them to `Breaker.break_lattice()` from `trunc_LCG.py` to recover the corresponding LCG state. It advances the recovered state to reconstruct the first 8 bytes of the AES key.

It then uses the IV bytes to recover another state and walks backward/forward to recover the remaining key bytes. Once the 16-byte key is rebuilt, it encrypts the supplied plaintext under the supplied IV:

```python
cipher = AES.new(full_key, AES.MODE_CBC, long_to_bytes(iv_hex))
my_ct = cipher.encrypt(long_to_bytes(plaintext_hex, 16))
```

## Exploit

The standalone exploit is `Misc/PRNGs/Trust_Games/solve.py`, with lattice helper code in `trunc_LCG.py`.

```bash
python solve.py
```

## Verification

I attempted to verify the live solve in WSL using the `sage` conda environment. The script connected to `socket.cryptohack.org:13396`, then the Sage/FLINT-backed lattice path segfaulted inside the environment before producing a final ciphertext. The solve path and files are archived, but this one still needs a clean rerun before publication-quality flag capture.

## Flag

```text
Not captured in the checked-in artifacts.
```

## Lessons Learned

- Truncated LCG outputs can often be recovered with lattice methods.
- A few high bytes may be enough to reconstruct full hidden states.
- Stream-derived AES keys inherit the predictability of the PRNG.
