# cryptomaze Writeup

## Summary

AES encryption with a key produced by a 64-bit LFSR whose initial state and taps are both given in `output.txt`.

Flag:

```text
academy{scr8mbledt_flvg_b9b9bd42}
```

## Triage

No source is supplied. The file provides a 64-bit state, taps `[63, 61, 60, 58]` and a 48-byte ciphertext, which is three AES blocks. What remains is to find the conventions: shift direction, output bit, bit order and AES mode.

## Solve Path

I enumerated the plausible conventions (both shift directions, output from either end or the feedback, 64, 128 or 256 output bits, both bit orders, raw or hashed key, ECB or CBC) and kept those giving `academy{`. One generator matches, with ECB and a valid padding of fifteen `0x0f` bytes:

```python
for _ in range(128):
    bits += str(state[0])
    fb = 0
    for t in taps:
        fb ^= state[t]
    state = state[1:] + [fb]
key = int(bits, 2).to_bytes(16, "big")
```

The register shifts left, outputs its first bit, and appends the feedback. The spelling `scr8mbledt_flvg` is what the ciphertext decrypts to; the valid padding shows the key is right.

## Exploit

[`solve.py`](solve.py) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
python solve.py
```

## Verification

```text
$ python solve.py
25ec96954d8bc45b2d7798a9fa0e1236
academy{scr8mbledt_flvg_b9b9bd42}
```

## Flag

```text
academy{scr8mbledt_flvg_b9b9bd42}
```

## Lessons Learned

- An LFSR is deterministic: with state and taps published there is no secret.
- When only conventions are unknown, enumerate them and let known plaintext and padding decide.
