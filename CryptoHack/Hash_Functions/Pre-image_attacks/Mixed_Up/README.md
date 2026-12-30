# Mixed Up Writeup

## Summary

The service mixes attacker data with the hidden flag and returns a SHA-256 digest. The intended solve uses chosen bit-mask queries to recover the flag bit by bit by detecting when the mixed value behaves like an all-same-byte string.

## Triage

`13402_6e135c0f953665691b625db0710aa6ec.py` is the service source. The folder contains multiple experiments; `skibidi.py` is the cleanest live script and targets `socket.cryptohack.org:13402`.

## Solve Path

The script first determines the flag length by sending many zero bytes and matching the returned hash against precomputed hashes of repeated-byte strings:

```python
res = send_mix(io, "00" * 100)
```

Then for each byte and bit, it sends a mask with one bit set:

```python
data = bytearray(L)
data[i] = 1 << b
```

If the response leaves the all-same-byte hash set, that bit is marked as set in the recovered flag.

## Exploit

Run:

```bash
python skibidi.py
```

## Verification

The live run was attempted against `socket.cryptohack.org:13402`, but it did not emit a final flag before the 90-second verification window ended.

```text
timeout before final recovered flag
```

## Flag

```text
Not captured in the checked-in artifacts.
```

## Lessons Learned

- Chosen-input hash oracles can leak a hidden value one bit at a time.
- Repeating-byte hash sets are useful distinguishers when the mixer collapses many positions to one of two byte values.
