# Timestamped Secrets Writeup

## Summary

AES-128-ECB with a key derived from the Unix time of encryption. `message.txt` states that time approximately.

Flag:

```text
academy{sa3S_sEc9t_f9ccd007}
```

## Triage

The key derivation in `encryption.py` has no secret input:

```python
key = sha256(str(timestamp).encode()).digest()[:16]
```

The hint line gives the timestamp 1790147509.

## Solve Path

"Around" could mean a small offset, so the solver tries every second within an hour either side and checks for the flag prefix:

```python
for t in range(stamp - 3600, stamp + 3601):
    pt = AES.new(sha256(str(t).encode()).digest()[:16], AES.MODE_ECB).decrypt(ct)
```

The correct offset turned out to be 0.

## Exploit

[`solve.py`](solve.py) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
python solve.py
```

## Verification

```text
$ python solve.py
0 academy{sa3S_sEc9t_f9ccd007}
```

## Flag

```text
academy{sa3S_sEc9t_f9ccd007}
```

## Lessons Learned

- A timestamp has very little entropy, and hashing it adds none.
- Search a window around an approximate time; it costs almost nothing.
