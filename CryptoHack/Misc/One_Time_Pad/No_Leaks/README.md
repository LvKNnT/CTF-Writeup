# No Leaks Writeup

## Summary

No Leaks tries to avoid leaking flag bytes by rejecting OTP bytes that equal the plaintext byte. Repeated sampling turns that rule into a negative-information leak: every observed ciphertext byte rules out one possible plaintext byte, and enough samples leave the flag as the only printable candidate.

Flag:

```text
crypto{unr4nd0m_07p}
```

## Triage

The server returns Base64 ciphertexts for the flag XORed with random bytes, but rejects any position where the ciphertext byte would equal the flag byte. The solve script repeatedly requests ciphertexts and records which values appeared at each position.

## Solve Path

For every received ciphertext byte `c[i]`, the real flag byte at `i` cannot equal `c[i]`. The solver samples many ciphertexts:

```python
while i < 256 * 7:
    conn = remote("socket.cryptohack.org", 13370, timeout=10)
    conn.send(req)
    payload = conn.recvlinesS(2)
```

Then it builds printable candidates from bytes that never appeared:

```python
if k not in not_candidates[key] and 32 <= k <= 126:
    candidates[key].append(chr(k))
```

The checked-in solve comments show the final candidate map collapsing to the flag.

## Exploit

The standalone exploit is `Misc/One_Time_Pad/No_Leaks/solve.py`.

```bash
python solve.py
```

## Verification

The script comments include the recovered candidate map and final flag:

```text
crypto{unr4nd0m_07p}
```

The WSL `sage` conda environment has `pwntools`; I did not rerun the sampler because the checked-in comments already contain the recovered flag.

## Flag

```text
crypto{unr4nd0m_07p}
```

## Lessons Learned

- Rejection sampling can leak information through values that never appear.
- Negative evidence becomes strong when collected independently many times.
- OTP security fails if the sampling process reveals constraints on the plaintext.
