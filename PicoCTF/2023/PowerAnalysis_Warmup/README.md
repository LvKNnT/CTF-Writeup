# PowerAnalysis Warmup Writeup

## Summary

A leaky AES-like oracle ([`encrypt.py`](encrypt.py), `nc xebec.cylabacademy.net <port>`) takes one 16-byte plaintext per connection and returns a single number: the count of set least-significant bits across the 16 S-box outputs, i.e. `Σ_i (Sbox[pt[i] ^ key[i]] & 1)`. Isolating one plaintext byte at a time and matching the leak pattern against the known S-box LSB table recovers each key byte. The flag is the 16-byte key.

Flag:

```text
academy{8768566ff71b9abeb69a6542d67ac6e5}
```

## Triage

From the source:

```python
def leaky_aes_secret(data_byte, key_byte):
    out = Sbox[data_byte ^ key_byte]
    leak_buf.append(out & 0x01)      # leaks the LSB of each S-box output
    return out
def encrypt_and_leak(plaintext):
    ...
    return leak_buf.count(1)          # returns the SUM of those 16 bits
```

Each connection does exactly one `input()` → one leak → exits. So each query gives one scalar `0..16` equal to `Σ_i L[pt[i] ^ key[i]]`, where `L[x] = Sbox[x] & 1`.

## Solve Path

### Isolate one key byte

Fix 15 plaintext bytes (zeros) and sweep byte `i` over values `v`:

```
leak(v) = C_i + L[v ^ key[i]],   C_i = Σ_{j≠i} L[0 ^ key[j]]  (constant)
```

`C_i` is unknown but constant across the sweep. For a candidate key byte `k'`, the quantity `leak(v) − L[v ^ k']` must be constant (= `C_i`) for the correct `k'`, and is almost always non-constant for wrong guesses:

```python
cands = [k for k in cands
         if len({leak - L[v ^ k] for (v, leak) in samples}) == 1]
```

A handful of random `v` samples per position collapses the candidate set to one. The AES S-box LSB has **no nonzero XOR linear structure** (verified: no `d` with `L[x⊕d] = L[x]` for all `x`), so the recovered byte is unique.

### Recover all 16 and verify

Repeat for `i = 0..15`. Confirm the full key by predicting the leak for fresh random plaintexts and comparing to the server:

```text
pred 5 got 5   pred 7 got 7   pred 8 got 8   -> KEY VERIFIED
```

The flag is `academy{<key hex>}`.

## Exploit

[`solve.py`](solve.py) opens one connection per query (`query`), recovers each byte with the constant-`C` consistency filter (`recover_byte`), and prints the key. Run:

```bash
python solve.py xebec.cylabacademy.net 18209
```

## Verification

```text
$ python solve.py xebec.cylabacademy.net 18209
byte  0 = 87 ... byte 15 = e5
KEY: 8768566ff71b9abeb69a6542d67ac6e5
FLAG: academy{8768566ff71b9abeb69a6542d67ac6e5}
```

Cross-checked against three fresh live leaks (all matched).

## Flag

```text
academy{8768566ff71b9abeb69a6542d67ac6e5}
```

## Lessons Learned

- Leaking even a single bit per S-box lookup is a side channel: because the first AES step is `Sbox[pt ⊕ key]` byte-by-byte, each key byte is independently attackable.
- Fixing all but one input byte turns a summed leak into `constant + f(one byte)`; the unknown constant is handled by demanding consistency across samples rather than knowing it.
- A per-bit leak is invertible only if that output bit has no XOR linear structure — the AES S-box LSB qualifies, giving a unique key.
