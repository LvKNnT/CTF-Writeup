# Double DES Writeup

## Summary

An encryption service ([`ddes.py`](ddes.py), `nc xebec.cylabacademy.net <port>`) applies DES **twice** in ECB (`C = E_k2(E_k1(m))`) and prints the encrypted flag, then acts as a chosen-plaintext oracle. Because each key is 6 digits space-padded to 8 bytes (only 10⁶ possibilities each), double encryption adds no real strength: a **meet-in-the-middle** attack recovers both keys in ~2·10⁶ DES operations. The flag is non-standard format.

Flag:

```text
a57148e1efacf40698d706c42cc34f0b
```

## Triage

Key generation is the whole weakness:

```python
def generate_key():
    return pad("".join(random.choice(string.digits) for _ in range(6)))   # "DDDDDD  "
```

Each key is `6 digits + two spaces` → keyspace 10⁶ per key, 10¹² for the pair. The service:

- prints `double_encrypt(FLAG)` on connect,
- then loops, encrypting any hex input we send (a chosen-plaintext oracle).

`pad` always appends at least one space, and if the input is a multiple of 8 it appends a **full** 8-space block — so sending an 8-byte input yields a first ciphertext block that is exactly `E_k2(E_k1(our 8 bytes))`.

## Solve Path

### Meet-in-the-middle

Double encryption with independent keys is vulnerable to MITM, which trades the 10¹² joint search for two 10⁶ passes. With a known pair `(P, C)` where `C = E_k2(E_k1(P))`:

1. For every candidate `k1`, store `E_k1(P) → k1` in a table (the "middle" value).
2. For every candidate `k2`, compute `D_k2(C)` and look it up; a hit gives the real `(k1, k2)`.

```python
known = b"01234567"                 # sent as hex; first ciphertext block is E_k2(E_k1(known))
table = { DES.new(k, DES.MODE_ECB).encrypt(known): k for k in keys() }   # 10^6 entries
for k in keys():
    mid = DES.new(k, DES.MODE_ECB).decrypt(C)
    if mid in table:
        k1, k2 = table[mid], k       # -> 753955, 604282
        break
```

### Decrypt the flag

With both keys, peel the layers off the flag ciphertext (printed on connect):

```python
inner = DES.new(k2, DES.MODE_ECB).decrypt(flag_ct)
flag  = DES.new(k1, DES.MODE_ECB).decrypt(inner).rstrip()
```

The result is `a57148e1efacf40698d706c42cc34f0b` (16 bytes, two clean blocks) — matching the "flag is not in standard format" hint.

## Exploit

[`solve.py`](solve.py) (run under the Sage env for PyCryptodome's `DES`) connects, captures the flag ciphertext and one chosen-plaintext pair, runs MITM, and decrypts:

```bash
sage -python solve.py xebec.cylabacademy.net 17436
```

Key functions: `keys()` (the 10⁶ `"DDDDDD  "` candidates), `recv_until` (socket read helper), and the MITM table build + match in `main`.

## Verification

```text
$ sage -python solve.py xebec.cylabacademy.net 17436
KEY1 b'753955  ' KEY2 b'604282  '
FLAG: a57148e1efacf40698d706c42cc34f0b
real    0m16.9s
```

## Flag

```text
a57148e1efacf40698d706c42cc34f0b
```

## Lessons Learned

- Double encryption does **not** square the security: meet-in-the-middle turns a 2n-bit joint key search into ~2·2ⁿ work plus 2ⁿ memory. This is exactly why 3DES (not 2DES) is the standard.
- A tiny key-generation space (here 10⁶ per key from 6 digits) makes even the MITM trivial — key entropy, not the cipher, is the bottleneck.
- `pad` appending a full block when the input is already block-aligned is a convenient way to get a clean known-plaintext block out of a chosen-plaintext oracle.
