# Compress and Attack Writeup

## Summary

A service ([`compress_and_attack.py`](compress_and_attack.py), `nc xebec.cylabacademy.net <port>`) computes `Salsa20(zlib.compress(flag + user_input))` and prints the ciphertext length each time. Salsa20 is a stream cipher, so ciphertext length equals the *compressed* length — a **CRIME-style compression oracle**. Guessing the flag one byte at a time, the correct next character makes `flag + known + c` compress shorter, leaking the flag. Flag is non-standard wording but uses the `academy{}` shape.

Flag:

```text
academy{sheriff_you_solved_the_crime}
```

## Triage

```python
compressed_text = compress(flag + usr_input)   # zlib
encrypted = encrypt(compressed_text)           # Salsa20: nonce + stream XOR
... print(len(encrypted_text))                 # == len(compressed_text)
```

Two facts combine into the vulnerability:

- **Compression before encryption** — `zlib.compress(flag + usr_input)` is shorter when `usr_input` repeats content already present in `flag` (LZ77 back-references).
- **Stream cipher preserves length** — Salsa20 output length equals plaintext length, so the printed length *is* the compressed length. Fresh key/nonce per call do not add noise; length is a deterministic function of `usr_input`.

This is exactly the CRIME/BREACH setting.

## Solve Path

### Byte-at-a-time guessing

The flag is the compressed prefix. If `usr_input = known + c` where `known` is the recovered flag prefix and `c` is the true next byte, then the string `known + c` matches a longer prefix of `flag`, so zlib emits a longer back-reference → fewer output bytes. For each candidate `c`, request the length and pick the minimum.

To make the signal robust against Huffman/block-boundary ties, submit the guess **doubled** (`(known+c)(known+c)`), which amplifies the LZ77 match-length difference:

```python
known = "academy{"
while True:
    best_c = min(CHARSET, key=lambda c: oracle_len((known+c)*2))
    known += best_c
    if best_c == "}":
        break
```

Each correct extension kept the length at a local minimum; wrong guesses were strictly longer.

### Surviving instance limits

CyLab instances expire (~15 min) and the socket drops mid-run. The solver auto-reconnects on `ConnectionReset`/`OSError` and resumes from the recovered prefix (passed as an argument), so an expiry costs only a reconnect, not progress.

## Exploit

[`solve.py`](solve.py) connects, runs the doubled-probe byte-at-a-time search over a printable charset, and reconnects/resumes on drops:

```bash
python solve.py xebec.cylabacademy.net <port>
# resume after a drop:
python solve.py <host> <port> 'academy{sheriff_you_so'
```

Key parts: `Oracle.length` (send input, parse the printed length, auto-reconnect), and the candidate loop in `main` that extends `known` by the shortest-length character.

## Verification

```text
known = 'academy{sheriff_you_solved_the_crime}'  (len 51)
FLAG: academy{sheriff_you_solved_the_crime}
```

Captured from the live instance (the recovery spanned several instances via auto-reconnect).

## Flag

```text
academy{sheriff_you_solved_the_crime}
```

## Lessons Learned

- **Compress-then-encrypt leaks plaintext**: the ciphertext length reveals how well attacker-controlled input compresses against the secret. Encryption hides content, not length.
- A length-preserving cipher (any stream cipher / CTR mode) turns the compressed size into a free side channel — the CRIME attack.
- Doubling the guessed substring is a simple, reliable way to beat Huffman/block-boundary noise in a zlib compression oracle.
- Defenses: never compress secret and attacker data together; pad/align lengths, or separate the secret from user-influenced data before compression.
