# ChaCha Slide Writeup

## Summary

A service ([`challenge.py`](challenge.py), `nc xebec.cylabacademy.net <port>`) encrypts two known messages with ChaCha20-Poly1305 **reusing a single nonce**, then lets you submit one ciphertext it will decrypt-and-verify; if the plaintext contains `But it's only secure if used correctly!` it prints the flag. Nonce reuse makes the Poly1305 one-time key `(r, s)` repeat — the Poly1305 **forbidden attack**: two tags give a polynomial equation in `r` over GF(2¹³⁰−5), recover `r` and `s`, then forge a valid tag for a chosen ciphertext.

Flag:

```text
academy{7urn_17_84ck_n0w_711e6296}
```

## Triage

Key observations from the source:

- `nonce = secrets.token_bytes(12)` is generated **once** and used for both demo encryptions **and** for decrypting the user's message.
- Each ciphertext is printed as `ciphertext || tag || nonce`, and the plaintexts are given in hex.
- `decrypt` verifies the Poly1305 tag, then returns the plaintext; the flag prints if `goal` is in it.

Reusing a nonce with the same key is the cardinal sin for ChaCha20-Poly1305: the per-message Poly1305 key `r, s = ChaCha20(key, nonce, counter=0)[:32]` is identical for both messages, and the ChaCha20 keystream is identical too.

## Solve Path

### Poly1305 as a polynomial

For AAD-less ChaCha20-Poly1305 the MAC input is `ciphertext || pad16 || le64(0) || le64(len(ct))`, split into 16-byte blocks `b_j` (each `+2¹²⁸`). The tag is:

```
a = Σ_j b_j · r^(n−j+1)  (mod 2¹³⁰−5)
tag = (a + s) mod 2¹²⁸
```

### Recovering r (forbidden attack)

With the same `(r, s)`, subtracting the two tag equations cancels `s`:

```
(a1 − a2) ≡ (tag1 − tag2)   (mod 2¹²⁸)
```

`a_i = P_i(r) mod p` with `p = 2¹³⁰−5`, so `a1 − a2 ∈ (−p, p)` and equals `δ + k·2¹²⁸` for a small integer `k`. For each candidate, solve `P1(r) − P2(r) − W ≡ 0` over GF(p) and keep roots that satisfy Poly1305's **clamping** (`r == r & 0x0ffffffc0ffffffc0ffffffc0fffffff`):

```python
for k in range(-10, 11):
    W = delta + k * 2**128
    for root, _ in (P1 - P2 - Fp(W)).roots():
        r = int(root)
        if r == (r & CLAMP):
            s = (t1 - int(P1(Fp(r)))) % 2**128
            if (int(P2(Fp(r))) + s) % 2**128 == t2:   # verify against the 2nd tag
                ...
```

### Forging

The keystream is recoverable from the first pair: `keystream = pt1 ⊕ ct1`. To make the decryption yield `goal`, set `ct_goal = goal ⊕ keystream[:len(goal)]`, compute `a = P_goal(r) mod p`, and `tag = (a + s) mod 2¹²⁸`. Submit `ct_goal || tag || nonce`; it verifies and decrypts to the goal.

## Exploit

[`solve.py`](solve.py) (Sage, for GF(p) polynomial roots) connects, parses the two `(plaintext, ciphertext||tag||nonce)` pairs, recovers `(r, s)`, forges the goal ciphertext+tag, and submits it:

```bash
sage -python solve.py xebec.cylabacademy.net 31868
```

Key functions: `blocks` (Poly1305 AEAD block decomposition), `poly` (build the tag polynomial), and the root-search/verify loop in `main`.

## Verification

```text
$ sage -python solve.py xebec.cylabacademy.net 31868
FLAG: academy{7urn_17_84ck_n0w_711e6296}
```

Captured from the live instance.

## Flag

```text
academy{7urn_17_84ck_n0w_711e6296}
```

## Lessons Learned

- Never reuse a nonce with ChaCha20-Poly1305 (or AES-GCM): it repeats both the keystream (confidentiality break) and the one-time MAC key `(r, s)` (integrity break).
- The Poly1305 forbidden attack mirrors the AES-GCM one: two tags under one `(r, s)` give a polynomial equation whose root is `r`; the finite field is GF(2¹³⁰−5) and `r` is clamped, which filters spurious roots.
- Account for the final `(a + s) mod 2¹²⁸` truncation by testing the few possible high-bit carries (`δ + k·2¹²⁸`) when forming the polynomial's constant term.
