# Textbook-DH Writeup

## Summary

This interactive challenge performs unauthenticated textbook Diffie-Hellman and lets an attacker replace both transmitted public values. The program rejects only `g = 2`, so sending `1` to each participant forces both shared secrets to the known value `1`, exposing the AES key used for both halves of the flag. The supplied archive contains no flag or live endpoint, so the flag below is intentionally a placeholder.

Flag:

```text
DH{UNKNOWN_FLAG}
```

## Triage

The source creates each public value as `g^x mod p`, pauses for an attacker-controlled replacement, and validates only equality with `g`:

```python
alice_k = alice.calc_key()
print(f"Alice sends her key to Bob. Key: {hex(alice_k)}")
print("Let's inturrupt !")
alice_k = int(input(">> "))
if alice_k == alice.g:
    exit("Malicious key !!")
bob.set_shared_key(alice_k)
```

Bob's exchange repeats the same logic. The shared integer is converted directly into an AES-128 key using MD5, and each participant encrypts one half of the flag with AES-ECB:

```python
self.sk = pow(k, self.x, self.p)
aes_key = hashlib.md5(str(self.sk).encode()).digest()
self.cipher = AES.new(aes_key, AES.MODE_ECB)
```

## Solve Path

Sending `2` is blocked, but `1` is accepted. For every private exponent `x` and prime modulus `p`:

```text
1^x mod p = 1
```

The attack therefore replaces Alice's public value with `1` before Bob receives it, then replaces Bob's public value with `1` before Alice receives it. Both participants derive the same predictable key:

```python
aes_key = hashlib.md5(b"1").digest()
```

The service prints two AES-ECB ciphertexts. Each is decrypted and unpadded independently because the two flag halves were padded separately:

```python
cipher = AES.new(hashlib.md5(b"1").digest(), AES.MODE_ECB)
alice_half = unpad(cipher.decrypt(bytes.fromhex(alice_ct)), 16)
bob_half = unpad(cipher.decrypt(bytes.fromhex(bob_ct)), 16)
flag = alice_half + bob_half
```

## Exploit

The complete solver is in `solve.sage`. Once a Dreamhack instance is launched, run:

```powershell
conda run -n base python .\solve.sage --host <HOST> --port <PORT>
```

Its main components are:

- `derive_aes_key`: reproduces the service's MD5-based derivation.
- `recv_until` and `recv_all`: handle the two interactive prompts and final transcript.
- `parse_ciphertexts`: extracts Alice's and Bob's hexadecimal ciphertexts.
- `decrypt_half`: performs AES-ECB decryption and PKCS#7 unpadding.
- `attack`: sends `1` at both interception points and joins the decrypted halves.
- `self_test`: verifies the full cryptographic recovery with a synthetic flag.

## Verification

The offline end-to-end test was run with:

```powershell
conda run -n base python .\solve.sage --self-test
```

```text
self-test passed: forcing shared secret 1 recovers both halves
```

This confirms the forced secret, key derivation, independent unpadding, parsing, and flag reconstruction. Live verification is not included because the provided archive contains only `challenge.py` and no Dreamhack host, port, or real flag.

## Flag

```text
DH{UNKNOWN_FLAG}
```

## Lessons Learned

- Unauthenticated Diffie-Hellman is vulnerable to man-in-the-middle key replacement.
- DH public values must be validated for range and subgroup membership; rejecting one specific value is insufficient.
- Predictable shared secrets make deterministic key derivation irrelevant, even when AES itself is secure.
- Authenticated key exchange protocols bind public values to identities and prevent this substitution attack.
