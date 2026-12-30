# Secure Protocols Writeup

## Summary

This conceptual TLS task focuses on identifying secure protocol choices. The local folder has no challenge files or solve output, so the writeup documents the expected analysis path without inventing a flag.

## Triage

No local artifacts were present in `Secure_Protocols`.

## Solve Path

The relevant checklist for a secure TLS configuration is:

```text
TLS 1.2 or TLS 1.3
Authenticated key exchange
AEAD cipher suites such as AES-GCM or ChaCha20-Poly1305
Certificate validation
No SSLv2, SSLv3, TLS 1.0, TLS 1.1, export ciphers, NULL ciphers, or anonymous DH
```

If the challenge provides candidate protocol/cipher combinations, reject legacy SSL/TLS versions and unauthenticated or weak suites.

## Exploit

No standalone solve script is checked in for this challenge.

## Verification

```text
No local flag or solve output was present in the checked-in artifacts.
```

## Flag

```text
Not captured in the checked-in artifacts.
```

## Lessons Learned

- Modern TLS security depends on version, cipher suite, authentication, and certificate validation together.
- "Encrypted" is not enough if the protocol permits downgrade or unauthenticated key exchange.
