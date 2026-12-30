# Basic_Crypto1 Writeup

## Summary

This introductory cryptography challenge provides `encode.txt`, which contains an uppercase Caesar ciphertext. Comparing the ciphertext with likely English reveals a shift of three; reversing that shift recovers the plaintext and converting its spaces to underscores gives the Dreamhack flag.

Flag:

```text
DH{BASIC_CRYPTO_DREAMHACK}
```

## Triage

Reading the only challenge input gives a short, space-separated ciphertext:

```text
EDVLF FUBSWR GUHDPKDFN
```

The repeated alphabetic structure suggests a Caesar cipher rather than an encoding such as hexadecimal or Base64. In particular, shifting `EDVLF` backward by three positions produces `BASIC`.

## Solve Path

For each uppercase ciphertext character `C`, decryption is:

```text
P = (C - 'A' - 3) mod 26 + 'A'
```

Applying this transformation while preserving spaces gives:

```text
EDVLF FUBSWR GUHDPKDFN
BASIC CRYPTO DREAMHACK
```

The recovered phrase is placed in Dreamhack's `DH{...}` format with spaces replaced by underscores.

## Exploit

The complete solver is in `solve.sage`. Run it from this directory with:

```bash
python .\solve.sage
```

Its main components are:

- `caesar_decrypt`: shifts uppercase ASCII backward while preserving nonletters.
- `attack`: applies the challenge's shift of three.
- `main`: reads `encode.txt`, prints the plaintext, and formats the flag.

## Verification

The local solver produced:

```text
ciphertext: EDVLF FUBSWR GUHDPKDFN
plaintext:  BASIC CRYPTO DREAMHACK
flag:       DH{BASIC_CRYPTO_DREAMHACK}
```

## Flag

```text
DH{BASIC_CRYPTO_DREAMHACK}
```

## Lessons Learned

- Caesar ciphers preserve spaces, word lengths, and repeated-letter structure.
- Testing all 26 shifts is enough when the shift is not immediately visible.
- Wrapping a classical cipher does not provide meaningful secrecy because its keyspace is tiny.
