# ROT128 Writeup

## Summary

This challenge provides the encryption source and a hex-encoded encrypted file. Each original byte is increased by 128 modulo 256, an operation that is its own inverse, so applying the same high-bit flip reconstructs `flag.png`.

Flag:

```text
DH{y0u_So1ved_basic_cryp7o_How_wa5_1t?}
```

## Triage

The relevant loop in `rot128.py` converts every byte to a two-digit hexadecimal value and rotates its index by 128:

```python
for i in range(len(plain_list)):
    hex_b = plain_list[i]
    index = hex_list.index(hex_b)
    enc_list[i] = hex_list[(index + 128) % len(hex_list)]
```

`encfile` is therefore text containing hexadecimal ciphertext, not raw encrypted bytes. Its first bytes are:

```text
09D0CEC78D8A9A8A8080808DC9C8C4D2...
```

## Solve Path

For a plaintext byte `b`, encryption computes:

```text
E(b) = (b + 128) mod 256
```

Applying the operation twice adds 256, which is zero modulo 256:

```text
E(E(b)) = (b + 256) mod 256 = b
```

It is also equivalent to toggling the most significant bit:

```python
plaintext = bytes(byte ^ 0x80 for byte in ciphertext)
```

The first decrypted bytes are `89 50 4e 47 0d 0a 1a 0a`, the standard PNG signature. The recovered image contains the flag text.

![Recovered flag](flag.png)

## Exploit

The complete solver is in `solve.sage`. Run it from this directory with:

```bash
conda run -n base python .\solve.sage
```

Its main components are:

- `parse_ciphertext`: converts the hexadecimal text to ciphertext bytes.
- `attack`: flips bit seven of every byte with XOR `0x80`.
- `main`: writes `flag.png` and checks its PNG signature.

## Verification

The solver generated a valid 74,405-byte PNG:

```text
wrote 74405 bytes to .\ROT128\flag.png
magic: 89504e470d0a1a0a
```

Reapplying the ROT128 transformation to the recovered PNG reproduced `encfile` exactly, confirming the decryption byte-for-byte.

## Flag

```text
DH{y0u_So1ved_basic_cryp7o_How_wa5_1t?}
```

## Lessons Learned

- Adding half the byte-space modulo 256 is an involution: encryption and decryption are identical.
- Known file signatures provide a quick correctness check for byte transformations.
- Reversible byte substitutions without a secret key are encodings, not secure encryption.
