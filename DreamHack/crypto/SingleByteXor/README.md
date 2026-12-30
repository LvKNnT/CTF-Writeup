# SingleByteXor Writeup

## Summary

This challenge supplies a short hex-encoded message encrypted by XORing every byte with the same one-byte key. The known Dreamhack prefix `DH{` directly reveals key `0x10`; a complete 256-key search confirms it is the only printable, well-formed flag candidate.

Flag:

```text
DH{tHe_k1LleR_1s_dReAm}
```

## Triage

The `DyingMessage` artifact contains:

```text
54586b6458754f7b215c7c75424f21634f744275517d6d
```

It has an even number of hexadecimal characters, so it decodes cleanly into 23 ciphertext bytes.

## Solve Path

For single-byte XOR, encryption and decryption both use:

```text
plaintext_byte = ciphertext_byte XOR key
```

The expected flag prefix immediately exposes the key:

```text
0x54 XOR ord('D') = 0x10
0x58 XOR ord('H') = 0x10
0x6b XOR ord('{') = 0x10
```

XORing every ciphertext byte with `0x10` produces:

```text
DH{tHe_k1LleR_1s_dReAm}
```

The solver still checks every key from `0x00` through `0xff` and requires exactly one printable candidate beginning with `DH{` and ending with `}`.

## Exploit

The complete solver is in `solve.sage`. Run it from this directory with:

```bash
python .\solve.sage
```

Its main components are:

- `single_byte_xor`: applies a candidate key to every byte.
- `is_flag_candidate`: validates printable Dreamhack flag syntax.
- `attack`: searches the complete 256-value keyspace and requires one match.
- `main`: parses `DyingMessage` and verifies the result by re-encryption.

## Verification

The local solver recovered the key and flag:

```text
key: 0x10
flag: DH{tHe_k1LleR_1s_dReAm}
```

The solver then reapplies key `0x10` and asserts that the original ciphertext is reproduced exactly.

## Flag

```text
DH{tHe_k1LleR_1s_dReAm}
```

## Lessons Learned

- Reusing one XOR byte across an entire message leaves only 256 possible keys.
- A known flag prefix can recover the key directly and validate it across several bytes.
- Re-encryption is a simple end-to-end check for symmetric transformations such as XOR.
