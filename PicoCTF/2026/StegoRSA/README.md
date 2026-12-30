# StegoRSA Writeup

## Summary

An offline crypto challenge with two files: `image.jpg` and a 256-byte
ciphertext, `flag.enc`. RSA itself is not attacked. The private key is
hex-encoded in the JPEG's comment segment, so extracting it is enough to
decrypt the flag.

Flag:

```text
academy{rs4_k3y_1n_1mg_42380180}
```

## Triage

`flag.enc` is exactly 256 bytes, the size of one RSA-2048 block. The image
displays normally (a key with a keyhole in it), and its end-of-image marker
`FF D9` is in the last two bytes, so nothing is appended after it.

The header is where it gets unusual:

```bash
xxd -l 80 image.jpg
```

```text
00000000: ffd8 ffe0 0010 4a46 4946 0001 0100 0001  ......JFIF......
00000010: 0001 0000 fffe 0d52 3264 3264 3264 3264  .......R2d2d2d2d
00000020: 3264 3432 3435 3437 3439 3465 3230 3530  2d424547494e2050
00000030: 3532 3439 3536 3431 3534 3435 3230 3462  524956415445204b
00000040: 3435 3539 3264 3264 3264 3264 3264 3061  45592d2d2d2d2d0a
```

## Solve Path

`FF FE` at offset 20 is the JPEG comment marker. The next two bytes, `0D 52`,
give a segment length of 3410, far more than an ordinary comment needs.

The comment is ASCII hex. It starts with `2d2d2d2d2d424547494e`, which is
`-----BEGIN`. The segment length includes its own two bytes, so the body runs
from `start + 4` to `start + 2 + length`:

```python
start = image.index(b"\xff\xfe")
length = int.from_bytes(image[start + 2:start + 4], "big")
pem = bytes.fromhex(image[start + 4:start + 2 + length].decode().strip("\x00 \r\n"))
```

The result is a 28-line PEM block framed by `-----BEGIN PRIVATE KEY-----` and
`-----END PRIVATE KEY-----`, an unencrypted PKCS#8 RSA key.

With the private key, decryption is `m = c^d mod n`. PyCryptodome was not
installed, so the solver reads `n` and `d` from the key's DER encoding itself.
The decrypted block starts with `00 02`, which identifies PKCS#1 v1.5
encryption padding: random non-zero bytes, a `00` separator, then the message.

```python
padded = pow(int.from_bytes(ciphertext, "big"), d, n).to_bytes((n.bit_length() + 7) // 8, "big")
flag = padded[padded.index(b"\x00", 2) + 1:]
```

## Exploit

[`solve.py`](solve.py) goes from `image.jpg` and `flag.enc` to the printed flag
using only the Python standard library:

```bash
python solve.py
```

- `read_tlv` reads one DER element and returns its tag, value and end position.
- `elements` iterates over the children of a DER sequence.
- The top-level code extracts the comment, unwraps PKCS#8 to PKCS#1, decrypts
  and strips the padding.

## Verification

Run against the provided files:

```text
$ python solve.py
academy{rs4_k3y_1n_1mg_42380180}
```

## Flag

```text
academy{rs4_k3y_1n_1mg_42380180}
```

## Lessons Learned

- Check image metadata and marker segments (comment, EXIF, APPn), not only data
  appended after the end-of-image marker.
- Hex beginning `2d2d2d2d2d424547494e` is `-----BEGIN`: a PEM object in disguise.
- RSA gives no protection once the private key travels with the public material.
