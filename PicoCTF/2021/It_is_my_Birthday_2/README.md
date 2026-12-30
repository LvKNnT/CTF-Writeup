# It is my Birthday... again! (Birthday 2) Writeup

## Summary

A web upload (`http://chatelaine.cylabacademy.net:<port>/`, `POST /upload` with `file1`/`file2`) asks for **two different valid PDFs with the same SHA-1 hash**, both ending in the same last 1000 bytes as the provided [`invite.pdf`](files/invite.pdf). SHA-1 is collision-broken (SHAttered), and Merkle–Damgård lets us append a shared suffix to the two published SHAttered PDFs to meet the tail constraint.

Flag:

```text
academy{h4ppy_b1rthd4y_2_m3_34cd750e}
```

## Triage

The form takes two files and checks server-side that they are different, valid PDFs, share a SHA-1 hash, and end with `invite.pdf`'s final 1000 bytes (its xref tail / trailer / `startxref` / `%%EOF`). Computing a fresh SHA-1 collision is infeasible, so reuse the public **SHAttered** collision — two 422,435-byte PDFs with identical SHA-1 (`38762cf7f55934b34d179ae6a4c80cadccbb7f0a`):

```text
$ sha1sum shattered-1.pdf shattered-2.pdf
38762cf7...  shattered-1.pdf
38762cf7...  shattered-2.pdf      # same SHA-1, different bytes
```

## Solve Path

### Why a shared suffix keeps the collision

The two SHAttered files are an identical-prefix collision: they differ only in two 64-byte blocks, their SHA-1 internal state is equal at the following block boundary, and they are byte-identical from there to the end (and equal length). Because SHA-1 is Merkle–Damgård and pads only once at the very end based on total length, appending the **same** suffix `S` to both keeps every chaining state equal:

```
SHA1(shattered1 || S) == SHA1(shattered2 || S)   for any S
```

So set `S =` the last 1000 bytes of `invite.pdf`. Both results then end with exactly those bytes, still collide, and remain different (they differ in the SHAttered collision blocks).

```python
s1  = open("shattered-1.pdf", "rb").read()
s2  = open("shattered-2.pdf", "rb").read()
tail = open("invite.pdf", "rb").read()[-1000:]
open("party1.pdf", "wb").write(s1 + tail)
open("party2.pdf", "wb").write(s2 + tail)
```

Verification:

```text
a != b                : True
sha1(a) == sha1(b)    : True  (133f99dc4ac356ad2b2b611f82d51fda3451d352)
a[-1000:] == b[-1000:] == invite[-1000:] : True
both start with %PDF  : True
```

### Upload

```bash
curl -s -i -X POST "http://chatelaine.cylabacademy.net:<port>/upload" \
  -F "file1=@party1.pdf;type=application/pdf" \
  -F "file2=@party2.pdf;type=application/pdf"
```

The server responds `302` and sets a Flask session flash cookie containing the flag (base64 JSON):

```json
{"_flashes":[{" t":["success","Flag: academy{h4ppy_b1rthd4y_2_m3_34cd750e}\n"]}]}
```

## Exploit

[`solve.py`](solve.py) downloads the two SHAttered PDFs (if absent), appends `invite.pdf`'s last 1000 bytes to each, verifies the collision, and POSTs them. Artifacts live in [`files/`](files/): the two SHAttered sources and the built `party1.pdf` / `party2.pdf`.

## Verification

```text
$ curl ... /upload  ->  302, Set-Cookie session flash:
   "success", "Flag: academy{h4ppy_b1rthd4y_2_m3_34cd750e}"
```

Captured from the live instance.

## Flag

```text
academy{h4ppy_b1rthd4y_2_m3_34cd750e}
```

## Lessons Learned

- SHA-1 is collision-broken: never prove file identity or authenticity with it. The public SHAttered pair is a ready-made collision — no new computation needed.
- Merkle–Damgård construction means an identical-prefix collision survives any **shared suffix**: `SHA1(A‖S) = SHA1(B‖S)` when `A`,`B` collide at a block boundary and have equal length. That is exactly how a "same tail" constraint is satisfied for free.
- PDF format tolerates trailing bytes after `%%EOF`, so appending a foreign trailer still leaves a file that opens and begins with `%PDF`.
