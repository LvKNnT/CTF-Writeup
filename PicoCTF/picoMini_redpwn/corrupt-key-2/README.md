# corrupt-key-2 Writeup

## Summary

Another zeroed RSA private key. This time `p` survives except for three separate gaps, which calls for a multivariate version of Coppersmith's method.

Flag:

```text
picoCTF{1d68da1447328c3f11541d076c9c613957d86566}
```

## Triage

Parsing the DER by hand shows `n` intact and this value of `p`:

```text
fe8984407b0816cc28e5ccc6bb7379 0000000000 ca3806dd2cfdfc8d616b 00000000
6109a4dbe3876b8d1b8adc9175dfba0e1ef318801648d6 0000000000 a05b
```

The gaps are 40, 32 and 40 bits, 112 in total. A single-variable attack would have to treat everything from the first gap downward as unknown, which is far too much.

## Solve Path

### Stage 1: a linear equation in three unknowns

Write `p = known + 2^352 x + 2^240 y + 2^16 z`. This is a linear polynomial with small roots modulo the unknown divisor `p`, the setting of Herrmann and May. Multiplying by the inverse of `2^352` makes it monic in `x`.

### Stage 2: choose the lattice

The shift polynomials are `y^a z^b f^k n^max(t-k, 0)` with total degree at most `m`. My first attempts with `m = 4` to `6` and `t = 2` or `3` failed. Estimating the determinant shows why: the expected vector was longer than `p^t`. For `t = 1` and `m = 6` the estimate is about 509 bits against a limit of 512, which just fits. The lattice has dimension 84 and reduces in under a minute.

### Stage 3: solve for the roots

The short vectors are polynomials that vanish at the root over the integers. A Groebner basis over a 60-bit prime field, larger than any of the unknowns, reduces them to three linear equations:

```python
G = R.change_ring(F).ideal(short[:count]).groebner_basis()
```

The candidate is accepted only if it divides `n`. PKCS#1 v1.5 decryption then gives the flag.

## Exploit

[`solve.sage`](solve.sage) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
sage solve.sage
```

Key helpers:

- `read_key`: Walk the DER by hand: the zeroed key is not a valid RSA key.
- `decrypt`: Textbook decryption, then drop the PKCS#1 v1.5 padding if present.
- `attack`: Herrmann-May: known + sum(2^shift * x_i) = 0 mod p, all x_i small.

## Verification

```text
$ sage solve.sage
p = 0xfe8984407b0816cc28e5ccc6bb73797672409427ca3806dd2cfdfc8d616bdce2f5fe6109a4dbe3876b8d1b8adc9175dfba0e1ef318801648d658029ae283a05b
Message successfully decrypted - your flag: picoCTF{1d68da1447328c3f11541d076c9c613957d86566}
```

## Flag

```text
picoCTF{1d68da1447328c3f11541d076c9c613957d86566}
```

## Lessons Learned

- Several small gaps in a prime are recoverable when their total size is small enough.
- Estimate the determinant before running: a larger lattice with the wrong `t` still fails.
- Solving over a prime field avoids slow rational Groebner bases.
