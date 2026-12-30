# corrupt-key-1 Writeup

## Summary

A 1024-bit RSA private key with almost everything zeroed out. Only the modulus and the top half of the prime `p` survive, which is right at the limit of Coppersmith's method.

Flag:

```text
picoCTF{d741543f172970457e6a9aaa890935b8}
```

## Triage

`private.key` is still valid DER. Parsing it by hand shows `n` and `e` intact; `d`, `q` and the CRT values are zero, and `p` is half there:

```text
p = e700568ff506bd5892af92592125e06cbe9bd45dfeafe931a333c13463023d4f 00000000...
```

That is 256 known bits and 256 unknown bits.

## Solve Path

### Stage 1: set up the bound

Coppersmith's method finds a small root modulo an unknown divisor `p` of `n` when the root is below about `n^(1/4)`, here 2^256. That limit is reached only with an infinitely large lattice, so a practical lattice needs the unknown to be a few bits smaller. Three savings provide them:

- guess the next 4 bits, giving 16 independent jobs;
- `p` is odd, so write the rest as `2y + 1`;
- centre the interval so that `y` may be negative.

### Stage 2: Howgrave-Graham lattice

With `f(y) = y + a`, the polynomials `n^(h-i) * f^i` and `y^j * f^h` all vanish modulo `p^h`. A short combination of them vanishes over the integers, and its root can be computed directly. The solver uses `h = 22` and dimension 45:

```python
polys = [n ** (h - i) * (y + a) ** i for i in range(h)]
polys += [y ** j * (y + a) ** h for j in range(dim - h)]
```

The guesses run in 12 parallel processes, and the job finishes in about 35 seconds.

### Stage 3: decrypt

With `p` known, the message decrypts to a block starting with `00 02`, which is PKCS#1 v1.5 padding. The flag follows the next zero byte.

## Exploit

[`solve.sage`](solve.sage) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
sage solve.sage
```

Key helpers:

- `read_key`: Walk the DER by hand: the zeroed key is not a valid RSA key.
- `decrypt`: Textbook decryption, then drop the PKCS#1 v1.5 padding if present.
- `try_guess`: Howgrave-Graham on p = base + 2y with |y| < X; the top GUESS bits are fixed.

## Verification

```text
$ sage solve.sage
p = 0xe700568ff506bd5892af92592125e06cbe9bd45dfeafe931a333c13463023d4fc25c71b1e8c70d8c28c10fe025474ea96f90887e707f76205565e9e241d571bb
Here is your flag: picoCTF{d741543f172970457e6a9aaa890935b8}
```

## Flag

```text
picoCTF{d741543f172970457e6a9aaa890935b8}
```

## Lessons Learned

- Half of the bits of one prime are enough to factor `n`.
- Near a theoretical bound, brute-forcing a few bits is cheaper than a larger lattice.
