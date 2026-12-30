# triple-secure Writeup

## Summary

The flag is encrypted three times under three RSA moduli built from only three primes. Each pair of moduli shares a factor, so greatest common divisors break all of them.

Flag:

```text
picoCTF{1_gu3ss_tr1pl3_rs4_1snt_tr1pl3_s3cur3!!!!!!}
```

## Triage

`encrypt.py` shows the reuse:

```python
n1 = p * q
n2 = p * r
n3 = q * r
```

## Solve Path

Three GCDs give all the primes:

```python
p, q, r = gcd(n1, n2), gcd(n1, n3), gcd(n2, n3)
```

The encryption ran through `n1`, `n2`, `n3`, so decryption goes in reverse, with the private exponent for each modulus:

```python
for a, b in ((q, r), (p, r), (p, q)):
    c = pow(c, pow(e, -1, (a - 1) * (b - 1)), a * b)
```

## Exploit

[`solve.py`](solve.py) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
python solve.py
```

## Verification

```text
$ python solve.py
picoCTF{1_gu3ss_tr1pl3_rs4_1snt_tr1pl3_s3cur3!!!!!!}
```

## Flag

```text
picoCTF{1_gu3ss_tr1pl3_rs4_1snt_tr1pl3_s3cur3!!!!!!}
```

## Lessons Learned

- Two RSA moduli sharing a prime are both broken by one GCD.
- Repeating a broken cipher does not make it stronger.
