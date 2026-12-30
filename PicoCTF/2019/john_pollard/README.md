# john_pollard Writeup

## Summary

An X.509 certificate with a 53-bit RSA modulus. The flag is the pair of prime factors.

Flag:

```text
academy{73176001,67867967}
```

## Triage

The PEM block in `cert` is short. Its public key contains:

```text
n = 4966306421059967, e = 65537
```

The title refers to John Pollard, inventor of the rho and p-1 factoring methods.

## Solve Path

A 16-digit number factors instantly with any method:

```python
key = RSA.import_key((HERE / "cert").read_text())
p, q = sorted(factorint(key.n))
```

The flag has the form `academy{p,q}`. The solver prints the larger prime first, which is the order I expect the site to accept; the challenge page does not state it.

## Exploit

[`solve.py`](solve.py) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
python solve.py
```

## Verification

```text
$ python solve.py
4966306421059967 = 67867967 * 73176001
academy{73176001,67867967}
```

## Flag

```text
academy{73176001,67867967}
```

## Lessons Learned

- A certificate publishes its modulus; extract it and check the size.
- A 53-bit RSA key gives no protection.
