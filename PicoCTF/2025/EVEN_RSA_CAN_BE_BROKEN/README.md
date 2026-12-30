# EVEN RSA CAN BE BROKEN??? Writeup

## Summary

An RSA challenge reached with `nc chatelaine.cylabacademy.net <port>` (host and port appear at launch). The service prints a fresh `N`, `e` and ciphertext each connection and asks you to decrypt with only the public key. The `N` is always even — one of its "primes" is 2 — so it factors instantly. Source: [`encrypt_service.py`](encrypt_service.py) (the `encrypt.py` provided with the challenge).

Flag:

```text
academy{tw0_1$_pr!m3d832b35c}
```

## Triage

The service sends three lines and closes:

```text
N: 1534169729313821034027023505152183377768950642867014289497006130798942508651...
e: 65537
cyphertext: 3398914203442003351471379394879561294319461958405249951985726216903196...
```

The provided source generates the key with a custom helper:

```python
from setup import get_primes
...
p, q = get_primes(k // 2)
N = p * q
```

`setup` is not shipped, but the challenge title — EVEN RSA — points straight at the weakness: `get_primes` returns 2 as one of the primes, making `N = 2 * q` even.

## Solve Path

RSA security depends on `N` being hard to factor. Here it is trivial: checking `N % 2` gives 0, so `p = 2` and `q = N / 2`. With both primes known, the private key follows directly:

```python
assert n % 2 == 0
p, q = 2, n // 2
d = inverse(e, (p - 1) * (q - 1))
m = pow(c, d, n)
```

Because a new `N` and ciphertext are issued per connection, the solver reads them from the same socket it decrypts from, rather than hard-coding the sample above.

## Exploit

[`solve.py`](solve.py) connects to the instance, parses `N`, `e` and the ciphertext from the banner, factors `N` as `2 * (N/2)`, and prints the decrypted flag. Pass the launched host and port:

```bash
python solve.py chatelaine.cylabacademy.net 22657
```

Key helpers:

- `get_values`: reads the socket until it closes and extracts `N`, `e`, `c`.
- `attack`: asserts `N` is even, sets `p = 2`, derives `d`, and decrypts.

## Verification

Run against a live instance:

```text
$ python solve.py chatelaine.cylabacademy.net 22657
academy{tw0_1$_pr!m3d832b35c}
```

The flag was captured from the live instance during this session.

## Flag

```text
academy{tw0_1$_pr!m3d832b35c}
```

## Lessons Learned

- RSA assumes two large primes; if either factor is tiny (here 2), `N` factors by inspection.
- An even modulus is an instant tell — check `N % 2` before anything else.
- Reading `N`, `e` and `c` from the live socket handles the per-connection regeneration without editing the script.
