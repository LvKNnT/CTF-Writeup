# It's Not My Fault 1 Writeup

## Summary

An interactive RSA service (`nc chatelaine.cylabacademy.net <port>`, source [`not_my_fault_1.py`](not_my_fault_1.py)) gives you the public modulus `n` and a "clue" `e`, then asks for `p + q` within 15 minutes. The CRT private exponent `d_p` is generated far too small (at most 2²⁰), which — despite the name — is **not** a fault attack but a small-CRT-exponent factorization: `gcd(a^{e·d_p} − a, n) = p`.

Flag:

```text
academy{1_c4n'7_b3l13v3_17'5_n07_f4ul7_4774ck!!!}
```

## Triage

From the source, after a proof-of-work the server builds a key with `gcd(p−1, q−1) == 2` and runs `get_clue(p, q, BITS=20)`:

```python
d_p = random.randint(1, 1 << BITS)          # <= 2^20, SMALL
d_q = random.randint(1, q - 1)
d   = CRT(d_p, p - 1, d_q, q - 1)            # d ≡ d_p (mod p-1)
e   = inverse(d, (p - 1) * (q - 1))
print("Clue : ", e)
```

Then `get_flag` prints the flag iff you send `p + q`. So the whole challenge is: given `n` and `e`, factor `n` using the fact that `d_p` is tiny.

## Solve Path

### The math

`e = d⁻¹ mod φ(n)` means `e·d ≡ 1 (mod φ)`, hence `e·d ≡ 1 (mod p−1)`. Since `d ≡ d_p (mod p−1)`:

```
e · d_p ≡ 1 (mod p−1)
```

By Fermat's little theorem, for any base `a` coprime to `p`:

```
a^{e·d_p} ≡ a^{1} ≡ a (mod p)
```

but generally `a^{e·d_p} ≢ a (mod q)`. Therefore, for the **true** small `d_p`:

```
gcd(a^{e·d_p} − a, n) = p
```

### Efficient search

Rather than a full modexp per candidate, keep a running power. Let `b = a^e mod n`; then `a^{e·d_p} = b^{d_p}`. Iterate `d_p = 1 … 2²⁰`, updating `cur = cur·b mod n`, and batch the gcd by multiplying `(cur − a)` together, taking one `gcd` per block:

```python
b = pow(A, e, n); cur = 1; prod = 1; batch = []
for dp in range(1, (1 << 20) + 1):
    cur = cur * b % n
    prod = prod * ((cur - A) % n) % n
    batch.append(cur)
    if len(batch) == 4096:
        if 1 < math.gcd(prod, n) < n:
            for c in batch:                  # pinpoint within the block
                g = math.gcd((c - A) % n, n)
                if 1 < g < n: return g
        prod = 1; batch = []
```

This factors the 1024-bit `n` in seconds. Then `q = n // p` and the answer is `p + q`.

### Proof of work

First the server requires a string starting with 5 given digits whose MD5 ends in 6 given hex digits — brute-forced by appending a counter:

```python
while True:
    attempt = f"{prefix}{i}"
    if hashlib.md5(attempt.encode()).hexdigest().endswith(suffix): break
    i += 1
```

## Exploit

[`solve_current.py`](solve_current.py) solves the PoW, reads `n` and `e`, factors with the batched small-`d_p` search, and sends `p + q`. (The repo also has the original pwntools-based [`solve.py`](solve.py).) Run:

```bash
python solve_current.py chatelaine.cylabacademy.net 46206
```

Key functions: `solve_pow` (MD5 suffix brute force), `recv_regex` (read until a field is fully received), `factor` (incremental-power + batched-gcd small-CRT-exponent attack).

## Verification

```text
$ python solve_current.py chatelaine.cylabacademy.net 46206
PoW: prefix=28329 suffix=baab9f
n has 1024 bits; factoring...
p+q = 231758458183750743650504803623804345624291839033611...
FLAG: academy{1_c4n'7_b3l13v3_17'5_n07_f4ul7_4774ck!!!}
```

Captured from the live instance.

## Flag

```text
academy{1_c4n'7_b3l13v3_17'5_n07_f4ul7_4774ck!!!}
```

## Lessons Learned

- A small CRT exponent `d_p` breaks RSA without any fault: `e·d_p ≡ 1 (mod p−1)` makes `a^{e·d_p} ≡ a (mod p)`, so `gcd(a^{e·d_p} − a, n)` leaks a factor — brute-forceable whenever `d_p` fits in a searchable range (here 2²⁰).
- Turn a per-candidate modexp into one running multiplication (`b^{d_p}` incrementally) and batch the gcd; a naive loop of 2²⁰ full modexps is far slower.
- When reading length-varying fields from a socket, read until the field fully matches a pattern rather than until a fixed marker — a marker can arrive before the value that follows it.
