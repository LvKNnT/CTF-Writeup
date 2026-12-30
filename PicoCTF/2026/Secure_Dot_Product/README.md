# Secure Dot Product Writeup

## Summary

An interactive service ([`remote.py`](remote.py), `nc xebec.cylabacademy.net <port>`) encrypts the flag with a random 32-byte AES key — and then uses **that same key as its "key vector"**, computing `dot(your_vector, key)` for any vector you authorize. Authorization is a `sha512(salt + vector)` hash, but the salt is a secret *prefix* and five `(vector, hash)` pairs are handed out, so **SHA-512 length extension** forges hashes for attacker-chosen vectors. Reading the key bytes with crafted vectors recovers the AES key and decrypts the flag.

Flag:

```text
academy{n0t_so_s3cure_.x_w1th_sh@512_a8f04087}
```

## Triage

Key observations from the source:

- `key = secrets.token_bytes(32)` encrypts the flag (AES-CBC, IV printed) **and** becomes `self.key_vector = [byte for byte in key]`.
- `dot_product(v) = sum(v[i] * key[i] for ... zip(v, key_vector))` — leaks a linear combination of key bytes.
- To submit a vector you must provide `vector_hash = sha512(salt + vector_input[1:-1])`, compared for equality. The 256-byte `salt` is secret, prepended.
- Five trusted `(vector, hash)` pairs are printed.
- `parse_vector` keeps only characters in `0123456789,[]` (strips signs and spaces) then `ast.literal_eval`s a list — so coefficients are the **absolute values** of whatever digits survive.
- Input passes through `.decode('unicode_escape')`, letting us inject arbitrary bytes (e.g. SHA-512 glue padding) via `\xNN`.

Secret-prefix MAC `H(salt || message)` with known `(message, H)` pairs is the textbook **length-extension** setup.

## Solve Path

### Forging hashes

For a known trusted pair `(v, h)` with `h = sha512(salt + str(v)[1:-1])`, length extension yields, for any appended bytes `A`:

```
sha512(salt + str(v)[1:-1] + glue + A)
```

computable from `h` and the known prefix length `256 + len(str(v)[1:-1])` — no salt needed. The server hashes `input[1:-1]`, so the crafted input is `'[' + (str(v)[1:-1] + glue + A) + 'Z'`: the leading `[` and trailing `Z` are stripped before hashing but shape the parsed list; the glue bytes are non-printable and vanish under `parse_vector`'s sanitizer (verified no glue byte lands in `0123456789,[]`).

### Reading key bytes

The parsed vector becomes `[ |v[0]|, …, |v[k-1]|, <my appended numbers> ]` (the extended vector's abs values occupy the low `k` positions; `k = len(v)`). Append base-256 "slot" coefficients for positions `k..31`, reserving the low 4 bytes for the fixed low combination:

```python
coeffs = [256 ** (4 + (p - k)) for p in range(k, 32)]   # one slot per key byte
```

One query then returns `combo + Σ key[p]·256^(4+p-k)`, so `key[p] = (dot >> (32 + 8·(p-k))) & 0xff` recovers every key byte at positions `k..31`.

### Recovering the low bytes

The low `k` positions always carry the extended vector's own (fixed) coefficients, so extensions give only one equation there. Instead, resubmit the **five trusted vectors directly** (their hashes are known) to get five equations `Σ |v_j[i]|·key[i] = d_j`; substituting the already-known high bytes leaves five equations in the `k` low unknowns. This is solvable when the shortest trusted vector has length `≤ 5`, so the solver **reconnects until the trusted set is favorable** (each connection has a fresh key/salt and the flag re-encrypted). Then `sympy` solves the small linear system.

### Finishing

With all 32 key bytes, decrypt the flag with the printed IV:

```python
flag = unpad(AES.new(bytes(key), AES.MODE_CBC, iv).decrypt(ct), 16)
```

## Exploit

[`solve.py`](solve.py) (+ pure-Python [`sha512ext.py`](sha512ext.py) for the length extension — the native `hashpumpy` was broken on this Python) connects, parses the banner, reconnects until `min(len(trusted)) ≤ 5`, forges the base-256 slot query, resubmits the five trusted vectors, solves for the key, and decrypts. Run under Sage/any Python with PyCryptodome + sympy:

```bash
python solve.py xebec.cylabacademy.net 26898
```

Key functions: `recv_until`, `encode_line` (bytes → `\xNN` input), `query` (one vector+hash round), `attempt` (one connection: forge + read + solve + decrypt), `sha512ext.hashpump`.

## Verification

```text
$ python solve.py xebec.cylabacademy.net 26898
reconnect: kmin=17
FLAG: academy{n0t_so_s3cure_.x_w1th_sh@512_a8f04087}
```

Captured from the live instance (one unfavorable connection skipped).

## Flag

```text
academy{n0t_so_s3cure_.x_w1th_sh@512_a8f04087}
```

## Lessons Learned

- Never build a MAC as `H(secret || message)` with a Merkle–Damgård hash (MD5/SHA-1/SHA-2): length extension forges valid tags for `message || glue || anything` from a single known `(message, tag)` pair. Use HMAC.
- Reusing one secret for two roles is fatal: here the AES key doubles as a "key vector", so a query oracle that leaks linear combinations of the vector leaks the encryption key.
- A dot-product oracle is a linear oracle: unit/base-weighted vectors read individual secret components, and a handful of independent queries solve the rest by linear algebra.
- Input decoders (`unicode_escape`) that let you inject arbitrary bytes are what make the non-printable glue padding survive into a "valid" parsed vector.
