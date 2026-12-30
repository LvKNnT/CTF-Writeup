# RSA Oracle Writeup

## Summary

An RSA decryption oracle (`nc chatelaine.cylabacademy.net <port>`) will decrypt any ciphertext *except* the intercepted password ciphertext in [`password.enc`](password.enc). RSA's multiplicative homomorphism defeats that restriction: decrypting the blinded ciphertext `c · 2^e` yields `2·m mod n`, so halving recovers the password `m`. The password then decrypts the AES-encrypted [`secret.enc`](secret.enc).

Flag:

```text
academy{su((3ss_(r@ck1ng_r3@_20373ec2}
```

## Triage

Provided files:

- `password.enc` — a single decimal integer, the RSA ciphertext `c = m^e mod n` of the password.
- `secret.enc` — begins with `Salted__`, the OpenSSL `enc` format (AES-CBC, key derived from the password).

The oracle menu:

```text
what should we do for you?
E --> encrypt D --> decrypt.
```

Encrypting `E` then a value shows it is **hex-encoding the input bytes** before treating them as the integer `m`:

```text
>> E
enter text to encrypt ...
>> 2
encoded cleartext as Hex m: 32      <- ASCII '2' = 0x32, not the integer 2
```

Decrypt (`D`) returns `c^d mod n` in hex. The catch from the description: "The oracle can decrypt anything except the password" — it refuses the exact ciphertext `c`.

## Solve Path

### Blinding around the block

Unpadded ("textbook") RSA is multiplicatively homomorphic:

```text
Dec(c1 · c2 mod n) = (c1·c2)^d = m1·m2 mod n
```

Choose a blinding factor `r = 2`. Encrypt `2` to get `t = 2^e mod n`, then ask the oracle to decrypt `c · t`:

```text
(c · 2^e)^d = m · 2^(ed) = 2·m  (mod n)
```

The product `c·t` is not equal to `c`, so the oracle happily decrypts it. No need to know `n`: the oracle reduces mod `n` itself, so sending the un-reduced integer `c·t` still yields `2m mod n`.

### Getting a clean `2^e`

The oracle hex-encodes input bytes, so sending the ASCII character `2` encrypts `0x32 = 50`, not `2`. Sending the **raw byte `0x02`** encrypts the integer `2`:

```python
s.sendall(b"E\n"); recv_all(s)
s.sendall(b"\x02\n")             # -> t = 2^e mod n
```

### Recovering the password and decrypting

Decrypt `c · t`, read `2m` from the hex output, and halve. The password is short, so `2m < n` and there is no modular wraparound:

```python
two_m = int(hex_from_oracle, 16)
m = two_m // 2
password = bytes.fromhex(f"{m:x}")   # -> b'20373'
```

The decrypted hex `6460666e66` ("d\`fnf") halves byte-wise to `3230333733` = `20373`. Finally OpenSSL decrypts the message (modern OpenSSL defaults to a SHA-256 KDF):

```bash
openssl enc -aes-256-cbc -d -md sha256 -in secret.enc -k 20373
```

## Exploit

[`solve_current.py`](solve_current.py) performs the whole attack; the repo also keeps the original picoCTF-targeted [`solve.py`](solve.py). Run it from this folder with the launched host and port:

```bash
python solve_current.py chatelaine.cylabacademy.net 32146
```

Key functions:

- `recover_password()`: encrypts `0x02` for `2^e`, decrypts `c·2^e`, halves the result, returns the password bytes.
- `main()`: recovers the password and shells out to `openssl enc -d` on `secret.enc`.

## Verification

```text
$ python solve_current.py chatelaine.cylabacademy.net 32146
password: 20373
academy{su((3ss_(r@ck1ng_r3@_20373ec2}
```

Captured from the live instance during this session.

## Flag

```text
academy{su((3ss_(r@ck1ng_r3@_20373ec2}
```

## Lessons Learned

- Textbook RSA without padding is malleable: `Dec(c · r^e) = m · r`, so a decryption oracle that blocks one ciphertext can be bypassed by blinding it into a different one.
- The oracle never needs to reveal `n` — it reduces mod `n` for you, so the blinded product can be sent as a plain integer product.
- Watch the input encoding: this oracle hex-encodes bytes, so the blinding factor had to be sent as the raw byte `0x02`, not the character `'2'`.
- A chosen blinding factor of `2` keeps `2m < n`, letting a plain integer division recover the plaintext with no modular correction.
- `Salted__` is OpenSSL's `enc` container; modern versions derive the key with SHA-256 rather than the legacy MD5.
