# No Padding No Problem Writeup

## Summary

An RSA decryption oracle (`nc xebec.cylabacademy.net <port>`) prints the public key `n, e` and the flag's ciphertext, and decrypts any ciphertext *except* that one. Unpadded RSA is multiplicatively homomorphic, so decrypting the blinded ciphertext `c · 2^e mod n` returns `2·m mod n`; multiplying by the modular inverse of 2 recovers the flag.

Flag:

```text
academy{m4yb3_Th0se_m3s54g3s_4r3_difurrent_7f4aaf80}
```

## Triage

On connect the server hands over everything needed except the plaintext:

```text
This oracle will take anything you give it and decrypt using RSA.
It will not accept the ciphertext with the secret message...

n: 64113077719481123606816149785638556460173271099375786505374536936520448828900...
e: 65537
ciphertext: 8355452588633332325353850816324029184939097884181541758501597990049611...

Give me ciphertext to decrypt:
```

The only restriction is that the oracle rejects the exact flag ciphertext `c`.

## Solve Path

Textbook RSA has no padding, so it is multiplicatively homomorphic:

```text
Dec(c · s^e mod n) = (c · s^e)^d = m · s (mod n)
```

Pick `s = 2`. The blinded ciphertext `c · 2^e mod n` differs from `c`, so the oracle accepts it and returns `2·m mod n`:

```python
blinded = (c * pow(2, e, n)) % n
s.sendall(str(blinded).encode() + b"\n")
```

Because the flag fills most of the modulus, `2·m` wraps around `n`, so a plain integer halving is wrong. Instead multiply by the modular inverse of 2:

```python
two_m = int(oracle_response)          # 2*m mod n, returned in decimal
m = (two_m * pow(2, -1, n)) % n       # exact inverse, handles the wraparound
flag = long_to_bytes(m)
```

The oracle returns the decryption as a decimal integer (`Here you go: 128758...`).

## Exploit

[`solve_current.py`](solve_current.py) parses `n, e, c` from the banner, sends the blinded ciphertext, and inverts. The repo also keeps the original [`solve.py`](solve.py). Run it with the launched host and port:

```bash
python solve_current.py xebec.cylabacademy.net 40077
```

`main()` reads the parameters, computes `c·2^e mod n`, submits it, then recovers `m = (2m)·2^{-1} mod n` and prints the bytes.

## Verification

```text
$ python solve_current.py xebec.cylabacademy.net 40077
academy{m4yb3_Th0se_m3s54g3s_4r3_difurrent_7f4aaf80}
```

Captured from the live instance during this session.

## Flag

```text
academy{m4yb3_Th0se_m3s54g3s_4r3_difurrent_7f4aaf80}
```

## Lessons Learned

- Textbook (unpadded) RSA is malleable: `Dec(c · s^e) = m · s`, so a decryption oracle that blacklists one ciphertext is bypassed by blinding it into a different, equivalent one.
- When the plaintext nearly fills the modulus, undo the blinding factor with its modular inverse (`pow(s, -1, n)`), not integer division — the product `s·m` has wrapped mod `n`.
- The defense is padding (OAEP): randomized padding destroys the clean multiplicative relationship the attack relies on.
