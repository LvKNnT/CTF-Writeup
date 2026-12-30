# Play Nice Writeup

## Summary

A service ([`playfair.py`](playfair.py), `nc <host> <port>`) implements a Playfair-style cipher over a **6×6 square** (36-char alphabet given at runtime). It prints the alphabet and the encrypted message, then — within an 18-second timer — asks for the plaintext; answering correctly prints the flag. Since the key square is handed to us, decryption is just the inverse Playfair rules. Flag is non-standard format.

Flag:

```text
ab5078eb3134f0aefd5e781186b5fdea
```

## Triage

The server leaks everything needed:

```python
alphabet = open("key").read().rstrip()      # 36 chars -> 6x6 square
m = generate_square(alphabet)
enc_msg = encrypt_string(msg, m)
print("Here is the alphabet: {}\nHere is the encrypted message: {}".format(alphabet, enc_msg))
signal.alarm(18)
resp = input("What is the plaintext message? ")
if resp == msg: print(flag)
```

So the attack is pure decryption: build the 6×6 square from the given alphabet, invert the cipher, and reply before the 18 s alarm.

## Solve Path

### Inverse Playfair (6×6)

The encryption rules per digram, and their inverses:

| Case | Encrypt | Decrypt |
|---|---|---|
| same row | col + 1 | col − 1 |
| same column | row + 1 | row − 1 |
| rectangle | swap columns | swap columns (self-inverse) |

```python
def dec_pair(a, b, m):
    (r1,c1),(r2,c2) = idx(a,m), idx(b,m)
    if r1 == r2: return m[r1][(c1-1)%6] + m[r2][(c2-1)%6]
    if c1 == c2: return m[(r1-1)%6][c1] + m[(r2-1)%6][c2]
    return m[r1][c2] + m[r2][c1]
```

Note this implementation inserts **no** separators for repeated letters and simply pads an odd-length message with `alphabet[0]`. So the decrypted string is either exactly `msg` (even length) or `msg + alphabet[0]` (odd). The solver tries the full decryption first, then the version with the trailing pad char stripped — one of them equals `msg`.

### Submit within the timer

Connect, parse `alphabet` and `encrypted message`, decrypt, send the plaintext. Here the message was even length, so the full decryption (`hmjcyqmw7hjxyx6betd89yxc0s8ksj`) matched on the first attempt and the server returned the flag.

## Exploit

[`solve_live.py`](solve_live.py) does the full live solve (the repo also keeps an offline [`solve.py`](solve.py) for a fixed sample):

```bash
python solve_live.py chatelaine.cylabacademy.net 36104
```

Key functions: `square` (build the 6×6 grid), `dec_pair`/`decrypt` (inverse Playfair), and `attempt` (connect, parse, decrypt, submit, read flag) tried with the full and pad-stripped candidates.

## Verification

```text
$ python solve_live.py chatelaine.cylabacademy.net 36104
decrypted: 'hmjcyqmw7hjxyx6betd89yxc0s8ksj' sent-variant flag: ab5078eb3134f0aefd5e781186b5fdea
FLAG: ab5078eb3134f0aefd5e781186b5fdea
```

## Flag

```text
ab5078eb3134f0aefd5e781186b5fdea
```

## Lessons Learned

- Playfair (even on a 6×6 alphanumeric square) is trivially reversible once the key square is known — and here the server hands it over, so there is no key recovery at all.
- The rectangle rule is its own inverse; only the row/column shifts flip direction for decryption.
- Watch the padding convention: this variant pads odd messages with `alphabet[0]` and adds no double-letter separators, so the plaintext check may require stripping one trailing character.
