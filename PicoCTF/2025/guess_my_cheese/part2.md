# Guess My Cheese (Part 2) Writeup

## Summary

The sequel to Part 1 "strengthens the encryption" by switching from a substitution cipher to SHA-256. On connect the server shows `sha256(cheese + salt)` as a hex digest and offers only a `guess` command — no encryption oracle this time. The salt is a single byte, so the hash is brute-forceable: hash every cheese in [`cheese_list.txt`](cheese_list.txt) against all 256 salt bytes until one matches. The digest regenerates each connection, so the crack and the guess must happen in one session.

Flag:

```text
academy{cHeEsYdaa8c59e}
```

## Triage

```text
***             Part 2                  ***
...I guess simple ciphers aren't good hashing methods. But now I've strengthened
my encryption scheme so that now ONLY SQUEEXY can guess it...

Here's my secret cheese -- if you're Squeexy, you'll be able to guess it:
  e8a3d3371c48503716acf69ea9ac4fd4d88f16ca065d0125c45edf360cec6cf9

Commands: (g)uess my cheese
```

A 64-hex-char string is a SHA-256 digest. There is no encrypt oracle, so the only leverage is the tiny salt space.

## Solve Path

### Recovering the hash input

A salted hash is only as strong as its unknown inputs. Here the cheese comes from a known 599-entry list and the salt is one byte (256 values), so the full search space is ~153k hashes — trivial. The one unknown is the exact arrangement; trying the common forms (case, salt as a raw byte vs. hex string, prepend vs. append) finds it:

```python
for cheese in CHEESES:
    base = cheese.lower().encode()
    for i in range(256):
        if hashlib.sha256(base + bytes([i])).hexdigest() == target:
            return cheese, i
```

The winning form is **lowercase cheese name (spaces kept) with the raw salt byte appended**:

```text
sha256(b'dreux a la feuille' + b'\xf1') == e8a3d3371c48503716acf69ea9ac4fd4d88f16ca065d0125c45edf360cec6cf9
```

So the cheese is `Dreux a la Feuille` and the salt byte is `0xf1`.

### Guessing in one session

The digest is regenerated per connection, so a hash cracked from one connection is useless on the next. The script must connect, read the digest, crack it, and submit the guess on the same socket. After `g`, the server asks for the cheese name and then the salt as a two-hex-digit byte:

```python
s.sendall(b"g\n");              recv_all(s)
s.sendall(cheese.encode() + b"\n");       recv_all(s)   # Dreux a la Feuille
s.sendall(f"{salt:02x}".encode() + b"\n"); res = recv_all(s)  # f1
```

## Exploit

[`solve_part2_live.py`](solve_part2_live.py) does the full end-to-end solve against the live service; the repo also keeps [`solve_part2.py`](solve_part2.py), an offline cracker that builds a dictionary of many salt/case/arrangement variants for a captured hash. Run the live solver from this folder (it reads `cheese_list.txt`) with the launched host and port:

```bash
python solve_part2_live.py xebec.cylabacademy.net 23010
```

Key functions in `solve_part2_live.py`:

- `crack(target)`: iterates every cheese × 256 salt bytes, returns `(cheese, salt)` for `sha256(cheese.lower() + bytes([salt]))`.
- `main()`: one connection — reads the digest, cracks it, sends `g` → cheese → salt-as-hex, prints the flag.

## Verification

```text
$ python solve_part2_live.py xebec.cylabacademy.net 23010
...
YUM! MMMMmmmmMMMMmmmMMM!!! Yes...yesssss! That's my cheese!
Here's the password to the cloning room:  academy{cHeEsYdaa8c59e}
```

Captured from the live instance during this session.

## Flag

```text
academy{cHeEsYdaa8c59e}
```

## Lessons Learned

- A salt only adds security if it is large and secret — a one-byte salt adds just 256× work, defeated instantly when the message space is also small and known.
- Hashing a value drawn from a short public list is not hiding it: enumerate the list.
- When the challenge regenerates its secret per connection, the entire attack (read → crack → answer) has to run inside a single session.
- Brute-forcing a salted hash means trying the plausible *arrangements* (case, order, byte vs. hex encoding), not just the values.
