# Scrambled: RSA Writeup

## Summary

An RSA service (`nc <host> <port>`) prints a huge `flag` number, a 1024-bit `n`, `e = 65537`, then encrypts anything we send. The "ciphertext" is not one RSA value: it is one RSA block per character, each block depending on the characters before it, concatenated in a shuffled order. Encryption is deterministic, so we can rebuild the flag one character at a time by checking which candidate block appears in the flag ciphertext.

Flag:

```text
academy{bad_1d3a5_b4d937a}
```

## Triage

```text
flag: 3109609282976623213820832477428880599323007755735192573937...
n: 5649605378214552633154401458609446519196050565342257139184...
e: 65537
I will encrypt whatever you give me:
```

Measurements from one connection:

| Observation | Value |
|---|---|
| `n` | 1024 bits, 309 digits |
| `flag` | 8321 digits (27,641 bits) |
| `E("a")`, `E("aa")`, `E("aaa")`, `E("aaaa")` | 309, 616, 924, 1231 digits |
| `E("abc")` sent twice | same length, different digits |
| copies of `E("a")` inside `E("aaaa")` | 1 |

What these tell us:

- **The flag is many RSA outputs.** One value below a 1024-bit `n` has at most 309 digits, so 8321 digits means about 27 RSA blocks, one per character. The output length grows by about 308 digits per input character.
- **The block order is shuffled.** RSA with a fixed key has no randomness, so if the same input gives two different outputs, the difference must come from how the blocks are arranged. The lengths match but the order differs.
- **Each block depends on the characters before it.** If each character were encrypted on its own, `E("aaaa")` would contain `E("a")` four times. It contains it once: only the first `a` (which has nothing before it) gives `E("a")`.

The key changes on every connection, so the flag and all our queries must use the same connection.

## Solve Path

### One new block per character

Say we already know the first `i` flag characters `known`, and the exact block strings `B_0 … B_{i-1}` they produce. Encrypting `known + c` gives those same `i` blocks plus one new block for `c`, in a random order. Removing each known block string leaves exactly the new block:

```python
def new_block(full, known_blocks):
    rest = full
    for b in known_blocks:
        if b not in rest:
            return None
        rest = rest.replace(b, "", 1)
    return rest
```

The new block appears in the flag ciphertext only if `c` is the real next character. Each block is about 308 digits long, so a match by chance is not realistic.

### Why my earlier attempts failed

- Removing the common prefix and suffix of `E(known)` and `E(known + c)` breaks, because the shuffle moves every block.
- Checking 200-digit windows of `E(known + c)` gave false matches after `academy`. A window can span the boundary between two blocks, which a shuffled flag ciphertext can also contain.
- Removing the exact known blocks avoids both problems.

### Recovery loop

```python
known, blocks = "", []
while True:
    for ch in CHARSET:
        blk = new_block(c.enc(known + ch), blocks)
        if blk and blk in flag_ct:
            known += ch; blocks.append(blk); break
    if known.endswith("}"):
        break
```

## Exploit

[`solve.py`](solve.py) does all of this over one connection:

```bash
python solve.py <host> <port>
```

`Conn` reads the banner and the flag ciphertext and sends encryption queries. `new_block` removes the known blocks, and `main` recovers one character per step and reports how much of the flag ciphertext is still unexplained.

## Verification

```text
[22] '3' -> academy{bad_1d3a5_b4d93
[23] '7' -> academy{bad_1d3a5_b4d937
[24] 'a' -> academy{bad_1d3a5_b4d937a
[25] '}' -> academy{bad_1d3a5_b4d937a}
unexplained flag digits: 307
FLAG: academy{bad_1d3a5_b4d937a}
```

A second check on a new connection, with a new key, rebuilt all 26 blocks from the recovered flag. Every block was found in that connection's flag ciphertext.

That leaves one block, about 308 digits, that none of the 26 characters explain, and no printable character (ASCII 32–126) after `}` produces it. Most likely the server read the flag file with its trailing newline, which cannot be sent through this line-based prompt. The recovered flag is in the standard `academy{...}` format.

## Flag

```text
academy{bad_1d3a5_b4d937a}
```

## Lessons Learned

- Compare output length with the modulus. A "ciphertext" much longer than `n` means many RSA operations, and the ratio shows how many.
- Textbook RSA is deterministic. The same plaintext block always encrypts the same way, so a chosen-plaintext oracle can test guesses one character at a time.
- Shuffling the blocks hides their order but not which blocks are present. Testing by set membership instead of position gets around it.
- When an approach gives garbage after a correct start, look for false matches before building a more complicated explanation.
