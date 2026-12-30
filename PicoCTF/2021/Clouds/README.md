# Clouds Writeup

## Summary

A note service ([`clouds.py`](clouds.py), `nc <host> <port>`) encrypts the flag as note 0 and lets us store and read back our own encrypted notes. The cipher is a 5-round, 64-bit block cipher based on the old **Nimbus** cipher. Each round XORs with a key, reverses the bits and multiplies by the key forced odd. A **differential attack** with the difference `D = 0x7FFFFFFFFFFFFFFE` recovers the round keys one round at a time from 2,048 chosen pairs. The flag is in a non-standard format.

Flag:

```text
19d12c1185055ae2
```

## Triage

```python
def encrypt_block(b):
    k = open("./key", "rb").read()          # 40 bytes = five 64-bit round keys
    result = int(binascii.hexlify(b), 16)
    for i in range(ROUNDS):                  # ROUNDS = 5
        key = int(binascii.hexlify(k[i*8:(i+1)*8]), 16)
        result ^= key
        result = g(result)                   # reverse the 64 bits
        result = (result * (key | 1)) % (1 << 64)
```

- The mode is ECB, and pads with zero bytes to 8 bytes.
- Menu option 1 stores the encryption of any hex note, up to 512 bytes (64 blocks). Option 2 reads a stored note back. Note 0 is the flag.
- So we have a chosen-plaintext oracle with up to 2048 notes × 64 blocks.

Solving all five 64-bit keys at once with z3 did not work (one round takes about 10 s; two or more did not finish).

## Solve Path

### A difference that survives a round half the time

Take `D = 0x7FFFFFFFFFFFFFFE` (bits 1–62 set):

- **XOR with the key** keeps any XOR difference.
- **Bit reversal** maps `D` to itself, because `D` is a palindrome in binary.
- **Multiplication by an odd `K`**: if `x` is odd, then `x ^ D = 2^63 − x (mod 2^64)`. So `(x ^ D)·K = 2^63·K − x·K = 2^63 − x·K`. Since `x·K` is also odd, that equals `(x·K) ^ D`.

The difference stays `D` exactly when the multiplication input is odd, so it survives each round with probability ½.

```python
x = random_odd()
assert (x ^ D) == (2**63 - x) % 2**64
assert ((x ^ D) * K) % 2**64 == ((x * K) % 2**64) ^ D
```

### Recovering the outermost round

Encrypt pairs `(P, P ^ D)`. In about 1/16 of pairs the difference survives rounds 1–4, so the last round's multiplication sees inputs differing by `D`. With `b = (k5 | 1)^-1`:

```text
(C·b) ^ (C'·b) == D
```

The low `t` bits of a product depend only on the low `t` bits of `b`. So we find `b` one bit at a time: at each step, extend every candidate by bit `t`, count the pairs that satisfy the condition on the low `t+1` bits, and keep the 48 best. The right `b` stays on top because about 1/16 of pairs always satisfy it.

```python
for t in range(1, 64):
    mask = (1 << (t + 1)) - 1
    for b in cands:
        for bit in (0, 1):
            nb = b | (bit << t)
            score = count(((c1 * nb) ^ (c2 * nb)) & mask == D & mask)
```

### Two bits the differential does not fix

- **Bit 63 of `b`:** both members of a pair have the same parity, so changing bit 63 of `b` flips bit 63 of both products together, and the difference doesn't change. My first version picked the wrong value, which broke every later round.
- **Bit 0 of the key:** the multiplier only sees `key | 1`, so the XOR half of the key has an unknown lowest bit.

That gives 4 options per round. For each one I undo the round on all ciphertexts and run the next round's recovery. Only the correct option leaves a strong signal for the next round.

### Peeling the remaining rounds

After undoing round 5, the remaining cipher has 4 rounds, so the difference only has to survive 3 of them (1/8 of pairs), then 1/4, then 1/2. At round 1 every pair matches. The final 4 options for round 1 are checked against every chosen pair.

## Exploit

- [`attack.py`](attack.py) holds the attack. Running it directly tests it on a random key.
- [`solve.py`](solve.py) talks to the service: it reads note 0, stores 64 notes of 64 blocks (2,048 pairs) and reads them back. It then recovers the keys, checks them against all 4,096 blocks and decrypts the flag.

```bash
python attack.py                 # simulation with a random key
python solve.py <host> <port>    # live
```

## Verification

Simulation, three random keys (2,048 pairs, under 1 s each): the recovered keys encrypt identically to the true keys every time. Some keys differ in high bits but form an equivalent cipher.

Live run:

```text
flag ct: aed8ab4639466d3a71966e2e770e4637
collected 4096 blocks
round 5: k|1 = 205bb4c07188a9ad  (pairs matching: 129/2048)
round 4: k|1 = ed4e47522fb44bd1  (pairs matching: 231/2048)
round 3: k|1 = 50bcfb256becdf2d  (pairs matching: 467/2048)
round 2: k|1 = ed4d88097ee0da2b  (pairs matching: 956/2048)
round 1: k|1 = 747ca051c936ae5d  (pairs matching: 2048/2048)
keys: ['747ca051c936ae5d', '6d4d88097ee0da2b', 'd0bcfb256becdf2c', '6d4e47522fb44bd1', '205bb4c07188a9ac']
FLAG: 19d12c1185055ae2
```

The match counts roughly double each round (about 1/16, 1/8, 1/4, 1/2, 1), as the probability-½ difference predicts. Two independent checks:

- The keys reproduce all 4,096 blocks from this run.
- The keys also reproduce all 48 pairs saved from an earlier instance, which had the same flag ciphertext. So the key file does not change between instances.

## Flag

```text
19d12c1185055ae2
```

## Lessons Learned

- Multiplying by an odd constant has a special difference: `x ^ D = −x + 2^63` for odd `x`, which passes through multiplication unchanged. A bit reversal that maps `D` to itself means it survives every layer of the round.
- Low bits of a product depend only on low bits of the factors, so a 64-bit multiplier can be recovered one bit at a time with counting, without searching 2^64 options.
- Differential attacks work from the outside in: recover the last round, undo it, and each earlier round needs fewer surviving rounds and gives a stronger signal.
- When a bit doesn't affect what you measure (bit 63 here), list the options and pick the one with the strongest signal in the next round.
