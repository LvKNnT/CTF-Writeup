# Ticket Maestro Writeup

## Summary

Ticket Maestro is a Groth16 ticket system over BN254. The solve exploits proof malleability by scaling the `A` proof element by `t` and the `B` element by `t^-1`, producing new encodings that still verify and can be redeemed repeatedly.

Flag:

```text
Not captured in the checked-in artifacts.
```

## Triage

The Rust service sells one ticket and verifies Groth16 proofs before increasing balance. Buying the flag costs twice the starting balance, so one valid ticket is not enough unless it can be transformed into additional valid tickets.

## Solve Path

The pairing product in Groth16 is bilinear, so scaling `A` and inversely scaling `B` preserves the core pairing equation:

```python
forged = encode(t * a, inverse_mod(t, r) * b, c)
```

The script also tries alternate compression flags for the scaled G1/G2 points to match arkworks deserialization behavior:

```python
for a_flags in (0x00, 0x80):
    for b_flags in (0x00, 0x80):
        forged = write_g1_x_with_flags(a, a_flags) + write_g2_x_with_flags(b, b_flags) + c_raw
```

Redeeming enough forged tickets raises the balance to the flag cost.

## Exploit

Run against the service:

```bash
sage solve.sage --host HOST --port PORT
```

The script can also malleate a single proof locally:

```bash
sage solve.sage --proof <hex-proof>
```

## Verification

This live service was not rerun during the writeup pass. The solver includes its own BN254 compressed point parser/encoder and checks redemption responses until the balance is high enough to call `BuyFlag`.

## Flag

```text
Not captured in the checked-in artifacts.
```

## Lessons Learned

- Pairing equations can admit algebraic proof malleability when proofs are not bound to context.
- Encodings and compression flags matter when attacking verifier implementations.
- Ticket systems need nullifiers or one-use state, not just proof validity.
