# Hamiltonicity 2 Writeup

## Summary

Hamiltonicity 2 hardens the previous challenge by deriving all Fiat-Shamir bits at the end, so simple per-round grinding no longer works. The solve creates decimal-concatenation collisions in the committed graph representation, letting one serialized commitment verify as two different openings.

Flag:

```text
Not captured in the checked-in artifacts.
```

## Triage

The hash input is built by concatenating decimal strings of commitment values without separators. That makes it possible to construct two different matrices with the same serialized hash string.

## Solve Path

The solver starts from commitments to the non-Hamiltonian graph, then replaces selected adjacent cells with crafted values:

```python
assert str(a) + str(b) == str(u) + str(v)
```

The left pair opens as the original graph for challenge bit 0, while the right pair opens as a fake cycle edge for challenge bit 1. Because both matrices serialize identically, the final Fiat-Shamir state is the same whichever version is sent.

After building all rounds, the script computes the final challenge bitstring and selects the matching opening for each round.

## Exploit

Run:

```bash
python solve.sage
```

Despite the extension, this solver is Python-oriented and targets `archive.cryptohack.org:34597` by default.

## Verification

This archive service was not rerun during the writeup pass. The solver asserts every constructed decimal concatenation collision and checks that the recomputed Fiat-Shamir state matches.

## Flag

```text
Not captured in the checked-in artifacts.
```

## Lessons Learned

- Hash encodings need separators or length-prefixes.
- End-of-proof Fiat-Shamir challenges stop simple grinding but not ambiguous serialization.
- Commitment values should be parsed structurally, not by concatenating decimal text.
