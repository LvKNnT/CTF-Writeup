# Fischlin Transform Writeup

## Summary

The Fischlin Transform challenge asks the player to distinguish which OR-proof branch was used. The solver requests a disclosed witness for branch 0, then checks whether the published transcript is consistent with branch 0 being the first random-oracle hit; if not, it safely guesses branch 1.

Flag:

```text
Not captured in the checked-in artifacts.
```

## Triage

Each round provides `y0`, `y1`, lets the player reveal `w0`, and returns a Fischlin transcript. The random oracle threshold is:

```text
ro(...) < 2^(512 - 6)
```

and the prover searches `e` from `0` up to `T = 2^10`.

## Solve Path

The solver reconstructs the exact search path for the hypothesis "branch 0 was real." It uses `w0` to recompute all candidate `z0` values before the transcript's final `e`.

If any earlier `e` would already have hit the threshold, or if the final transcript does not match branch 0, then branch 0 cannot be the prover's branch. In that case the solver answers that branch 1 was used.

Ambiguous attempts are skipped, and the whole session restarts if too many attempts remain ambiguous.

## Exploit

Run:

```bash
sage solve.sage HOST PORT
```

or locally:

```bash
sage solve.sage --local
```

## Verification

This live/archive service was not rerun during the writeup pass. The solver is defensive: it only guesses branch 1 when branch 0 is ruled out by recomputing the exact random-oracle search path.

## Flag

```text
Not captured in the checked-in artifacts.
```

## Lessons Learned

- Fischlin transcripts can leak branch information through the proof search process.
- Recomputing the prover's search path can turn a proof transcript into a distinguisher.
- Skipping ambiguous rounds is safer than guessing.
