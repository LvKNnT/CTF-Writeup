# Nothing Up My Sleeve Writeup

## Summary

This challenge is a Dual-EC-style PRNG game where the player can choose the point `Q`. By setting `Q = dP` with known `d`, the solve reconstructs the internal state from truncated x-coordinates, clones the generator, and predicts roulette spins.

Flag:

```text
Not captured in the checked-in artifacts.
```

## Triage

The server asks for an elliptic-curve point and then produces roulette spins from truncated x-coordinates. The solve chooses a malicious point:

```python
d = 1
Q = d * P
```

With a known relation between `P` and `Q`, recovering the internal x-coordinate becomes feasible.

## Solve Path

The solver collects a full batch of base-37 roulette digits, then reconstructs the truncated random value:

```python
r_rec = 0
for s in spins:
    r_rec = r_rec * 37 + s
```

Only the lower 240 bits are known, so it brute-forces the missing top 16 bits and validates candidates against the next batch. Once the seed is recovered, the script clones the PRNG locally and submits exact predicted spin numbers until the game pays out the flag.

## Exploit

The standalone exploit is `Misc/PRNGs/Nothing_Up_My_Sleeve/solve.py`.

```bash
python solve.py
```

## Verification

The script prints `FLAG: ...` when the server response contains the flag, but no captured flag is checked into the repo. The WSL `sage` conda environment has the Python dependencies; I did not rerun this live casino solve during the archive pass.

## Flag

```text
Not captured in the checked-in artifacts.
```

## Lessons Learned

- Dual-EC-style generators are backdoored when the relation between points is known.
- Truncating only 16 high bits leaves a small brute-force problem.
- Casino games that expose many PRNG outputs quickly become state-recovery oracles.
