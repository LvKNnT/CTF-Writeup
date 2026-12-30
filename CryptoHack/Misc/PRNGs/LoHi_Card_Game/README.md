# LoHi Card Game Writeup

## Summary

LoHi Card Game deals cards by rebasing an LCG state into base 52. After observing several reshuffle batches, the solve reconstructs consecutive LCG states, recovers the multiplier and increment, predicts future cards, and bets high/low perfectly until the flag is returned.

Flag:

```text
Not captured in the checked-in artifacts.
```

## Triage

Each batch of cards is one LCG state represented in base 52. The server announces the reshuffle batch length, which lets the solver split the observed card stream into complete states.

## Solve Path

The script maps cards to integers `0..51`, reconstructs each batch as:

```python
state += card * (52 ** power)
```

With three consecutive states `s0`, `s1`, and `s2`, it solves the LCG parameters modulo `2**61 - 1`:

```python
a = (s2 - s1) * inverse(s1 - s0, MOD) % MOD
c = (s1 - s0 * a) % MOD
```

After synchronizing to the current batch, it predicts the next hidden card. If the predicted hidden card is greater than the current hand, it submits `"high"`; otherwise it submits `"low"`.

## Exploit

The standalone exploit is `Misc/PRNGs/LoHi_Card_Game/solve.py`.

```bash
python solve.py
```

## Verification

The exploit contains success handling for `crypto{...}` in the server response, but no captured final flag is checked in. The WSL `sage` conda environment has the required packages; I did not rerun this live card-game solve during the archive pass.

## Flag

```text
Not captured in the checked-in artifacts.
```

## Lessons Learned

- Encoding PRNG states as cards does not hide the underlying recurrence.
- Three consecutive LCG states are enough to recover multiplier and increment when the modulus is known.
- Announced batch boundaries can be just as valuable as the random-looking values.
