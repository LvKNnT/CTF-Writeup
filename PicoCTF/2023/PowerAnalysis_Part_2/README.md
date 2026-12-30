# PowerAnalysis: Part 2 Writeup

## Summary

Correlation power analysis on AES-128. `traces.zip` has 100 power traces with their plaintexts, and the flag is the key.

Flag:

```text
academy{93809b4015f1090b2437bd9248e7e282}
```

## Triage

Each file in the archive has a `Plaintext:` line and a `Power trace:` list. The device's power use depends on the number of set bits it handles, and the first S-box lookup mixes one plaintext byte with one key byte.

## Solve Path

For each key byte, guess all 256 values and predict the Hamming weight of `SBOX[plaintext ^ guess]` in every trace. Correlate the prediction with the measured power at every sample; the right guess gives the highest peak.

```python
model = HW[SBOX[pts[:, i][None, :] ^ np.arange(256)[:, None]]]
peak = np.abs(model @ T / len(T)).max(1)
```

Both arrays are normalised first, so the matrix product is the Pearson correlation. The correct bytes reach about 0.51 to 0.66, while the best wrong guess stays around 0.44 to 0.50. The margin is clear for every byte even with only 100 traces.

## Exploit

[`solve.py`](solve.py) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
python solve.py
```

Key helpers:

- `make_sbox`: AES S-box from its definition: inverse in GF(2^8), then the affine map.

## Verification

```text
$ python solve.py
(100, 2666)
byte  0: 93 |r|=0.638  runner-up b4 |r|=0.472
byte  1: 80 |r|=0.533  runner-up 17 |r|=0.452
byte  2: 9b |r|=0.630  runner-up 59 |r|=0.446
byte  3: 40 |r|=0.547  runner-up 3b |r|=0.452
byte  4: 15 |r|=0.611  runner-up 57 |r|=0.437
byte  5: f1 |r|=0.509  runner-up 67 |r|=0.436
byte  6: 09 |r|=0.656  runner-up fb |r|=0.500
byte  7: 0b |r|=0.637  runner-up 15 |r|=0.469
byte  8: 24 |r|=0.594  runner-up 98 |r|=0.478
byte  9: 37 |r|=0.594  runner-up 64 |r|=0.454
byte 10: bd |r|=0.591  runner-up 3b |r|=0.470
byte 11: 92 |r|=0.657  runner-up a6 |r|=0.437
byte 12: 48 |r|=0.612  runner-up fb |r|=0.476
byte 13: e7 |r|=0.600  runner-up 8a |r|=0.486
byte 14: e2 |r|=0.596  runner-up 78 |r|=0.464
byte 15: 82 |r|=0.530  runner-up ce |r|=0.460
academy{93809b4015f1090b2437bd9248e7e282}
```

## Flag

```text
academy{93809b4015f1090b2437bd9248e7e282}
```

## Lessons Learned

- Side channels attack one key byte at a time: 16 x 256 guesses instead of 2^128.
- Always compare the best guess with the runner-up; the gap is the confidence measure.
