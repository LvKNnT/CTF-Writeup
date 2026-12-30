# rail-fence Writeup

## Summary

A rail fence transposition with the number of rails given: 4.

Flag:

```text
academy{WH3R3_D035_7H3_F3NC3_8361N_4ND_3ND_43BBCEC4}
```

## Triage

The ciphertext keeps its spaces, colon and underscores, which is typical of a transposition:

```text
Ta _7N6D4Chlg:W3D_H3C31N__3E4ef sHR053F38N43DBC i33___NB
```

## Solve Path

The zigzag over 4 rails repeats every `2 * (4 - 1) = 6` characters, and position `i` lies on rail `min(i % 6, 6 - i % 6)`. Sorting the positions by rail reproduces the order in which the cipher reads them, so writing the ciphertext back into those positions decrypts it:

```python
order = sorted(range(len(cipher)), key=lambda i: min(i % period, period - i % period))
for ch, pos in zip(cipher, order):
    plain[pos] = ch
```

The output is `The flag is: WH3R3_...`; the description says to put that phrase in `academy{}`.

## Exploit

[`solve.py`](solve.py) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
python solve.py
```

## Verification

```text
$ python solve.py
The flag is: WH3R3_D035_7H3_F3NC3_8361N_4ND_3ND_43BBCEC4
```

## Flag

```text
academy{WH3R3_D035_7H3_F3NC3_8361N_4ND_3ND_43BBCEC4}
```

## Lessons Learned

- Any fixed transposition can be inverted by permuting the index list instead of the text.
- Python's stable sort keeps left-to-right order within each rail.
