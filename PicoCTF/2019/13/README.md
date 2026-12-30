# 13 Writeup

## Summary

A ROT13 warm-up with no files. The ciphertext is in the challenge description.

Flag:

```text
academy{not_too_bad_of_a_problem}
```

## Triage

The description gives the cipher name and the text:

```text
npnqrzl{abg_gbb_onq_bs_n_ceboyrz}
```

## Solve Path

Shift every letter by 13 again to undo it:

```python
codecs.decode("npnqrzl{abg_gbb_onq_bs_n_ceboyrz}", "rot13")
```

## Exploit

[`solve.py`](solve.py) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
python solve.py
```

## Verification

```text
$ python solve.py
academy{not_too_bad_of_a_problem}
```

## Flag

```text
academy{not_too_bad_of_a_problem}
```

## Lessons Learned

- The title was the key: 13 is the shift.
