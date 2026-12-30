# transposition-trial Writeup

## Summary

A block transposition: every group of three characters in `message.txt` was reordered in the same way.

Flag:

```text
academy{7R4N5P051N6_15_3XP3N51V3_27F6D45C}
```

## Triage

The text starts `heTfl g as icaaemd{`. The first block, `heT`, is an anagram of `The`, matching the hint that the first word has three letters.

## Solve Path

Three positions have only six orders, so the solver applies each to all blocks and keeps the one containing the flag prefix. The order is (2, 0, 1): last character first.

```python
for perm in permutations(range(3)):
    out = "".join(b[j] for b in blocks for j in perm if j < len(b))
```

## Exploit

[`solve.py`](solve.py) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
python solve.py
```

## Verification

```text
$ python solve.py
(2, 0, 1) The flag is academy{7R4N5P051N6_15_3XP3N51V3_27F6D45C}
```

## Flag

```text
academy{7R4N5P051N6_15_3XP3N51V3_27F6D45C}
```

## Lessons Learned

- Transposition keeps the letters, so anagramming a short known word reveals the permutation.
- Small block sizes make every permutation checkable.
