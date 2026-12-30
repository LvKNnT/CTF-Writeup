# substitution2 Writeup

## Summary

A monoalphabetic substitution with spaces and punctuation removed from `message.txt`.

Flag:

```text
academy{N6R4M_4N41Y515_15_73D10U5_FD56C357}
```

## Triage

With no word boundaries, repeated patterns do the work. The text opens `xclsllhguxuln...`, and the string `uecppmepjyvxlsulevsgxb` recurs throughout.

## Solve Path

`xclsllhgux` has the letter pattern of `thereexist`: positions 3, 5 and 6 are equal and positions 1 and 10 are equal. The recurring string fits `schoolcomputersecurity`. Extending from there gives the sentence "there exist several other well established high school computer security competitions...".

The solver checks a crib of just over 200 letters for consistency and applies the resulting table:

```python
assert table.setdefault(c, p) == p, f"crib does not fit at {i}"
```

## Exploit

[`solve.py`](solve.py) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
python solve.py
```

## Verification

```text
$ python solve.py
[...]
activelythinklikeanattackeracademyisanoffensivelyorientedhighschoolcomputersecuritycompetitionthatseekstogenerateinterestincomputerscienceamonghighschoolersteachingthemenoughaboutcomputersecuritytopi?uetheircuriositymotivatingthemtoexploreontheirownandenablingthemtobetterdefendtheirmachinestheflagisacademy{N6R4M_4N41Y515_15_73D10U5_FD56C357}
```

## Flag

```text
academy{N6R4M_4N41Y515_15_73D10U5_FD56C357}
```

## Lessons Learned

- Letter patterns such as doubled letters identify words even without spaces.
- Long repeated n-grams are the best anchors in unspaced ciphertext.
