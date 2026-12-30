# substitution1 Writeup

## Summary

A monoalphabetic substitution with no key supplied. Spaces, case and punctuation survive in `message.txt`, which makes the opening guessable.

Flag:

```text
academy{FR3QU3NCY_4774CK5_4R3_C001_0532A335}
```

## Triage

The message begins:

```text
RZFt (tquvz fuv rlwzbvp zqp felg) lvp l zcwp uf ruawbzpv tprbvnzc
```

Three capitals plus a lowercase letter, then a parenthesis of five words, fits `CTFs (short for capture the flag)`.

## Solve Path

The guess is extended word by word through the first two sentences and checked for consistency: one cipher letter must never need two plaintext letters.

```python
for c, p in zip(text.lower(), crib.lower()):
    assert table.setdefault(c, p) == p, "crib does not fit"
```

That fixes every letter except one, which occurs only inside the flag as `FR3?U3NCY`. The word is FREQUENCY and Q was still unused, so the last letter is Q.

## Exploit

[`solve.py`](solve.py) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
python solve.py
```

## Verification

```text
$ python solve.py
CTFs (short for capture the flag) are a type of computer security competition. Contestants are presented with a set of challenges which test their creativity, technical (and googling) skills, and problem-solving ability. Challenges usually cover a number of categories, and when solved, each yields a string (called a flag) which is submitted to an online scoring service. CTFs are a great way to learn a wide array of computer security skills in a safe, legal environment, and are hosted and played by many security groups around the world for fun and practice. For this problem, the flag is: academy{FR3QU3NCY_4774CK5_4R3_C001_0532A335}
```

## Flag

```text
academy{FR3QU3NCY_4774CK5_4R3_C001_0532A335}
```

## Lessons Learned

- Preserved spacing and punctuation give away far more than letter frequencies.
- A consistent mapping over a long crib is effectively a proof of the guess.
