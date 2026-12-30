# substitution0 Writeup

## Summary

A monoalphabetic substitution with the key printed on the first line of `message.txt`.

Flag:

```text
academy{5UB5717U710N_3V0LU710N_4FBD1EB7}
```

## Triage

The first line has 26 distinct letters, `HRZUEVABDLIOJYTGNXCMWPKSQF`, followed by an English-looking body with punctuation intact.

## Solve Path

The first line is the cipher alphabet: `H` stands for A, `R` for B, and so on. A translation table in that direction decrypts the text:

```python
table = str.maketrans(key + key.lower(), string.ascii_uppercase + string.ascii_lowercase)
```

The body is a passage from Poe's "The Gold-Bug", a story about solving a substitution cipher, followed by the flag.

## Exploit

[`solve.py`](solve.py) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
python solve.py
```

## Verification

```text
$ python solve.py
Hereupon Legrand arose, with a grave and stately air, and brought me the beetle
from a glass case in which it was enclosed. It was a beautiful scarabaeus, and, at
that time, unknown to naturalists—of course a great prize in a scientific point
of view. There were two round black spots near one extremity of the back, and a
long one near the other. The scales were exceedingly hard and glossy, with all the
appearance of burnished gold. The weight of the insect was very remarkable, and,
taking all things into consideration, I could hardly blame Jupiter for his opinion
respecting it.

The flag is: academy{5UB5717U710N_3V0LU710N_4FBD1EB7}
```

## Flag

```text
academy{5UB5717U710N_3V0LU710N_4FBD1EB7}
```

## Lessons Learned

- Twenty-six distinct letters on one line are almost certainly a substitution key.
- If the output is gibberish, swap the direction of the mapping.
