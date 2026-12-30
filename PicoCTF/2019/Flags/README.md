# Flags Writeup

## Summary

An image, `flag.png`, shows a row of international maritime signal flags. Each flag stands for one letter or digit.

Flag:

```text
PICOCTF{F1AG5AND5TUFF}
```

## Triage

Seven flags come before a drawn `{`, thirteen sit between the braces. The seven prefix flags are known in advance if they spell the flag prefix: P (blue with a white square), I (yellow with a black disc), C, O, C, T, F.

## Solve Path

The prefix matches `PICOCTF`, which confirms the alphabet. The body reads:

```text
Foxtrot 1 Alfa Golf 5 Alfa November Delta 5 Tango Uniform Foxtrot Foxtrot
```

Two symbols are not letter flags: the red-yellow-red one is the NATO numeral 1, and the yellow one with a blue diagonal cross, which appears twice, is the numeral 5. They stand for L and S in "FLAGS AND STUFF".

## Exploit

[`solve.py`](solve.py) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
python solve.py
```

## Verification

```text
$ python solve.py
PICOCTF{F1AG5AND5TUFF}
```

## Flag

```text
PICOCTF{F1AG5AND5TUFF}
```

## Lessons Learned

- Match the known prefix first to identify a pictorial alphabet.
- Leetspeak context settles symbols that are hard to tell apart in an image.
