# credstuff Writeup

## Summary

A leaked credential dump, `leak.tar`, with usernames and passwords in two parallel files. The target user is `cultiris`.

Flag:

```text
academy{C7r1F_54V35_71M3}
```

## Triage

Both files have 505 lines, and line N of one belongs to line N of the other. `cultiris` is on line 378 of `usernames.txt`.

## Solve Path

The password on line 378 is:

```text
npnqrzl{P7e1S_54I35_71Z3}
```

It has a flag's shape with rotated letters. `npnqrzl` is `academy` under ROT13:

```python
codecs.decode(passwords[users.index("cultiris")], "rot13")
```

## Exploit

[`solve.py`](solve.py) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
python solve.py
```

## Verification

```text
$ python solve.py
academy{C7r1F_54V35_71M3}
```

## Flag

```text
academy{C7r1F_54V35_71M3}
```

## Lessons Learned

- Parallel files join on line number.
- `npnqrzl{` is worth recognising on sight: it is `academy{` in ROT13.
