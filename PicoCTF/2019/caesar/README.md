# caesar Writeup

## Summary

`data.enc` contains a flag whose body is Caesar-shifted while the prefix is left alone.

Flag:

```text
academy{crossingtherubiconijnanbmd}
```

## Triage

```text
academy{pebffvatgurehovpbavwanaozq}
```

Only the part inside the braces is encrypted.

## Solve Path

There are only 26 shifts, so the solver prints them all and the readable one is picked by eye. Shift 13 begins with "crossing the rubicon"; the last eight letters are a random per-instance suffix.

```python
for k in range(26):
    print(k, shift(body, k))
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
ujgkkafylzwjmtaugfabfsftev}
6 academy{vkhllbgzmaxknubvhgbcgtgufw}
7 academy{wlimmchanbylovcwihcdhuhvgx}
8 academy{xmjnndiboczmpwdxjideiviwhy}
9 academy{ynkooejcpdanqxeykjefjwjxiz}
10 academy{zolppfkdqeboryfzlkfgkxkyja}
11 academy{apmqqglerfcpszgamlghlylzkb}
12 academy{bqnrrhmfsgdqtahbnmhimzmalc}
13 academy{crossingtherubiconijnanbmd}
14 academy{dspttjohuifsvcjdpojkobocne}
15 academy{etquukpiv
```

## Flag

```text
academy{crossingtherubiconijnanbmd}
```

## Lessons Learned

- A 26-key cipher is solved by listing every key.
- Trailing gibberish after clear English is usually a per-player suffix, not a failed decryption.
