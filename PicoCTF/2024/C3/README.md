# C3 Writeup

## Summary

A differential substitution cipher. `convert.py` encodes each character as the difference between its index and the previous one, modulo 40. The plaintext is a second program that acts on its own source.

Flag:

```text
academy{adlibs}
```

## Triage

The core of `convert.py` is:

```python
cur = lookup1.index(char)
out += lookup2[(cur - prev) % 40]
prev = cur
```

There is no key: each output symbol depends only on neighbouring plaintext characters.

## Solve Path

### Stage 1: undo the differences

A running sum modulo 40 restores the indices:

```python
prev = (lookup2.index(ch) + prev) % 40
out += lookup1[prev]
```

### Stage 2: apply the decoded program

The result is a Python 2 script with the comments `#selfinput` and `#pythontwo`. It prints `chars[i]` whenever `i == b*b*b`, then increments `b`. Fed its own source, it selects the characters at positions 1, 8, 27, 64 and so on. The solver does that directly instead of running Python 2:

```python
"".join(out[i ** 3] for i in range(1, 100) if i ** 3 < len(out))
```

The description asks for the result to be wrapped in `academy{}`.

## Exploit

[`solve.py`](solve.py) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
python solve.py
```

## Verification

```text
$ python solve.py
#asciiorder
#fortychars
#selfinput
#pythontwo

chars = ""
from fileinput import input
for line in input():
    chars += line
b = 1 / 1

for i in range(len(chars)):
    if i == b * b * b:
        print chars[i] #prints
        b += 1 / 1

academy{adlibs}
```

## Flag

```text
academy{adlibs}
```

## Lessons Learned

- Differencing is reversed by a cumulative sum.
- Read a decoded script and reproduce its effect rather than executing it blindly.
