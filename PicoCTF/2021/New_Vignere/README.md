# New Vignere Writeup

## Summary

The New Caesar encoding with a multi-letter key. The flag body is lowercase hex, and that constraint is enough to determine the key.

Flag:

```text
academy{d79d8fc1d7ec8c45c033c3c106e46d9e}
```

## Triage

`new_vignere.py` states two limits:

```python
assert all([c in "abcdef0123456789" for c in flag])
assert all([k in ALPHABET for k in key]) and len(key) < 15
```

Each plaintext byte must be one of 16 values out of 256, so a wrong key is quickly contradicted.

## Solve Path

For each key length, every ciphertext byte touches two key positions. The allowed pairs for those positions are the ones that decrypt it to a hex character, and bytes that share the same positions intersect their sets:

```python
ok = {((enc[i] - (h >> 4)) % 16, (enc[i + 1] - (h & 15)) % 16) for h in HEX}
pairs[slot] = pairs.get(slot, ok) & ok
```

The surviving pairs are joined into full keys. Over all lengths from 1 to 14, one key remains: `fbccjnfko`, of length 9.

## Exploit

[`solve.py`](solve.py) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
python solve.py
```

## Verification

```text
$ python solve.py
9 fbccjnfko academy{d79d8fc1d7ec8c45c033c3c106e46d9e}
```

## Flag

```text
academy{d79d8fc1d7ec8c45c033c3c106e46d9e}
```

## Lessons Learned

- A restricted plaintext alphabet acts as known plaintext.
- Intersect constraints per key position instead of searching the whole key space.
