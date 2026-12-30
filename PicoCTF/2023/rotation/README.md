# rotation Writeup

## Summary

`encrypted.txt` holds a flag encrypted with a Caesar shift. Digits and punctuation are unchanged.

Flag:

```text
academy{r0tat1on_d3crypt3d_69e10560}
```

## Triage

```text
ikilmug{z0bib1wv_l3kzgxb3l_69m10560}
```

The seven letters before the brace line up with `academy`.

## Solve Path

`i` maps to `a`, `k` to `c` and `i` to `a` again, a constant shift. The solver tries every shift and keeps the one that produces the prefix, which is 18:

```python
if out.startswith("academy{"):
    print(k, out)
```

## Exploit

[`solve.py`](solve.py) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
python solve.py
```

## Verification

```text
$ python solve.py
18 academy{r0tat1on_d3crypt3d_69e10560}
```

## Flag

```text
academy{r0tat1on_d3crypt3d_69e10560}
```

## Lessons Learned

- A known prefix gives the Caesar shift from a single letter; the others verify it.
