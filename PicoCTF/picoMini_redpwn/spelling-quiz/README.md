# spelling-quiz Writeup

## Summary

`public.zip` contains an encryption script, an encrypted flag, and a large encrypted word list. Every `.txt` file was encrypted with the same random substitution.

Flag:

```text
perhaps_the_dog_jumped_over_was_just_tired
```

## Triage

`encrypt.py` shuffles the alphabet once and then loops over all files, so `flag.txt` and `study-guide.txt` share one table. The flag keeps its underscores:

```text
brcfxba_vfr_mid_hosbrm_iprc_exa_hoav_vwcrm
```

## Solve Path

`vfr` ends in the most common letter of the list and fits `the`. That gives the skeleton `_e_h__s_the_...`, and the word pattern of the first word fits `perhaps`. Each further word then follows from letters already known, up to `perhaps_the_dog_jumped_over_was_just_tired`.

The word list provides independent proof. Any word made only of mapped letters must decrypt to real vocabulary:

```python
known = [w for w in words if set(w) <= set(table)]
```

It yields 15,401 such words, including `paperweights`, `aestivate` and `horseradish`. The encrypted file has no flag wrapper, so the phrase is recorded as decrypted.

## Exploit

[`solve.py`](solve.py) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
python solve.py
```

## Verification

```text
$ python solve.py
perhaps_the_dog_jumped_over_was_just_tired
15401 ['paperweights', 'isuridae', 'aestivate', 'sharpish', 'peripatidae', 'repudiates', 'postosseous', 'despotisms', 'readjusted', 'horseradish', 'tempestive', 'dropworm']
```

## Flag

```text
perhaps_the_dog_jumped_over_was_just_tired
```

## Lessons Learned

- Reusing one substitution table across files lets a large file break a small one.
- Use separate data to confirm a crib, not the text it was derived from.
