# morse-code Writeup

## Summary

An audio file, `morse_chal.wav`, contains a flag in Morse code. The description asks for uppercase text with underscores for pauses.

Flag:

```text
academy{WH47_H47H_90D_W20U9H7}
```

## Triage

The recording is a single tone that switches on and off, so its loudness alone carries the message.

## Solve Path

The solver takes the peak level in 10 ms windows, thresholds it, and groups the result into runs. The shortest tone is one Morse unit; a tone of two or more units is a dash.

```python
step = rate // 100
level = [max(map(abs, samples[i:i + step])) for i in range(0, len(samples), step)]
on = [v > max(level) / 4 for v in level]
```

Silences are classified the same way: about one unit separates symbols, three separate letters, and longer ones separate words, which become underscores.

## Exploit

[`solve.py`](solve.py) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
python solve.py
```

## Verification

```text
$ python solve.py
academy{WH47_H47H_90D_W20U9H7}
```

## Flag

```text
academy{WH47_H47H_90D_W20U9H7}
```

## Lessons Learned

- On-off keying needs only an amplitude envelope, not frequency analysis.
- Derive the time unit from the shortest tone rather than hard-coding it.
