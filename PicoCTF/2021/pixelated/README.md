# Pixelated Writeup

## Summary

Visual cryptography with two noise images, `scrambled1.png` and `scrambled2.png`. Adding them reveals the flag.

Flag:

```text
academy{ab8dd3b0}
```

## Triage

Both images are 256x256 RGB and look like random noise. Identical dimensions suggest they are two shares of one picture.

## Solve Path

The shares are combined by adding each channel modulo 256. NumPy's `uint8` addition wraps in exactly that way:

```python
a, b = (np.array(Image.open(f).convert("RGB")) for f in files)
Image.fromarray(a + b).save("flag.png")
```

The text appears in black on white. The older `solve.py` in this folder averages the images instead; [`solve_current.py`](solve_current.py) performs the modular addition.

## Exploit

[`solve_current.py`](solve_current.py) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
python solve_current.py
```

## Verification

```text
$ python solve_current.py
wrote flag.png (256, 256, 3)
```

The flag is drawn in the resulting image, `flag.png`, and was read from it by eye.

![Recovered image](flag.png)

## Flag

```text
academy{ab8dd3b0}
```

## Lessons Learned

- Two noise images of equal size are likely shares; try XOR, addition and subtraction.
- Use wrapping arithmetic: blending or clipping destroys the information.
