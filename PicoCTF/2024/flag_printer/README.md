# flag_printer Writeup

## Summary

A polynomial interpolation problem with 71,063 points modulo the prime 7514777789. The coefficients are the bytes of a bitmap.

Flag:

```text
academy{i_do_hope_you_used_the_favorite_algorithm_of_every_engineering_student}
```

## Triage

`flag_printer.py` builds a full Vandermonde matrix and solves it by elimination. That is cubic in 71,063 and would need billions of matrix entries. The points in `encoded.txt` have x = 0, 1, 2, ..., and the final write shows that the coefficients are file bytes.

## Solve Path

A Vandermonde system is interpolation, which has a fast algorithm using a product tree:

1. Multiply the factors `(x - x_i)` pairwise up to the full product `M`.
2. Push `M'` down the tree by taking remainders, which yields every `M'(x_i)`.
3. Combine the terms `y_i / M'(x_i)` back up the tree.

```python
rem = [rem[i // 2] % poly for i, poly in enumerate(level)]
```

Sage's fast polynomial multiplication brings this to roughly O(n log^2 n), which takes seconds. The coefficients form `output.bmp`, starting with the `BM` signature, and the flag is the text in the image.

## Exploit

[`solve.sage`](solve.sage) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
sage solve.sage
```

Key helpers:

- `product_tree`: Levels of pairwise products, leaves first.
- `attack`: Fast Lagrange interpolation, O(n log^2 n) instead of solving a Vandermonde system.

## Verification

```text
$ sage solve.sage
wrote output.bmp 71062 b'BM'
```

The flag is drawn in the resulting image, `output.bmp`, and was read from it by eye.

## Flag

```text
academy{i_do_hope_you_used_the_favorite_algorithm_of_every_engineering_student}
```

## Lessons Learned

- Recognise a Vandermonde matrix as interpolation before solving it as a linear system.
- Tree-based algorithms built on FFT multiplication replace cubic elimination.
