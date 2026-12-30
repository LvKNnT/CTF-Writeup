# AES-ABC Writeup

## Summary

A home-made chaining mode around AES-ECB, applied to a PPM image. The chaining adds consecutive ciphertext blocks and can be removed without the key, leaving plain ECB, which preserves the picture's outlines.

Flag:

```text
academy{d0Nt_r0ll_yoUr_0wN_aES}
```

## Triage

`aes-abc.py` encrypts with ECB and then chains only the *ciphertext*:

```python
n_curr_blk = (prev_blk + curr_blk) % UMAX
```

Both inputs are known to anyone holding the file. The PPM header is not encrypted and gives the size, 1895x820.

## Solve Path

### Stage 1: remove the chaining

Each ECB block is the difference between neighbouring output blocks modulo 2^128:

```python
ecb = b"".join(((b - a) % (1 << 128)).to_bytes(16, "big") for a, b in zip(blocks, blocks[1:]))
```

### Stage 2: read the ECB image

The AES key is still unknown, but equal plaintext blocks give equal ciphertext blocks. The white background is one repeated block. Rendering `ecb` as pixels already shows the text (`ecb.png`); painting the most common block white and everything else black makes it clean (`flag.png`).

The older `solve.py` in this folder relies on the same idea; [`solve_current.py`](solve_current.py) is the self-contained version.

## Exploit

[`solve_current.py`](solve_current.py) goes from the provided data to the result. Run it in this folder, in the `sage` conda environment in WSL:

```bash
python solve_current.py
```

## Verification

```text
$ python solve_current.py
wrote ecb.png and flag.png 1895 820
```

The flag is drawn in the resulting image, `flag.png`, and was read from it by eye.

![Recovered image](flag.png)

## Flag

```text
academy{d0Nt_r0ll_yoUr_0wN_aES}
```

## Lessons Learned

- Chaining that uses only public values adds no security.
- ECB leaks equality of blocks, which is enough to read an image.
