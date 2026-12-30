# Jeffs LFSR Writeup

## Summary

Jeffs LFSR encrypts the flag with AES-CBC under a key derived from a combined LFSR state. The provided stream bits are correlated with the component LFSRs, so `solve.py` uses a fast correlation attack to recover the key and decrypt the captured ciphertext.

Flag:

```text
Not captured in the checked-in artifacts.
```

## Triage

The challenge output includes a 256-bit keystream sample, an IV, and an AES-CBC encrypted flag. The source combines three LFSRs of sizes 19, 27, and 23 bits using a selector:

```text
out = b1 if b0 else b2
```

## Solve Path

Because the output equals LFSR1 or LFSR2 depending on LFSR0, each of LFSR1 and LFSR2 has noticeable correlation with the observed stream. The solve script brute-forces those smaller registers first and keeps keys whose generated stream matches more than 70 percent of the captured bits.

After LFSR1 and LFSR2 are recovered, the script brute-forces the 19-bit selector register and verifies the exact combiner output over the full stream. The final 69-bit key is hashed with SHA-1, truncated to 16 bytes, and used as the AES key:

```python
sha1.update(str(full_key).encode("ascii"))
aes_key = sha1.digest()[:16]
```

## Exploit

The standalone exploit is `Misc/LFSR/Jeffs_LFSR/solve.py`. It contains the captured stream, IV, and ciphertext, then recovers the full LFSR key and decrypts the flag.

```bash
python solve.py
```

## Verification

The WSL `sage` conda environment has the required Python packages, but I did not rerun this solver because the checked-in script performs a large pure-Python correlation brute force over the 23-bit and 27-bit registers before decrypting.

```text
python solve.py
```

## Flag

```text
Not captured in the checked-in artifacts.
```

## Lessons Learned

- Nonlinear combiners can still leak correlation with individual LFSRs.
- Recovering smaller correlated registers first can reduce a large key search to several feasible searches.
- Always verify candidate LFSR states against the exact combiner before decrypting.
