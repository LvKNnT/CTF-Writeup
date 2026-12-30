# PowerAnalysis Part 1 Writeup

## Summary

An "embedded system" oracle (`nc <host> <port>`) encrypts a chosen 16-byte plaintext with AES and returns a **power-consumption trace** (2666 integer samples) of the operation. This is a textbook **Correlation Power Analysis (CPA)** target: the first AES round computes `Sbox[pt[i] ^ key[i]]`, whose Hamming weight correlates with the measured power. Collecting ~150 (plaintext, trace) pairs and correlating `HW(Sbox[pt[i] ^ k])` against every trace sample recovers each key byte. The flag is the 16-byte key.

Flag:

```text
academy{dda426814508b55fd3719e2b70e809b0}
```

## Triage

Each connection takes one plaintext and prints a power trace:

```text
Please provide 16 bytes of plaintext encoded as hex: 00000000000000000000000000000000
power measurement result:  [75, 91, 59, 109, 81, 91, ... ]   # 2666 samples
```

One query per connection; the trace is a list of ~2666 integers. Unlike the Warmup (which leaked a single summed bit), here we get a full time-series whose amplitude tracks the CPU's data-dependent power draw — the standard setting for CPA against the AES S-box output.

Key practical note: **the server serializes connections**, so opening many sockets in parallel deadlocks. Collection must be sequential (~1.1 s/trace). Instances also expire after ~15 minutes, so the ~150-trace run must complete inside that window.

## Solve Path

### Leakage model

The AES first round, per byte `i`, computes the S-box of `pt[i] ⊕ key[i]`. On a real/simulated CPU the power at the cycle writing that byte is proportional to its **Hamming weight**:

```
power ≈ a · HW(Sbox[pt[i] ⊕ key[i]]) + noise
```

### CPA

For each key byte `i` and each guess `k ∈ 0..255`, build the hypothetical leakage vector across all `N` traces:

```
h_t = HW(Sbox[pt_t[i] ⊕ k])      (t = 1..N)
```

Then compute the Pearson correlation between `h` and each trace-sample column, and take the maximum absolute correlation over all samples. The correct `k` produces a sharp correlation peak at the sample where that byte is processed; wrong guesses stay near the noise floor (`≈ 3/√N ≈ 0.24` for `N = 150`).

```python
Tc = T - T.mean(0)                       # center traces, shape (N, samples)
for k in range(256):
    h  = HW[SB[P[:, i] ^ k]]
    hc = h - h.mean()
    corr = np.abs(hc @ Tc) / np.sqrt((hc**2).sum() * (Tc**2).sum(0))
    peak = corr.max()                    # best guess maximizes this
```

All 16 bytes came out with peaks of **0.49–0.64**, cleanly separated from the noise floor — an unambiguous recovery.

## Exploit

[`solve.py`](solve.py) (run under the Sage env only because it needs `numpy`) collects traces sequentially and runs CPA:

```bash
sage -python solve.py chatelaine.cylabacademy.net 30717 150
# or: python solve.py <host> <port> 150   (any interpreter with numpy)
```

Key functions:

- `one_trace` — opens one connection, sends a random plaintext, parses the returned integer trace.
- `main` — sequential collection (the server serializes connections), builds the `(N, samples)` trace matrix and `(N, 16)` plaintext matrix, then the per-byte CPA loop that prints each byte with its winning correlation and the final key/flag.

## Verification

```text
$ python solve.py chatelaine.cylabacademy.net 30717 150
collected 20/150
...
collection done: 150 traces, 2666 samples
byte  0 = dd  (corr 0.546)
byte  1 = a4  (corr 0.606)
...
byte 15 = b0  (corr 0.572)
KEY: dda426814508b55fd3719e2b70e809b0
FLAG: academy{dda426814508b55fd3719e2b70e809b0}
```

Every byte's winning correlation is well above the ~0.24 noise floor, confirming the recovery.

## Flag

```text
academy{dda426814508b55fd3719e2b70e809b0}
```

## Lessons Learned

- CPA recovers each AES key byte independently: the first-round `Sbox[pt ⊕ key]` makes the search 16 × 256 guesses, not 2¹²⁸.
- The Hamming-weight model plus Pearson correlation separates the correct subkey from wrong ones with only ~100–200 traces when leakage is clean; the correct guess shows a distinct peak at the leaking sample.
- Match collection to the target's behavior: a server that serializes connections forces sequential acquisition, and time-limited instances cap how many traces you can gather — budget accordingly.
