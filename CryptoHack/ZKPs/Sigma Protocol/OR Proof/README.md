# OR Proof Writeup

## Summary

This challenge covers OR proofs for two Schnorr statements. The solve uses the known witness for one branch, simulates the unknown branch, then later exploits rewinding to identify and extract a witness from the real branch.

Flag:

```text
Not captured in the checked-in artifacts.
```

## Triage

The solver knows `w0` for `y0 = g^w0`, but not `w1`. An OR proof lets a prover demonstrate knowledge of one witness without revealing which.

## Solve Path

For correctness, the unknown branch is simulated first:

```python
a1, e1, z1 = simulate(y1)
```

The known branch is proved honestly after receiving the combined challenge `s`, using:

```python
e0 = s ^^ e1
z0 = (r0 + e0 * w0) % q
```

For special soundness, the server provides two transcripts with reused commitments. The branch whose challenge changes is the real branch, and the witness is extracted with:

```python
wb = (dz * inverse_mod(de, q)) % q
```

For SHVZK, the verifier gives `s` before commitment, so both branches can be simulated.

## Exploit

Run:

```bash
sage solve.sage
```

The script targets `archive.cryptohack.org:11840` by default.

## Verification

This archive service was not rerun during the writeup pass. The solver asserts each simulated and extracted transcript against the verifier equations before continuing.

## Flag

```text
Not captured in the checked-in artifacts.
```

## Lessons Learned

- OR proofs combine branch challenges with XOR.
- The unknown branch can be simulated while the known branch is proved honestly.
- Rewinding an OR proof reveals whichever branch actually changed between transcripts.
