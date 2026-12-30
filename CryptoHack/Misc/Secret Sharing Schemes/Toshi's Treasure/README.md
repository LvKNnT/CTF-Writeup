# Toshi's Treasure Writeup

## Summary

Toshi's Treasure is an interactive secret-sharing challenge. The solve abuses linearity in Lagrange interpolation: submit one fake share to learn a shifted combined secret, compute the Lagrange coefficient for our participant, then submit a second forged share that makes the ceremony reconstruct a chosen wallet key.

Flag:

```text
Not captured in the checked-in artifacts.
```

## Triage

The server gives the player one share for a fixed ceremony with participant x-coordinates:

```python
PARTICIPANT_XS = [2, 3, 4, 5, 6]
```

The target wallet private key is stored in `hyper_privkey_1eee27d16c969fba26d706ffcb33b2f5.txt`.

## Solve Path

The solver parses the assigned share and computes its Lagrange coefficient at zero:

```python
lam = lagrange_coefficient_at_zero(my_x, PARTICIPANT_XS)
```

It first sends `my_y + 1` to deliberately spoil the ceremony. The reconstructed bad secret leaks enough information because changing one share by `delta` changes the reconstructed secret by `lam * delta`.

Using that linear relationship, it forges a second y-value that forces the ceremony to reconstruct the target wallet private key:

```python
fake_y_2 = fake_y_1 + (target_secret - leaked_bad_secret) / lam
```

After the wallet is opened, the server asks for the real private key; the solver computes it from the leaked bad secret and submits it.

## Exploit

The standalone exploit is `Misc/Secret Sharing Schemes/Toshi's Treasure/solve.sage`.

```bash
sage solve.sage
```

## Verification

Sage is available through WSL with the `sage` conda environment, but this is a live interactive solve against `socket.cryptohack.org:13384`, so I did not rerun it during the offline writeup pass. The checked-in script prints each server round and the final response.

## Flag

```text
Not captured in the checked-in artifacts.
```

## Lessons Learned

- Shamir reconstruction is linear in each submitted share.
- A malicious participant can force a chosen reconstructed secret if there is no share authentication.
- Leaking an incorrectly reconstructed secret can reveal the honest secret by subtracting the known perturbation.
