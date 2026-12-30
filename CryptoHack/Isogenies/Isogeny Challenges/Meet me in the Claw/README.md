# Meet me in the Claw Writeup

## Summary

The challenge hides Alice's SIDH public image points but leaves her codomain curve public. The solve recovers Alice's `2^35` isogeny by a meet-in-the-middle claw search on the 2-isogeny graph, then computes the missing images and derives the shared secret.

## Triage

`source_148459f883951ab12ee054bf01ea6e92.sage` gives the base curve, Alice's codomain, Bob's secret, and ciphertext. `solve.sage` implements the graph search and decryption, with an inline note that the search can take tens of minutes depending on the machine.

## Solve Path

The search splits Alice's degree `2^35` walk into depths `18` and `17`:

```python
k1 = 18
k2 = ea - k1
```

It enumerates forward paths from `E0` and backward paths from `EA`, compares j-invariants to find a collision, reconstructs the isogeny path, and then evaluates the recovered composite on Bob's torsion basis. With `phi_A(P3)` and `phi_A(Q3)` recovered, Bob's known secret `sB` finishes the key exchange.

## Exploit

Run:

```bash
sage solve.sage
```

Key helpers:

- `order2_points(E)`: enumerates rational 2-torsion kernels.
- `bfs_layer(...)`: builds one side of the claw search.
- `reconstruct_path(...)`: recovers the isogeny walk after a collision.

## Verification

The script was launched through the WSL conda Sage environment, but it exceeded the short verification window used for this archive pass:

```text
$ timeout 45 sage solve.sage
[exit 124]
```

The solve path is preserved in `solve.sage`; a longer local run is needed to capture the final plaintext flag.

## Flag

```text
Not captured in the checked-in artifacts.
```

## Lessons Learned

- Public codomain-only leakage can still be enough when the isogeny degree is small enough for claw finding.
- Meet-in-the-middle searches trade memory for a square-root reduction in path recovery.
- Long-running solve scripts should document expected runtime and progress behavior.
