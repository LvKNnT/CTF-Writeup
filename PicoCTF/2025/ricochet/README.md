# Ricochet Writeup

## Summary

Ricochet (picoCTF 2025, crypto, Hard) is a radio-protocol attack. A `Robot` and a
`RobotController` talk over a shared HTTP "radio" bus you can both **sniff and inject** on
(`/radio_rx`, `/radio_tx`, `/start`, `/stop`, `/state`). The controller drives the robot around a
10×10 grid in a fixed loop; the flag is only awarded if the robot **stops on the flag cell (4,8)**,
which the controller's demo loop never does. The break is a full man-in-the-middle built from four
protocol faults — an unauthenticated address move, an unauthenticated key exchange, a relayable
authenticity oracle, and a session-independent message tag whose nonce counter is decoupled from the
controller's move counter — which together let you place any direction at any nonce and walk the
robot to the flag.

Flag:

```text
academy{r1gh7_84ck_47_y4_507abb9b}
```

## Triage

Provided files: `robot.py`, `robotcontroller.py`, `crypto.py`, `radio_interface.py`. The instance exposes an HTTP radio bus; every injected frame is
broadcast to every device.

Addresses and the bus:

- `Robot` listens on `0x20`, and **always sends to the hardcoded `ROBOT_ADDRESS = 0x10`** (`robot.py:11`).
- `RobotController` listens on `0x10`.
- Frames are JSON `{msg_type, src, dst, ...}`. `secure_data*` frames carry an `encrypted` blob.

The crypto (`crypto.py`):

- `encrypt(msg, key)` = `monocypher.lock` under `blake2b(key)[:32]`; `decrypt` reverses it.
- `compute_hmac(msg, nonce, key)` = a 32-round blake2b chain over `msg + str(nonce) + key.hex()`.
- `add_hmac(msg, nonce, key)` → `{"message": msg, "nonce": nonce, "hmac": ...}`.
- `validate_hmac` checks **both** the hmac **and** `nonce == expected`.
- `decrypt_and_check_hmac` returns `None` on *either* a wrong outer key *or* an hmac/nonce mismatch —
  both surface the same ambiguous controller debug line `"message failed to validate"`.

The grid (confirmed before attacking): obstacles at (0,4),(0,9),(3,9),(4,1),(5,8),(7,7),(8,2); flag
at (4,8); home (0,0). Axes: `east`=col+1, `west`=col-1, `south`=row+1, `north`=row-1. A 9-move path
that **stops** on the flag is `S,E,N,W,S,E,N,E,S`.

## Solve Path

### The four faults

**Fault 1 — `set_addr` runs before authentication (`robotcontroller.py:56`).** Anyone on the bus can
relocate the controller's listening address. Move it from `0x10` to `0x11`. The robot still transmits
to the hardcoded `0x10` — which is now **nobody but us**. We are in the middle.

```python
# relocate the controller, unauthenticated
tx({"msg_type": "set_addr", "src": FAKEBOT, "dst": CTRL, "new_addr": CTRL_NEW})  # 0x10 -> 0x11
```

**Fault 2 — key exchange carries no identity or signature (`robotcontroller.py:73`).** Each device
settles a Diffie-Hellman key with whoever answers. So we run **two** independent DH sessions: `kR`
with the robot (we answer its key_exchange), and `kC` with the relocated controller (we initiate
one). Double-DH MITM: every `secure_data` frame can be decrypted under one key and re-encrypted under
the other.

**Fault 3 — authenticity proof is a relayable oracle (`robotcontroller.py:64`).** Before the robot
accepts commands it demands a `validate` signature it cannot compute itself — but the controller
signs **any** challenge with its `authenticity_key`. We never compute the signature; we just relay
the robot's challenge to the controller and pass the controller's response back.

```python
# robot -> us -> controller -> us -> robot
tx({"msg_type": "validate",     "src": FAKEBOT, "dst": CTRL_NEW, "challenge": m["challenge"]})
# ... controller replies ack_validate ...
tx({"msg_type": "ack_validate", "src": CTRL,    "dst": ROBOT,    "response":  r["response"]})
```

**Fault 4 — the inner tag is session-independent, and the nonce is decoupled from the move counter.**
`compute_hmac(message, nonce, key)` depends only on the message, the nonce, and a shared static hmac
key — **not** on the DH session key and **not** on direction/counter. So a `{message, nonce, hmac}`
blob the controller produced in one session is accepted by the robot in a later session, as long as
we re-wrap the outer encryption under the current `kR`. Separately, the controller's `run()` loop
only advances its `movement_counter` when it receives `"get_movement"`; an **empty** `secure_data` /
`secure_data_request` advances the **nonce** without advancing the **counter**. That decoupling is
the engine that lets us put any direction at any nonce.

### Why the demo loop can't reach the flag

The controller emits `["east","south","west","north"][counter % 4]`, one per robot move request, at
nonces 1,3,5,…. The robot takes 20 moves per run (`robot.py:174`). The flag path
`S,E,N,W,S,E,N,E,S` is not a contiguous slice of that cycle, and as a subsequence it needs the
controller's 21st and 22nd emissions — past the 20-move window. So a faithful relay never stops on
the flag; we must mint the missing commands.

### Run 1 — collect the blob library

Faithful relay of a full robot run. Decrypt each robot frame under `kR`, store it, re-encrypt under
`kC` to the controller, and vice-versa. This yields, for one run:

- `GM[0..38]` — `get_movement` blobs at even nonces,
- `MOVE[1..39]` — the demo directions (`1:east, 3:south, 5:west, 7:north, …`), and
- `EMPTY[0..39]` — empty acks/requests at every nonce.

After run 1 the controller sits at nonce 40 with `movement_counter == 20` (≡ 0 mod 4 → next emission
is `east`).

### Run 2 — harvest `east@41` and `south@43`

The path's 8th and 9th moves are `east` then `south`, which the controller *would* emit as its 21st
and 22nd directions — i.e. `cycle[20]=east`, `cycle[21]=south`. We need those two as blobs at nonces
**beyond** the 7 demo moves we'll deliver at 3,9,…,39 — concretely at nonce 41 and 43.

The non-obvious hazard, found the hard way: **`/start` resets the controller's nonce back to 0 but
preserves its move counter.** An early attempt padded a fresh robot to nonce 40 and relayed its
`gm@40`, but the controller had reset to 0, so `gm@40` mismatched and failed. The fix, which also
honours "advance the nonce with empty `secure_data`, never with move commands":

1. Do the robot handshake (relay `validate`, hand it `kR`).
2. **Drive the controller 0→40 using stored `EMPTY[0..39]` as empty `secure_data` no-ops.** Empties
   advance the controller's nonce but leave the move counter at 20.
3. Pad the fresh robot 0→40 with stored blobs, **interleaved** with step 2 so the robot never hits
   its 10s `get_movement` timeout; hold the robot's `gm@40` until the controller is parked at 40.
4. Relay `gm@40` → controller buffers `cycle[20]=east`, request@41 emits **`east@41`**; relay `gm@42`
   → buffers `cycle[21]=south`, request@43 emits **`south@43`**.

```text
[harvest] controller parked at 40; releasing held gm
[harvest] relay gm@40 -> controller
[harvest] CAPTURED east @ 41
[harvest] relay gm@42 -> controller
[harvest] CAPTURED south @ 43
```

### Run 3 — deliver the path and stop on the flag

With `MOVE` now holding the 7 demo directions plus `east@41`/`south@43`, start a fresh robot. For
each robot `get_movement` ack with `EMPTY[n]`; for each request, deliver the next path move's blob at
its target nonce and otherwise answer with an empty (padding the nonce forward). Targets:

```python
PATH   = ["south","east","north","west","south","east","north","east","south"]
NONCES = [3, 9, 15, 21, 27, 33, 39, 41, 43]
```

After the 9th move, call `/stop` so the robot halts on (4,8) and the flag is granted.

## Exploit

The standalone solver is [`solve.py`](solve.py); it uses the challenge's own
`crypto.py`/`monocypher` and a small keep-alive HTTP client.

```bash
# from the challenge dir, with the challenge modules importable
PYTHONPATH=. python solve.py http://<instance-host>:<port>
```

Key methods (in order of the attack):

- `setup()` — Fault 1 `set_addr` (0x10→0x11) and Fault 2 DH with the relocated controller (`kC`).
- `collect()` / `_faithful()` — run 1 faithful relay; builds `GM` / `MOVE` / `EMPTY`.
- `harvest()` — run 2; drives the controller 0→40 with empty no-ops, pads a fresh robot interleaved,
  then relays `gm@40`/`gm@42` to capture `east@41` and `south@43`.
- `deliver()` / `_deliver()` — run 3; delivers the 9 path moves at `NONCES`, then `/stop` on the flag.
- `toR()` / `toC()` — decrypt-then-re-encrypt helpers for the two MITM legs; `inner()` / `reenc()`
  wrap `crypto.decrypt` / `crypto.encrypt`.

## Verification

Live run against instance `http://chatelaine.cylabacademy.net:27553`:

```text
[setup] controller DH: True
[collect] MOVE {1:'east',3:'south',5:'west',7:'north', ... ,39:'north'}
[harvest] CAPTURED east @ 41
[harvest] CAPTURED south @ 43
[deliver] south @ 3 -> pos [4, 0]
[deliver] east  @ 9 -> pos [9, 4]
[deliver] north @ 15 -> pos [5, 9]
[deliver] west  @ 21 -> pos [4, 6]
[deliver] south @ 27 -> pos [7, 2]
[deliver] east  @ 33 -> pos [7, 6]
[deliver] north @ 39 -> pos [3, 6]
[deliver] east  @ 41 -> pos [0, 8]
[deliver] south @ 43 -> pos [4, 8]
[deliver] pos [4, 8] running True flag: academy{r1gh7_84ck_47_y4_507abb9b}
```

## Flag

```text
academy{r1gh7_84ck_47_y4_507abb9b}
```

## Lessons Learned

- **Config/addressing commands that run before auth are a MITM primitive.** An unauthenticated
  `set_addr` plus a hardcoded destination hands the attacker the victim's entire inbound traffic.
- **Unauthenticated/unsigned key exchange = trivial double-DH MITM.** If a handshake doesn't bind the
  key to an identity, each side keys with whoever answers; hold both halves and translate between them.
- **A signature oracle you can relay is as good as the private key.** You don't need to forge the
  authenticity proof when the one party that can produce it will sign anything, for anyone, on the bus.
- **An auth tag must be bound to the session and to direction/ordering.** A tag computed only over
  `(message, nonce, static_key)` replays across fresh sessions once you re-wrap the transport layer.
- **Never let the nonce/sequence counter and the state machine's own counter diverge.** When empty
  frames advance the nonce but not the move counter, an attacker can inject arbitrary commands at
  arbitrary sequence positions.
- **Re-read lifecycle resets from the source.** `/start` reset the nonce but not the move counter —
  assuming a captured packet's nonce still lines up in the next session is exactly where the first
  attempt failed.
